using System.Net;
using System.Text.Json;
using ZeroProofly.Service.Tests.Support;
using ZeroProofly.Testing;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The built image by itself, started as a site would start it for real visitors: not in development, with a key from its own <c>new-key</c> command and
/// a real Redis. Needs Docker, and the name of the built image in ZEROPROOFLY_IMAGE. Without it these tests are skipped.
/// </summary>
public class ImageTests
{
    private const string Healthy = """{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}""";

    /// <summary>Once for each run, before the first container.</summary>
    private static readonly Lazy<Task> Clean = new(Docker.RemoveLeftoversAsync);

    private static async Task<string> ImageAsync()
    {
        var image = Docker.Image();
        await Clean.Value;
        return image;
    }

    /// <summary>The image's own command makes the key. Gives the two settings as it prints them, each as a name and a value.</summary>
    private static async Task<(string Name, string Value)[]> NewKeyAsync(string image)
    {
        var printed = await Docker.RunAsync(["run", "--rm", "--platform", "linux/amd64", "--label", Docker.Label, image, "new-key", "shop.example"]);
        (string, string)[] settings = [.. printed.Split('\n').Where(line => !line.StartsWith('#')).Select(line => line.Split('=', 2)).Select(parts => (parts[0], parts[1]))];
        Assert.Equal(["ZeroProofly__Verifier__Key", "ZeroProofly__Verifier__Certificate"], settings.Select(s => s.Item1));
        return settings;
    }

    /// <summary>Every setting that a real site gives, as environment variables. The store is named, and need not be there for every test.</summary>
    private static async Task<List<(string Name, string Value)>> SettingsAsync(string image, string bankText, string redis = "redis:6379") =>
    [
        .. await NewKeyAsync(image),
        ("ZeroProofly__Service__Address", Origin), ("ZeroProofly__Service__Secret", NewSecret()), ("ZeroProofly__Service__Redis", redis),
        ("ZeroProofly__Service__Checks__age__Path", Check), ("ZeroProofly__Service__Checks__age__Return", Return), ("ZeroProofly__Service__Checks__age__Fact", "age_over_18"),
        ("ZeroProofly__Service__Trust__Bank", "age_over_18"), ("ZeroProofly__Verifier__Issuers__Bank", bankText),
    ];

    /// <summary>
    /// Runs the image once with these settings and a command, and gives how it ended. It is to end by itself: one that still runs after 90 seconds is
    /// removed, and the test fails.
    /// </summary>
    private static async Task<(int Exit, string Output, string Errors)> RunAsync(string image, IEnumerable<(string Name, string Value)> settings, params string[] command)
    {
        (string Name, string Value)[] given = [.. settings];
        var name = $"zeroproofly-test-{Guid.NewGuid():N}"[..30];
        // Only the names are on the command line. Docker takes each value from this test's own environment.
        var run = Docker.TryAsync(["run", "--rm", "--name", name, "--platform", "linux/amd64", "--label", Docker.Label, .. given.SelectMany(s => new[] { "-e", s.Name }), image, .. command], given);
        if (await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(90))) != run)
        {
            await Docker.TryAsync(["rm", "-f", name]);
            Assert.Fail($"The image still runs after 90 seconds{(command.Length == 0 ? ", so the service started" : "")}. It was to end by itself.");
        }
        return await run;
    }

    [Fact]
    public async Task The_image_is_for_Linux_x64_and_runs_the_service_without_root()
    {
        var image = await ImageAsync();
        var about = JsonElement.Parse(await Docker.RunAsync(["image", "inspect", image]))[0];
        Assert.Equal(("linux", "amd64"), (about.GetProperty("Os").GetString(), about.GetProperty("Architecture").GetString()));
        var config = about.GetProperty("Config");
        Assert.Equal(["/app/zeroproofly-verifier"], config.GetProperty("Entrypoint").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["8080/tcp", "8081/tcp"], config.GetProperty("ExposedPorts").EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal(["CMD", "/app/zeroproofly-verifier", "health"], config.GetProperty("Healthcheck").GetProperty("Test").EnumerateArray().Select(e => e.GetString()));
        // Nothing in the image says development. That is the site's to say, and only to try it.
        Assert.DoesNotContain(config.GetProperty("Env").EnumerateArray(), e => e.GetString()!.Contains("Development", StringComparison.OrdinalIgnoreCase));

        // Not root, and not able to change the program.
        var (exit, output, _) = await Docker.TryAsync(["run", "--rm", "--platform", "linux/amd64", "--label", Docker.Label, "--entrypoint", "sh", image, "-c", "id -u; touch /app/new 2>/dev/null || echo cannot"]);
        var lines = output.Split('\n');
        Assert.Equal((0, 2, "cannot"), (exit, lines.Length, lines[^1]));
        Assert.NotEqual("0", lines[0]);
    }

    [Fact]
    public async Task It_holds_the_licences_of_what_is_inside()
    {
        var image = await ImageAsync();
        var files = await Docker.RunAsync(["run", "--rm", "--platform", "linux/amd64", "--label", Docker.Label, "--entrypoint", "sh", image, "-c",
            "cd /app/licenses && find . -type f | sort && echo && cat packages.txt && echo && head -n 3 ZeroProofly.txt"]);
        var parts = files.Split("\n\n");
        // Our own, the list of packages, and the proof checker's licence and notices, which it says must go with it.
        Assert.Contains("./ZeroProofly.txt", parts[0]);
        Assert.Contains("./tessio.verifier.core.mdoc.zk/LICENSE-Apache-2.0.txt", parts[0]);
        Assert.Contains("./tessio.verifier.core.mdoc.zk/THIRD-PARTY-NOTICES.md", parts[0]);
        Assert.StartsWith("MIT License", parts[2]);
        // Every package that is inside is in the list, with a licence beside its name.
        string[] packages = [.. parts[1].Split('\n')];
        var inside = await Docker.RunAsync(["run", "--rm", "--platform", "linux/amd64", "--label", Docker.Label, "--entrypoint", "sh", image, "-c", "cd /app && ls *.dll"]);
        foreach (var library in inside.Split('\n').Select(file => file[..^".dll".Length].ToLowerInvariant()).Where(name => !name.StartsWith("zeroproofly", StringComparison.Ordinal)))
            Assert.Contains(packages, line => line.StartsWith(library + " ", StringComparison.Ordinal) && line.Split(' ').Length == 3);
        // Our own are built from source. One in the list would be an older release, downloaded to compare with, that is not inside.
        Assert.DoesNotContain(packages, line => line.StartsWith("zeroproofly", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_no_settings_it_does_not_start_and_says_which_is_missing()
    {
        var image = await ImageAsync();
        var (exit, output, errors) = await RunAsync(image, []);
        Assert.Equal((1, ""), (exit, output));
        Assert.Equal("The service cannot start. ZeroProofly:Service:Address is not set. It is the site's public address, such as https://shop.example.\n" +
            "As an environment variable, write each colon in a setting's name as two underscores.", errors);
    }

    /// <summary>What is enough to try the image in development is not enough without it. So an image that is started with too little is not one with pretend proofs.</summary>
    [Theory]
    [InlineData("ZeroProofly__Service__Redis", "ZeroProofly:Service:Redis is not set.")]
    [InlineData("ZeroProofly__Verifier__Key ZeroProofly__Verifier__Certificate", "ZeroProofly:Verifier:Key is not set.")]
    public async Task Unless_told_it_is_not_in_development(string leftOut, string says)
    {
        var image = await ImageAsync();
        (string Name, string Value)[] settings = [.. (await SettingsAsync(image, await BankText.Value)).Where(s => !leftOut.Split(' ').Contains(s.Name))];

        var (exit, _, errors) = await RunAsync(image, settings);
        Assert.Equal(1, exit);
        Assert.StartsWith("The service cannot start. " + says, errors);

        // The same settings can be used in development. So it is the environment that decides, and the image does not choose it.
        (exit, var output, errors) = await RunAsync(image, [.. settings, ("ASPNETCORE_ENVIRONMENT", "Development")], "check");
        Assert.Equal((0, ""), (exit, errors));
        Assert.EndsWith("The settings can be used. This did not try the store or the network.", output);
    }

    /// <summary>The real proof checker loads inside the image, or this would say that it cannot.</summary>
    [Fact]
    public async Task Its_check_command_accepts_real_settings_with_a_key_of_its_own_making()
    {
        var image = await ImageAsync();
        // No store is running at that name. The command does not look for it.
        var settings = await SettingsAsync(image, await BankText.Value);

        var (exit, output, errors) = await RunAsync(image, settings, "check");
        Assert.Equal((0, "The settings can be used. This did not try the store or the network.", ""), (exit, output, errors));

        // And it names what is wrong, as the program does anywhere.
        (exit, output, errors) = await RunAsync(image, [.. settings, ("ZeroProofly__Service__Proxies", "0.0.0.0/0")], "check");
        Assert.Equal((1, ""), (exit, output));
        Assert.StartsWith("A setting is wrong. ZeroProofly:Service:Proxies has 0.0.0.0/0, which is every address.", errors);
        // Nothing runs, so its health command says so.
        (exit, output, errors) = await RunAsync(image, settings, "health");
        Assert.Equal((1, ""), (exit, output));
        Assert.StartsWith("The service did not answer on port 8081.", errors);
    }

    /// <summary>
    /// The image as for real visitors, on a file system that it cannot write to, with nothing that a container may do beyond the least. The proof checker
    /// inside is the real one: the service is healthy only if a stored proof checks, and a pretend proof is not believed.
    /// </summary>
    [Fact]
    public async Task Outside_development_it_becomes_healthy_with_a_real_store_and_believes_no_pretend_proof()
    {
        var image = await ImageAsync();
        await using var bank = await Bank.StartAsync();
        await using var site = await Running.StartAsync(image, bank.Text);

        // Docker's own view, from the health check in the image. And the same command by hand.
        Assert.Equal((0, Healthy, ""), await Docker.TryAsync(["exec", site.Service, "/app/zeroproofly-verifier", "health"]));
        // With a proxy in the environment, as Docker gives every container on a network that needs one. The command asks this computer and not the proxy.
        const string Proxy = "http://127.0.0.1:9";
        Assert.Equal((0, Healthy, ""), await Docker.TryAsync(
            ["exec", "-e", $"HTTP_PROXY={Proxy}", "-e", $"http_proxy={Proxy}", "-e", $"ALL_PROXY={Proxy}", site.Service, "/app/zeroproofly-verifier", "health"]));
        using HttpClient server = new() { BaseAddress = new($"http://127.0.0.1:{site.PrivatePort}") }, proxy = new() { BaseAddress = new($"http://127.0.0.1:{site.PublicPort}") };
        Assert.Equal(Healthy, await server.GetStringAsync("/health"));
        // The image gives the API file that it was built with, and that is the one in this repository.
        Assert.Equal(await File.ReadAllBytesAsync(ApiFile.Path), await server.GetByteArrayAsync(ServiceApp.ApiFilePath));
        // Each port has its own addresses only.
        using (var health = await proxy.GetAsync("/health")) Assert.Equal(HttpStatusCode.NotFound, health.StatusCode);
        using (var result = await proxy.SendAsync(Ask("{}", site.Secret))) Assert.Equal(HttpStatusCode.NotFound, result.StatusCode);
        using (var script = await server.GetAsync("/zeroproofly/check.js")) Assert.Equal(HttpStatusCode.NotFound, script.StatusCode);
        Assert.Contains("data-zeroproofly", await proxy.GetStringAsync("/zeroproofly/check.js"));

        // A visit, as far as it can go. The request to the wallet is signed with the key that the image made. The wallet checks the signature, the
        // certificate and the host first, and only then sees that its pretend proof is not wanted here: nothing is pretend outside development.
        await using var front = new TlsFront(site.PublicPort);
        var wallet = await CollectAsync(bank, Tls.Handler(host => host == "id.example" ? bank.Port : front.Port));
        using var browser = new Visitor(Tls.Handler(_ => front.Port));
        var refused = await Assert.ThrowsAsync<WalletRefusedException>(() => VisitAsync(browser, wallet));
        Assert.Equal("The verifier does not accept pretend proofs. In tests, set its Proofs to PretendProofs.", refused.Message);

        // A visitor who comes back with nothing to show has no result, and goes to the site's page with no code.
        Assert.Equal(Return, await FinishAsync(browser, "wrong"));

        // A wallet whose owner says no, by hand. That is an answer, so it is saved, and the site's server reads it, and can read it again at once. The store
        // is the real Redis beside the service.
        using var byHand = new HttpClient(Tls.Handler(_ => front.Port));
        using var start = await browser.PostAsync(Check, null);
        var back = await DeclineByHandAsync(byHand, start.Headers.Location!.OriginalString);
        var code = CodeIn(await FinishAsync(browser, back[1], back[0]));
        var ask = $$"""{"check":"{{Check}}","code":"{{code}}","session":"{{browser.Session}}"}""";
        using (var other = await server.SendAsync(Ask($$"""{"check":"{{Check}}","code":"{{code}}","session":"{{NewSecret()}}"}""", site.Secret)))
            Assert.Equal((HttpStatusCode.OK, NotAnswered), (other.StatusCode, await other.Content.ReadAsStringAsync()));
        for (var i = 0; i < 2; i++)
        {
            using var reply = await server.SendAsync(Ask(ask, site.Secret));
            Assert.Equal((HttpStatusCode.OK, """{"valid":false,"failure":"Declined","relay_protected":true,"facts":[]}"""), (reply.StatusCode, await reply.Content.ReadAsStringAsync()));
        }
        using (var unknown = await server.SendAsync(Ask("{}", NewSecret()))) Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);

        // It runs as someone who is not root, it could write nothing, and it says how it runs. No secret is in what it wrote.
        Assert.NotEqual("0", await Docker.RunAsync(["exec", site.Service, "id", "-u"]));
        var (_, written, errors) = await Docker.TryAsync(["logs", site.Service]);
        var logs = written + errors;
        Assert.Contains("Hosting environment: Production", logs);
        Assert.Contains($"Checking {Check} for {Origin}. Port 8080 is for the site's proxy, and port 8081 for the site's server only.", logs);
        Assert.DoesNotContain("pretend", logs);
        Assert.DoesNotContain("throwaway", logs);
        Assert.DoesNotContain("fail:", logs);
        Assert.DoesNotContain("crit:", logs);
        foreach (var (name, value) in site.Settings.Where(s => s.Name.EndsWith("Secret", StringComparison.Ordinal) || s.Name.EndsWith("Key", StringComparison.Ordinal))) Assert.False(logs.Contains(value), name);

        // The store goes away: the service says that it is not healthy, and Docker's check would say the same.
        await Docker.RunAsync(["rm", "-f", site.Redis]);
        var (exit, said, unhealthy) = await Docker.TryAsync(["exec", site.Service, "/app/zeroproofly-verifier", "health"]);
        Assert.Equal((1, ""), (exit, said));
        Assert.Equal("""{"status":"Unhealthy","checks":{"zeroproofly-verifier":"Unhealthy","zeroproofly-longfellow":"Healthy"}}""", unhealthy);
    }

    /// <summary>The image and a Redis on a network of their own, as a site would run them, with the service's two ports reachable from this computer only.</summary>
    private sealed class Running : IAsyncDisposable
    {
        private string _network = "";

        public string Service => _network + "-verifier";
        public string Redis => _network + "-redis";
        public List<(string Name, string Value)> Settings { get; private set; } = [];
        public string Secret => Settings.Single(s => s.Name == "ZeroProofly__Service__Secret").Value;
        public int PublicPort { get; private set; }
        public int PrivatePort { get; private set; }

        public static async Task<Running> StartAsync(string image, string bankText)
        {
            var site = new Running { _network = $"zeroproofly-test-{Guid.NewGuid():N}"[..25] };
            try
            {
                await site.RunAsync(image, bankText);
                return site;
            }
            catch
            {
                await site.DisposeAsync();
                throw;
            }
        }

        private async Task RunAsync(string image, string bankText)
        {
            await Docker.RunAsync(["network", "create", "--label", Docker.Label, _network]);
            // Redis must not throw anything away to make room.
            await Docker.RunAsync(["run", "-d", "--label", Docker.Label, "--network", _network, "--name", Redis, Docker.Redis, "redis-server", "--maxmemory-policy", "noeviction", "--save", ""]);
            Settings = await SettingsAsync(image, bankText, $"{Redis}:6379");
            await Docker.RunAsync(["run", "-d", "--platform", "linux/amd64", "--label", Docker.Label, "--network", _network, "--name", Service,
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-p", "127.0.0.1::8080", "-p", "127.0.0.1::8081",
                .. Settings.SelectMany(s => new[] { "-e", s.Name }), image], [.. Settings]);

            // The image's own health check decides. Where the image runs emulated, the first check of a proof can take a while.
            for (var waited = 0; ; waited++)
            {
                var state = await Docker.RunAsync(["inspect", "-f", "{{.State.Status}} {{.State.Health.Status}}", Service]);
                if (state == "running healthy") break;
                if (state != "running starting" || waited >= 300)
                {
                    var (_, output, errors) = await Docker.TryAsync(["logs", "--tail", "40", Service]);
                    Assert.Fail($"The service is {state} after {waited} seconds.\n{output}\n{errors}");
                }
                await Task.Delay(1000);
            }
            (PublicPort, PrivatePort) = (await Docker.PortAsync(Service, 8080), await Docker.PortAsync(Service, 8081));
        }

        public async ValueTask DisposeAsync()
        {
            await Docker.TryAsync(["rm", "-f", Service, Redis]);
            await Docker.TryAsync(["network", "rm", _network]);
        }
    }
}
