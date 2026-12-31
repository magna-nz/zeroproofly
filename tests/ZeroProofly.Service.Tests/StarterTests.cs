using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using ZeroProofly.Service.Tests.Support;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The starter in <c>service/starter</c>: the files that a site copies, fills in and starts with Compose. The first two tests read the files as they are,
/// and the third runs the script with programs of its own in place of openssl and Docker. The others use a copy as the top of its <c>compose.yaml</c> says, for a site at <c>localhost</c>: the starter's own script makes the secrets, nothing
/// is in development, and the store has a password. Those need Docker, and the name of the built image in ZEROPROOFLY_IMAGE. Without it they are skipped.
/// </summary>
public partial class StarterTests(StarterTests.Starter starter) : IClassFixture<StarterTests.Starter>
{
    private const string Healthy = """{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}""";
    private const string Done = "The settings can be used. This did not try the store or the network.";
    private const string NoSecrets = "Make the secrets first. The top of compose.yaml says how.";
    private static readonly string Folder = Path.Combine(Repo.Root, "service", "starter");

    [GeneratedRegex(@"^\s*@verifier path (.+)$", RegexOptions.Multiline)]
    private static partial Regex ServicePaths();

    [GeneratedRegex(@"ipv4_address: ([0-9.]+)")]
    private static partial Regex ProxyAddress();

    private static JsonElement SettingsFile() => JsonElement.Parse(File.ReadAllText(Path.Combine(Folder, "appsettings.json"))).GetProperty("ZeroProofly");

    /// <summary>The file is read as the service reads any <c>appsettings.json</c>, and every name in it is one that the service knows.</summary>
    [Fact]
    public async Task The_settings_file_can_be_used_once_a_secret_is_given()
    {
        var options = new BuildOptions { Listen = IPAddress.Loopback, Change = builder => builder.Configuration.AddJsonFile(Path.Combine(Folder, "appsettings.json")) };
        using StringWriter output = new(), error = new();
        // In development, so that no key is needed: the key is not in this file, and the test of the whole starter below has a real one.
        var exit = await Commands.RunAsync(["check", "--environment", "Development", "--ZeroProofly:Service:Secret", NewSecret()], output, error, options, TestContext.Current.CancellationToken);
        Assert.Equal((0, Done), (exit, output.ToString().Trim().Split('\n')[^1]));

        // Nothing that is secret has a place in the file, so that nobody fills one in there: the secret, the store with its password, and the key.
        var file = SettingsFile();
        Assert.Equal(["Service"], file.EnumerateObject().Select(p => p.Name));
        Assert.Equal(["Address", "Checks", "EuAgeList", "Proxies"], file.GetProperty("Service").EnumerateObject().Select(p => p.Name).Order());
        // For real visitors, never the EU's test issuers.
        Assert.Equal("live", file.GetProperty("Service").GetProperty("EuAgeList").GetString());
    }

    /// <summary>What is written in two files is the same in both. A proxy that sends too little or too much to the service is the mistake to make here.</summary>
    [Fact]
    public void The_proxy_and_the_settings_agree()
    {
        var service = SettingsFile().GetProperty("Service");
        var caddy = File.ReadAllText(Path.Combine(Folder, "Caddyfile"));
        var compose = File.ReadAllText(Path.Combine(Folder, "compose.yaml"));

        // Each check's path, with what is under it, and /zeroproofly. Nothing else: /age-checked is the site's.
        string[] checks = [.. service.GetProperty("Checks").EnumerateObject().Select(c => c.Value.GetProperty("Path").GetString()!)];
        string[] sent = [.. Assert.Single(ServicePaths().Matches(caddy)).Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)];
        Assert.Equal(new[] { "/zeroproofly/*" }.Concat(checks.SelectMany(c => new[] { c, c + "/*" })).Order(), sent.Order());
        Assert.Contains("reverse_proxy verifier:8080", caddy);
        Assert.DoesNotContain("8081", caddy);
        // Caddy believes nobody about who a visitor is, so it writes the caller's own address into the header. Naming someone to believe would change that.
        Assert.DoesNotContain("trusted_proxies", caddy);

        // The one address that may say who a visitor is, is the proxy's.
        Assert.Equal(Assert.Single(ProxyAddress().Matches(compose)).Groups[1].Value, service.GetProperty("Proxies").GetString());

        // The host is filled in at two places, and the site of the settings is that host.
        Assert.Equal("https://shop.example", service.GetProperty("Address").GetString());
        Assert.Contains("\nshop.example {", caddy);

        // The secrets, and the file that they are in while it is written, stay out of source control.
        string[] ignored = [.. File.ReadAllLines(Path.Combine(Folder, ".gitignore")).Where(l => !l.StartsWith('#'))];
        Assert.Equal([".env", ".env.new"], ignored);
    }

    /// <summary>
    /// The script with programs of the test's own in place of openssl and Docker, so that each step can fail. Whatever fails, no <c>.env</c> is left:
    /// one that is empty or half there would stop a second run, and the script would have said that all is well.
    /// </summary>
    [Fact]
    public async Task A_step_of_the_script_that_fails_leaves_no_secrets_behind()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The script is for a Linux server, and needs sh.");
            return;
        }
        const string Key = "ZeroProofly__Verifier__Key=a2V5", Certificate = "ZeroProofly__Verifier__Certificate=Y2VydA==";
        const string Fine = "echo c2VjcmV0", NewKey = $"echo '# For a test.'; echo {Key}; echo {Certificate}";
        (string Openssl, string Docker, bool Written)[] cases =
        [
            ("exit 1", NewKey, false),                   // openssl is missing, or fails.
            ("exit 0", NewKey, false),                   // openssl makes nothing.
            (Fine, "exit 1", false),                     // Docker or the image is not there.
            (Fine, "exit 0", false),                     // The image makes no key.
            (Fine, $"echo {Key}", false),                // A key with no certificate.
            (Fine, $"echo {Key}; echo {Certificate}", true), // No comment lines: still whole.
            (Fine, NewKey, true),
        ];
        foreach (var (openssl, docker, written) in cases)
        {
            var folder = Directory.CreateTempSubdirectory("zeroproofly-starter-").FullName;
            try
            {
                var programs = Directory.CreateDirectory(Path.Combine(folder, "bin")).FullName;
                foreach (var (name, body) in new[] { ("openssl", openssl), ("docker", docker) })
                {
                    await File.WriteAllTextAsync(Path.Combine(programs, name), $"#!/bin/sh\n{body}\n", TestContext.Current.CancellationToken);
                    File.SetUnixFileMode(Path.Combine(programs, name), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
                File.Copy(Path.Combine(Folder, "new-secrets.sh"), Path.Combine(folder, "new-secrets.sh"));
                var (exit, output, errors) = await ScriptAsync(folder, "shop.example", [("PATH", $"{programs}:/usr/bin:/bin")]);

                var left = Directory.GetFiles(folder).Select(Path.GetFileName).Order();
                if (!written)
                {
                    Assert.True(exit != 0, $"With openssl '{openssl}' and docker '{docker}' the script ended with 0.");
                    Assert.Equal(["new-secrets.sh"], left);
                    continue;
                }
                Assert.True(exit == 0, errors);
                Assert.Equal([".env", "new-secrets.sh"], left);
                string[] lines = [.. (await File.ReadAllLinesAsync(Path.Combine(folder, ".env"), TestContext.Current.CancellationToken)).Where(l => !l.StartsWith('#'))];
                Assert.Equal(["ZEROPROOFLY_SECRET=c2VjcmV0", "ZEROPROOFLY_REDIS_PASSWORD=c2VjcmV0", "ZEROPROOFLY_KEY=a2V5", "ZEROPROOFLY_CERTIFICATE=Y2VydA=="], lines);
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(folder, ".env")));
                // What it says to its owner holds nothing that is secret.
                Assert.Equal("Wrote .env. Next: docker compose run --rm --no-deps verifier check", output);
                Assert.Equal("", errors);
            }
            finally
            {
                Directory.Delete(folder, recursive: true);
            }
        }
    }

    /// <summary>The script, as its owner runs it: <c>./new-secrets.sh shop.example</c>.</summary>
    private static async Task<(int Exit, string Output, string Errors)> ScriptAsync(string folder, string host, IEnumerable<(string Name, string Value)> variables)
    {
        var start = new ProcessStartInfo("sh", [Path.Combine(folder, "new-secrets.sh"), host]) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var (name, value) in variables) start.Environment[name] = value;
        using var script = Process.Start(start)!;
        var (output, errors) = (script.StandardOutput.ReadToEndAsync(), script.StandardError.ReadToEndAsync());
        await script.WaitForExitAsync();
        return (script.ExitCode, (await output).Trim(), (await errors).Trim());
    }

    [Fact]
    public async Task Its_script_makes_the_secrets_once_and_only_their_owner_can_read_them()
    {
        await starter.StartedAsync();
        var made = (await File.ReadAllLinesAsync(starter.Secrets, TestContext.Current.CancellationToken)).Where(l => !l.StartsWith('#')).Select(l => l.Split('=', 2)).ToDictionary(l => l[0], l => l[1]);
        Assert.Equal(["ZEROPROOFLY_CERTIFICATE", "ZEROPROOFLY_KEY", "ZEROPROOFLY_REDIS_PASSWORD", "ZEROPROOFLY_SECRET"], made.Keys.Order());
        Assert.Equal(32, Convert.FromBase64String(made["ZEROPROOFLY_SECRET"]).Length);
        Assert.Matches("^[0-9a-f]{64}$", made["ZEROPROOFLY_REDIS_PASSWORD"]);
        Assert.Equal(32, Convert.FromBase64String(made["ZEROPROOFLY_KEY"]).Length);
        Assert.Equal(4, made.Values.Distinct().Count());
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(starter.Secrets));

        // A second run would leave the site and the store with secrets that are no longer the service's. So it changes nothing.
        var before = await File.ReadAllTextAsync(starter.Secrets, TestContext.Current.CancellationToken);
        var (exit, _, errors) = await starter.ScriptAsync();
        Assert.Equal(1, exit);
        Assert.StartsWith(".env is there already.", errors);
        Assert.Equal(before, await File.ReadAllTextAsync(starter.Secrets, TestContext.Current.CancellationToken));

        // What the script said when it made them holds none of them.
        Assert.DoesNotContain(made.Values, secret => starter.Said.Contains(secret, StringComparison.Ordinal));

        // A host that is no host gets no key, and so no file. The image's own command decides, and nothing of the host is run as a command.
        foreach (var host in new[] { "two words", "shop.example; touch made-by-the-host", "$(touch made-by-the-host)", "-h" })
        {
            var copy = Directory.CreateTempSubdirectory("zeroproofly-starter-").FullName;
            try
            {
                foreach (var name in new[] { "compose.yaml", "new-secrets.sh" }) File.Copy(Path.Combine(Folder, name), Path.Combine(copy, name));
                (exit, _, errors) = await starter.ScriptAsync(copy, host);
                Assert.True(exit != 0, $"The host '{host}' was taken.");
                Assert.Equal(["compose.yaml", "new-secrets.sh"], Directory.GetFiles(copy).Select(Path.GetFileName).Order());
            }
            finally
            {
                Directory.Delete(copy, recursive: true);
            }
        }
    }

    [Fact]
    public async Task The_check_command_accepts_the_files_as_filled_in_and_nothing_starts_without_the_secrets()
    {
        await starter.StartedAsync();
        // The files alone, with the EU's list as the starter has it. The command fetches nothing.
        var (exit, output, errors) = await starter.FilesAsync("run", "--rm", "--no-deps", "-T", "verifier", "check");
        Assert.True(exit == 0, errors);
        Assert.Equal(Done, output.Split('\n')[^1]);

        // Only the proxy can be reached from outside, and only for the web.
        var services = JsonElement.Parse((await starter.FilesAsync("config", "--format", "json")).Output).GetProperty("services");
        Assert.Equal(["caddy", "redis", "verifier"], services.EnumerateObject().Select(s => s.Name).Order());
        // On the server's own ports 80 and 443, and on every address of it.
        var ports = services.GetProperty("caddy").GetProperty("ports").EnumerateArray().ToArray();
        Assert.Equal([(80, "80", "tcp"), (443, "443", "tcp")],
            ports.Select(p => (p.GetProperty("target").GetInt32(), p.GetProperty("published").GetString(), p.GetProperty("protocol").GetString())).Order());
        Assert.DoesNotContain(ports, p => p.TryGetProperty("host_ip", out _));
        Assert.False(services.GetProperty("verifier").TryGetProperty("ports", out _) || services.GetProperty("redis").TryGetProperty("ports", out _));
        // Nothing says development.
        Assert.DoesNotContain(services.GetProperty("verifier").GetProperty("environment").EnumerateObject(), e => e.Name.Contains("ENVIRONMENT", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("development", services.GetProperty("verifier").GetRawText(), StringComparison.OrdinalIgnoreCase);
        // What the store has is on a volume, so that taking the containers down loses nothing.
        var kept = Assert.Single(services.GetProperty("redis").GetProperty("volumes").EnumerateArray());
        Assert.Equal(("volume", "/data"), (kept.GetProperty("type").GetString(), kept.GetProperty("target").GetString()));

        // A copy with no secrets yet. Compose says what to do, and starts nothing.
        var copy = Directory.CreateTempSubdirectory("zeroproofly-starter-").FullName;
        try
        {
            File.Copy(Path.Combine(Folder, "compose.yaml"), Path.Combine(copy, "compose.yaml"));
            (exit, _, errors) = await Docker.TryAsync(["compose", "-p", Starter.Project + "-none", "-f", Path.Combine(copy, "compose.yaml"), "up", "-d", "--no-build"]);
            Assert.NotEqual(0, exit);
            Assert.Contains(NoSecrets, errors);

            // And each of the four by itself: with one missing or empty, Compose does not read the file at all.
            string[] names = ["ZEROPROOFLY_SECRET", "ZEROPROOFLY_REDIS_PASSWORD", "ZEROPROOFLY_KEY", "ZEROPROOFLY_CERTIFICATE"];
            foreach (var missing in names)
            {
                foreach (var empty in new[] { false, true })
                {
                    (string, string)[] others = [.. names.Where(n => n != missing || empty).Select(n => (n, n == missing ? "" : "x"))];
                    (exit, _, errors) = await Docker.TryAsync(["compose", "-p", Starter.Project + "-none", "-f", Path.Combine(copy, "compose.yaml"), "config", "--quiet"], others);
                    Assert.True(exit != 0 && errors.Contains(NoSecrets, StringComparison.Ordinal), $"Without {missing}: {exit} {errors}");
                }
            }
            (exit, _, errors) = await Docker.TryAsync(["compose", "-p", Starter.Project + "-none", "-f", Path.Combine(copy, "compose.yaml"), "config", "--quiet"], [.. names.Select(n => (n, "x"))]);
            Assert.True(exit == 0, errors);
        }
        finally
        {
            Directory.Delete(copy, recursive: true);
        }
    }

    [Fact]
    public async Task Started_it_is_healthy_and_the_proxy_sends_the_service_its_own_paths_only()
    {
        await starter.StartedAsync();
        // The image's own health check, by hand. Outside development the proof checker is the real one, and the store is the Redis beside it.
        var (exit, output, _) = await starter.ComposeAsync("exec", "-T", "verifier", "/app/zeroproofly-verifier", "health");
        Assert.Equal((0, Healthy), (exit, output));

        using var browser = starter.Browser();
        Assert.Contains("data-zeroproofly", await browser.GetStringAsync("/zeroproofly/check.js", TestContext.Current.CancellationToken));
        // A check starts. The request is saved in the store, which asked for its password, and the link names the host that the script made the key for.
        using (var start = await browser.PostAsync("/age-check", null, TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
            Assert.StartsWith($"openid4vp://?client_id=x509_san_dns%3A{Starter.Host}&", start.Headers.Location!.OriginalString);
            Assert.NotNull(browser.Session);
        }
        // What only the site's server may ask is not there for a visitor.
        using (var result = await browser.PostAsync(ResultPath, null, TestContext.Current.CancellationToken)) Assert.Equal(HttpStatusCode.NotFound, result.StatusCode);

        // Everything else is the site's. No site runs here, so the proxy has nobody to ask, and the service is not asked.
        foreach (var path in new[] { "/", "/age-checked", "/age-checkout", "/health", "/openapi.yaml", "/zeroproofly" })
        {
            using var reply = await browser.GetAsync(path, TestContext.Current.CancellationToken);
            Assert.True(reply.StatusCode == HttpStatusCode.BadGateway, $"{path} gave {(int)reply.StatusCode}.");
        }
    }

    [Fact]
    public async Task The_store_asks_for_its_password_which_is_not_on_its_command_line()
    {
        await starter.StartedAsync();
        var password = (await File.ReadAllLinesAsync(starter.Secrets, TestContext.Current.CancellationToken)).Single(l => l.StartsWith("ZEROPROOFLY_REDIS_PASSWORD=", StringComparison.Ordinal)).Split('=', 2)[1];

        var (_, output, errors) = await starter.ComposeAsync("exec", "-T", "redis", "redis-cli", "ping");
        Assert.Contains("NOAUTH", output + errors);

        // As Docker shows the container to whoever may ask it. The command has the variable's name, and not what is in it.
        var container = (await starter.ComposeAsync("ps", "-q", "redis")).Output;
        var command = await Docker.RunAsync(["inspect", "-f", "{{json .Path}} {{json .Args}}", container]);
        Assert.Contains("$PASSWORD", command);
        Assert.DoesNotContain(password, command);
        // And Redis itself is started with the file alone, so the password is not among what it was started with either.
        Assert.EndsWith(" > /tmp/redis.conf && exec redis-server /tmp/redis.conf\"]", command.Trim());

        // Not root, a file that only Redis reads, and the two things that the service needs of a store: nothing is thrown away, and a restart loses nothing.
        (var exit, output, errors) = await starter.ComposeAsync("exec", "-T", "redis", "sh", "-c",
            "id -un; stat -c '%a %U' /tmp/redis.conf; for name in maxmemory-policy appendonly appendfsync; do redis-cli --no-auth-warning -a \"$PASSWORD\" config get $name | tail -n 1; done");
        Assert.True(exit == 0, errors);
        Assert.Equal(["redis", "600 redis", "noeviction", "yes", "always"], output.Split('\n', StringSplitOptions.TrimEntries));
    }

    /// <summary>A copy of the starter, filled in for <c>localhost</c> and running. Started once for all tests here, by the first that asks.</summary>
    public sealed class Starter : IAsyncDisposable
    {
        /// <summary>The host that the copy is filled in for. Caddy makes its own certificate for this one, and asks nobody.</summary>
        public const string Host = "localhost";

        /// <summary>Not the starter's own name, so that one that someone runs here is left alone. The two cannot run at once: they have one subnet.</summary>
        public const string Project = "zeroproofly-starter-test";

        private readonly Lazy<Task> _started;
        private readonly int _port = FreePort();
        private string[] _files = [], _compose = [];
        private (string, string)[] _variables = [];
        private string? _folder;
        private X509Certificate2? _authority;

        public Starter() => _started = new(StartAsync);

        /// <summary>The file that the starter's script wrote.</summary>
        public string Secrets => Path.Combine(_folder!, ".env");

        /// <summary>All that the script said when it wrote that file.</summary>
        public string Said { get; private set; } = "";

        public Task StartedAsync()
        {
            Docker.Image();
            return _started.Value;
        }

        private async Task StartAsync()
        {
            _folder = Directory.CreateTempSubdirectory("zeroproofly-starter-").FullName;
            foreach (var file in Directory.GetFiles(Folder)) File.Copy(file, Path.Combine(_folder, Path.GetFileName(file)));
            Assert.False(File.Exists(Secrets), "service/starter has a .env. It is someone's own, and no test may copy it.");

            // Steps 1 and 2 of the starter: the host, in the two files that name it.
            foreach (var name in new[] { "appsettings.json", "Caddyfile" })
            {
                var path = Path.Combine(_folder, name);
                var text = await File.ReadAllTextAsync(path);
                Assert.Contains("shop.example", text);
                await File.WriteAllTextAsync(path, text.Replace("shop.example", Host, StringComparison.Ordinal));
            }

            // What the test changes besides: a free port on this computer only, and a bank of the test's own in place of the EU's list, so that the
            // running service needs no network. An environment variable is used and not the same setting in the file.
            var changes = Path.Combine(_folder, "test.yaml");
            await File.WriteAllTextAsync(changes, """
                services:
                  caddy:
                    ports: !override ["127.0.0.1:${TEST_PORT}:443"]
                  verifier:
                    environment:
                      ZeroProofly__Service__EuAgeList: "off"
                      ZeroProofly__Service__Trust__Bank: age_over_18
                      ZeroProofly__Verifier__Issuers__Bank:

                """);
            _files = ["compose", "-f", Path.Combine(_folder, "compose.yaml")];
            _compose = [.. _files, "-f", changes];
            _variables = [("COMPOSE_PROJECT_NAME", Project), ("TEST_PORT", $"{_port}"), ("ZeroProofly__Verifier__Issuers__Bank", await BankText.Value)];

            // Step 3: the secrets, from the starter's own script.
            var (made, said, errors) = await ScriptAsync();
            Assert.True(made == 0, $"The script ended with {made}. {errors}");
            Said = said + errors;

            // First, what an earlier run left behind, if it was stopped halfway. Then steps 4 and 5. A test runs step 4 by itself too.
            await ComposeAsync("down", "-v", "--remove-orphans", "--timeout", "1");
            var (exit, _, failure) = await ComposeAsync("up", "-d", "--no-build", "--wait", "--wait-timeout", "300");
            Assert.True(exit == 0, $"The starter did not start. {failure}\n{(await ComposeAsync("logs", "--no-color", "--tail", "40")).Output}");

            // Caddy makes its authority when it starts, and a certificate for the host at the first call.
            for (var attempt = 0; _authority is null; attempt++)
            {
                var (found, pem, _) = await ComposeAsync("exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt");
                if (found == 0) _authority = X509Certificate2.CreateFromPem(pem);
                else
                {
                    Assert.True(attempt < 60, "Caddy made no certificate.");
                    await Task.Delay(500);
                }
            }
            using var browser = Browser();
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    using var reply = await browser.GetAsync("/zeroproofly/check.js");
                    if (reply.StatusCode == HttpStatusCode.OK) break;
                    Assert.True(attempt < 60, $"The proxy replies {reply.StatusCode}.");
                }
                catch (HttpRequestException) when (attempt < 60)
                {
                    // Not started yet.
                }
                await Task.Delay(500);
            }
        }

        /// <summary>The starter's script, as its owner runs it: <c>./new-secrets.sh localhost</c>. Or a copy of it in another folder, for another host.</summary>
        public Task<(int Exit, string Output, string Errors)> ScriptAsync(string? folder = null, string host = Host) => StarterTests.ScriptAsync(folder ?? _folder!, host, _variables);

        /// <summary>Compose with the starter's own file only, as its owner runs it.</summary>
        public Task<(int Exit, string Output, string Errors)> FilesAsync(params string[] arguments) => Docker.TryAsync([.. _files, .. arguments], _variables);

        /// <summary>Compose with the starter's file and what the test changes.</summary>
        public Task<(int Exit, string Output, string Errors)> ComposeAsync(params string[] arguments) => Docker.TryAsync([.. _compose, .. arguments], _variables);

        /// <summary>A browser: it keeps cookies, shows redirects instead of following them, and believes Caddy's own authority only.</summary>
        internal Visitor Browser() => new(Tls.Handler(_ => _port, authority: _authority), site: $"https://{Host}");

        public async ValueTask DisposeAsync()
        {
            if (_compose.Length > 0) await ComposeAsync("down", "-v", "--remove-orphans", "--timeout", "1");
            if (_folder is not null) Directory.Delete(_folder, recursive: true);
            _authority?.Dispose();
        }
    }
}
