using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using ZeroProofly.Service.Tests.Support;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>The program's commands, as they are typed: what each prints, and the number it ends with.</summary>
public class CommandTests
{
    private const string S = "ZeroProofly:Service:", V = "ZeroProofly:Verifier:";
    private const string Hint = "As an environment variable, write each colon in a setting's name as two underscores.";
    private static readonly BuildOptions Local = new() { Listen = IPAddress.Loopback };

    private static async Task<(int Exit, string Output, string Error)> RunAsync(string[] args, CancellationToken ct = default)
    {
        using StringWriter output = new(), error = new();
        var exit = await Commands.RunAsync(args, output, error, Local, ct);
        return (exit, output.ToString().ReplaceLineEndings("\n"), error.ToString().ReplaceLineEndings("\n"));
    }

    private static async Task<Dictionary<string, string?>> SettingsAsync(Action<Dictionary<string, string?>>? change = null)
    {
        var settings = Settings(await BankText.Value);
        change?.Invoke(settings);
        return settings;
    }

    /// <summary>The lines that set something, as an env file is read.</summary>
    private static Dictionary<string, string> EnvLines(string output) =>
        output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(l => !l.StartsWith('#')).Select(l => l.Split('=', 2)).ToDictionary(l => l[0], l => l[1]);

    // new-key

    [Fact]
    public async Task A_new_key_is_printed_as_settings_that_the_service_can_use()
    {
        var (exit, output, error) = await RunAsync(["new-key", "shop.example"]);
        Assert.Equal((0, ""), (exit, error));
        // Every line is a comment or sets a variable, so that the output can be kept as an env file.
        Assert.All(output.Split('\n', StringSplitOptions.RemoveEmptyEntries), line => Assert.Matches("^(# .+|ZeroProofly__Verifier__(Key|Certificate)=[A-Za-z0-9+/=]+)$", line));
        Assert.Contains("# The key is secret: keep it out of source control and logs. The certificate is public.", output);
        var made = EnvLines(output);
        Assert.Equal(["ZeroProofly__Verifier__Certificate", "ZeroProofly__Verifier__Key"], made.Keys.Order());

        var settings = await SettingsAsync(s => (s[V + "Key"], s[V + "Certificate"]) = (made["ZeroProofly__Verifier__Key"], made["ZeroProofly__Verifier__Certificate"]));
        Assert.Equal(0, (await RunAsync(["check", .. Args(settings)])).Exit);
        // For this host only.
        settings[S + "Address"] = "https://other.example";
        Assert.Contains("A certificate is for shop.example, not other.example.", (await RunAsync(["check", .. Args(settings)])).Error);

        // A new one each time.
        Assert.NotEqual(made["ZeroProofly__Verifier__Key"], EnvLines((await RunAsync(["new-key", "shop.example"])).Output)["ZeroProofly__Verifier__Key"]);
    }

    [Fact]
    public async Task A_replacement_key_goes_after_the_one_in_use()
    {
        var (exit, output, _) = await RunAsync(["new-key", "shop.example", "--replacement"]);
        Assert.Equal(0, exit);
        Assert.Contains("# A replacement: put each text after the one in use, with a space between them.", output);
        var made = EnvLines(output);

        var settings = await SettingsAsync(s => (s[V + "Key"], s[V + "Certificate"]) = ($"{ShopKey.Key} {made["ZeroProofly__Verifier__Key"]}", $"{ShopKey.Certificate} {made["ZeroProofly__Verifier__Certificate"]}"));
        Assert.Equal(0, (await RunAsync(["check", .. Args(settings)])).Exit);
        // It starts on a later Monday, so alone it cannot be used yet.
        settings = await SettingsAsync(s => (s[V + "Key"], s[V + "Certificate"]) = (made["ZeroProofly__Verifier__Key"], made["ZeroProofly__Verifier__Certificate"]));
        Assert.Equal(1, (await RunAsync(["check", .. Args(settings)])).Exit);
    }

    [Theory]
    [InlineData("new-key")]
    [InlineData("new-key", "--replacement")]
    [InlineData("new-key", "shop.example", "other.example")]
    [InlineData("new-key", "shop.example", "--replacement", "more")]
    [InlineData("new-key", "shop.example", "--force")]
    public async Task A_new_key_needs_one_host(params string[] args) =>
        Assert.Equal((2, "", "Give the site's host, such as: new-key shop.example\n"), await RunAsync(args));

    [Theory]
    [InlineData("https://shop.example")]
    [InlineData("shop.example/")]
    [InlineData("shop.example:443")]
    [InlineData("shop example")]
    [InlineData("")]
    public async Task A_new_key_is_for_a_host_and_nothing_else(string host) =>
        Assert.Equal((2, "", $"{host} is not a host. Give only the name, such as shop.example, with no https:// and no path.\n"), await RunAsync(["new-key", host]));

    // check

    [Fact]
    public async Task Check_says_that_the_settings_can_be_used()
    {
        var settings = await SettingsAsync();
        Assert.Equal((0, "The settings can be used. This did not try the store or the network.\n", ""), await RunAsync(["check", .. Args(settings)]));
    }

    [Theory]
    [InlineData(S + "Address", null, "ZeroProofly:Service:Address is not set.")]
    [InlineData(S + "Secret", "c2hvcnQ=", "ZeroProofly:Service:Secret is not allowed. A secret is too short")]
    [InlineData(S + "Checks:age:Return", "//evil.example", "ZeroProofly:Service:Checks:age:Return is not allowed.")]
    [InlineData(S + "Checks:age:Return", "/x/../age-check", "ZeroProofly:Service:Checks:age:Return is not allowed. A return path must be like /age-checked. It cannot have a part that is empty, . or ..")]
    [InlineData(S + "Checks:age:Return", "/%61ge-check", "ZeroProofly:Service:Checks:age:Return is not allowed. A return path must be like /age-checked. It cannot have ?, #, \\, %, a space")]
    // Routing itself cannot read the first of these, and would never match the other two.
    [InlineData(S + "Checks:age:Path", "/a//b", "ZeroProofly:Service:Checks:age:Path is not allowed. A check's path must be like /age-check. It cannot have a part that is empty, . or ..")]
    [InlineData(S + "Checks:age:Path", "/a%20b", "ZeroProofly:Service:Checks:age:Path is not allowed. A check's path must be like /age-check. It cannot have ?, #, \\, %, a space")]
    [InlineData(S + "Checks:age:Path", "/x/../age", "ZeroProofly:Service:Checks:age:Path is not allowed. A check's path must be like /age-check. It cannot have a part that is empty, . or ..")]
    [InlineData(S + "Proxies", "0.0.0.0/1 128.0.0.0/1", "ZeroProofly:Service:Proxies has 0.0.0.0/1, which is wider than /8.")]
    [InlineData(S + "Proxies", "::/1", "ZeroProofly:Service:Proxies has ::/1, which is wider than /7.")]
    [InlineData(S + "Proxies", "0.0.0.0/0", "ZeroProofly:Service:Proxies has 0.0.0.0/0, which is every address.")]
    [InlineData(S + "Typo", "x", "ZeroProofly:Service:Typo is not a setting.")]
    [InlineData(V + "Certificate", "damaged", "ZeroProofly:Verifier:Key and ZeroProofly:Verifier:Certificate cannot be used.")]
    [InlineData(V + "Issuers:Bank", "damaged", "ZeroProofly:Verifier:Issuers:Bank cannot be used.")]
    public async Task Check_names_the_setting_that_is_wrong(string name, string? value, string message)
    {
        var settings = await SettingsAsync(s => s[name] = value);
        var (exit, output, error) = await RunAsync(["check", .. Args(settings)]);
        Assert.Equal((1, ""), (exit, output));
        Assert.StartsWith("A setting is wrong. " + message, error);
        Assert.EndsWith($"\n{Hint}\n", error);
        // One line for the reason and one for the hint, and no stack of calls.
        Assert.Equal(2, error.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        foreach (var secret in new[] { ShopKey.Key, settings[S + "Secret"] ?? "none" }) Assert.DoesNotContain(secret, error);
    }

    /// <summary>So that it can run where the settings are written, before anything is started.</summary>
    [Fact]
    public async Task Check_does_not_listen_and_does_not_call_the_store()
    {
        await using var world = await StartAsync();
        using var store = new TcpListener(IPAddress.Loopback, 0);
        store.Start();
        // The ports of a service that is running, and a store that would see a call.
        var settings = await SettingsAsync(s =>
            (s[S + "PublicPort"], s[S + "PrivatePort"], s[S + "Redis"]) = ($"{world.PublicPort}", $"{world.PrivatePort}", $"127.0.0.1:{((IPEndPoint)store.LocalEndpoint).Port}"));

        Assert.Equal(0, (await RunAsync(["check", .. Args(settings)])).Exit);
        Assert.False(store.Pending());
    }

    [Fact]
    public async Task Check_does_not_fetch_the_EUs_list()
    {
        var settings = await SettingsAsync(s => (s[S + "EuAgeList"], s[S + "Trust:Bank"], s[V + "Issuers:Bank"], s[S + "Checks:discount:Fact"]) = ("live", null, null, "age_over_21"));
        // What the command itself builds, and not another like it.
        WebApplicationBuilder? built = null;
        using StringWriter output = new(), error = new();
        Assert.Equal(0, await Commands.RunAsync(["check", .. Args(settings)], output, error, Local with { Change = builder => built = builder }, TestContext.Current.CancellationToken));
        Assert.NotNull(built);
        // Nothing there can fetch. The list can fetch without a factory, so it must not be there at all: trusting it leaves a filter for its HTTP client behind.
        Assert.DoesNotContain(built.Services, service => service.ServiceType == typeof(IHttpClientFactory) || service.ServiceType == typeof(IHttpMessageHandlerBuilderFilter));
    }

    /// <summary>
    /// Outside development the proofs are real, and the library that checks them runs on Linux x64 only. There, this shows that it loads. Anywhere else, it
    /// shows that the service says so and does not start with something lesser.
    /// </summary>
    [Fact]
    public async Task Outside_development_the_proof_checker_must_load()
    {
        var settings = await SettingsAsync(s => s[S + "Redis"] = "127.0.0.1:1");
        var (exit, output, error) = await RunAsync(["check", .. Args(settings, "Production")]);
        if (OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            Assert.Equal((0, "The settings can be used. This did not try the store or the network.\n", ""), (exit, output, error));
        }
        else
        {
            Assert.Equal((1, ""), (exit, output));
            Assert.StartsWith("A setting is wrong. Real proofs can be checked on Linux x64 only, and this is ", error);
        }
    }

    // health

    [Fact]
    public async Task Health_asks_the_service_that_is_running()
    {
        await using var world = await StartAsync();
        string[] args = ["health", "--" + S + "PrivatePort", $"{world.PrivatePort}"];
        Assert.Equal((0, """{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}""" + "\n", ""), await RunAsync(args));

        world.Service.Configuration[V + "Issuers:Bank"] = "damaged";
        Assert.Equal((1, "", """{"status":"Unhealthy","checks":{"zeroproofly-verifier":"Unhealthy","zeroproofly-longfellow":"Healthy"}}""" + "\n"), await RunAsync(args));

        // Health is not on the public port, so a wrong port is not healthy.
        var (exit, _, error) = await RunAsync(["health", "--" + S + "PrivatePort", $"{world.PublicPort}"]);
        Assert.Equal((1, "\n"), (exit, error));
    }

    /// <summary>The service can have its private port from a file. The command must ask on that port, or a service that is well would be called unhealthy.</summary>
    [Fact]
    public async Task Health_reads_the_port_from_where_the_service_reads_it()
    {
        await using var world = await StartAsync();
        var folder = Directory.CreateTempSubdirectory("zeroproofly-health-").FullName;
        try
        {
            // An appsettings.json, as the starter has one.
            await File.WriteAllTextAsync(Path.Combine(folder, "appsettings.json"), $$"""{ "ZeroProofly": { "Service": { "PrivatePort": {{world.PrivatePort}} } } }""", TestContext.Current.CancellationToken);
            var (exit, _, error) = await RunAsync(["health", "--contentRoot", folder]);
            Assert.Equal((0, ""), (exit, error));

            // A folder of secrets, with one file for each setting.
            var secrets = Directory.CreateDirectory(Path.Combine(folder, "secrets")).FullName;
            await File.WriteAllTextAsync(Path.Combine(secrets, "ZeroProofly__Service__PrivatePort"), $"{world.PrivatePort}\n", TestContext.Current.CancellationToken);
            (exit, _, error) = await RunAsync(["health", "--" + S + "SecretsFolder", secrets]);
            Assert.Equal((0, ""), (exit, error));

            // Which one is used when two places name a port is the same as for the service. The command line and not appsettings.json:
            var other = Directory.CreateDirectory(Path.Combine(folder, "other")).FullName;
            await File.WriteAllTextAsync(Path.Combine(other, "appsettings.json"), $$"""{ "ZeroProofly": { "Service": { "PrivatePort": {{FreePort()}} } } }""", TestContext.Current.CancellationToken);
            (exit, _, error) = await RunAsync(["health", "--contentRoot", other, "--" + S + "PrivatePort", $"{world.PrivatePort}"]);
            Assert.Equal((0, ""), (exit, error));
            // The folder of secrets and not the command line:
            (exit, _, error) = await RunAsync(["health", "--" + S + "SecretsFolder", secrets, "--" + S + "PrivatePort", $"{FreePort()}"]);
            Assert.Equal((0, ""), (exit, error));

            // A folder that is not there. The service could not have started with it either.
            Assert.Equal((1, "", "The settings cannot be read. ZeroProofly:Service:SecretsFolder is no-such-folder, which is not a folder that this program can see.\n"),
                await RunAsync(["health", "--" + S + "SecretsFolder", "no-such-folder"]));
        }
        finally
        {
            Remove(folder);
        }
    }

    /// <summary>A watch on a settings file can outlive the command for a moment, and Windows does not delete a folder that is watched. It is a temporary one.</summary>
    private static void Remove(string folder)
    {
        try
        {
            Directory.Delete(folder, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    /// <summary>
    /// A settings file that was filled in wrong is the likeliest mistake of all. Every command names the file in a line, and shows nothing that is in it.
    /// </summary>
    [Fact]
    public async Task A_settings_file_that_cannot_be_read_is_named_in_a_line()
    {
        var folder = Directory.CreateTempSubdirectory("zeroproofly-settings-").FullName;
        try
        {
            await File.WriteAllTextAsync(Path.Combine(folder, "appsettings.json"), """{ "ZeroProofly": { "Service": { "Secret": "not for the log" """, TestContext.Current.CancellationToken);
            foreach (var (command, start) in new (string[], string)[] { (["check"], "A setting is wrong. "), ([], "The service cannot start. "), (["health"], "The settings cannot be read. ") })
            {
                var (exit, output, error) = await RunAsync([.. command, "--contentRoot", folder]);
                Assert.Equal((1, ""), (exit, output));
                var lines = error.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                Assert.StartsWith(start, lines[0]);
                Assert.Contains("appsettings.json", lines[0]);
                Assert.Equal(command.Length == 1 && command[0] == "health" ? [] : [Hint], lines[1..]);
                Assert.DoesNotContain("not for the log", error);
            }
        }
        finally
        {
            Remove(folder);
        }
    }

    /// <summary>Only the service's own 200 is healthy. Another program on that port, which sends the command elsewhere, is not the service.</summary>
    [Fact]
    public async Task Health_follows_no_redirect()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        await using var other = builder.Build();
        other.MapGet(ServiceApp.HealthPath, () => Results.Redirect("/elsewhere"));
        other.MapGet("/elsewhere", () => "Healthy");
        await other.StartAsync(TestContext.Current.CancellationToken);
        Assert.Equal((1, "", "\n"), await RunAsync(["health", "--" + S + "PrivatePort", $"{new Uri(other.Urls.Single()).Port}"]));
    }

    /// <summary>The service does not start with such a port. So the command does not ask on the usual one in its place, where something else could answer.</summary>
    [Theory]
    [InlineData("65536")]
    [InlineData("0")]
    [InlineData("http")]
    public async Task Health_refuses_a_port_that_the_service_refuses(string port) =>
        Assert.Equal((1, "", "The settings cannot be read. ZeroProofly:Service:PrivatePort must be a whole number from 1 to 65535.\n"), await RunAsync(["health", "--" + S + "PrivatePort", port]));

    [Fact]
    public async Task Health_says_no_when_nothing_answers()
    {
        var port = FreePort();
        Assert.Equal((1, "", $"The service did not answer on port {port}. HttpRequestException.\n"), await RunAsync(["health", "--" + S + "PrivatePort", $"{port}"]));
    }

    // Running, and everything else.

    [Fact]
    public async Task With_no_command_the_service_runs_until_it_is_told_to_stop()
    {
        var settings = await SettingsAsync();
        using var stop = new CancellationTokenSource();
        var running = RunAsync(Args(settings), stop.Token);

        string[] health = ["health", "--" + S + "PrivatePort", settings[S + "PrivatePort"]!];
        for (var i = 0; i < 100 && (await RunAsync(health)).Exit != 0; i++) await Task.Delay(100);
        Assert.Equal(0, (await RunAsync(health)).Exit);
        Assert.False(running.IsCompleted);

        // A second one on the same ports cannot start, and says why in a line.
        var (exit, _, error) = await RunAsync(Args(settings));
        Assert.Equal(1, exit);
        Assert.StartsWith("The service cannot start. ", error);
        Assert.Single(error.Split('\n', StringSplitOptions.RemoveEmptyEntries));

        await stop.CancelAsync();
        Assert.Equal(0, (await running).Exit);
        Assert.Equal(1, (await RunAsync(health)).Exit);
    }

    [Theory]
    [InlineData("Return", "https://evil.example/")]
    [InlineData("Return", "/x/../age-check")]
    [InlineData("Path", "/a//b")] // Routing cannot read it. That is a wrong setting like any other, and no crash.
    [InlineData("Path", "/a%20b")]
    public async Task With_a_wrong_setting_the_service_does_not_start(string name, string value)
    {
        var settings = await SettingsAsync(s => s[S + "Checks:age:" + name] = value);
        // A service that did start would run until it is stopped. Then it ends with 0, and the test fails here and does not wait for ever.
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var (exit, output, error) = await RunAsync(Args(settings), stop.Token);
        Assert.Equal((1, ""), (exit, output));
        Assert.StartsWith($"The service cannot start. ZeroProofly:Service:Checks:age:{name} is not allowed. ", error);
        Assert.EndsWith($"\n{Hint}\n", error);
        Assert.Equal(2, error.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        // Nothing listens.
        using var client = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() => client.ConnectAsync(IPAddress.Loopback, int.Parse(settings[S + "PrivatePort"]!)));
    }

    [Theory]
    [InlineData("help")]
    [InlineData("--help")]
    [InlineData("-h")]
    public async Task Help_lists_the_commands(string word)
    {
        var (exit, output, error) = await RunAsync([word]);
        Assert.Equal((0, ""), (exit, error));
        foreach (var command in new[] { "zeroproofly-verifier check", "zeroproofly-verifier health", "zeroproofly-verifier new-key <host>", "ZeroProofly__Service__Address" }) Assert.Contains(command, output);
    }

    [Theory]
    [InlineData("serve")]
    [InlineData("Check")]
    [InlineData("newkey")]
    public async Task An_unknown_command_is_not_taken_for_a_setting(string word)
    {
        var (exit, output, error) = await RunAsync([word, .. Args(await SettingsAsync())]);
        Assert.Equal((2, ""), (exit, output));
        Assert.StartsWith($"{word} is not a command.\n", error);
    }

    // The folder of secrets.

    [Fact]
    public async Task A_secret_in_a_file_is_used_and_not_a_setting_of_the_same_name()
    {
        var folder = Directory.CreateTempSubdirectory("zeroproofly-secrets").FullName;
        try
        {
            var (inFile, elsewhere) = (NewSecret(), NewSecret());
            // Named as the environment variable is. Most tools end a file with a new line.
            await File.WriteAllTextAsync(Path.Combine(folder, "ZeroProofly__Service__Secret"), inFile + "\n");
            await File.WriteAllTextAsync(Path.Combine(folder, "ZeroProofly__Verifier__Key"), ShopKey.Key + "\n");
            await File.WriteAllTextAsync(Path.Combine(folder, "unrelated"), "another program's secret");
            await using var world = await StartAsync(s => (s[S + "SecretsFolder"], s[S + "Secret"], s[V + "Key"]) = (folder, elsewhere, null));
            var wallet = await world.WalletAsync();
            using var browser = world.Browser();
            var code = CodeIn(await VisitAsync(browser, wallet));

            Assert.Equal(HttpStatusCode.Unauthorized, (await world.RedeemAsync(code, browser.Session, secret: elsewhere)).Status);
            Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session, secret: inFile));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
