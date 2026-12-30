using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ZeroProofly.Interop.Android;

/// <summary>A browser with its cookies. It shows a redirect instead of following it.</summary>
internal sealed class Browser(SocketsHttpHandler handler, string origin) : HttpClient(handler)
{
    /// <summary>The value of the service's session cookie, as the shop's server reads it from this browser's request.</summary>
    public string? Session => handler.CookieContainer.GetCookies(new Uri(origin))["__Host-zeroproofly"]?.Value;
}

/// <summary>
/// The verifier service as a site runs it for real visitors: the built image, not in development, with a key that its own command made, a Redis, the
/// shop in PHP from service/examples, and nginx with that folder's nginx.conf as it is. They run in Docker, on a network of their own, and only nginx
/// can be reached from outside it. Each proof is checked inside the image, by the proof checker that it holds.
/// </summary>
/// <param name="image">The name of the built image.</param>
/// <param name="authority">Signs the certificate that nginx shows, so that the app on the phone connects to it.</param>
internal sealed class ServiceTrial(string image, X509Certificate2 authority) : IAsyncDisposable
{
    public const string Host = "phpshop.example";
    public const string Yes = "You have shown that you are over 18.", No = "That did not show that you are over 18.";
    public const string NotAnswered = """{"valid":false,"failure":"NotAnswered","relay_protected":false,"facts":[]}""";
    private const string Check = "/age-check";
    private const string Label = "zeroproofly-phone-trial";
    /// <summary>The service believes only this address about who a visitor is.</summary>
    private const string Proxy = "172.30.15.2";
    /// <summary>The service's own address. It is fixed, so that nginx finds the service again after <see cref="TrustAsync"/>.</summary>
    private const string Service = "172.30.15.3";

    private readonly string _name = $"zeroproofly-phone-trial-{Guid.NewGuid():N}"[..32];
    private (string Name, string Value)[] _settings = [];
    private bool _started;

    /// <summary>Where nginx is on this computer. The phone reaches it there too.</summary>
    public int Port { get; } = FreePort();
    public string Origin => $"https://{Host}:{Port}";
    public string Secret { get; } = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static int FreePort()
    {
        using var free = new TcpListener(IPAddress.Loopback, 0);
        free.Start();
        return ((IPEndPoint)free.LocalEndpoint).Port;
    }

    /// <param name="issuerText">The text of the one issuer that the service trusts, for over 18.</param>
    public async Task StartAsync(string issuerText)
    {
        await RemoveLeftoversAsync();
        _started = true;
        var examples = Path.Combine(Root(), "service", "examples");
        await DockerAsync(["network", "create", "--label", Label, "--subnet", "172.30.15.0/24", "--ip-range", "172.30.15.128/25", _name]);
        await RunAsync("redis", [], ["redis:7.4-alpine", "redis-server", "--maxmemory-policy", "noeviction"]);

        var printed = await DockerAsync(["run", "--rm", "--platform", "linux/amd64", "--label", Label, image, "new-key", Host]);
        _settings =
        [
            .. printed.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(line => !line.StartsWith('#')).Select(line => line.Split('=', 2)).Select(parts => (parts[0], parts[1])),
            ("ZeroProofly__Service__Address", Origin), ("ZeroProofly__Service__Secret", Secret), ("ZeroProofly__Service__Redis", "redis:6379"), ("ZeroProofly__Service__Proxies", Proxy),
            ("ZeroProofly__Service__Checks__age__Path", Check), ("ZeroProofly__Service__Checks__age__Return", "/age-checked"), ("ZeroProofly__Service__Checks__age__Fact", "age_over_18"),
            ("ZeroProofly__Service__Trust__Issuer", "age_over_18"),
        ];
        if (!_settings.Select(s => s.Name).Take(2).SequenceEqual(["ZeroProofly__Verifier__Key", "ZeroProofly__Verifier__Certificate"])) throw new InvalidOperationException($"The image's new-key command printed something else: {printed}");
        await RunServiceAsync(issuerText);

        await RunAsync("shop", ["--user", "nobody", "-v", $"{Path.Combine(examples, "shop")}:/shop:ro", "-e", "VERIFIER=http://verifier:8081", "-e", "VERIFIER_SECRET"],
            ["php:8.4-cli-alpine", "php", "-S", "0.0.0.0:8000", "/shop/index.php"], ("VERIFIER_SECRET", Secret));
        var (certificate, key) = Issue();
        await RunAsync("nginx", ["--ip", Proxy, "-p", $"127.0.0.1:{Port}:443", "-v", $"{Path.Combine(examples, "nginx.conf")}:/etc/nginx/conf.d/default.conf:ro", "-e", "TLS_CERTIFICATE", "-e", "TLS_KEY"],
            ["nginx:stable-alpine", "sh", "-c", "mkdir /etc/nginx/tls && printf %s \"$TLS_CERTIFICATE\" > /etc/nginx/tls/shop.example.pem && printf %s \"$TLS_KEY\" > /etc/nginx/tls/shop.example.key && exec nginx -g 'daemon off;'"],
            ("TLS_CERTIFICATE", certificate), ("TLS_KEY", key));
        using var browser = NewBrowser();
        for (var began = Stopwatch.GetTimestamp(); ; await Task.Delay(500))
        {
            try
            {
                if ((await browser.GetStringAsync("/")).Contains("data-zeroproofly")) return;
            }
            catch (HttpRequestException) when (Stopwatch.GetElapsedTime(began) < TimeSpan.FromSeconds(60))
            {
            }
        }
    }

    /// <summary>Starts the service anew, with trust in another issuer. Its key, its secret and the store stay.</summary>
    public async Task TrustAsync(string issuerText)
    {
        await DockerAsync(["rm", "-f", $"{_name}-verifier"]);
        await RunServiceAsync(issuerText);
    }

    /// <summary>As service/README.md says to run it for real visitors. Only the names of the settings are on the command line.</summary>
    private async Task RunServiceAsync(string issuerText)
    {
        (string Name, string Value)[] settings = [.. _settings, ("ZeroProofly__Verifier__Issuers__Issuer", issuerText)];
        await RunAsync("verifier", ["--ip", Service, "--platform", "linux/amd64", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1g", .. settings.SelectMany(s => new[] { "-e", s.Name })], [image], settings);
        await HealthyAsync();
    }

    private async Task HealthyAsync()
    {
        for (var began = Stopwatch.GetTimestamp(); ; await Task.Delay(1000))
        {
            var (exit, status, errors) = await TryAsync(["inspect", "-f", "{{.State.Status}} {{.State.Health.Status}}", $"{_name}-verifier"]);
            if (status.Trim() == "running healthy") return;
            if (exit != 0 || !status.StartsWith("running", StringComparison.Ordinal) || Stopwatch.GetElapsedTime(began) > TimeSpan.FromMinutes(4))
                throw new InvalidOperationException($"The verifier service did not become healthy: {status}{errors}\n{await LogsAsync()}");
        }
    }

    /// <summary>A certificate for the shop's name, as text. The key is made here, and goes only to nginx.</summary>
    private (string Certificate, string Key) Issue()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=ZeroProofly phone test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(Host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // For servers.
        using var certificate = request.Create(authority, authority.NotBefore, DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
        return (certificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>A visitor's browser. It finds the shop where nginx is, and trusts only the test authority.</summary>
    public Browser NewBrowser() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        CookieContainer = new(),
        ConnectCallback = async (context, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new() { CertificateChainPolicy = new() { TrustMode = X509ChainTrustMode.CustomRootTrust, CustomTrustStore = { authority }, RevocationMode = X509RevocationMode.NoCheck } },
    }, Origin) { BaseAddress = new(Origin) };

    /// <summary>What a press on the shop's button does: its form is posted to the check, and the service answers with a link for the wallet.</summary>
    public async Task<string> PressAsync(Browser browser)
    {
        var page = await browser.GetStringAsync("/");
        if (!page.Contains($"<form method=\"post\" action=\"{Check}\" data-zeroproofly>")) throw new InvalidOperationException($"The shop's page has no form for the check: {page}");
        using var start = await browser.PostAsync(Check, null);
        return start.StatusCode == HttpStatusCode.SeeOther ? start.Headers.Location!.OriginalString : throw new InvalidOperationException($"The service answered the form with {(int)start.StatusCode}.");
    }

    /// <summary>
    /// What the browser does when the wallet sends it back: the service's page posts the wallet's code, and the service sends the browser to the shop's
    /// page with a code of its own. Returns that address.
    /// </summary>
    /// <param name="next">Where the wallet would send the browser.</param>
    public async Task<string> ReturnAsync(Browser browser, string next)
    {
        if (next.Split("#response_code=") is not [var returnPage, var code] || returnPage != $"{Origin}/zeroproofly/return") throw new InvalidOperationException($"The wallet was sent somewhere else: {next}");
        var page = await browser.GetStringAsync(returnPage);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), new FormUrlEncodedContent([new("code", code)]));
        var address = finish.Headers.Location?.OriginalString;
        return finish.StatusCode == HttpStatusCode.SeeOther && address!.StartsWith("/age-checked?code=", StringComparison.Ordinal) ? address : throw new InvalidOperationException($"The service answered {(int)finish.StatusCode}, to {address}.");
    }

    /// <summary>The shop's page for that address asks the service for the result, and sends the browser on. Returns the shop's first page as it then is.</summary>
    public static async Task<string> ShopAsync(Browser browser, string address)
    {
        using var back = await browser.GetAsync(address);
        if (back.StatusCode != HttpStatusCode.SeeOther || back.Headers.Location?.OriginalString != "/") throw new InvalidOperationException($"The shop answered {(int)back.StatusCode}.");
        return await browser.GetStringAsync("/");
    }

    /// <summary>Asks the service for a result as the shop's server does: from the shop's container, on the private port, with the shop's secret.</summary>
    /// <param name="address">Where the service sent the browser.</param>
    public async Task<string> AskAsync(string address, string session)
    {
        const string Ask = """echo file_get_contents(getenv('VERIFIER') . '/zeroproofly/result', false, stream_context_create(['http' => ['method' => 'POST', 'header' => 'Authorization: Bearer ' . getenv('VERIFIER_SECRET') . "\r\nContent-Type: application/json", 'content' => getenv('BODY'), 'ignore_errors' => true]]));""";
        var body = JsonSerializer.Serialize(new { check = Check, code = address.Split("?code=")[1], session });
        return await DockerAsync(["exec", "-e", "BODY", $"{_name}-shop", "php", "-r", Ask], ("BODY", body));
    }

    /// <summary>Everything that the service has written.</summary>
    public async Task<string> LogsAsync()
    {
        var (_, output, errors) = await TryAsync(["logs", $"{_name}-verifier"]);
        return output + errors;
    }

    /// <summary>Starts one part. The others find it by its name.</summary>
    private Task RunAsync(string part, string[] options, string[] command, params (string Name, string Value)[] environment) =>
        DockerAsync(["run", "-d", "--name", $"{_name}-{part}", "--network", _name, "--network-alias", part, "--label", Label, .. options, .. command], environment);

    private static string Root()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
            if (File.Exists(Path.Combine(folder.FullName, "ZeroProofly.slnx"))) return folder.FullName;
        throw new InvalidOperationException("This test runs from inside the repository.");
    }

    private static async Task<string> DockerAsync(string[] arguments, params (string Name, string Value)[] environment)
    {
        var (exit, output, errors) = await TryAsync(arguments, environment);
        return exit == 0 ? output.Trim() : throw new InvalidOperationException($"docker {arguments[0]} {arguments[1]} failed: {errors}{output}");
    }

    /// <param name="environment">For values that must not be on a command line. Docker takes them from here when the arguments name them.</param>
    private static async Task<(int Exit, string Output, string Errors)> TryAsync(string[] arguments, params (string Name, string Value)[] environment)
    {
        var start = new ProcessStartInfo("docker") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        foreach (var (name, value) in environment) start.Environment[name] = value;
        using var process = Process.Start(start)!;
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw new TimeoutException($"docker {arguments[0]} did not finish.");
        }
        return (process.ExitCode, await output, await errors);
    }

    /// <summary>What a run that was stopped half way left behind.</summary>
    private static async Task RemoveLeftoversAsync()
    {
        var (_, containers, _) = await TryAsync(["ps", "-aq", "--filter", $"label={Label}"]);
        if (containers.Split('\n', StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } left) await TryAsync(["rm", "-f", "-v", .. left]);
        var (_, networks, _) = await TryAsync(["network", "ls", "-q", "--filter", $"label={Label}"]);
        if (networks.Split('\n', StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } nets) await TryAsync(["network", "rm", .. nets]);
    }

    public async ValueTask DisposeAsync()
    {
        if (!_started) return;
        _started = false;
        await RemoveLeftoversAsync();
    }
}
