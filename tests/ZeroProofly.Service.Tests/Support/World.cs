using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.Service.Tests.Support;

/// <summary>Throwaway TLS, for the bank and for what stands in for the site's proxy.</summary>
internal static class Tls
{
    /// <summary>The same certificate and its key as text, for a real proxy. Set when the certificate is made.</summary>
    public static string Pem { get; private set; } = null!;

    public static readonly X509Certificate2 Certificate = Make("id.example", "other.example", "shop.example");

    private static X509Certificate2 Make(params string[] hosts)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in hosts) names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        Pem = $"{certificate.ExportCertificatePem()}\n{key.ExportPkcs8PrivateKeyPem()}\n";
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null); // Windows needs it loaded this way.
    }

    /// <summary>Takes each host name to its port on this computer. Still checks the certificate, unless told not to check the name in it.</summary>
    /// <param name="authority">A real proxy's own authority. A certificate that it signed is accepted too.</param>
    public static SocketsHttpHandler Handler(Func<string, int> port, bool checkName = true, X509Certificate2? authority = null) => new()
    {
        AllowAutoRedirect = false,
        MaxConnectionsPerServer = 20, // A small test machine cannot open hundreds at the same moment.
        ConnectCallback = async (connection, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(IPAddress.Loopback, port(connection.DnsEndPoint.Host), ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, shown, sent, errors) => (!checkName || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0)
                && shown is not null && (shown.GetCertHashString() == Certificate.GetCertHashString() || IsFrom(authority, shown, sent)),
        },
    };

    /// <summary>Whether the authority signed the certificate, itself or through the certificates that the server sent with it.</summary>
    private static bool IsFrom(X509Certificate2? authority, X509Certificate shown, X509Chain? sent)
    {
        if (authority is null) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(authority);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (sent is not null) foreach (var element in sent.ChainElements) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        using var leaf = new X509Certificate2(shown);
        return chain.Build(leaf);
    }
}

/// <summary>What the service and the bank write to their logs.</summary>
internal sealed class Logs : ILoggerProvider, ILogger
{
    private readonly ConcurrentQueue<(LogLevel Level, string Text)> _lines = [];
    public IEnumerable<string> From(LogLevel level) => _lines.Where(l => l.Level == level).Select(l => l.Text);
    public string All => string.Join("\n", _lines.Select(l => l.Text));

    public ILogger CreateLogger(string categoryName) => this;
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        _lines.Enqueue((logLevel, formatter(state, exception) + exception));
    public void Dispose() { }
}

/// <summary>People, by their names. A pensioner is over 65, and everyone else is over 18.</summary>
internal sealed class People : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
        Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", userId == "pensioner" ? new DateOnly(1950, 1, 1) : new DateOnly(1990, 1, 1)));
}

/// <summary>An issuer in a web server of its own, over TLS, as a bank would run one. The service only ever sees its text.</summary>
internal sealed class Bank : IAsyncDisposable
{
    public required WebApplication App { get; init; }
    public required int Port { get; init; }
    public required string Address { get; init; }

    /// <summary>What the bank gives to verifiers, for the setting <c>ZeroProofly:Verifier:Issuers:{name}</c>.</summary>
    public required string Text { get; init; }

    public static async Task<Bank> StartAsync(string address = "https://id.example")
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(Tls.Certificate)));
        builder.Logging.ClearProviders();
        builder.Services.AddZeroProoflyIssuer<People>(address, setup =>
        {
            setup.Facts.Add(Fact.AgeAtLeast(18));
            setup.Facts.Add(Fact.AgeAtLeast(65));
            setup.UseDevelopmentDefaults();
        });
        var app = builder.Build();
        app.MapZeroProoflyIssuer();
        await app.StartAsync();
        var port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
        var text = (await app.Services.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync()).ToText();
        return new Bank { App = app, Port = port, Address = address, Text = text };
    }

    public ValueTask DisposeAsync() => App.DisposeAsync();
}

/// <summary>
/// Stands in for the site's proxy where a test needs no more of one than TLS: it takes TLS off, and passes every byte to the service's public port. So
/// the service sees plain HTTP from this computer, as it would from a proxy beside it.
/// </summary>
internal sealed class TlsFront : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly int _target;

    public TlsFront(int target)
    {
        _target = target;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = AcceptAsync();
    }

    public int Port { get; }

    private async Task AcceptAsync()
    {
        try
        {
            while (true) _ = ServeAsync(await _listener.AcceptTcpClientAsync(_stop.Token));
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // Stopped.
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        try
        {
            using var incoming = client;
            using var outgoing = new TcpClient { NoDelay = true };
            await using var tls = new SslStream(incoming.GetStream());
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = Tls.Certificate }, _stop.Token);
            await outgoing.ConnectAsync(IPAddress.Loopback, _target, _stop.Token);
            var inner = outgoing.GetStream();
            await Task.WhenAny(tls.CopyToAsync(inner, _stop.Token), inner.CopyToAsync(tls, _stop.Token));
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException or SocketException or System.Security.Authentication.AuthenticationException)
        {
            // One side went away.
        }
    }

    public ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>A browser with its cookies.</summary>
internal sealed class Visitor : HttpClient
{
    private readonly SocketsHttpHandler _handler;
    private readonly Uri _site;

    /// <param name="cookies">Another browser window's cookies, to be the same visitor through another way in.</param>
    /// <param name="site">The site's address, if it is not the usual one of these tests.</param>
    public Visitor(SocketsHttpHandler handler, CookieContainer? cookies = null, string site = World.Origin) : base(handler)
    {
        if (cookies is not null) handler.CookieContainer = cookies;
        (_handler, BaseAddress) = (handler, _site = new Uri(site));
    }

    public CookieContainer Cookies => _handler.CookieContainer;

    /// <summary>The value of the session cookie, as the site's server would read it from the visitor's request. Null if there is none.</summary>
    public string? Session => _handler.CookieContainer.GetCookies(_site)[BrowserProofs.CookieName]?.Value;
}

/// <summary>Where the files of this repository are, for the tests that use the examples as they are.</summary>
internal static class Repo
{
    public static readonly string Root = Find();
    public static string Examples => Path.Combine(Root, "service", "examples");

    private static string Find()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
            if (File.Exists(Path.Combine(folder.FullName, "ZeroProofly.slnx"))) return folder.FullName;
        throw new InvalidOperationException("These tests run from inside the repository.");
    }
}

/// <summary>
/// The service as it runs beside a site: a bank whose text it has, the service on its two ports, and something that takes TLS off in front of the public
/// one. The service runs in development, so the proofs are pretend, but every setting is given as it would be for real.
/// </summary>
internal sealed class World : IAsyncDisposable
{
    public const string Origin = "https://shop.example";
    public const string Check = "/age-check", Return = "/age-checked", Discount = "/discount", DiscountReturn = "/discount-checked";
    public const string ResultPath = "/zeroproofly/result";
    public const string NotAnswered = """{"valid":false,"failure":"NotAnswered","relay_protected":false,"facts":[]}""";
    public const string Over18 = """{"valid":true,"failure":null,"relay_protected":true,"facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18","issuer_id":"https://id.example"}]}""";
    public const string Over65 = """{"valid":true,"failure":null,"relay_protected":true,"facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_65","issuer_id":"https://id.example"}]}""";

    /// <summary>One key for all tests, as making one takes a moment.</summary>
    public static readonly NewKey ShopKey = NewKey.ForVerifierAsync("shop.example").GetAwaiter().GetResult();

    /// <summary>A real bank's text, for tests that start no bank of their own.</summary>
    public static readonly Lazy<Task<string>> BankText = new(async () =>
    {
        await using var bank = await Bank.StartAsync();
        return bank.Text;
    });

    private readonly List<IAsyncDisposable> _parts = [];

    public required Bank Bank { get; init; }
    public required WebApplication Service { get; init; }
    public required TlsFront Front { get; init; }
    public required int PublicPort { get; init; }
    public required int PrivatePort { get; init; }
    public required Logs Logs { get; init; }
    public required string Secret { get; init; }

    /// <summary>Where browsers and wallets reach the shop over TLS. A test with a real proxy sets it to that proxy's port.</summary>
    public int TlsPort { get; set; }

    public static string NewSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    /// <summary>
    /// A port that is free on the address that will listen, which is this computer's own over IPv4 unless another is given.
    /// On Linux a port that is free on one address can be taken on another, and a listener on every address cannot have that one.
    /// </summary>
    public static int FreePort(IPAddress? address = null) => FreePorts(1, address)[0];

    /// <summary>Free ports, as <see cref="FreePort"/> finds one, that all differ. Asked for one at a time, the system can give the same port twice.</summary>
    public static int[] FreePorts(int count, IPAddress? address = null)
    {
        address ??= IPAddress.Loopback;
        var sockets = new List<Socket>();
        try
        {
            // Each is kept until all are found, so that the system cannot give its port again.
            for (var i = 0; i < count; i++)
            {
                // Bound as the service binds its own, so that the system gives a port that the service can have.
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                sockets.Add(socket);
                if (address.Equals(IPAddress.IPv6Any)) socket.DualMode = true;
                socket.Bind(new IPEndPoint(address, 0));
            }
            return [.. sockets.Select(s => ((IPEndPoint)s.LocalEndPoint!).Port)];
        }
        finally
        {
            foreach (var socket in sockets) socket.Dispose();
        }
    }

    /// <summary>Every setting that the service needs, as it would be given for real, for a shop with two checks.</summary>
    /// <param name="listen">The address that the service will listen on, so that its two ports are free there.</param>
    public static Dictionary<string, string?> Settings(string bankText, IPAddress? listen = null)
    {
        var ports = FreePorts(2, listen);
        return new()
        {
            ["ZeroProofly:Verifier:Key"] = ShopKey.Key, ["ZeroProofly:Verifier:Certificate"] = ShopKey.Certificate, ["ZeroProofly:Verifier:Issuers:Bank"] = bankText,
            ["ZeroProofly:Service:Address"] = Origin, ["ZeroProofly:Service:Secret"] = NewSecret(), ["ZeroProofly:Service:Trust:Bank"] = "age_over_18 age_over_65",
            ["ZeroProofly:Service:Checks:age:Path"] = Check, ["ZeroProofly:Service:Checks:age:Return"] = Return, ["ZeroProofly:Service:Checks:age:Fact"] = "age_over_18",
            ["ZeroProofly:Service:Checks:discount:Path"] = Discount, ["ZeroProofly:Service:Checks:discount:Return"] = DiscountReturn, ["ZeroProofly:Service:Checks:discount:Fact"] = "age_over_65",
            ["ZeroProofly:Service:PublicPort"] = $"{ports[0]}", ["ZeroProofly:Service:PrivatePort"] = $"{ports[1]}",
        };
    }

    /// <summary>Settings as the program is given them: on the command line. One that is null is left out.</summary>
    public static string[] Args(Dictionary<string, string?> settings, string environment = "Development") =>
        ["--environment", environment, .. settings.Where(s => s.Value is not null).SelectMany(s => new[] { $"--{s.Key}", s.Value! })];

    /// <param name="change">Changes the settings: add one, replace one, or set one to null to leave it out.</param>
    /// <param name="bank">A bank that is already running, for a second service beside the first.</param>
    /// <param name="listen">This computer's own address over IPv4, unless another is given.</param>
    /// <param name="clock">The service's own clock. A store such as Redis has another.</param>
    public static async Task<World> StartAsync(Action<Dictionary<string, string?>>? change = null, Bank? bank = null, IPAddress? listen = null, TimeProvider? clock = null)
    {
        var ownBank = bank is null ? await Bank.StartAsync() : null;
        bank ??= ownBank!;
        var settings = Settings(bank.Text, listen);
        change?.Invoke(settings);
        var logs = new Logs();
        var app = ServiceApp.Build(Args(settings), new BuildOptions
        {
            Listen = listen ?? IPAddress.Loopback,
            Change = builder =>
            {
                builder.Logging.ClearProviders().AddProvider(logs).SetMinimumLevel(LogLevel.Trace);
                if (clock is not null) builder.Services.AddSingleton(clock);
            },
        });
        await app.StartAsync();
        var (publicPort, privatePort) = (int.Parse(settings["ZeroProofly:Service:PublicPort"]!), int.Parse(settings["ZeroProofly:Service:PrivatePort"]!));
        var world = new World
        {
            Bank = bank, Service = app, Front = new TlsFront(publicPort), PublicPort = publicPort, PrivatePort = privatePort, Logs = logs,
            Secret = settings["ZeroProofly:Service:Secret"]!.Split(' ')[0],
        };
        world.TlsPort = world.Front.Port;
        world._parts.AddRange([world.Front, app]);
        if (ownBank is not null) world._parts.Add(ownBank);
        return world;
    }

    /// <summary>Takes the shop's name to what stands in for its proxy, and the bank's name to the bank.</summary>
    public SocketsHttpHandler Handler(bool checkName = true) => Tls.Handler(host => host == new Uri(Bank.Address).Host ? Bank.Port : TlsPort, checkName);

    /// <summary>A browser: it keeps cookies, and shows redirects instead of following them.</summary>
    public Visitor Browser(CookieContainer? cookies = null) => new(Handler(), cookies);

    /// <summary>A client that sends any <c>Host</c> header. It does not check the name in the certificate, because the HTTP client would check it against that header.</summary>
    public Visitor Stranger() => new(Handler(checkName: false));

    /// <summary>Straight to the public port, with no TLS, as the site's proxy calls it.</summary>
    public HttpClient Proxy() => new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = new($"http://127.0.0.1:{PublicPort}") };

    /// <summary>The site's server, on the private port.</summary>
    public HttpClient SiteServer() => new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = new($"http://127.0.0.1:{PrivatePort}") };

    /// <summary>A wallet that holds proofs from the bank: of being over 18, or for a pensioner of being over 65.</summary>
    public Task<TestWallet> WalletAsync(int credentials = 1, string user = "adult", Bank? from = null)
    {
        from ??= Bank;
        return CollectAsync(from, Tls.Handler(host => host == new Uri(from.Address).Host ? from.Port : TlsPort), credentials, user);
    }

    /// <summary>A wallet that collects from a bank, and reaches the bank and the shop through the handler.</summary>
    public static async Task<TestWallet> CollectAsync(Bank from, HttpMessageHandler handler, int credentials = 1, string user = "adult")
    {
        var facts = new HashSet<MdocClaim> { MdocClaim.AgeOver18, MdocClaim.AgeOver18 with { Element = "age_over_65" } };
        var wallet = new TestWallet(handler, new StaticTrustSource(new([new TrustedIssuer(IssuerDescription.Parse(from.Text), facts)], [])));
        var offer = (await from.App.Services.GetRequiredService<OpenIdIssuer>().CreateOfferAsync(user, user == "pensioner" ? "age_over_65" : "age_over_18"))!;
        Assert.Equal(credentials, await wallet.CollectAsync(offer.Link, offer.TransactionCode, credentials));
        return wallet;
    }

    /// <summary>A visit with a link, up to where the service sends the browser: the site's page, with a code.</summary>
    /// <param name="agree">What the visitor says in the wallet.</param>
    public static async Task<string> VisitAsync(HttpClient browser, TestWallet wallet, string check = Check, bool agree = true)
    {
        var back = await AnswerAsync(browser, wallet, check, agree);
        return await FinishAsync(browser, back[1], back[0]);
    }

    /// <summary>The first half of a visit with a link: the wallet has answered, and the browser is not back yet. Gives the return page and the response code.</summary>
    public static async Task<string[]> AnswerAsync(HttpClient browser, TestWallet wallet, string check = Check, bool agree = true)
    {
        using var start = await browser.PostAsync(check, null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        return (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => agree))!.Split("#response_code=");
    }

    /// <summary>
    /// What a wallet does when its owner says no, done by hand: it fetches the request, and posts an error with the request's state. For where the test
    /// wallet cannot answer at all, because its proofs are pretend. Gives the return page and the response code, as <see cref="AnswerAsync"/> does.
    /// </summary>
    /// <param name="wallet">Reaches the shop as a wallet does, over TLS.</param>
    /// <param name="link">Where the service sent the browser when the check began.</param>
    public static async Task<string[]> DeclineByHandAsync(HttpClient wallet, string link)
    {
        var requestAddress = System.Web.HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]!;
        using var fetch = new HttpRequestMessage(HttpMethod.Get, requestAddress) { Headers = { { "Accept", "application/oauth-authz-req+jwt" } } };
        using var fetched = await wallet.SendAsync(fetch);
        Assert.Equal(HttpStatusCode.OK, fetched.StatusCode);
        var request = JsonElement.Parse(System.Buffers.Text.Base64Url.DecodeFromChars((await fetched.Content.ReadAsStringAsync()).Split('.')[1]));
        using var answer = await wallet.PostAsync(request.GetProperty("response_uri").GetString(),
            new FormUrlEncodedContent([new("error", "access_denied"), new("state", request.GetProperty("state").GetString()!)]));
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        return JsonElement.Parse(await answer.Content.ReadAsStringAsync()).GetProperty("redirect_uri").GetString()!.Split("#response_code=");
    }

    /// <summary>The second half: what the return page's script does. Gives where the service sends the browser.</summary>
    public static async Task<string> FinishAsync(HttpClient browser, string responseCode, string returnPage = Origin + "/zeroproofly/return")
    {
        var page = await browser.GetStringAsync(returnPage);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), new FormUrlEncodedContent([new("code", responseCode)]));
        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        return finish.Headers.Location!.OriginalString;
    }

    /// <summary>A visit through the browser's Digital Credentials API, as the page's script does it. Gives where the service sends the browser.</summary>
    public static async Task<string> VisitThroughBrowserAsync(HttpClient browser, TestWallet wallet, string check = Check, string? protocol = null, string origin = Origin)
    {
        using var started = await browser.SendAsync(FromOwnPage($"{check}/browser", "{}"));
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        var answer = (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), origin, _ => true, protocol))!;
        using var reply = await browser.SendAsync(FromOwnPage($"{check}/browser/answer", answer));
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        var responseCode = JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("response_code").GetString()!;
        using var finish = await browser.PostAsync($"{check}/finish", new FormUrlEncodedContent([new("code", responseCode)]));
        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        return finish.Headers.Location!.OriginalString;
    }

    public static HttpRequestMessage FromOwnPage(string path, string json) =>
        new(HttpMethod.Post, path) { Content = new StringContent(json, Encoding.UTF8, "application/json"), Headers = { { "Sec-Fetch-Site", "same-origin" } } };

    /// <summary>The code in the address that the visitor was sent to.</summary>
    public static string CodeIn(string location, string returnPath = Return)
    {
        Assert.StartsWith(returnPath + "?code=", location);
        return location[(returnPath.Length + "?code=".Length)..];
    }

    /// <summary>What the site's server asks, and what it is told.</summary>
    public async Task<(HttpStatusCode Status, string Body)> RedeemAsync(string code, string? session, string check = Check, string? secret = null)
    {
        using var site = SiteServer();
        using var reply = await site.SendAsync(Ask(new JsonObject { ["check"] = check, ["code"] = code, ["session"] = session }.ToJsonString(), secret ?? Secret));
        return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
    }

    /// <summary>A request for a result, with any body and secret.</summary>
    public static HttpRequestMessage Ask(string body, string? secret)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, ResultPath) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (secret is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        return request;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var part in _parts) await part.DisposeAsync();
    }
}
