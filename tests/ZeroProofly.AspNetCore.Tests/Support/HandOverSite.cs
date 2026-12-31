using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZeroProofly.Core;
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
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.AspNetCore.Tests.Support;

/// <summary>
/// A verifier that hands its results to an app (SPEC.md section 14), in one real web server with two listeners: a public one over TLS, as behind the app's
/// proxy, and a private one for the app's server. An issuer is in the same server, for the wallet to collect from.
/// </summary>
internal sealed class HandOverSite : IAsyncDisposable
{
    public const string Origin = "https://shop.example";
    public const string Check = "/age-check", Return = "/age-checked", Discount = "/discount", DiscountReturn = "/discount-checked";
    public const string NotAnswered = """{"valid":false,"failure":"NotAnswered","relay_protected":false,"facts":[]}""";
    public const string Over18 = """{"valid":true,"failure":null,"relay_protected":true,"facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18","issuer_id":"https://id.example"}]}""";
    public static readonly MdocClaim Over65 = MdocClaim.AgeOver18 with { Element = "age_over_65" };

    public required WebApplication App { get; init; }
    public required int PublicPort { get; init; }
    public required int PrivatePort { get; init; }
    public required Logs Logs { get; init; }
    public required string Secret { get; init; }

    public static string NewSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    /// <param name="secrets">What the app's server may send. One new secret if not given.</param>
    /// <param name="trustedFor">The facts that the site trusts the issuer for. Over 18 and over 65 if not given.</param>
    /// <param name="map">More checks, beside the two that every test has.</param>
    public static async Task<HandOverSite> StartAsync(Action<WebApplicationBuilder>? change = null, Action<VerifierSetup>? verifier = null, IReadOnlyList<string>? secrets = null,
        MdocClaim[]? trustedFor = null, ITransactionStore? store = null, Action<WebApplication>? map = null)
    {
        secrets ??= [NewSecret()];
        // The private port must be known before the site starts. It is bound here once, and the web server gets this same socket, so that the port is never free
        // in between: the public listener starts first, on any free port, and other tests look for free ports too. It listens at once, because on Linux another
        // socket can still take a port that is only bound.
        var privateSocket = SocketTransportOptions.CreateDefaultBoundListenSocket(new IPEndPoint(IPAddress.Loopback, 0));
        privateSocket.Listen();
        var privatePort = ((IPEndPoint)privateSocket.LocalEndPoint!).Port;
        var (builder, logs) = LiveApp.CreateBuilder("Production");
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, privatePort)); // Plain HTTP, as on a network that only the app and the verifier use.
        builder.Services.Configure<SocketTransportOptions>(o => o.CreateBoundListenSocket = address =>
            address is IPEndPoint ip && ip.Port == privatePort ? privateSocket : SocketTransportOptions.CreateDefaultBoundListenSocket(address));
        builder.Configuration.AddInMemoryCollection(SetupTests.Good());
        builder.Services.AddSingleton(store ?? new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", setup => setup.Facts.Add(Fact.AgeAtLeast(18)));
        builder.Services.AddZeroProoflyVerifier(Origin, setup =>
        {
            setup.Trust("Bank", trustedFor ?? [MdocClaim.AgeOver18, Over65]);
            setup.Proofs = _ => new PretendProofs();
            verifier?.Invoke(setup);
        });
        change?.Invoke(builder);

        var app = builder.Build();
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyHandOver(Check, MdocClaim.AgeOver18, Return, browserApi: true);
        app.MapZeroProoflyHandOver(Discount, Over65, DiscountReturn, browserApi: true);
        map?.Invoke(app);
        app.MapZeroProoflyResult(new HandOverOptions { PrivatePort = privatePort, Secrets = secrets });
        app.MapGet("/known", () => "A page.");
        await app.StartAsync();
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(a => new Uri(a)).ToArray();
        return new HandOverSite { App = app, PublicPort = addresses.Single(a => a.Scheme == "https").Port, PrivatePort = privatePort, Logs = logs, Secret = secrets[0] };
    }

    /// <summary>Takes every host name to the public listener, as the app's proxy does.</summary>
    public SocketsHttpHandler Handler() => LiveApp.Handler(() => PublicPort);

    /// <summary>A browser: it keeps cookies, and shows redirects instead of following them.</summary>
    public Visitor Browser() => new(Handler());

    /// <summary>
    /// A client that is not a browser, and sends any <c>Host</c> header. It does not check the name in the certificate, because the HTTP client would check
    /// it against that header.
    /// </summary>
    public Visitor Stranger()
    {
        var handler = Handler();
        handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        return new(handler);
    }

    /// <summary>The app's server, on the private listener.</summary>
    public HttpClient AppServer() => new() { BaseAddress = new($"http://127.0.0.1:{PrivatePort}") };

    /// <summary>A wallet that holds proofs of being over 18.</summary>
    public async Task<TestWallet> WalletAsync(int credentials = 1, TimeProvider? clock = null)
    {
        var issuer = App.Services.GetRequiredService<OpenIdIssuer>();
        var wallet = new TestWallet(Handler(), new StaticTrustSource(new([new TrustedIssuer(await issuer.GetDescriptionAsync(), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], [])), clock);
        var offer = (await issuer.CreateOfferAsync("user", "age_over_18"))!;
        Assert.Equal(credentials, await wallet.CollectAsync(offer.Link, offer.TransactionCode, credentials));
        return wallet;
    }

    /// <summary>A visit with a link, up to where the service sends the browser: the app's page, with a code.</summary>
    /// <param name="agree">What the visitor says in the wallet.</param>
    public static async Task<string> VisitAsync(Visitor browser, TestWallet wallet, string check = Check, bool agree = true)
    {
        var back = await AnswerAsync(browser, wallet, check, agree);
        return await FinishAsync(browser, back[1], back[0]);
    }

    /// <summary>The first half of a visit with a link: the wallet has answered, and the browser is not back yet. Gives the return page and the response code.</summary>
    public static async Task<string[]> AnswerAsync(Visitor browser, TestWallet wallet, string check = Check, bool agree = true)
    {
        using var start = await browser.PostAsync(check, null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        return (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => agree))!.Split("#response_code=");
    }

    /// <summary>The second half: what the return page's script does. Gives where the service sends the browser.</summary>
    public static async Task<string> FinishAsync(Visitor browser, string responseCode, string returnPage = Origin + "/zeroproofly/return")
    {
        var page = await browser.GetStringAsync(returnPage);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), new FormUrlEncodedContent([new("code", responseCode)]));
        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        return finish.Headers.Location!.OriginalString;
    }

    /// <summary>A visit through the browser's Digital Credentials API, as the page's script does it. Gives where the service sends the browser.</summary>
    public static async Task<string> VisitThroughBrowserAsync(Visitor browser, TestWallet wallet, string check = Check, string? protocol = null, string? responseCode = null)
    {
        using var started = await browser.SendAsync(FromOwnPage($"{check}/browser", "{}"));
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        var answer = (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), Origin, _ => true, protocol))!;
        using var reply = await browser.SendAsync(FromOwnPage($"{check}/browser/answer", answer));
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        responseCode ??= JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("response_code").GetString()!;
        using var finish = await browser.PostAsync($"{check}/finish", new FormUrlEncodedContent([new("code", responseCode)]));
        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        return finish.Headers.Location!.OriginalString;
    }

    private static HttpRequestMessage FromOwnPage(string path, string json) =>
        new(HttpMethod.Post, path) { Content = new StringContent(json, Encoding.UTF8, "application/json"), Headers = { { "Sec-Fetch-Site", "same-origin" } } };

    /// <summary>The code in the address that the visitor was sent to.</summary>
    public static string CodeIn(string location, string returnPath = Return)
    {
        Assert.StartsWith(returnPath + "?code=", location);
        return location[(returnPath.Length + "?code=".Length)..];
    }

    /// <summary>What the app's server asks, and what it is told.</summary>
    public async Task<(HttpStatusCode Status, string Body)> RedeemAsync(string code, string? session, string check = Check, string? secret = null)
    {
        using var app = AppServer();
        using var reply = await app.SendAsync(Ask(new JsonObject { ["check"] = check, ["code"] = code, ["session"] = session }.ToJsonString(), secret ?? Secret));
        return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
    }

    /// <summary>A request for a result, with any body and secret.</summary>
    public static HttpRequestMessage Ask(string body, string? secret, string? type = "application/json") => Ask(Encoding.UTF8.GetBytes(body), secret, type);

    public static HttpRequestMessage Ask(byte[] body, string? secret, string? type = "application/json")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, HandOverOptions.ResultPath) { Content = new ByteArrayContent(body) };
        if (type is not null) request.Content.Headers.TryAddWithoutValidation("Content-Type", type);
        if (secret is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        return request;
    }

    public ValueTask DisposeAsync() => App.DisposeAsync();
}

/// <summary>A browser with its cookies.</summary>
internal sealed class Visitor : HttpClient
{
    private static readonly Uri Site = new(HandOverSite.Origin);
    private readonly SocketsHttpHandler _handler;

    public Visitor(SocketsHttpHandler handler) : base(handler) => (_handler, BaseAddress) = (handler, Site);

    /// <summary>The value of the session cookie, as the app's server would read it from the visitor's request. Null if there is none.</summary>
    public string? Session => _handler.CookieContainer.GetCookies(Site)[BrowserProofs.CookieName]?.Value;
}

/// <summary>Keeps everything that is given to the store, and can refuse to save.</summary>
internal sealed class WatchedStore(TimeProvider? clock = null) : ITransactionStore
{
    private readonly InMemoryTransactionStore _inner = new(clock);
    private readonly List<byte[]> _seen = [];

    /// <summary>As when the store has no room left, or cannot be reached for a moment.</summary>
    public bool FailAdding { get; set; }

    /// <summary>As a store that says it saved nothing, and does not fail.</summary>
    public bool RefuseAdding { get; set; }

    /// <summary>How many times something was given to the store to keep.</summary>
    public int Added { get; private set; }

    /// <summary>Until when the store was told to keep what it was given last.</summary>
    public DateTimeOffset KeptUntil { get; private set; }

    /// <summary>All that the store was given, as text and in the usual ways of writing bytes.</summary>
    public string Everything()
    {
        lock (_seen) return string.Join("\n", _seen.SelectMany(b => new[] { Encoding.Latin1.GetString(b), Convert.ToHexString(b), Convert.ToBase64String(b), System.Buffers.Text.Base64Url.EncodeToString(b) }));
    }

    private void See(params byte[][] given)
    {
        lock (_seen) _seen.AddRange(given);
    }

    public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
    {
        See(owner, key, value);
        lock (_seen) (Added, KeptUntil) = (Added + 1, expiresAt);
        if (RefuseAdding) return Task.FromResult(false);
        return FailAdding ? throw new TimeoutException("private detail") : _inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
    }

    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default)
    {
        See(owner);
        return _inner.RemoveOwnerAsync(owner, ct);
    }

    public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default)
    {
        See(key);
        return _inner.GetAsync(key, ct);
    }

    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        See(key);
        return _inner.TakeAsync(key, ct);
    }

    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        See(key);
        return _inner.TryMarkUsedAsync(key, expiresAt, ct);
    }
}
