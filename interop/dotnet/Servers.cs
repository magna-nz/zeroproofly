using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.Interop;

/// <summary>Our own issuer and site libraries in real web servers.</summary>
/// <param name="portsInAddresses">For a wallet that connects by itself, such as a phone. Otherwise the wallet must be told where each host is.</param>
internal sealed class Servers(LinuxProofs proofs, X509Certificate2 tls, bool portsInAddresses = false) : IAsyncDisposable
{
    private sealed class Users : IAttributeSource
    {
        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
            Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)).Set("member", true));
    }

    /// <summary>A clock that a test can move.</summary>
    internal sealed class Clock : TimeProvider
    {
        public TimeSpan Ahead { get; set; }
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow + Ahead;
    }

    /// <summary>A site that knows only one of the systems.</summary>
    private sealed class OneSystem(LinuxProofs proofs, string system) : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds => [system];
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => proofs.VerifyAsync(proof, ct);
    }

    private readonly List<WebApplication> _apps = [];
    private static readonly DateTimeOffset Monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;

    public ConcurrentDictionary<string, int> Ports { get; } = [];
    /// <summary>The address of everything that was asked of any of these servers.</summary>
    public ConcurrentQueue<string> Requests { get; } = [];
    /// <summary>Every answer as it arrived, with the headers that could tell wallets apart.</summary>
    public ConcurrentQueue<(string Address, byte[] Body, string Headers)> Answers { get; } = [];

    public static async Task<CertifiedKey> NewIssuerKeyAsync(string docType)
    {
        var key = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        return new CertifiedKey(key, await Certificates.CreateIssuerAsync(key, "Trial issuer", docType, Monday, Monday.AddYears(1)));
    }

    public async Task<OpenIdIssuer> StartIssuerAsync(string host, CertifiedKey key, params Fact[] facts)
    {
        // One credential for each fact, so that every proof must come from the same one.
        var (origin, port) = Address(host);
        var options = new OpenIdIssuerOptions { IssuerId = origin, Facts = facts, MaxBatchSize = 1 };
        var app = await WebServers.StartAsync(tls, b =>
        {
            b.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["zeroproofly-nonce-keys"] = [RandomNumberGenerator.GetBytes(32)] }));
            b.Services.AddZeroProoflyIssuer<Users>(options, _ => new StaticKeyRing(key));
        }, a =>
        {
            a.Use(CountAsync);
            a.MapZeroProoflyIssuer();
        }, port);
        Add(host, app);
        return app.Services.GetRequiredService<OpenIdIssuer>();
    }

    /// <param name="wantsWholeCredential">Asks for the credential itself, not a zero-knowledge proof. Our library never does.</param>
    public async Task<OpenIdVerifier> StartSiteAsync(string host, TrustSnapshot trust, bool encrypt = true, Clock? clock = null, string? onlySystem = null, bool wantsWholeCredential = false)
    {
        var key = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        var certified = new CertifiedKey(key, await Certificates.CreateSiteAsync(key, host, Monday.AddDays(-7), Monday.AddYears(1))); // From last week, because a clock can be behind.
        var (origin, port) = Address(host);
        var options = new OpenIdVerifierOptions
        {
            Host = host, RequestUriBase = $"{origin}/zeroproofly/request", ResponseUriBase = $"{origin}/zeroproofly/response", ReturnUri = $"{origin}/back",
            EncryptAnswers = encrypt, Proofs = onlySystem is null ? proofs : new OneSystem(proofs, onlySystem), RequestLifetime = TimeSpan.FromMinutes(15),
        };
        var app = await WebServers.StartAsync(tls, b =>
        {
            if (clock is not null) b.Services.AddSingleton<TimeProvider>(clock).AddSingleton<ITransactionStore>(new InMemoryTransactionStore(clock));
            b.Services.AddSingleton<ITrustSource>(new StaticTrustSource(trust));
            b.Services.AddZeroProoflyVerifier(options, _ => new StaticKeyRing(certified));
        }, a =>
        {
            a.Use(CountAsync);
            a.Use(RecordAsync);
            if (wantsWholeCredential) a.Use((context, next) => AskForAllAsync(certified, context, next));
            a.MapZeroProoflyVerifier();
        }, port);
        Add(host, app);
        return app.Services.GetRequiredService<OpenIdVerifier>();
    }

    private Task CountAsync(HttpContext context, RequestDelegate next)
    {
        Requests.Enqueue($"https://{context.Request.Host}{context.Request.Path}");
        return next(context);
    }

    private static async Task AskForAllAsync(CertifiedKey key, HttpContext context, RequestDelegate next)
    {
        if (!HttpMethods.IsGet(context.Request.Method))
        {
            await next(context);
            return;
        }
        var (body, ours) = (context.Response.Body, new MemoryStream());
        context.Response.Body = ours;
        await next(context);
        var parts = Encoding.ASCII.GetString(ours.ToArray()).Split('.');
        var (header, claims) = (JsonNode.Parse(Base64Url.Decode(parts[0]))!.AsObject(), JsonNode.Parse(Base64Url.Decode(parts[1]))!.AsObject());
        foreach (var entry in claims["dcql_query"]!["credentials"]!.AsArray())
        {
            entry!["format"] = "mso_mdoc";
            entry["meta"]!.AsObject().Remove("zk_system_type");
        }
        claims["client_metadata"]!["vp_formats_supported"] = new JsonObject { ["mso_mdoc"] = new JsonObject() };
        var changed = Encoding.ASCII.GetBytes(await SignedJwt.CreateAsync(key.Key, (string)header["typ"]!, header, claims, key.CertificateDer));
        context.Response.Body = body;
        context.Response.ContentLength = changed.Length;
        await body.WriteAsync(changed);
    }

    private async Task RecordAsync(HttpContext context, RequestDelegate next)
    {
        if (HttpMethods.IsPost(context.Request.Method))
        {
            context.Request.EnableBuffering();
            using var copy = new MemoryStream();
            await context.Request.Body.CopyToAsync(copy);
            context.Request.Body.Position = 0;
            Answers.Enqueue(($"https://{context.Request.Host}{context.Request.Path}", copy.ToArray(), string.Join('\n', context.Request.Headers.Where(h => h.Key != "Content-Length").Select(h => $"{h.Key}: {h.Value}"))));
        }
        await next(context);
    }

    private (string Origin, int Port) Address(string host)
    {
        if (!portsInAddresses) return ($"https://{host}", 0);
        using var free = new TcpListener(IPAddress.Loopback, 0);
        free.Start();
        var port = ((IPEndPoint)free.LocalEndpoint).Port;
        return ($"https://{host}:{port}", port);
    }

    private void Add(string host, WebApplication app)
    {
        _apps.Add(app);
        Ports[host] = WebServers.Port(app);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var app in _apps) await app.DisposeAsync();
    }
}
