using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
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
        }, a => a.MapZeroProoflyIssuer(), port);
        Add(host, app);
        return app.Services.GetRequiredService<OpenIdIssuer>();
    }

    public async Task<OpenIdVerifier> StartSiteAsync(string host, TrustSnapshot trust, bool encrypt = true, Clock? clock = null, string? onlySystem = null)
    {
        var key = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        var certified = new CertifiedKey(key, await Certificates.CreateSiteAsync(key, host, Monday, Monday.AddYears(1)));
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
            a.Use(RecordAsync);
            a.MapZeroProoflyVerifier();
        }, port);
        Add(host, app);
        return app.Services.GetRequiredService<OpenIdVerifier>();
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
