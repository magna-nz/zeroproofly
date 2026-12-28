using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Verifier.Tests.Support;

/// <summary>Everything a site depends on, with ways to break each part.</summary>
internal sealed class TestVerifier : ITrustSource, IKeyRing
{
    public const string Session = "session-cookie-1";
    public const string IssuerId = "https://id.example";
    public static readonly MdocClaim Member = new("example.club.facts.1", "example.club.facts.1", "member_v1");
    public static readonly MdocClaim Resident = new("example.city.facts.1", "example.city.facts.1", "resident_v1");
    public const string ClubId = "https://club.example", CityId = "https://city.example";
    /// <summary>Each document type has its own issuer, because a proof does not say which type it came from.</summary>
    public static readonly CertifiedKey Club = NewIssuer(61, Member.DocType), City = NewIssuer(62, Resident.DocType);
    public static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);
    private static readonly byte[] Certificate = Certificates.CreateVerifierAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore, TestKeys.NotAfter).Result;

    public TestClock Clock { get; } = new(TestKeys.Now);
    public SpyStore Store { get; }
    public KeySet Keys { get; set; } = new([new CertifiedKey(TestKeys.Site, Certificate)], []);
    public TrustSnapshot Trust { get; set; } = new(
    [
        Issuer(IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18), Issuer(ClubId, [Club.CertificateDer], Member), Issuer(CityId, [City.CertificateDer], Resident),
    ], []);
    public Exception? TrustFailure { get; set; }
    public OpenIdVerifierOptions Options { get; set; } = new()
    {
        Host = "shop.example",
        ResponseUriBase = "https://shop.example/zeroproofly/response",
        RequestUriBase = "https://shop.example/zeroproofly/request",
        ReturnUri = "https://shop.example/age-check",
        Proofs = new PretendProofs(),
    };

    private OpenIdVerifier? _verifier;
    public OpenIdVerifier Verifier => _verifier ??= NewVerifier();

    public TestVerifier() => Store = new SpyStore(new InMemoryTransactionStore(Clock));

    public OpenIdVerifier NewVerifier() => new(Options, this, this, Store, Clock);

    public static TrustSnapshot Trusting(byte[] certificate, params MdocClaim[] claims) => new([Issuer(IssuerId, [certificate], claims)], []);

    public static Core.TrustedIssuer Issuer(string id, byte[][] certificates, params MdocClaim[] claims) => Issuer(id, 2, certificates, claims);
    public static Core.TrustedIssuer Issuer(string id, int weeks, byte[][] certificates, params MdocClaim[] claims) =>
        new(new IssuerDescription(id, weeks, certificates), claims.ToHashSet());

    private static CertifiedKey NewIssuer(byte seed, string docType)
    {
        var key = new SoftwareSigningKey(TestKeys.Seed(seed));
        return new(key, Certificates.CreateIssuerAsync(key, "Test", docType, TestKeys.NotBefore, TestKeys.NotAfter).Result);
    }

    /// <summary>Every read of the trust source, the failed ones too.</summary>
    public int TrustReads => _trustReads;
    private int _trustReads;

    ValueTask<TrustSnapshot> ITrustSource.GetAsync(CancellationToken ct)
    {
        Interlocked.Increment(ref _trustReads);
        return TrustFailure is null ? ValueTask.FromResult(Trust) : throw TrustFailure;
    }
    ValueTask<KeySet> IKeyRing.GetAsync(CancellationToken ct) => ValueTask.FromResult(Keys);

    /// <summary>Starts a request, and reads it as a wallet would.</summary>
    public async Task<Asked> AskAsync(ProofPolicy? policy = null, ProofFlow flow = ProofFlow.SameDevice, string session = Session) =>
        await ReadAsync(await Verifier.CreateRequestAsync(session, policy ?? Over18, flow));

    public async Task<Asked> ReadAsync(ProofRequest request)
    {
        var requestId = HttpUtility.ParseQueryString(new Uri(request.Link).Query)["request_uri"]!.Split('/')[^1];
        var reply = await Verifier.GetRequestObjectAsync(requestId);
        Assert.Equal((200, "application/oauth-authz-req+jwt"), (reply.Status, reply.ContentType));
        return new Asked(this, request.Link, requestId, SignedJwt.Parse(reply.Body, "oauth-authz-req+jwt", 100_000));
    }

    public Task<ProofResult> CompleteAsync(string? code, ProofPolicy? policy = null, string session = Session) =>
        Verifier.CompleteAsync(session, policy ?? Over18, code);
}

/// <summary>A request, with what a wallet needs to answer it.</summary>
internal sealed class Asked(TestVerifier site, string link, string requestId, SignedJwt jwt)
{
    public string Link => link;
    public string RequestId => requestId;
    public SignedJwt Jwt => jwt;
    public string Text(string name) => jwt.Claims.GetProperty(name).GetString()!;
    public string AnswerId => Text("response_uri").Split('/')[^1];
    public JsonElement? Key => jwt.Claims.GetProperty("client_metadata").TryGetProperty("jwks", out var jwks) ? jwks.GetProperty("keys")[0] : null;
    public byte[] Transcript => SessionTranscript.ForRedirect(Text("client_id"), Text("nonce"), Key is { } k ? AnswerEncryption.Thumbprint(k) : null, Text("response_uri"));

    /// <summary>A valid answer for one claim, from the issuer that the site trusts for it.</summary>
    public async Task<byte[]> ProveAsync(MdocClaim? claim = null, ISigningKey? device = null, byte[]? transcript = null, CertifiedKey? issuer = null, ValidityPeriod? dates = null)
    {
        device ??= new SoftwareSigningKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        claim ??= MdocClaim.AgeOver18;
        issuer ??= claim.DocType == TestVerifier.Member.DocType ? TestVerifier.Club : claim.DocType == TestVerifier.Resident.DocType ? TestVerifier.City : TestKeys.CertifiedIssuer;
        var credential = await IssuerSigned.CreateAsync(issuer, claim, device.PublicKey, dates ?? ValidityPeriod.For(TestKeys.Now, 2));
        return await PretendProofs.CreateAsync(credential, device, claim, issuer.CertificateDer, transcript ?? Transcript, site.Clock.Now);
    }

    public static JsonObject Token(params (string Id, byte[] Response)[] entries)
    {
        var token = new JsonObject();
        foreach (var (id, response) in entries) token[id] = new JsonArray(Base64Url.Encode(response));
        return token;
    }

    public Dictionary<string, string> Form(JsonNode? token, string? state = null)
    {
        state ??= Text("state");
        if (Key is not { } key) return new() { ["state"] = state, ["vp_token"] = token!.ToJsonString() };
        return new() { ["response"] = AnswerEncryption.Encrypt(key, Encoding.UTF8.GetBytes(new JsonObject { ["vp_token"] = token, ["state"] = state }.ToJsonString())) };
    }

    public Task<ProtocolReply> SendAsync(byte[] response) => SendAsync(Token(("proof", response)));
    public Task<ProtocolReply> SendAsync(JsonNode? token) => PostAsync(Form(token));

    public Task<ProtocolReply> PostAsync(Dictionary<string, string> form, OpenIdVerifier? verifier = null, string contentType = "application/x-www-form-urlencoded") =>
        PostBytesAsync(Encode(form), verifier, contentType);

    public Task<ProtocolReply> PostBytesAsync(byte[] body, OpenIdVerifier? verifier = null, string? contentType = "application/x-www-form-urlencoded") =>
        (verifier ?? site.Verifier).ReceiveAnswerAsync(AnswerId, contentType, body);

    public static byte[] Encode(Dictionary<string, string> form) => new FormUrlEncodedContent(form).ReadAsByteArrayAsync().Result;

    /// <summary>The code from a same-device reply.</summary>
    public static string Code(ProtocolReply reply)
    {
        Assert.Equal((200, "application/json"), (reply.Status, reply.ContentType));
        var uri = JsonElement.Parse(reply.Body).GetProperty("redirect_uri").GetString()!;
        Assert.StartsWith("https://shop.example/age-check#response_code=", uri);
        return uri.Split('=')[1];
    }
}

/// <summary>Records what is stored, and can run something just before a chosen call.</summary>
internal sealed class SpyStore(ITransactionStore inner) : ITransactionStore
{
    private int _calls;
    private int _added;

    public ConcurrentQueue<byte[]> Written { get; } = [];
    public int Calls => _calls;
    /// <summary>How many entries really went in.</summary>
    public int Added => _added;
    /// <summary>Gets the number of the call, from 1.</summary>
    public Func<int, Task>? Before { get; set; }

    /// <summary>When the caller has gone, does the work but loses the reply, as a store over a network may.</summary>
    public bool HonoursCancel { get; set; }

    public void Reset() => (_calls, Before) = (0, null);

    private async Task Enter(params byte[][] data)
    {
        foreach (var item in data) Written.Enqueue(item);
        var call = Interlocked.Increment(ref _calls);
        if (Before is { } before) await before(call);
    }

    private T Leave<T>(T result, CancellationToken ct)
    {
        if (HonoursCancel) ct.ThrowIfCancellationRequested();
        return result;
    }

    public async Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
    {
        await Enter(owner, key, value);
        var isNew = await inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit);
        if (isNew) Interlocked.Increment(ref _added);
        return Leave(isNew, ct);
    }

    public async Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default)
    {
        await Enter(owner);
        await inner.RemoveOwnerAsync(owner);
        Leave(true, ct);
    }

    public async Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default)
    {
        await Enter(key);
        return Leave(await inner.GetAsync(key), ct);
    }

    public async Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        await Enter(key);
        return Leave(await inner.TakeAsync(key), ct);
    }

    /// <summary>Only for credentials shown without a proof, which are single-use.</summary>
    public async Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        await Enter(key);
        return Leave(await inner.TryMarkUsedAsync(key, expiresAt), ct);
    }
}
