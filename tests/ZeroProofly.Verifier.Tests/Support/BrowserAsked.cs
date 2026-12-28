using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Verifier.Tests.Support;

/// <summary>A request through the browser's API, with what a wallet needs to answer it.</summary>
internal sealed class BrowserAsked(TestVerifier site, BrowserProofRequest request, string session)
{
    public const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";
    public const string Origin = "https://shop.example";
    public static readonly string[] Both = [Iso, Signed];

    public static async Task<BrowserAsked> AskAsync(TestVerifier site, ProofPolicy? policy = null, string session = TestVerifier.Session) =>
        new(site, await site.Verifier.CreateBrowserRequestAsync(session, policy ?? TestVerifier.Over18), session);

    public string Text => request.Json;
    public JsonElement Requests => JsonElement.Parse(request.Json).GetProperty("requests");
    public JsonElement Data(string protocol) => Requests.EnumerateArray().Single(r => r.GetProperty("protocol").GetString() == protocol).GetProperty("data");
    public string Info => Data(Iso).GetProperty("encryptionInfo").GetString()!;
    public SignedJwt Jwt => SignedJwt.Parse(Data(Signed).GetProperty("request").GetString()!, "oauth-authz-req+jwt", 100_000);
    public JsonElement? Key => Jwt.Claims.GetProperty("client_metadata").TryGetProperty("jwks", out var jwks) ? jwks.GetProperty("keys")[0] : null;

    public byte[] Transcript(string protocol, string origin = Origin) => protocol == Iso
        ? SessionTranscript.ForIsoBrowserApi(origin, Info)
        : SessionTranscript.ForBrowserApi(origin, Jwt.Claims.GetProperty("nonce").GetString()!, Key is { } key ? AnswerEncryption.Thumbprint(key) : null);

    /// <summary>One zkDocument, from the issuer that the site trusts for the claim.</summary>
    public async Task<byte[]> ProveAsync(byte[] transcript, MdocClaim? claim = null, int? requestId = null)
    {
        claim ??= MdocClaim.AgeOver18;
        var issuer = claim.DocType == TestVerifier.Member.DocType ? TestVerifier.Club : claim.DocType == TestVerifier.Resident.DocType ? TestVerifier.City : TestKeys.CertifiedIssuer;
        var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
        var credential = await IssuerSigned.CreateAsync(issuer, claim, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        var proof = await DeviceResponse.CreateAsync(credential, device, PretendProofs.Bind(transcript, PretendProofs.Format(site.Clock.Now), claim.DocType));
        return PretendProofs.WriteDocument(proof, claim, issuer.CertificateDer, site.Clock.Now, requestId);
    }

    /// <summary>The body that the page posts, for one fact.</summary>
    public async Task<string> AnswerAsync(string protocol, MdocClaim? claim = null, byte[]? transcript = null)
    {
        var response = PretendProofs.WriteResponse([await ProveAsync(transcript ?? Transcript(protocol), claim)]);
        return protocol == Iso ? IsoBody(response) : OpenIdBody(Asked.Token(("proof", response)));
    }

    /// <param name="envelope">The transcript to encrypt with. By default the right one.</param>
    public string IsoBody(byte[] response, byte[]? envelope = null) =>
        Body(Iso, new() { ["response"] = IsoEncryption.Encrypt(Info, envelope ?? Transcript(Iso), response) });

    public string OpenIdBody(JsonNode token) => Key is { } key ? EncryptedBody(new() { ["vp_token"] = token }, key) : Body(Signed, new() { ["vp_token"] = token });

    public static string EncryptedBody(JsonObject content, JsonElement key) =>
        Body(Signed, new() { ["response"] = AnswerEncryption.Encrypt(key, Encoding.UTF8.GetBytes(content.ToJsonString())) });

    public static string Body(string protocol, JsonObject data) => new JsonObject { ["protocol"] = protocol, ["data"] = data }.ToJsonString();

    public Task<ProtocolReply> PostAsync(string body, OpenIdVerifier? verifier = null, string? toSession = null, string? contentType = "application/json") =>
        (verifier ?? site.Verifier).ReceiveBrowserAnswerAsync(toSession ?? session, contentType, Encoding.UTF8.GetBytes(body));

    /// <summary>Posts the answer and reads the result.</summary>
    public async Task<ProofResult> ResultAsync(string body, ProofPolicy? policy = null) => await site.CompleteAsync(Code(await PostAsync(body)), policy, session);

    public static string Code(ProtocolReply reply)
    {
        Assert.Equal((200, "application/json"), (reply.Status, reply.ContentType));
        var json = JsonElement.Parse(reply.Body);
        Assert.Equal(["response_code"], json.EnumerateObject().Select(p => p.Name));
        return json.GetProperty("response_code").GetString()!;
    }
}
