using System.Text.Json;
using System.Web;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;

namespace ZeroProofly.Testing;

internal sealed record AskedFact(string Id, MdocClaim Claim);

internal sealed record VerifierReply(string Uri, string State);

/// <summary>A verifier's request, after every check that needs no user.</summary>
/// <param name="Groups">Any one of these is enough.</param>
/// <param name="Reply">Where to send the answer, from a link. Null for a request through the browser.</param>
/// <param name="Origin">The page that asked, for a request through the browser.</param>
/// <param name="EncryptionKey">Null if the verifier asked for an answer that is not encrypted.</param>
internal sealed record VerifierRequest(string ClientId, string Host, VerifierReply? Reply, string? Origin, string Nonce, IReadOnlyList<AskedFact[]> Groups, JsonElement? EncryptionKey, DateTimeOffset ExpiresAt)
{
    private const string ClientIdPrefix = "x509_san_dns:";
    private const string Audience = "https://self-issued.me/v2";
    private const string Type = "oauth-authz-req+jwt";
    private const int MaxFacts = 8;
    private const string Where = "The request";
    private const string Format = "mso_mdoc_zk";
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    public byte[] SessionTranscript()
    {
        var thumbprint = EncryptionKey is { } key ? AnswerEncryption.Thumbprint(key) : null;
        return Reply is null ? Core.Mdoc.SessionTranscript.ForBrowserApi(Origin!, Nonce, thumbprint) : Core.Mdoc.SessionTranscript.ForRedirect(ClientId, Nonce, thumbprint, Reply.Uri);
    }

    public static async Task<VerifierRequest> FetchAsync(WalletHttp http, string link, TimeProvider clock, CancellationToken ct)
    {
        var query = ReadLink(link, "openid4vp");
        var clientId = query["client_id"] ?? throw Json.Refuse("The link has no client_id.");
        Json.Require(WalletHttp.IsHttps(query["request_uri"], out _), "The link's request_uri must be HTTPS.");
        var text = await http.GetTextAsync(query["request_uri"]!, "application/" + Type, ct).ConfigureAwait(false);
        return Read(text, clientId, origin: null, clock.GetUtcNow()); // Read after the fetch, which may have been slow.
    }

    /// <summary>For <c>openid4vp-v1-signed</c> in the browser's API.</summary>
    /// <param name="origin">What the browser says. The request must agree.</param>
    public static VerifierRequest ReadFromBrowser(string text, string origin, TimeProvider clock) => Read(text, null, origin, clock.GetUtcNow());

    private static VerifierRequest Read(string text, string? linkClientId, string? origin, DateTimeOffset now)
    {
        try
        {
            return ReadCore(text, linkClientId, origin, now);
        }
        catch (Exception e) when (e is MalformedJoseException or FormatException)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
    }

    public static System.Collections.Specialized.NameValueCollection ReadLink(string link, string scheme)
    {
        ArgumentNullException.ThrowIfNull(link);
        Json.Require(Uri.TryCreate(link, UriKind.Absolute, out var uri) && uri.Scheme == scheme, $"The link must start with {scheme}://.");
        var query = HttpUtility.ParseQueryString(uri!.Query);
        Json.Require(query.AllKeys.All(key => key is not null && query.GetValues(key)!.Length == 1), "The link has a repeated or empty field.");
        return query;
    }

    private static VerifierRequest ReadCore(string text, string? linkClientId, string? origin, DateTimeOffset now)
    {
        var jwt = SignedJwt.Parse(text, Type, 256 * 1024);
        var chain = jwt.Header.Required("x5c", JsonValueKind.Array, Where).Texts("x5c");
        Json.Require(chain.Length == 1, "x5c must hold one certificate.");
        var certificate = Certificates.Read(Convert.FromBase64String(chain[0]));
        Json.Require(jwt.Verify(certificate.PublicKey), $"{Where} has a wrong signature.");
        Json.Require(certificate.NotBefore <= now && now <= certificate.NotAfter, "The verifier's certificate is not valid now.");

        var claims = jwt.Claims;
        Json.Require(!claims.Has("transaction_data"), "transaction_data is not supported, and must not be ignored.");
        var clientId = claims.RequiredText("client_id", Where);
        Json.Require(certificate.Host is not null && clientId == ClientIdPrefix + certificate.Host && (origin is not null || clientId == linkClientId),
            "client_id must be x509_san_dns: and the certificate's host, both in the link and in the request.");
        var reply = origin is null ? ReadReply(claims, certificate.Host!) : null;
        if (origin is not null)
        {
            Json.Require(claims.Required("expected_origins", JsonValueKind.Array, Where).Texts("expected_origins").Contains(origin), $"{Where} is not for {origin}. Another site may be passing it on.");
            Json.Require(!claims.Has("response_uri") && !claims.Has("redirect_uri"), "A request through the browser must have no response_uri or redirect_uri.");
        }
        Json.Require(StrictJson.Text(claims, "aud") == Audience, $"aud must be {Audience}.");
        Json.Require(StrictJson.Text(claims, "response_type") == "vp_token", "response_type must be vp_token.");
        if (JsonFields.Time(claims, "exp") is not { } expiresAt || now >= expiresAt) throw Json.Refuse($"{Where} has expired, or has no exp.");
        Json.Require(JsonFields.Time(claims, "iat") is not { } issuedAt || issuedAt <= now + ClockAllowance, $"{Where} is from the future.");

        var metadata = claims.Required("client_metadata", JsonValueKind.Object, Where);
        var formats = metadata.Required("vp_formats_supported", JsonValueKind.Object, Where).Required(Format, JsonValueKind.Object, Where);
        foreach (var name in new[] { "issuerauth_alg_values", "deviceauth_alg_values" })
            Json.Require(!formats.Has(name) || formats.GetProperty(name).Contains(P256.CoseAlgorithm), $"{name} must include ES256 (-7).");

        return new(clientId, certificate.Host!, reply, origin, claims.RequiredText("nonce", Where), ReadGroups(claims.Required("dcql_query", JsonValueKind.Object, Where)),
            ReadEncryptionKey(StrictJson.Text(claims, "response_mode"), origin is null ? "direct_post" : "dc_api", metadata), expiresAt);
    }

    private static VerifierReply ReadReply(JsonElement claims, string host)
    {
        var responseUri = claims.RequiredText("response_uri", Where);
        Json.Require(WalletHttp.IsHttps(responseUri, out var uri) && uri.Host == host, "response_uri must be HTTPS, on the certificate's host.");
        return new(responseUri, claims.RequiredText("state", Where));
    }

    private static JsonElement? ReadEncryptionKey(string? mode, string expected, JsonElement metadata)
    {
        if (mode == expected) return null;
        Json.Require(mode == $"{expected}.jwt", $"response_mode must be {expected} or {expected}.jwt.");
        Json.Require(metadata.Required("encrypted_response_enc_values_supported", JsonValueKind.Array, Where).Contains("A256GCM"), "Encrypted answers must use A256GCM.");
        foreach (var key in metadata.Required("jwks", JsonValueKind.Object, Where).Required("keys", JsonValueKind.Array, Where).EnumerateArray())
        {
            if (key.ValueKind != JsonValueKind.Object || StrictJson.Text(key, "alg") != "ECDH-ES" || StrictJson.Text(key, "crv") != "P-256") continue;
            if (string.IsNullOrEmpty(StrictJson.Text(key, "kid")) || (key.Has("use") && StrictJson.Text(key, "use") != "enc")) continue;
            AnswerEncryption.Thumbprint(key); // Refuses a point that is not on the curve.
            return key;
        }
        throw Json.Refuse("jwks has no P-256 key with alg ECDH-ES and a kid.");
    }

    private static List<AskedFact[]> ReadGroups(JsonElement query)
    {
        var facts = query.Required("credentials", JsonValueKind.Array, Where).EnumerateArray().Select(ReadFact).ToArray();
        Json.Require(facts.Length is >= 1 and <= MaxFacts, $"{Where} must ask for 1 to {MaxFacts} facts.");
        Json.Require(facts.DistinctBy(f => f.Id).Count() == facts.Length, "Two entries have the same id.");
        if (!query.Has("credential_sets")) return [RequireDistinct(facts)];

        var sets = query.Required("credential_sets", JsonValueKind.Array, Where);
        Json.Require(sets.GetArrayLength() == 1, "Only one credential set is supported.");
        var options = sets[0].Required("options", JsonValueKind.Array, Where);
        Json.Require(options.GetArrayLength() > 0 && options.EnumerateArray().All(o => o.ValueKind == JsonValueKind.Array && o.GetArrayLength() > 0), "A credential set has an empty option.");
        return [.. options.EnumerateArray().Select(option => RequireDistinct(option.Texts("An option").Select(id =>
            facts.FirstOrDefault(f => f.Id == id) ?? throw Json.Refuse("An option names an entry that is not there.")).ToArray()))];
    }

    /// <summary>Otherwise one request could use up many credentials.</summary>
    private static AskedFact[] RequireDistinct(AskedFact[] group)
    {
        Json.Require(group.DistinctBy(f => f.Id).Count() == group.Length, "An option names the same entry twice.");
        Json.Require(group.DistinctBy(f => f.Claim).Count() == group.Length, "It asks for the same fact twice.");
        return group;
    }

    private static AskedFact ReadFact(JsonElement entry)
    {
        var id = entry.RequiredText("id", "An entry");
        Json.Require(StrictJson.Text(entry, "format") == Format, $"Every entry's format must be {Format}. This wallet never shows a credential itself.");
        var meta = entry.Required("meta", JsonValueKind.Object, "An entry");
        var type = meta.RequiredText("doctype_value", "An entry");
        Json.Require(meta.Required("zk_system_type", JsonValueKind.Array, "An entry").EnumerateArray().Any(system => StrictJson.Text(system, "id") == PretendProofs.SystemId),
            "The verifier does not accept pretend proofs. In tests, set its Proofs to PretendProofs.");
        var claims = entry.Required("claims", JsonValueKind.Array, "An entry");
        Json.Require(claims.GetArrayLength() == 1, "Every entry must ask for exactly one claim.");
        Json.Require(!claims[0].Has("values"), "Asking for certain values is not supported.");
        var path = claims[0].Required("path", JsonValueKind.Array, "An entry").Texts("A claim's path");
        Json.Require(path.Length == 2, "A claim's path must have a namespace and a name.");
        return new AskedFact(id, new MdocClaim(type, path[0], path[1]));
    }
}
