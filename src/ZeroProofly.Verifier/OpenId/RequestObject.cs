using System.Globalization;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>The claims of the signed request in section 7.</summary>
internal static class RequestObject
{
    public const string ContentType = "application/oauth-authz-req+jwt";
    public const string Type = "oauth-authz-req+jwt";
    private const string Format = "mso_mdoc_zk"; // Not a standard name yet. It is the one that Multipaz reads.
    private const string LongfellowSystem = "longfellow-libzk-v1";

    /// <param name="encryptionKey">Null if answers are not encrypted.</param>
    /// <param name="systemIds">The zero-knowledge proof systems to accept.</param>
    public static JsonObject Create(SavedRequest request, string state, JsonObject? encryptionKey, DateTimeOffset issuedAt, DateTimeOffset expiresAt, IReadOnlyList<string> systemIds)
    {
        var claims = Create(request.ClientId, request.Nonce, request.Policy, encryptionKey, "direct_post", issuedAt, expiresAt, systemIds);
        claims["response_uri"] = request.ResponseUri;
        claims["state"] = state;
        return claims;
    }

    /// <summary>For <c>openid4vp-v1-signed</c>. A wallet must refuse it on any page but this origin's.</summary>
    public static JsonObject CreateForBrowser(string origin, string clientId, string nonce, ProofPolicy policy, JsonObject? encryptionKey, DateTimeOffset issuedAt, DateTimeOffset expiresAt, IReadOnlyList<string> systemIds)
    {
        var claims = Create(clientId, nonce, policy, encryptionKey, "dc_api", issuedAt, expiresAt, systemIds);
        claims["expected_origins"] = new JsonArray(origin);
        return claims;
    }

    private static JsonObject Create(string clientId, string nonce, ProofPolicy policy, JsonObject? encryptionKey, string responseMode, DateTimeOffset issuedAt, DateTimeOffset expiresAt, IReadOnlyList<string> systemIds)
    {
        var metadata = new JsonObject();
        if (encryptionKey is not null)
        {
            metadata["jwks"] = new JsonObject { ["keys"] = new JsonArray(encryptionKey.DeepClone()) };
            metadata["encrypted_response_enc_values_supported"] = new JsonArray("A256GCM");
        }
        // No list for the device: the verifier never sees that signature, and Multipaz refuses a list nobody can check.
        metadata["vp_formats_supported"] = new JsonObject { [Format] = new JsonObject { ["issuerauth_alg_values"] = new JsonArray(P256.CoseAlgorithm) } };

        return new JsonObject
        {
            ["client_id"] = clientId,
            ["response_type"] = "vp_token",
            ["response_mode"] = encryptionKey is null ? responseMode : $"{responseMode}.jwt",
            ["aud"] = "https://self-issued.me/v2",
            ["nonce"] = nonce,
            ["iat"] = issuedAt.ToUnixTimeSeconds(),
            ["exp"] = expiresAt.ToUnixTimeSeconds(),
            ["dcql_query"] = CreateQuery(policy, systemIds),
            ["client_metadata"] = metadata,
        };
    }

    private static JsonObject CreateQuery(ProofPolicy policy, IReadOnlyList<string> systemIds)
    {
        var ids = SavedRequest.EntryIds(policy);
        var credentials = policy.Groups.Zip(ids).SelectMany(group => group.First.Zip(group.Second, (claim, id) => CreateEntry(claim, id, systemIds)));
        var query = new JsonObject { ["credentials"] = new JsonArray([.. credentials]) };
        if (ids.Length > 1)
        {
            var options = new JsonArray([.. ids.Select(group => new JsonArray([.. group.Select(id => (JsonNode)id)]))]);
            query["credential_sets"] = new JsonArray(new JsonObject { ["options"] = options });
        }
        return query;
    }

    private static JsonObject CreateEntry(MdocClaim claim, string id, IReadOnlyList<string> systemIds) => new()
    {
        ["id"] = id,
        ["format"] = Format,
        ["meta"] = CreateMeta(claim, systemIds),
        ["claims"] = new JsonArray(new JsonObject { ["path"] = new JsonArray(claim.Namespace, claim.Element), ["intent_to_retain"] = false }),
    };

    /// <summary>The DCQL query of the EU's profile of OpenID4VP: the credential itself, for one fact (SPEC.md section 7).</summary>
    public static JsonObject CreatePlainQuery(MdocClaim claim) => new()
    {
        ["credentials"] = new JsonArray(new JsonObject
        {
            ["id"] = SavedRequest.EntryIds(ProofPolicy.Require(claim))[0][0],
            ["format"] = "mso_mdoc",
            ["meta"] = new JsonObject { ["doctype_value"] = claim.DocType },
            ["claims"] = new JsonArray(new JsonObject { ["path"] = new JsonArray(claim.Namespace, claim.Element), ["intent_to_retain"] = false }),
        }),
    };

    /// <summary>There is no standard for <c>zk_system_type</c> yet. These are the names that Multipaz reads.</summary>
    private static JsonObject CreateMeta(MdocClaim claim, IReadOnlyList<string> systemIds) =>
        new() { ["doctype_value"] = claim.DocType, ["zk_system_type"] = new JsonArray([.. systemIds.Select(Describe)]) };

    /// <exception cref="ArgumentException">Not a Longfellow system for one fact.</exception>
    public static JsonObject Describe(string systemId)
    {
        if (systemId?.Split('_') is not [LongfellowSystem, var version, "1", var hashBlocks, var signatureBlocks, { Length: 64 } hash]
            || !long.TryParse(version, NumberStyles.None, CultureInfo.InvariantCulture, out var versionNumber)
            || !long.TryParse(hashBlocks, NumberStyles.None, CultureInfo.InvariantCulture, out var hashBlockCount)
            || !long.TryParse(signatureBlocks, NumberStyles.None, CultureInfo.InvariantCulture, out var signatureBlockCount))
            throw new ArgumentException($"Not a Longfellow proof system for one fact: {systemId}", nameof(systemId));
        return new JsonObject
        {
            ["id"] = systemId, ["system"] = LongfellowSystem, ["version"] = versionNumber, ["num_attributes"] = 1,
            ["block_enc_hash"] = hashBlockCount, ["block_enc_sig"] = signatureBlockCount, ["circuit_hash"] = hash,
        };
    }
}
