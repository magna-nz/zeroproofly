using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Rules;

namespace ZeroProofly.Issuer.OpenId;

/// <summary>The issuer's addresses and its two public documents.</summary>
internal sealed class IssuerMetadata
{
    public const string CodeGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    public const string RefreshGrant = "refresh_token";

    public IssuerMetadata(OpenIdIssuerOptions options)
    {
        TokenEndpoint = options.IssuerId + "/token";
        CredentialEndpoint = options.IssuerId + "/credential";
        Issuer = new ProtocolReply(200, HttpText.Json, DescribeIssuer(options).ToJsonString());
        Server = new ProtocolReply(200, HttpText.Json, DescribeServer(options).ToJsonString());
    }

    public string TokenEndpoint { get; }
    public string CredentialEndpoint { get; }
    public ProtocolReply Issuer { get; }
    public ProtocolReply Server { get; }

    private JsonObject DescribeIssuer(OpenIdIssuerOptions options)
    {
        var configurations = new JsonObject();
        if (options.IsEuAge) configurations[EuAgeIssuerOptions.ConfigurationId] = DescribeEuAge(options.Facts);
        else foreach (var fact in options.Facts) configurations[fact.Id] = Describe(fact);
        return new JsonObject
        {
            ["credential_issuer"] = options.IssuerId,
            ["credential_endpoint"] = CredentialEndpoint,
            ["nonce_endpoint"] = options.IssuerId + "/nonce",
            ["batch_credential_issuance"] = new JsonObject { ["batch_size"] = options.MaxBatchSize },
            ["credential_configurations_supported"] = configurations,
        };
    }

    private JsonObject Describe(Fact fact) => new()
    {
        ["format"] = "mso_mdoc",
        ["doctype"] = fact.Claim.DocType,
        ["cryptographic_binding_methods_supported"] = new JsonArray("cose_key"),
        ["credential_signing_alg_values_supported"] = new JsonArray(P256.CoseAlgorithm),
        ["proof_types_supported"] = new JsonObject
        {
            ["jwt"] = new JsonObject { ["proof_signing_alg_values_supported"] = new JsonArray(P256.JoseName) },
        },
        ["zeroproofly_rule"] = fact.Rule.CanonicalJson(),
        ["credential_metadata"] = new JsonObject
        {
            ["display"] = new JsonArray(new JsonObject { ["name"] = fact.Name }),
            ["claims"] = new JsonArray(new JsonObject { ["path"] = new JsonArray(fact.Claim.Namespace, fact.Claim.Element) }),
        },
    };

    /// <summary>
    /// The EU's age credential: one configuration, whose credentials hold every age. The rule of each, which is ours, is with its claim, and
    /// <c>age_over_18</c> is the one that a user must meet.
    /// </summary>
    private static JsonObject DescribeEuAge(IReadOnlyList<Fact> facts) => new()
    {
        ["format"] = "mso_mdoc",
        ["doctype"] = MdocClaim.AgeOver18.DocType,
        ["cryptographic_binding_methods_supported"] = new JsonArray("cose_key"),
        ["credential_signing_alg_values_supported"] = new JsonArray(P256.CoseAlgorithm),
        ["proof_types_supported"] = new JsonObject
        {
            ["jwt"] = new JsonObject { ["proof_signing_alg_values_supported"] = new JsonArray(P256.JoseName) },
        },
        ["credential_metadata"] = new JsonObject
        {
            ["display"] = new JsonArray(new JsonObject { ["name"] = "Proof of age" }),
            ["claims"] = new JsonArray([.. facts.OrderBy(f => f.Claim.Element, StringComparer.Ordinal).Select(f => (JsonNode)new JsonObject
            {
                ["path"] = new JsonArray(f.Claim.Namespace, f.Claim.Element),
                ["display"] = new JsonArray(new JsonObject { ["name"] = f.Name }),
                ["zeroproofly_rule"] = f.Rule.CanonicalJson(),
            })]),
        },
    };

    private JsonObject DescribeServer(OpenIdIssuerOptions options)
    {
        var grants = new JsonArray(CodeGrant);
        if (options.AllowRefills) grants.Add((JsonNode)RefreshGrant);
        var server = new JsonObject
        {
            ["issuer"] = options.IssuerId,
            ["token_endpoint"] = TokenEndpoint,
            ["grant_types_supported"] = grants,
            ["token_endpoint_auth_methods_supported"] = new JsonArray("none"), // Without it, Multipaz demands wallet attestation.
            ["dpop_signing_alg_values_supported"] = new JsonArray(P256.JoseName),
            ["pre-authorized_grant_anonymous_access_supported"] = true,
        };
        if (options.ClientAttestation is not null)
        {
            // Then only with a wallet attestation. Without the algorithms, the EU's app collects nothing.
            server["token_endpoint_auth_methods_supported"] = new JsonArray(ClientAttestation.Method);
            server["client_attestation_signing_alg_values_supported"] = new JsonArray(P256.JoseName);
            server["client_attestation_pop_signing_alg_values_supported"] = new JsonArray(P256.JoseName);
            server["pre-authorized_grant_anonymous_access_supported"] = false;
        }
        return server;
    }
}
