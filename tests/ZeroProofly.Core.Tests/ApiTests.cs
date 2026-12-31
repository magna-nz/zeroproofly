namespace ZeroProofly.Core.Tests;

public class ApiTests
{
    /// <summary>The contract's public types, and nothing more. Helpers stay internal.</summary>
    [Fact]
    public void Only_the_contracts_types_are_public()
    {
        string[] expected =
        [
            "Crypto.Certificates", "Crypto.SoftwareSigningKey",
            "Keys.CachedSecretSource", "Keys.IKeyRing", "Keys.ISecretSource", "Keys.KeySet", "Keys.NewKey", "Keys.SecretKeyRing",
            "Keys.SecretUnavailableException", "Keys.SigningKeyException", "Keys.StaticKeyRing", "Keys.StaticSecretSource", "Keys.TextSecretSource",
            "Rules.Fact", "Rules.Rule", "Rules.Truth", "Rules.UserAttributes",
            "Trust.AuthorityChecks", "Trust.AuthorityIssuer", "Trust.IRevocationCheck", "Trust.ITrustListHistory", "Trust.ITrustSource", "Trust.MalformedTrustListException", "Trust.RevocationStatus", "Trust.SeenTrustList", "Trust.StaticTrustSource", "Trust.TrustList", "Trust.TrustListContent",
            "Trust.TrustListSource", "Trust.TrustSnapshot", "Trust.TrustUnavailableException", "Trust.WalletAttester",
        ];
        var actual = typeof(MdocClaim).Assembly.GetExportedTypes()
            .Where(t => t.Namespace != "ZeroProofly.Core").Select(t => t.FullName!["ZeroProofly.Core.".Length..]);
        Assert.Equal(expected, actual.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_first_claim_is_the_eu_age_proof() =>
        Assert.Equal(new MdocClaim("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18"), MdocClaim.AgeOver18);
}
