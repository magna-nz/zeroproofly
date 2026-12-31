using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Issuer.Tests.Support;

namespace ZeroProofly.Issuer.Tests;

/// <summary>
/// The wallet attestation that the EU's age verification app really sent to a test issuer made with ZeroProofly.EuAge.Issuer, on 28 December 2026. The app was a
/// debug build of release 2026.11-1 on an Android emulator. Its provider, at wallet-provider.ageverification.dev, is for testing: the app's own guide calls it a
/// mock. So the certificate here is NOT the key of a genuine released app. See design/eu-age-trust.md.
/// </summary>
public class EuAppAttestationTests
{
    private const string Issuer = "https://annual-medieval-route-reported.trycloudflare.com"; // Our test issuer's temporary address, which is gone.
    private static readonly DateTimeOffset SentAt = DateTimeOffset.FromUnixTimeSeconds(1798440804);
    private static readonly string Attestation = Read("attestation.txt");
    private static readonly string Proof = Read("attestation-pop.txt");

    private static string Read(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "eu-app", name)).Trim();

    private static byte[] ProviderCertificate()
    {
        var header = JsonElement.Parse(Base64Url.Decode(Attestation.Split('.')[0]));
        return Assert.Single(header.GetProperty("x5c").EnumerateArray()).GetBytesFromBase64();
    }

    private static readonly ClientAttestationOptions Options = new() { TrustedKeys = [ClientAttestationOptions.KeyOf(ProviderCertificate())] };

    private static CheckedAttestation Check(byte[]? key = null, string issuer = Issuer, DateTimeOffset? now = null, TimeSpan? maxLifetime = null) => ClientAttestation.Check(
        Options with { TrustedKeys = key is null ? Options.TrustedKeys : [key], MaxLifetime = maxLifetime ?? Options.MaxLifetime }, new ClientAttestationHeaders([Attestation], [Proof]), issuer, "ageverification-abca", now ?? SentAt);

    [Fact]
    public void An_issuer_that_trusts_the_test_provider_accepts_it() => Assert.Equal("ageverification-abca", Check().ClientId);

    [Fact]
    public void It_is_refused_from_an_untrusted_provider_for_another_issuer_and_when_old()
    {
        Assert.Equal("The wallet attestation is not signed by a trusted key.", Assert.Throws<RefusedException>(() => Check(key: Wallet.NewKey().PublicKey)).Message);
        Assert.Throws<RefusedException>(() => Check(issuer: "https://issuer.example"));
        Assert.Throws<RefusedException>(() => Check(now: SentAt.AddMinutes(5)));
    }

    /// <summary>
    /// It lasts 5 minutes, and the app asks its provider for a new one each time. So the app can collect from every issuer, also from one that allows the
    /// least time that an issuer can. Its provider's published source cannot make one that lasts 24 hours or more.
    /// </summary>
    [Fact]
    public void It_lasts_5_minutes_which_is_the_least_that_an_issuer_can_allow()
    {
        var claims = JsonElement.Parse(Base64Url.Decode(Attestation.Split('.')[1]));
        Assert.Equal(TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(claims.GetProperty("exp").GetInt64() - claims.GetProperty("iat").GetInt64()));
        Assert.Equal(TimeSpan.FromMinutes(5), ClientAttestationOptions.LeastMaxLifetime);
        // Also when the provider's clock is 4 minutes ahead of the issuer's. More than 5 is refused, for every attestation.
        foreach (var now in new[] { SentAt, SentAt.AddMinutes(-4) }) Assert.Equal("ageverification-abca", Check(maxLifetime: ClientAttestationOptions.LeastMaxLifetime, now: now).ClientId);
    }

    /// <summary>So that the docs and this test name the same certificate.</summary>
    [Fact]
    public void Its_signer_is_the_test_wallet_provider()
    {
        var der = ProviderCertificate();
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        Assert.Equal(("Age Verification Wallet Provider - 002", "Age Verification Issuer CA 01", "344963a96e415b9e799dd414de96e45d0ec608e8abe096407535f3b5defb4ba5"),
            (certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false), certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true), Convert.ToHexStringLower(SHA256.HashData(der))));
    }
}
