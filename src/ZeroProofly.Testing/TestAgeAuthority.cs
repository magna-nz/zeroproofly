using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Testing;

/// <summary>
/// A pretend age issuer with an authority, as the EU's issuers have, to test a verifier with <see cref="TestWallet"/>. It makes an authority and a document signing
/// certificate in memory, and gives credentials straight to a wallet, with the EU's dates: from the start of the day, for 90 days. A <see cref="TestWallet"/>
/// shows these without a proof, where the verifier's request allows that, because <see cref="PretendProofs"/> work only with ZeroProofly's own issuers.
/// Keeps keys in memory. Not for real use.
/// </summary>
public sealed class TestAgeAuthority : IDisposable
{
    private readonly ECDsa _authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _signerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly TimeProvider _clock;

    /// <param name="issuerId">What a verifier's code sees as the issuer, such as <c>eu-av:XX:test</c>.</param>
    public TestAgeAuthority(string issuerId = "eu-av:XX:test", TimeProvider? clock = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerId);
        (IssuerId, _clock) = (issuerId, clock ?? TimeProvider.System);
        var now = _clock.GetUtcNow();
        var (notBefore, notAfter) = (now.AddDays(-30), now.AddYears(2));

        var authority = new CertificateRequest("CN=Test Age Authority", _authorityKey, HashAlgorithmName.SHA256);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        authority.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var authorityCertificate = authority.CreateSelfSigned(notBefore, notAfter);
        AuthorityCertificate = authorityCertificate.RawData;

        var signer = new CertificateRequest("CN=Test Age DS", _signerKey, HashAlgorithmName.SHA256);
        signer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        signer.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true)); // ISO 18013-5's mdoc signing.
        using var signerCertificate = signer.Create(authorityCertificate.SubjectName, X509SignatureGenerator.CreateForECDsa(_authorityKey), notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
        SignerCertificate = signerCertificate.RawData;
    }

    public string IssuerId { get; }
    /// <summary>The anchor that a verifier lists, in DER.</summary>
    public byte[] AuthorityCertificate { get; }
    /// <summary>The document signing certificate, in DER, which each credential holds.</summary>
    public byte[] SignerCertificate { get; }

    /// <summary>What a verifier trusts, for these facts. <c>age_over_18</c> if none are given.</summary>
    public AuthorityIssuer Issuer(params MdocClaim[] facts) =>
        new(IssuerId, new HashSet<MdocClaim>(facts is { Length: > 0 } ? facts : [MdocClaim.AgeOver18]), [AuthorityCertificate]);

    /// <summary>Gives the wallet a batch of credentials, each for a new device key, as the EU's issuers do. Returns how many.</summary>
    /// <param name="claim">An <c>age_over_NN</c> fact.</param>
    public int IssueTo(TestWallet wallet, MdocClaim claim, int count = 30)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        ArgumentNullException.ThrowIfNull(claim);
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, 100);
        var validity = AuthorityCredentials.Dates(_clock.GetUtcNow());
        var credentials = new List<WalletCredential>();
        for (var i = 0; i < count; i++)
        {
            var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
            credentials.Add(new WalletCredential(CreateCredential(claim, device.PublicKey, validity), device, claim, IssuerId, SignerCertificate, validity, FromAuthority: true));
        }
        wallet.Add(credentials);
        return count;
    }

    /// <summary>One credential, with any of its parts changed.</summary>
    internal byte[] CreateCredential(MdocClaim claim, byte[] devicePublicKey, Core.Mdoc.ValidityPeriod validity, IReadOnlyList<AuthorityCredentials.Item>? disclosed = null,
        IReadOnlyList<AuthorityCredentials.Item>? hidden = null, Func<byte[], byte[]>? changeDigest = null) =>
        AuthorityCredentials.CreateIssuerSigned(_signerKey, SignerCertificate, claim.DocType, disclosed ?? [new(claim.Namespace, claim.Element)], devicePublicKey, validity, hidden, changeDigest);

    public void Dispose()
    {
        _authorityKey.Dispose();
        _signerKey.Dispose();
    }
}
