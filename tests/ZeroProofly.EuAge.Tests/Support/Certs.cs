using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ZeroProofly.EuAge.Tests.Support;

/// <summary>Authorities, document signing certificates and revocation lists of our own, made with .NET.</summary>
internal static class Certs
{
    public static readonly DateTimeOffset NotBefore = Lists.ReadAt.AddDays(-30);
    public static readonly DateTimeOffset NotAfter = Lists.ReadAt.AddYears(2);

    /// <summary>A self-signed authority (CA=true) with a P-256 key.</summary>
    public static X509Certificate2 Authority(string name = "Test CA", string? crl = null, X509Certificate2? signedBy = null, string? issuerAt = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Add(request, crl, issuerAt);
        return signedBy is null ? request.CreateSelfSigned(NotBefore, NotAfter) : Issue(request, signedBy).CopyWithPrivateKey(key);
    }

    /// <summary>The same self-signed authority, renewed: the same name and key, in another certificate.</summary>
    public static X509Certificate2 Renewed(X509Certificate2 authority, string? crl = null)
    {
        var key = authority.GetECDsaPrivateKey()!;
        var request = new CertificateRequest(authority.SubjectName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Add(request, crl, null);
        return request.CreateSelfSigned(NotBefore.AddDays(1), NotAfter.AddYears(1));
    }

    /// <summary>A document signing certificate with a P-256 key, as an issuer makes them.</summary>
    /// <param name="crl">Its list's address. Several, separated by spaces, for one distribution point each.</param>
    public static X509Certificate2 Signer(X509Certificate2 authority, string name = "Test DS", string? crl = null, string? issuerAt = null, DateTimeOffset? notAfter = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        Add(request, crl, issuerAt);
        return Issue(request, authority, notAfter).CopyWithPrivateKey(key);
    }

    public static X509Certificate2 SelfSigned(string name = "Test self-signed", AsymmetricAlgorithm? key = null)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = key is RSA rsa ? new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest($"CN={name}", (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(NotBefore, NotAfter);
    }

    private static void Add(CertificateRequest request, string? crl, string? issuerAt)
    {
        if (crl is not null) request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(crl.Split(' ')));
        if (issuerAt is not null) request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [issuerAt]));
    }

    private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 authority, DateTimeOffset? notAfter = null)
    {
        var generator = authority.GetECDsaPrivateKey() is { } ec ? X509SignatureGenerator.CreateForECDsa(ec) : X509SignatureGenerator.CreateForRSA(authority.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
        return request.Create(authority.SubjectName, generator, NotBefore, notAfter ?? NotAfter, RandomNumberGenerator.GetBytes(8));
    }

    /// <summary>A revocation list signed by <paramref name="issuer"/>.</summary>
    public static byte[] Crl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, params X509Certificate2[] revoked)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var certificate in revoked) builder.AddEntry(certificate, thisUpdate);
        return builder.Build(issuer, BigInteger.One, nextUpdate, HashAlgorithmName.SHA256, issuer.GetRSAPublicKey() is null ? null : RSASignaturePadding.Pkcs1, thisUpdate);
    }

    /// <summary>A revocation list that puts these certificates on hold.</summary>
    public static byte[] HoldCrl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, params X509Certificate2[] held)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var certificate in held) builder.AddEntry(certificate, thisUpdate, X509RevocationReason.CertificateHold);
        return builder.Build(issuer, BigInteger.One, nextUpdate, HashAlgorithmName.SHA256, null, thisUpdate);
    }

    /// <summary>A revocation list for authorities only, signed by <paramref name="issuer"/>, made with BouncyCastle, as .NET cannot add that extension.</summary>
    public static byte[] AuthoritiesCrl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var generator = new Org.BouncyCastle.X509.X509V2CrlGenerator();
        generator.SetIssuerDN(new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(issuer.RawData).SubjectDN);
        generator.SetThisUpdate(thisUpdate.UtcDateTime);
        generator.SetNextUpdate(nextUpdate.UtcDateTime);
        generator.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.IssuingDistributionPoint, true,
            new Org.BouncyCastle.Asn1.X509.IssuingDistributionPoint(null, false, true, null, false, false));
        var key = Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(issuer.GetECDsaPrivateKey()!.ExportPkcs8PrivateKey());
        return generator.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHECDSA", key)).GetEncoded();
    }

    /// <summary>The addresses of its lists, as text.</summary>
    public static string[] Crls(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions.First(e => e.Oid?.Value == "2.5.29.31");
        return [.. System.Text.RegularExpressions.Regex.Matches(System.Text.Encoding.ASCII.GetString(extension.RawData), "http://[!-~]+?\\.crl").Select(m => m.Value)];
    }
}
