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
    /// <param name="extra">An extension of any content.</param>
    public static X509Certificate2 Authority(string name = "Test CA", string? crl = null, X509Certificate2? signedBy = null, string? issuerAt = null, X509Extension? extra = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(Named(name), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Add(request, crl, issuerAt);
        if (extra is not null) request.CertificateExtensions.Add(extra);
        return signedBy is null ? request.CreateSelfSigned(NotBefore, NotAfter) : Issue(request, signedBy).CopyWithPrivateKey(key);
    }

    /// <summary>A name with exactly this text, also if it starts with a space or has a character that has a meaning in a name's text.</summary>
    private static X500DistinguishedName Named(string name)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(name);
        return builder.Build();
    }

    /// <summary>The same self-signed authority, renewed: the same name and key, in another certificate.</summary>
    /// <param name="name">Its name written in another way, such as in capitals. The same if not given.</param>
    public static X509Certificate2 Renewed(X509Certificate2 authority, string? crl = null, string? name = null)
    {
        // A copy of the key, as the platform's key in the certificate cannot always sign again and again.
        var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(authority.GetECDsaPrivateKey()!.ExportPkcs8PrivateKey(), out _);
        var request = new CertificateRequest(name is null ? authority.SubjectName : new X500DistinguishedName($"CN={name}"), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        Add(request, crl, null);
        return request.CreateSelfSigned(NotBefore.AddDays(1), NotAfter.AddYears(1));
    }

    /// <summary>A document signing certificate with a P-256 key, as an issuer makes them.</summary>
    /// <param name="crl">Its list's address. Several, separated by spaces, for one distribution point each.</param>
    /// <param name="extra">An extension of any content.</param>
    public static X509Certificate2 Signer(X509Certificate2 authority, string name = "Test DS", string? crl = null, string? issuerAt = null, DateTimeOffset? notAfter = null,
        X509Extension? extra = null, byte[]? serial = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        Add(request, crl, issuerAt);
        if (extra is not null) request.CertificateExtensions.Add(extra);
        return Issue(request, authority, notAfter, serial).CopyWithPrivateKey(key);
    }

    public static X509Certificate2 SelfSigned(string name = "Test self-signed", AsymmetricAlgorithm? key = null)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = key is RSA rsa ? new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest($"CN={name}", (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(NotBefore, NotAfter);
    }

    /// <summary>A certificate for key agreement only, of this P-256 key, signed by it. Without its private key, which .NET would not join to it.</summary>
    public static X509Certificate2 KeyAgreementOnly(ECDsa key)
    {
        var request = new CertificateRequest("CN=Key agreement only", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyAgreement, true));
        return request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key), NotBefore, NotAfter, RandomNumberGenerator.GetBytes(8));
    }

    private static void Add(CertificateRequest request, string? crl, string? issuerAt)
    {
        if (crl is not null) request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(crl.Split(' ')));
        if (issuerAt is not null) request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [issuerAt]));
    }

    private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 authority, DateTimeOffset? notAfter = null, byte[]? serial = null)
    {
        var generator = authority.GetECDsaPrivateKey() is { } ec ? X509SignatureGenerator.CreateForECDsa(ec) : X509SignatureGenerator.CreateForRSA(authority.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
        return request.Create(authority.SubjectName, generator, NotBefore, notAfter ?? NotAfter, serial ?? RandomNumberGenerator.GetBytes(8));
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

    /// <summary>
    /// A revocation list with an issuing distribution point: for authorities only, or for one distribution point. Made with BouncyCastle, as .NET cannot
    /// add that extension.
    /// </summary>
    public static byte[] LimitedCrl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, bool onlyAuthorities = false, string? point = null,
        params X509Certificate2[] revoked)
    {
        var generator = new Org.BouncyCastle.X509.X509V2CrlGenerator();
        generator.SetIssuerDN(new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(issuer.RawData).SubjectDN);
        generator.SetThisUpdate(thisUpdate.UtcDateTime);
        generator.SetNextUpdate(nextUpdate.UtcDateTime);
        foreach (var certificate in revoked)
            generator.AddCrlEntry(new Org.BouncyCastle.Math.BigInteger(1, certificate.SerialNumberBytes.ToArray()), thisUpdate.UtcDateTime, 0);
        var name = point is null ? null : new Org.BouncyCastle.Asn1.X509.DistributionPointName(Org.BouncyCastle.Asn1.X509.DistributionPointName.FullName,
            new Org.BouncyCastle.Asn1.X509.GeneralNames(new Org.BouncyCastle.Asn1.X509.GeneralName(Org.BouncyCastle.Asn1.X509.GeneralName.UniformResourceIdentifier, point)));
        generator.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.IssuingDistributionPoint, true,
            new Org.BouncyCastle.Asn1.X509.IssuingDistributionPoint(name, false, onlyAuthorities, null, false, false));
        var key = Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(issuer.GetECDsaPrivateKey()!.ExportPkcs8PrivateKey());
        return generator.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHECDSA", key)).GetEncoded();
    }

    /// <summary>Two certificates of one authority, with its key's point written in full and compressed. The first has its private key.</summary>
    public static (X509Certificate2 Plain, X509Certificate2 Compressed) TwoEncodings()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (x, y) = (key.ExportParameters(false).Q.X!, key.ExportParameters(false).Q.Y!);
        return (Make([4, .. x, .. y]).CopyWithPrivateKey(key), Make([(byte)(2 + (y[^1] & 1)), .. x]));

        X509Certificate2 Make(byte[] point)
        {
            var known = new PublicKey(key);
            var name = new X500DistinguishedName("CN=Two encodings");
            var request = new CertificateRequest(name, new PublicKey(known.Oid, known.EncodedParameters, new AsnEncodedData(known.Oid, point)), HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            return request.Create(name, X509SignatureGenerator.CreateForECDsa(key), NotBefore, NotAfter, RandomNumberGenerator.GetBytes(8));
        }
    }

    /// <summary>
    /// An authority with the name and the point of another's key, but whose curve has that point as its generator, so that its private key is 1. Its
    /// certificate and lists verify with its own key only.
    /// </summary>
    public sealed class SamePoint
    {
        private readonly Org.BouncyCastle.X509.X509Certificate _copied;
        private readonly Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory _signer;
        private readonly Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters _key;

        public SamePoint(X509Certificate2 copied)
        {
            _copied = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(copied.RawData);
            var real = (Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters)_copied.GetPublicKey();
            var domain = new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(real.Parameters.Curve, real.Q, real.Parameters.N, real.Parameters.H);
            _key = new(real.Q, domain);
            _signer = new("SHA256WITHECDSA", new Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters(Org.BouncyCastle.Math.BigInteger.One, domain));
        }

        public byte[] Certificate() => Make(_copied.SubjectDN, _key, null, null);

        /// <summary>A certificate that it signed.</summary>
        public byte[] Signer(string crl, string issuerAt)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return Make(new Org.BouncyCastle.Asn1.X509.X509Name("CN=Its signer"), Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(key.ExportSubjectPublicKeyInfo()), crl, issuerAt);
        }

        public byte[] Crl(DateTimeOffset thisUpdate, DateTimeOffset nextUpdate, params X509Certificate2[] revoked)
        {
            var generator = new Org.BouncyCastle.X509.X509V2CrlGenerator();
            generator.SetIssuerDN(_copied.SubjectDN);
            generator.SetThisUpdate(thisUpdate.UtcDateTime);
            generator.SetNextUpdate(nextUpdate.UtcDateTime);
            foreach (var certificate in revoked)
                generator.AddCrlEntry(new Org.BouncyCastle.Math.BigInteger(1, certificate.SerialNumberBytes.ToArray()), thisUpdate.UtcDateTime, 0);
            return generator.Generate(_signer).GetEncoded();
        }

        private byte[] Make(Org.BouncyCastle.Asn1.X509.X509Name subject, Org.BouncyCastle.Crypto.AsymmetricKeyParameter key, string? crl, string? issuerAt)
        {
            var generator = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
            generator.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.ValueOf(7));
            generator.SetIssuerDN(_copied.SubjectDN);
            generator.SetSubjectDN(subject);
            generator.SetNotBefore(NotBefore.UtcDateTime);
            generator.SetNotAfter(NotAfter.UtcDateTime);
            generator.SetPublicKey(key);
            if (crl is not null) Copy(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(crl.Split(' ')));
            if (issuerAt is not null) Copy(new X509AuthorityInformationAccessExtension(null, [issuerAt]));
            return generator.Generate(_signer).GetEncoded();

            void Copy(X509Extension e) => generator.AddExtension(new Org.BouncyCastle.Asn1.DerObjectIdentifier(e.Oid!.Value!), false, Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(e.RawData));
        }
    }

    /// <summary>A revocation list with an entry that has no date, rightly signed.</summary>
    public static byte[] DamagedCrl(X509Certificate2 issuer, DateTimeOffset thisUpdate, DateTimeOffset nextUpdate)
    {
        var good = Org.BouncyCastle.Asn1.X509.CertificateList.GetInstance(Crl(issuer, thisUpdate, nextUpdate, issuer));
        var parts = Org.BouncyCastle.Asn1.Asn1Sequence.GetInstance(good.TbsCertList.ToAsn1Object()).ToArray();
        var entries = Array.FindIndex(parts, p => p is Org.BouncyCastle.Asn1.Asn1Sequence { Count: > 0 } s && s[0] is Org.BouncyCastle.Asn1.Asn1Sequence { Count: >= 2 } e && e[0] is Org.BouncyCastle.Asn1.DerInteger);
        parts[entries] = new Org.BouncyCastle.Asn1.DerSequence(new Org.BouncyCastle.Asn1.DerSequence(Org.BouncyCastle.Asn1.DerInteger.One));
        var signed = new Org.BouncyCastle.Asn1.DerSequence(parts);
        var signature = issuer.GetECDsaPrivateKey()!.SignData(signed.GetDerEncoded(), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new Org.BouncyCastle.Asn1.DerSequence(signed, good.SignatureAlgorithm, new Org.BouncyCastle.Asn1.DerBitString(signature)).GetDerEncoded();
    }

    /// <summary>The addresses of its lists, as text.</summary>
    public static string[] Crls(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions.First(e => e.Oid?.Value == "2.5.29.31");
        return [.. System.Text.RegularExpressions.Regex.Matches(System.Text.Encoding.ASCII.GetString(extension.RawData), "http://[!-~]+?\\.crl").Select(m => m.Value)];
    }
}
