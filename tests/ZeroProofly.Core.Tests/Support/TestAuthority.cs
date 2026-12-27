using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ZeroProofly.Core.Tests.Support;

/// <summary>Authorities and document signing certificates in each shape that the EU's lists have, made with .NET so that tests do not use our own code.</summary>
internal static class TestAuthority
{
    public static readonly DateTimeOffset NotBefore = TestKeys.Now.AddDays(-30);
    public static readonly DateTimeOffset NotAfter = TestKeys.Now.AddYears(2);

    /// <summary>A self-signed authority (CA=true) with a P-256 key.</summary>
    public static X509Certificate2 Authority(string name = "Test CA", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null,
        X509KeyUsageFlags usage = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, X509Certificate2? signedBy = null, ECDsa? key = null)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256); // Not disposed: the certificate keeps using it.
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
        var (start, end) = (notBefore ?? NotBefore, notAfter ?? NotAfter);
        return signedBy is null ? request.CreateSelfSigned(start, end) : Issue(request, signedBy, start, end).CopyWithPrivateKey(key);
    }

    /// <summary>A document signing certificate, as the EU's reference issuer makes them.</summary>
    /// <param name="key">P-256 if not given.</param>
    public static X509Certificate2 Signer(X509Certificate2 authority, string name = "Test DS", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null,
        X509KeyUsageFlags? usage = X509KeyUsageFlags.DigitalSignature, AsymmetricAlgorithm? key = null, HashAlgorithmName? hash = null, params X509Extension[] extra)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = Request($"CN={name}", key, hash ?? HashAlgorithmName.SHA256);
        if (usage is { } flags) request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, true));
        foreach (var extension in extra) request.CertificateExtensions.Add(extension);
        var made = Issue(request, authority, notBefore ?? NotBefore, notAfter ?? NotAfter);
        // A certificate for key agreement only cannot have an ECDSA private key in .NET, and needs none here.
        return key is ECDsa ec && usage is not X509KeyUsageFlags.KeyAgreement ? made.CopyWithPrivateKey(ec) : made;
    }

    /// <summary>Signs with the authority's key, without .NET's own checks of the authority, so that tests can make what a bad issuer would.</summary>
    private static X509Certificate2 Issue(CertificateRequest request, X509Certificate2 authority, DateTimeOffset notBefore, DateTimeOffset notAfter) =>
        request.Create(authority.SubjectName, X509SignatureGenerator.CreateForECDsa(authority.GetECDsaPrivateKey()!), notBefore, notAfter, RandomNumberGenerator.GetBytes(8));

    /// <summary>A certificate that is not an authority and signs itself, as Spain's on the EU's test list.</summary>
    public static X509Certificate2 SelfSigned(string name = "Test self-signed", AsymmetricAlgorithm? key = null)
    {
        var request = Request($"CN={name}", key ?? ECDsa.Create(ECCurve.NamedCurves.nistP256), HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(NotBefore, NotAfter);
    }

    public static byte[] Der(this X509Certificate2 certificate) => certificate.RawData;

    /// <summary>The key as x and y, as a proof has it.</summary>
    public static byte[] PublicKey(this X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPublicKey()!;
        var point = key.ExportParameters(false).Q;
        return [.. point.X!, .. point.Y!];
    }

    private static CertificateRequest Request(string name, AsymmetricAlgorithm key, HashAlgorithmName hash) => key switch
    {
        ECDsa ec => new CertificateRequest(name, ec, hash),
        RSA rsa => new CertificateRequest(name, rsa, hash, RSASignaturePadding.Pkcs1),
        _ => throw new ArgumentException("Not a key kind of these tests.", nameof(key)),
    };

    /// <summary>The certificate with its signed part changed, and signed again by the authority, so that only the change is wrong.</summary>
    public static byte[] Resign(byte[] der, X509Certificate2 authority, Func<byte[], byte[]> change)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var signedPart = change(outer.ReadEncodedValue().ToArray());
        var algorithm = outer.ReadEncodedValue().ToArray();
        var signature = authority.GetECDsaPrivateKey()!.SignData(signedPart, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signedPart);
            writer.WriteEncodedValue(algorithm);
            writer.WriteBitString(signature);
        }
        return writer.Encode();
    }

    /// <summary>The first copy of some bytes replaced by others of the same length.</summary>
    public static byte[] Replace(byte[] data, byte[] old, byte[] replacement)
    {
        var index = data.AsSpan().IndexOf(old);
        Assert.True(index >= 0 && old.Length == replacement.Length);
        return [.. data[..index], .. replacement, .. data[(index + old.Length)..]];
    }
}
