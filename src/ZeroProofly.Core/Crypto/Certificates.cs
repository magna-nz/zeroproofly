using System.Formats.Asn1;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace ZeroProofly.Core.Crypto;

/// <param name="Host">The verifier's host. Null for an issuer, which has a <see cref="DocType"/> instead.</param>
internal sealed record CertificateInfo(byte[] PublicKey, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string? Host)
{
    /// <summary>The only document type that this issuer's key may sign. Null for a verifier.</summary>
    public string? DocType { get; init; }
}

/// <summary>The self-signed certificates of SPEC.md section 4. Being readable does not make one trusted.</summary>
public static class Certificates
{
    private const int MaxNameLength = 64; // X.509 upper bound for a common name
    private const byte DigitalSignatureOnly = 0x80;
    private const string DocTypePrefix = "zeroproofly-doctype:"; // Ours, not a standard.

    /// <summary>Never make two for one key with different document types: a proof does not say which type it came from.</summary>
    /// <param name="docType">The only one that this key will ever sign, such as <c>eu.europa.ec.av.1</c>.</param>
    public static Task<byte[]> CreateIssuerAsync(ISigningKey key, string name, string docType, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (string.IsNullOrWhiteSpace(name) || name.Length > MaxNameLength) throw new ArgumentException("Name must be 1 to 64 characters.", nameof(name));
        if (!IsDocType(docType)) throw new ArgumentException("Not a document type.", nameof(docType));
        return CreateAsync(key, name, new GeneralName(GeneralName.UniformResourceIdentifier, DocTypePrefix + docType), notBefore, notAfter, ct);
    }

    public static Task<byte[]> CreateVerifierAsync(ISigningKey key, string host, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default)
    {
        if (!IsHost(host)) throw new ArgumentException("Not a DNS host name.", nameof(host));
        return CreateAsync(key, host.Length <= MaxNameLength ? host : "Site", new GeneralName(GeneralName.DnsName, host), notBefore, notAfter, ct);
    }

    /// <exception cref="FormatException">Not a certificate that section 4 allows, which includes any key but P-256.</exception>
    internal static CertificateInfo Read(byte[] der)
    {
        try
        {
            return ReadCore(der);
        }
        catch (Exception e) when (e is not FormatException)
        {
            // BouncyCastle reports bad input with many exception types.
            throw new FormatException("Not a valid certificate.", e);
        }
    }

    private static async Task<byte[]> CreateAsync(ISigningKey key, string name, GeneralName alternativeName, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct)
    {
        if (notAfter <= notBefore) throw new ArgumentException("A certificate must end after it starts.", nameof(notAfter));

        P256.RequirePublicKey(key.PublicKey);
        var subject = new X509Name(new[] { X509Name.CN }, new[] { name });
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
        extensions.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature));
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(alternativeName));

        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(new DerInteger(new BigInteger(1, RandomNumberGenerator.GetBytes(16))));
        generator.SetSignature(P256.SignatureIdentifier);
        generator.SetIssuer(subject);
        generator.SetSubject(subject);
        generator.SetStartDate(new Time(notBefore.UtcDateTime));
        generator.SetEndDate(new Time(notAfter.UtcDateTime));
        generator.SetSubjectPublicKeyInfo(new SubjectPublicKeyInfo(P256.KeyIdentifier, P256.ToCertificateKey(key.PublicKey)));
        generator.SetExtensions(extensions.Generate());

        var signedPart = generator.GenerateTbsCertificate();
        var signature = await key.SignAsync(signedPart.GetDerEncoded(), ct).ConfigureAwait(false);
        var der = new DerSequence(signedPart, P256.SignatureIdentifier, new DerBitString(P256.ToCertificateSignature(signature))).GetDerEncoded();
        Read(der); // Catches a key service that signs with the wrong algorithm or key.
        return der;
    }

    private static CertificateInfo ReadCore(byte[] der)
    {
        var certificate = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der));
        Require(certificate.GetDerEncoded().AsSpan().SequenceEqual(der), "not DER"); // BouncyCastle also reads looser encodings.

        var signedPart = certificate.TbsCertificate;
        Require(signedPart.Version == 3, "not version 3");
        Require(Same(certificate.SignatureAlgorithm, P256.SignatureIdentifier) && Same(signedPart.Signature, P256.SignatureIdentifier), "wrong signature algorithm");
        Require(Same(signedPart.SubjectPublicKeyInfo.Algorithm, P256.KeyIdentifier), "wrong key algorithm");
        Require(signedPart.Issuer.GetDerEncoded().AsSpan().SequenceEqual(signedPart.Subject.GetDerEncoded()), "not self-issued");

        var publicKey = P256.ReadCertificateKey(signedPart.SubjectPublicKeyInfo.PublicKey.GetOctets());
        var receivedSignedPart = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().PeekEncodedValue();
        Require(P256.VerifyCertificate(publicKey, receivedSignedPart.Span, certificate.Signature.GetOctets()), "not signed by its own key");

        var notBefore = new DateTimeOffset(signedPart.StartDate.ToDateTime().ToUniversalTime());
        var notAfter = new DateTimeOffset(signedPart.EndDate.ToDateTime().ToUniversalTime());
        Require(notBefore < notAfter, "ends before it starts");

        var (host, docType) = ReadExtensions(signedPart.Extensions);
        return new CertificateInfo(publicKey, notBefore, notAfter, host) { DocType = docType };
    }

    /// <summary>Checks the extensions and returns the verifier's host or the issuer's document type.</summary>
    private static (string? Host, string? DocType) ReadExtensions(X509Extensions? extensions)
    {
        Require(extensions is not null, "no extensions");
        foreach (var oid in extensions!.GetExtensionOids())
        {
            var known = oid.Equals(X509Extensions.KeyUsage) || oid.Equals(X509Extensions.BasicConstraints) || oid.Equals(X509Extensions.SubjectAlternativeName);
            Require(known || !extensions.GetExtension(oid).IsCritical, "unknown critical extension");
        }

        var keyUsage = extensions.GetExtension(X509Extensions.KeyUsage);
        Require(keyUsage is not null && keyUsage.Value.GetOctets() is [0x03, 0x02, 0x07, DigitalSignatureOnly], "key usage must be digitalSignature only");

        var constraints = extensions.GetExtension(X509Extensions.BasicConstraints);
        Require(constraints is not null && constraints.Value.GetOctets() is [0x30, 0x00], "must not be a CA"); // DER leaves out the default, "no".

        var alternativeName = extensions.GetExtension(X509Extensions.SubjectAlternativeName);
        Require(alternativeName is not null, "must have exactly one host or document type");
        Require(alternativeName!.GetParsedValue().GetDerEncoded().AsSpan().SequenceEqual(alternativeName.Value.GetOctets()), "not DER");
        var names = GeneralNames.GetInstance(alternativeName.GetParsedValue()).GetNames();
        if (names is [{ TagNo: GeneralName.UniformResourceIdentifier }])
        {
            var uri = DerIA5String.GetInstance(names[0].Name).GetString();
            Require(uri.StartsWith(DocTypePrefix, StringComparison.Ordinal) && IsDocType(uri[DocTypePrefix.Length..]), "bad document type");
            return (null, uri[DocTypePrefix.Length..]);
        }
        Require(names is [{ TagNo: GeneralName.DnsName }], "must have exactly one host or document type");
        var host = DerIA5String.GetInstance(names[0].Name).GetString();
        Require(IsHost(host), "bad host");
        return (host, null);
    }

    private static bool Same(AlgorithmIdentifier received, AlgorithmIdentifier expected) =>
        received.GetDerEncoded().AsSpan().SequenceEqual(expected.GetDerEncoded()); // With its parameters.

    private static bool IsDocType(string? text) => text is { Length: >= 1 and <= 100 } && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    internal static bool IsHost(string? host) => Uri.CheckHostName(host) == UriHostNameType.Dns && !host!.EndsWith('.');

    private static void Require(bool condition, string problem)
    {
        if (!condition) throw new FormatException($"Certificate refused: {problem}.");
    }
}
