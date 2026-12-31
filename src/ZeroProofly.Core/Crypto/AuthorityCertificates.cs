using System.Formats.Asn1;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace ZeroProofly.Core.Crypto;

/// <summary>An X.509 certificate of an authority's issuer (SPEC.md section 4), read but not yet trusted.</summary>
internal sealed class AuthorityCertificate
{
    public required byte[] Der { get; init; }
    public required byte[] Subject { get; init; }
    public required byte[] Issuer { get; init; }
    /// <summary>Null if the key is not P-256.</summary>
    public required byte[]? PublicKey { get; init; }
    public required bool IsAuthority { get; init; }
    public required DateTimeOffset NotBefore { get; init; }
    public required DateTimeOffset NotAfter { get; init; }
    /// <summary>Null if the certificate does not limit what its key may do.</summary>
    public required int? KeyUsage { get; init; }
    /// <summary>A critical extension that is not known here, or a critical purpose that does not allow signing mdocs.</summary>
    public required bool HasUnknownLimit { get; init; }
    /// <summary>The Extended Key Usage purposes, critical or not. Null if there is none.</summary>
    public required string[]? Purposes { get; init; }
    public required bool SignedWithEs256 { get; init; }
    public required byte[] SignedPart { get; init; }
    public required byte[] Signature { get; init; }

    public bool IsValidAt(DateTimeOffset now) => NotBefore <= now && now <= NotAfter;
}

/// <summary>
/// Certificates of issuers whose document signing certificates come from an authority, such as those on the EU's age verification list.
/// Unlike <see cref="Certificates"/>, these are made by others, so more shapes are read. Only the rules of section 4 make one trusted.
/// </summary>
internal static class AuthorityCertificates
{
    /// <summary>
    /// ISO 18013-5's purpose for a document signing key, any purpose, and the spelling that the EU's reference issuer writes for ISO's. A critical list
    /// of purposes without one of them is for something else.
    /// </summary>
    private static readonly string[] SigningPurposes = ["1.0.18013.5.1.2", "2.5.29.37.0", "1.3.130.2.0.0.1.2"];

    /// <summary>
    /// True if the certificate says that it is for signing mdocs, as ISO 18013-5 Annex B requires of a document signing certificate. Our weekly certificates
    /// never do, and damage cannot make one say so.
    /// </summary>
    public static bool NamesMdocSigning(AuthorityCertificate certificate) => certificate.Purposes is { } purposes && purposes.Any(SigningPurposes.Contains);

    private static readonly DerObjectIdentifier[] Known =
    [
        X509Extensions.BasicConstraints, X509Extensions.KeyUsage, X509Extensions.ExtendedKeyUsage, X509Extensions.SubjectKeyIdentifier,
        X509Extensions.AuthorityKeyIdentifier, X509Extensions.CrlDistributionPoints, X509Extensions.SubjectAlternativeName,
        X509Extensions.IssuerAlternativeName, X509Extensions.CertificatePolicies, X509Extensions.AuthorityInfoAccess,
    ];

    /// <exception cref="FormatException">Not a strict DER X.509 version 3 certificate.</exception>
    public static AuthorityCertificate Read(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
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

    /// <summary>
    /// Whether this anchor vouches for this document signing certificate now: it is the anchor exactly, and the anchor is not an authority, or the anchor
    /// is an authority that signed it with no certificate between. Never the issuer of an anchor that is not an authority.
    /// </summary>
    public static bool Vouches(AuthorityCertificate anchor, AuthorityCertificate signer, DateTimeOffset now)
    {
        if (!CanSign(signer, now)) return false;
        if (!anchor.IsAuthority) return anchor.Der.AsSpan().SequenceEqual(signer.Der);
        if (anchor.PublicKey is not { } key) return false;
        return anchor.IsValidAt(now) && !anchor.HasUnknownLimit
            && (anchor.KeyUsage is not { } usage || (usage & Org.BouncyCastle.Asn1.X509.KeyUsage.KeyCertSign) != 0)
            && !anchor.Der.AsSpan().SequenceEqual(signer.Der)
            && signer.Issuer.AsSpan().SequenceEqual(anchor.Subject)
            && signer.SignedWithEs256 && P256.VerifyCertificate(key, signer.SignedPart, signer.Signature);
    }

    /// <summary>
    /// Whether some authority's issuer could vouch for this certificate now. False for one that can sign no credential whoever lists it, and for a weekly
    /// self-signed certificate of section 4, which names its document type in our own way: its issuer is trusted by its own text, never by an authority's list.
    /// </summary>
    public static bool CouldBeVouchedFor(byte[] der, DateTimeOffset now)
    {
        try
        {
            return CanSign(Read(der), now) && !IsWeekly(der);
        }
        catch (FormatException)
        {
            return false; // Nobody could have listed it.
        }
    }

    private static bool IsWeekly(byte[] der)
    {
        try
        {
            return Certificates.Read(der).DocType is not null;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>What a document signing certificate must be, whoever vouches for it.</summary>
    private static bool CanSign(AuthorityCertificate signer, DateTimeOffset now) =>
        signer.IsValidAt(now) && signer.PublicKey is not null && !signer.IsAuthority && !signer.HasUnknownLimit
        && (signer.KeyUsage is not { } usage || (usage & Org.BouncyCastle.Asn1.X509.KeyUsage.DigitalSignature) != 0);

    /// <summary>
    /// What an issuer of ours must sign with, when an authority made its document signing certificate (SPEC.md section 6). Stricter than what a verifier
    /// accepts, so that every verifier accepts it.
    /// </summary>
    /// <param name="authority">The authority's own certificate, which then must have signed it. Null if it is not given.</param>
    /// <exception cref="FormatException">The certificate is refused, with the reason.</exception>
    public static AuthorityCertificate RequireIssuerSigner(byte[] certificate, byte[]? authority, DateTimeOffset now)
    {
        var signer = Read(certificate);
        Require(signer.PublicKey is not null, "the document signing certificate's key is not P-256");
        Require(signer.SignedWithEs256, "the document signing certificate is not signed with ES256 (ECDSA with SHA-256)");
        Require(!signer.IsAuthority, "the document signing certificate is a CA");
        Require(signer.KeyUsage is { } usage && (usage & KeyUsage.DigitalSignature) != 0, "the document signing certificate's Key Usage must allow digitalSignature");
        // Another key must have signed it, so that one of our weekly self-signed certificates, or any other, cannot pass for an authority's.
        Require(!signer.Issuer.AsSpan().SequenceEqual(signer.Subject), "the document signing certificate is self-issued: it must come from an authority");
        Require(!(signer.SignedWithEs256 && P256.VerifyCertificate(signer.PublicKey!, signer.SignedPart, signer.Signature)),
            "the document signing certificate is signed with its own key: it must come from an authority");
        // ISO 18013-5's own OID only, which it requires of a document signing certificate. Not the EU reference issuer's misspelling, which a verifier of another
        // library might refuse. Required, so that whatever we sign passes IssuerSigned.VerifyIssuer().
        Require(signer.Purposes is not null && signer.Purposes.Contains(MdocSigning), $"the document signing certificate's Extended Key Usage must allow mdoc signing ({MdocSigning})");
        Require(!signer.HasUnknownLimit, "the document signing certificate has a critical extension that is not known");
        Require(signer.IsValidAt(now), $"the document signing certificate is valid from {signer.NotBefore:u} to {signer.NotAfter:u}, not now");
        if (authority is not null)
        {
            var ca = Read(authority);
            Require(ca.IsAuthority, "the authority's certificate is not a CA (basicConstraints)");
            Require(ca.PublicKey is not null, "the authority's key is not P-256");
            Require(ca.KeyUsage is not { } caUsage || (caUsage & KeyUsage.KeyCertSign) != 0, "the authority's Key Usage does not allow keyCertSign");
            Require(!ca.HasUnknownLimit, "the authority's certificate has a critical extension that is not known");
            Require(ca.IsValidAt(now), $"the authority's certificate is valid from {ca.NotBefore:u} to {ca.NotAfter:u}, not now");
            Require(signer.Issuer.AsSpan().SequenceEqual(ca.Subject), "the document signing certificate's issuer is not the authority's subject");
            Require(Vouches(ca, signer, now), "the document signing certificate is not signed by the authority's key");
        }
        Require(Vouches(signer, signer, now), "the document signing certificate cannot be trusted as itself"); // What a verifier checks, in case a rule above misses something.
        return signer;
    }

    /// <summary>ISO 18013-5's purpose for a document signing key.</summary>
    internal const string MdocSigning = "1.0.18013.5.1.2";

    private static AuthorityCertificate ReadCore(byte[] der)
    {
        var certificate = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der));
        Require(certificate.GetDerEncoded().AsSpan().SequenceEqual(der), "not DER"); // BouncyCastle also reads looser encodings.
        var signedPart = certificate.TbsCertificate;
        Require(signedPart.Version == 3, "not version 3");
        Require(Same(certificate.SignatureAlgorithm, signedPart.Signature), "two signature algorithms");

        var notBefore = new DateTimeOffset(signedPart.StartDate.ToDateTime().ToUniversalTime());
        var notAfter = new DateTimeOffset(signedPart.EndDate.ToDateTime().ToUniversalTime());
        Require(notBefore < notAfter, "ends before it starts");

        var publicKey = Same(signedPart.SubjectPublicKeyInfo.Algorithm, P256.KeyIdentifier)
            ? P256.ReadCertificateKey(signedPart.SubjectPublicKeyInfo.PublicKey.GetOctets()) : null;
        if (publicKey is not null) RequirePoint(publicKey);

        var (isAuthority, keyUsage, unknownLimit, purposes) = ReadExtensions(signedPart.Extensions);
        var receivedSignedPart = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().PeekEncodedValue().ToArray();
        return new AuthorityCertificate
        {
            Der = [.. der],
            Subject = signedPart.Subject.GetDerEncoded(),
            Issuer = signedPart.Issuer.GetDerEncoded(),
            PublicKey = publicKey,
            IsAuthority = isAuthority,
            NotBefore = notBefore,
            NotAfter = notAfter,
            KeyUsage = keyUsage,
            HasUnknownLimit = unknownLimit,
            Purposes = purposes,
            SignedWithEs256 = Same(certificate.SignatureAlgorithm, P256.SignatureIdentifier),
            SignedPart = receivedSignedPart,
            Signature = certificate.Signature.GetOctets(),
        };
    }

    private static (bool IsAuthority, int? KeyUsage, bool UnknownLimit, string[]? Purposes) ReadExtensions(X509Extensions? extensions)
    {
        if (extensions is null) return (false, null, false, null);
        var unknownLimit = false;
        foreach (var oid in extensions.GetExtensionOids())
        {
            var extension = extensions.GetExtension(oid);
            if (extension.IsCritical && !Known.Contains(oid)) unknownLimit = true;
            RequireDer(oid, extension);
        }

        var isAuthority = extensions.GetExtension(X509Extensions.BasicConstraints) is { } constraints && BasicConstraints.GetInstance(constraints.GetParsedValue()).IsCA();
        int? keyUsage = extensions.GetExtension(X509Extensions.KeyUsage) is { } usage ? KeyUsage.GetInstance(usage.GetParsedValue()).IntValue : null;
        string[]? purposes = extensions.GetExtension(X509Extensions.ExtendedKeyUsage) is { } extended
            ? [.. ExtendedKeyUsage.GetInstance(extended.GetParsedValue()).GetAllUsages().Select(p => p.Id)] : null;
        if (extensions.GetExtension(X509Extensions.ExtendedKeyUsage) is { IsCritical: true } && !purposes!.Any(SigningPurposes.Contains))
            unknownLimit = true;
        return (isAuthority, keyUsage, unknownLimit, purposes);
    }

    /// <summary>
    /// Each extension's value must be strict DER too. One that is used here, or is critical, is read as its own type and must give the same bytes again,
    /// which also refuses a default written out, such as CA=false. Any other must at least be DER. Not more, because the EU's own test authority,
    /// "Age Verification Issuer CA 01", has an Issuer Alternative Name that is not one, and nothing reads it.
    /// </summary>
    private static void RequireDer(DerObjectIdentifier oid, X509Extension extension)
    {
        var value = extension.GetParsedValue();
        var used = oid.Equals(X509Extensions.BasicConstraints) || oid.Equals(X509Extensions.KeyUsage) || oid.Equals(X509Extensions.ExtendedKeyUsage);
        Asn1Encodable typed =
            !used && !extension.IsCritical ? value
            : oid.Equals(X509Extensions.BasicConstraints) ? BasicConstraints.GetInstance(value)
            // Written again from its bits, as BouncyCastle keeps the count of unused bits that it read.
            : oid.Equals(X509Extensions.KeyUsage) ? new KeyUsage(KeyUsage.GetInstance(value).IntValue)
            : oid.Equals(X509Extensions.ExtendedKeyUsage) ? ExtendedKeyUsage.GetInstance(value)
            : oid.Equals(X509Extensions.SubjectKeyIdentifier) ? SubjectKeyIdentifier.GetInstance(value)
            : oid.Equals(X509Extensions.AuthorityKeyIdentifier) ? AuthorityKeyIdentifier.GetInstance(value)
            : oid.Equals(X509Extensions.CrlDistributionPoints) ? CrlDistPoint.GetInstance(value)
            : oid.Equals(X509Extensions.SubjectAlternativeName) || oid.Equals(X509Extensions.IssuerAlternativeName) ? GeneralNames.GetInstance(value)
            : oid.Equals(X509Extensions.CertificatePolicies) ? CertificatePolicies.GetInstance(value)
            : oid.Equals(X509Extensions.AuthorityInfoAccess) ? AuthorityInformationAccess.GetInstance(value)
            : value;
        Require(typed.GetDerEncoded().AsSpan().SequenceEqual(extension.Value.GetOctets()), "an extension is not DER");
    }

    /// <summary>A point that is not on P-256 cannot be anyone's key.</summary>
    private static void RequirePoint(byte[] publicKey)
    {
        try
        {
            P256.RequirePublicKey(publicKey);
        }
        catch (ArgumentException)
        {
            throw new FormatException("Certificate refused: its key is not a point on P-256.");
        }
    }

    private static bool Same(AlgorithmIdentifier received, AlgorithmIdentifier expected) =>
        received.GetDerEncoded().AsSpan().SequenceEqual(expected.GetDerEncoded()); // With its parameters.

    private static void Require(bool condition, string problem)
    {
        if (!condition) throw new FormatException($"Certificate refused: {problem}.");
    }
}
