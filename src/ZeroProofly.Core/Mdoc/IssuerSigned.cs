using System.Formats.Cbor;
using System.Security.Cryptography;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Mdoc;

/// <param name="Value">
/// A bool, string, long, byte[] or null. Any other type is given as its CBOR encoding, in a ReadOnlyMemory of bytes.
/// </param>
internal sealed record MdocItem(string Namespace, long DigestId, byte[] Random, string Element, object? Value);

/// <summary>One credential: the claim, and the issuer's signature over it.</summary>
internal sealed class IssuerSigned
{
    private const string Path = "issuerSigned";
    private const int RandomSize = 32;

    private readonly List<MdocItem> _items = [];
    private readonly List<ReadOnlyMemory<byte>> _receivedItems = []; // Each 24(IssuerSignedItem) as received, in the same order.
    private readonly List<string> _unknown = [];
    private readonly ReadOnlyMemory<byte> _receivedNamespaces;
    private readonly ReadOnlyMemory<byte> _receivedIssuerAuth;
    private readonly int _namespaceCount;
    private readonly CoseSign1 _issuerAuth;
    private readonly byte[] _payload;
    private readonly MobileSecurityObject _mso;

    /// <param name="cbor">Must not change afterwards.</param>
    internal IssuerSigned(ReadOnlyMemory<byte> cbor)
    {
        var fields = new CborFields(cbor, Path);
        _receivedNamespaces = fields.TakeEncoded("nameSpaces");
        _receivedIssuerAuth = fields.TakeEncoded("issuerAuth");
        _namespaceCount = ReadNamespaces(new CborReader(_receivedNamespaces, CborConformanceMode.Strict));
        _issuerAuth = new CoseSign1(new CborReader(_receivedIssuerAuth, CborConformanceMode.Strict), "issuerAuth", hasCertificate: true, _unknown);
        _payload = _issuerAuth.Payload ?? throw new MalformedMdocException("issuerAuth has no payload.");
        _mso = new MobileSecurityObject(StrictCbor.ReadEmbedded(StrictCbor.Open(_payload)), _unknown);
        fields.ReportRest(_unknown);
    }

    public string DocType => _mso.DocType;
    public IReadOnlyList<MdocItem> Items => _items;
    public byte[] DevicePublicKey => _mso.DevicePublicKey;
    public ValidityPeriod Validity => _mso.Validity;
    public byte[] CertificateDer => _issuerAuth.CertificateDer!;
    public IReadOnlyList<string> UnknownFields => _unknown;

    /// <summary>How many namespaces were disclosed, counting empty ones.</summary>
    internal int NamespaceCount => _namespaceCount;
    internal string MsoVersion => _mso.Version;
    internal string DigestAlgorithm => _mso.HashAlgorithm;
    internal long IssuerAlgorithm => _issuerAuth.Algorithm;
    internal long DeviceKeyType => _mso.DeviceKeyType;
    internal long DeviceKeyCurve => _mso.DeviceKeyCurve;
    /// <summary>The bytes that the issuer signed, as received: <c>24(MSO)</c>. Different for every credential.</summary>
    internal ReadOnlySpan<byte> SignedPayload => _payload;

    /// <exception cref="MalformedMdocException"></exception>
    public static IssuerSigned Parse(ReadOnlyMemory<byte> cbor) => StrictCbor.Parse(cbor, bytes => new IssuerSigned(bytes));

    /// <exception cref="ArgumentException">A bad device key, or dates that no issuer may use.</exception>
    public static async Task<byte[]> CreateAsync(CertifiedKey issuer, MdocClaim claim, byte[] devicePublicKey, ValidityPeriod validity, CancellationToken ct = default)
    {
        P256.RequirePublicKey(devicePublicKey);
        if (!validity.IsWeekly()) throw new ArgumentException("Use ValidityPeriod.For. Other dates could identify a person.", nameof(validity));
        return await CreateCoreAsync(issuer, claim, devicePublicKey, validity, fromAuthority: false, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// For an issuer whose document signing certificate comes from an authority (SPEC.md section 6): the EU's age credential, with <c>age_over_18</c> and every
    /// other age of the issuer, each true or false, with the dates of <see cref="ValidityPeriod.ForDay"/>. Each element has its own random value, and its
    /// place in the list as its digest ID. The certificate goes in <c>x5chain</c> alone, as in the EU's example. A wallet shows one element of it.
    /// </summary>
    /// <param name="elements">In the order of their digest IDs. The same names, in the same order, for every user, so that the credential tells nothing by its shape.</param>
    /// <exception cref="ArgumentException">A bad device key, another fact, no <c>age_over_18</c>, a repeated element, or other dates.</exception>
    internal static async Task<byte[]> CreateWithAuthorityAsync(CertifiedKey issuer, IReadOnlyList<(MdocClaim Claim, bool Value)> elements, byte[] devicePublicKey,
        ValidityPeriod validity, CancellationToken ct = default)
    {
        P256.RequirePublicKey(devicePublicKey);
        if (elements.Count == 0 || elements.Any(e => !Trust.AuthorityTrust.IsEuAge(e.Claim))) throw new ArgumentException("Only age_over_NN in eu.europa.ec.av.1.", nameof(elements));
        if (elements.DistinctBy(e => e.Claim.Element).Count() != elements.Count) throw new ArgumentException("An element is repeated.", nameof(elements));
        if (!elements.Any(e => e.Claim == MdocClaim.AgeOver18)) throw new ArgumentException("Every credential has age_over_18 (Annex A.4.2).", nameof(elements));
        if (!validity.IsDaily()) throw new ArgumentException("Use ValidityPeriod.ForDay. Other dates could identify a person.", nameof(validity));

        var items = elements.Select((e, i) => EncodeItem(i, e.Claim.Element, RandomNumberGenerator.GetBytes(RandomSize), e.Value)).ToArray();
        var claim = elements[0].Claim;
        var mso = MobileSecurityObject.Encode(claim.DocType, claim.Namespace, [.. items.Select(SHA256.HashData)], devicePublicKey, validity);
        var issuerAuth = await CoseSign1.CreateAsync(issuer.Key, StrictCbor.Embed(mso), detached: false, issuer.CertificateDer, ct, fromAuthority: true).ConfigureAwait(false);
        return Encode(EncodeNamespace(claim.Namespace, items), issuerAuth);
    }

    private static async Task<byte[]> CreateCoreAsync(CertifiedKey issuer, MdocClaim claim, byte[] devicePublicKey, ValidityPeriod validity, bool fromAuthority, CancellationToken ct)
    {
        var item = EncodeItem(claim.Element, RandomNumberGenerator.GetBytes(RandomSize));
        var mso = MobileSecurityObject.Encode(claim, SHA256.HashData(item), devicePublicKey, validity);
        var issuerAuth = await CoseSign1.CreateAsync(issuer.Key, StrictCbor.Embed(mso), detached: false, issuer.CertificateDer, ct, fromAuthority).ConfigureAwait(false);
        return Encode(EncodeNamespace(claim.Namespace, [item]), issuerAuth);
    }

    private static byte[] EncodeNamespace(string name, IReadOnlyList<byte[]> items)
    {
        var namespaces = StrictCbor.Writer();
        namespaces.WriteStartMap(1);
        namespaces.WriteTextString(name);
        namespaces.WriteStartArray(items.Count);
        foreach (var item in items) namespaces.WriteEncodedValue(item);
        namespaces.WriteEndArray();
        namespaces.WriteEndMap();
        return namespaces.Encode();
    }

    /// <summary>The two parts exactly as received, always in the same order, and nothing else. No signature covers the order, so an issuer could use it to mark a user.</summary>
    internal byte[] EncodeForVerifier() => Encode(_receivedNamespaces.Span, _receivedIssuerAuth.Span);

    private static byte[] Encode(ReadOnlySpan<byte> namespaces, ReadOnlySpan<byte> issuerAuth)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        writer.WriteEncodedValue(namespaces);
        writer.WriteTextString("issuerAuth");
        writer.WriteEncodedValue(issuerAuth);
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>
    /// Checks the issuer signature, with the key of the certificate in <c>x5chain</c>, and every digest over the received bytes. That certificate may be one
    /// of our weekly self-signed ones (SPEC.md section 4), or a document signing certificate from an authority (section 6) whose Extended Key Usage allows
    /// signing mdocs, as ISO 18013-5 requires. Checks the signature only: <b>not</b> that the certificate is trusted, nor any dates, because anyone can make
    /// a certificate and sign with it. Nor, for an authority's certificate, that its other bytes are as the authority signed them: that needs the
    /// authority's certificate, which a verifier checks it against.
    /// </summary>
    public bool VerifyIssuer() => IssuerKey(CertificateDer) is { } publicKey && VerifyIssuer(publicKey);

    /// <summary>Null if the certificate is neither kind.</summary>
    private static byte[]? IssuerKey(byte[] der)
    {
        try
        {
            return Certificates.Read(der).PublicKey;
        }
        catch (FormatException)
        {
        }
        Crypto.AuthorityCertificate certificate;
        try
        {
            certificate = Crypto.AuthorityCertificates.Read(der);
        }
        catch (FormatException)
        {
            return null;
        }
        // The purpose too, so that one of our weekly certificates that was changed is not taken for an authority's: ours never names one.
        var isSigner = Crypto.AuthorityCertificates.NamesMdocSigning(certificate) && !certificate.IsAuthority && certificate.SignedWithEs256
            && !certificate.HasUnknownLimit && (certificate.KeyUsage is not { } usage || (usage & Org.BouncyCastle.Asn1.X509.KeyUsage.DigitalSignature) != 0);
        return isSigner ? certificate.PublicKey : null;
    }

    /// <summary>The same for a key that is known, whatever certificate the credential holds.</summary>
    internal bool VerifyIssuer(byte[] publicKey)
    {
        if (_mso.HashAlgorithm != MobileSecurityObject.FixedHash) return false;
        for (var i = 0; i < _items.Count; i++)
        {
            var isSigned = _mso.Digests.TryGetValue((_items[i].Namespace, _items[i].DigestId), out var digest)
                && SHA256.HashData(_receivedItems[i].Span).AsSpan().SequenceEqual(digest);
            if (!isSigned) return false;
        }
        return _issuerAuth.Verify(publicKey, _payload);
    }

    /// <exception cref="ProfileViolationException"></exception>
    public MdocClaim RequireProfile()
    {
        if (_unknown.Count > 0) throw new ProfileViolationException(ProfileViolation.UnknownField, _unknown[0]);

        // Namespaces are counted too, because an empty one adds no item or digest.
        Require(_namespaceCount == 1 && _items.Count == 1, ProfileViolation.NotOneClaim, "nameSpaces");
        Require(_mso.DigestNamespaceCount == 1 && _mso.Digests.Count == 1, ProfileViolation.NotOneClaim, "mso.valueDigests");

        var item = _items[0];
        RequireFixed(item.DigestId == 0, "digestID");
        RequireFixed(_mso.Digests.Keys.Single().DigestId == 0, "mso.valueDigests");
        RequireFixed(item.Random.Length == RandomSize, "random");
        RequireFixed(_mso.Version == MobileSecurityObject.FixedVersion, "mso.version");
        RequireFixed(_mso.HashAlgorithm == MobileSecurityObject.FixedHash, "mso.digestAlgorithm");
        RequireFixed(_issuerAuth.Algorithm == P256.CoseAlgorithm, "issuerAuth.protected.1");
        RequireFixed(_mso.DeviceKeyType == MobileSecurityObject.KeyType, "mso.deviceKeyInfo.deviceKey.1");
        RequireFixed(_mso.DeviceKeyCurve == MobileSecurityObject.Curve, "mso.deviceKeyInfo.deviceKey.-1");

        Require(item.Value is true, ProfileViolation.ValueNotTrue, "elementValue");
        Require(Validity.IsWeekly(), ProfileViolation.DatesNotWeekly, "mso.validityInfo");

        // One credential has one encoding, so that nothing can be told from how it is written, such as the order of its fields.
        var claim = new MdocClaim(DocType, item.Namespace, item.Element);
        RequireEncoding(_receivedItems[0].Span, EncodeItem(item.Element, item.Random), "item");
        RequireEncoding(_payload, StrictCbor.Embed(MobileSecurityObject.Encode(claim, _mso.Digests.Values.Single(), DevicePublicKey, Validity)), "mso");
        return claim;
    }

    internal static void RequireFixed(bool condition, string field) => Require(condition, ProfileViolation.WrongFixedValue, field);

    private static void RequireEncoding(ReadOnlySpan<byte> received, ReadOnlySpan<byte> expected, string field) =>
        Require(received.SequenceEqual(expected), ProfileViolation.WrongEncoding, field);

    private static void Require(bool condition, ProfileViolation reason, string field)
    {
        if (!condition) throw new ProfileViolationException(reason, field);
    }

    private static byte[] EncodeItem(string element, byte[] random) => EncodeItem(0, element, random, true);

    private static byte[] EncodeItem(int digestId, string element, byte[] random, bool value)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(4);
        writer.WriteTextString("digestID");
        writer.WriteInt32(digestId);
        writer.WriteTextString("random");
        writer.WriteByteString(random);
        writer.WriteTextString("elementIdentifier");
        writer.WriteTextString(element);
        writer.WriteTextString("elementValue");
        writer.WriteBoolean(value);
        writer.WriteEndMap();
        return StrictCbor.Embed(writer.Encode());
    }

    /// <returns>The number of namespaces.</returns>
    private int ReadNamespaces(CborReader reader)
    {
        var count = 0;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            var name = reader.ReadTextString();
            count++;
            reader.ReadStartArray();
            while (reader.PeekState() != CborReaderState.EndArray) ReadItem(name, reader.ReadEncodedValue());
            reader.ReadEndArray();
        }
        return count;
    }

    private void ReadItem(string name, ReadOnlyMemory<byte> received)
    {
        var fields = new CborFields(StrictCbor.ReadEmbedded(new CborReader(received, CborConformanceMode.Strict)), "item");
        _receivedItems.Add(received);
        _items.Add(new MdocItem(
            name,
            MobileSecurityObject.ReadDigestId(fields.Take("digestID")),
            fields.Take("random").ReadByteString(),
            fields.Take("elementIdentifier").ReadTextString(),
            ReadValue(fields.TakeEncoded("elementValue"))));
        fields.ReportRest(_unknown);
    }

    private static object? ReadValue(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Strict);
        switch (reader.PeekState())
        {
            case CborReaderState.Boolean: return reader.ReadBoolean();
            case CborReaderState.TextString: return reader.ReadTextString();
            case CborReaderState.ByteString: return reader.ReadByteString();
            case CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger: return reader.ReadInt64();
            case CborReaderState.Null: return null;
            default: return encoded;
        }
    }
}
