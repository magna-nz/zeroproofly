using System.Formats.Cbor;
using System.Globalization;
using System.Security.Cryptography;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;

namespace ZeroProofly.Testing;

/// <summary>
/// Writes credentials as an issuer with an authority does, such as the EU's reference issuer, and the <c>Document</c> that shows one without a proof.
/// Every part can be changed, so that tests can make what a bad issuer or wallet would.
/// </summary>
internal static class AuthorityCredentials
{
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    /// <summary>One element of a credential.</summary>
    public sealed record Item(string Namespace, string Element, bool Value = true, long DigestId = 0, byte[]? Random = null);

    /// <summary>The dates that the EU's reference issuer writes: from the start of today, for 90 days.</summary>
    public static ValidityPeriod Dates(DateTimeOffset now)
    {
        var day = new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero);
        return new ValidityPeriod(day, day, day.AddDays(90));
    }

    public static byte[] EncodeItem(Item item)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(4);
        writer.WriteTextString("digestID");
        writer.WriteInt64(item.DigestId);
        writer.WriteTextString("random");
        writer.WriteByteString(item.Random ?? RandomNumberGenerator.GetBytes(32));
        writer.WriteTextString("elementIdentifier");
        writer.WriteTextString(item.Element);
        writer.WriteTextString("elementValue");
        writer.WriteBoolean(item.Value);
        writer.WriteEndMap();
        return StrictCbor.Embed(writer.Encode());
    }

    /// <summary>An <c>IssuerSigned</c>, signed with ES256 by <paramref name="signer"/>, whose certificate travels in it.</summary>
    /// <param name="disclosed">The elements that are shown.</param>
    /// <param name="hidden">Elements that the MSO has digests for, but that are not shown, as a credential with several ages has.</param>
    /// <param name="changeDigest">Changes the digest of the first element that is shown, before it is signed.</param>
    public static byte[] CreateIssuerSigned(ECDsa signer, byte[] signerDer, string docType, IReadOnlyList<Item> disclosed, byte[] devicePublicKey, ValidityPeriod validity,
        IReadOnlyList<Item>? hidden = null, Func<byte[], byte[]>? changeDigest = null, string version = "1.0", string digestAlgorithm = "SHA-256")
    {
        var items = disclosed.Select(EncodeItem).ToArray();
        var digests = new List<(string Namespace, long DigestId, byte[] Digest)>();
        for (var i = 0; i < items.Length; i++)
        {
            var digest = SHA256.HashData(items[i]);
            digests.Add((disclosed[i].Namespace, disclosed[i].DigestId, i == 0 && changeDigest is not null ? changeDigest(digest) : digest));
        }
        foreach (var item in hidden ?? []) digests.Add((item.Namespace, item.DigestId, SHA256.HashData(EncodeItem(item))));

        // By digest ID, as an issuer writes them, so that the same credential is written the same whichever element is shown.
        var payload = StrictCbor.Embed(EncodeMso(docType, [.. digests.OrderBy(d => d.DigestId)], devicePublicKey, validity, version, digestAlgorithm));
        var protectedHeaders = StrictCbor.Writer();
        protectedHeaders.WriteStartMap(1);
        protectedHeaders.WriteInt32(CoseSign1.AlgorithmLabel);
        protectedHeaders.WriteInt32(P256.CoseAlgorithm);
        protectedHeaders.WriteEndMap();
        var protectedBytes = protectedHeaders.Encode();
        var signature = signer.SignData(CoseSign1.SignedBytes(protectedBytes, payload), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var writer = StrictCbor.Writer();
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        var byNamespace = disclosed.Select((item, i) => (item.Namespace, Encoded: items[i])).GroupBy(i => i.Namespace).ToArray();
        writer.WriteStartMap(byNamespace.Length);
        foreach (var group in byNamespace)
        {
            writer.WriteTextString(group.Key);
            writer.WriteStartArray(group.Count());
            foreach (var (_, encoded) in group) writer.WriteEncodedValue(encoded);
            writer.WriteEndArray();
        }
        writer.WriteEndMap();
        writer.WriteTextString("issuerAuth");
        writer.WriteStartArray(4);
        writer.WriteByteString(protectedBytes);
        writer.WriteStartMap(1);
        writer.WriteInt32(CoseSign1.CertificateLabel);
        writer.WriteByteString(signerDer);
        writer.WriteEndMap();
        writer.WriteByteString(payload);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static byte[] EncodeMso(string docType, List<(string Namespace, long DigestId, byte[] Digest)> digests, byte[] devicePublicKey, ValidityPeriod validity, string version, string digestAlgorithm)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(6);
        writer.WriteTextString("version");
        writer.WriteTextString(version);
        writer.WriteTextString("digestAlgorithm");
        writer.WriteTextString(digestAlgorithm);
        writer.WriteTextString("docType");
        writer.WriteTextString(docType);
        writer.WriteTextString("valueDigests");
        var byNamespace = digests.GroupBy(d => d.Namespace).ToArray();
        writer.WriteStartMap(byNamespace.Length);
        foreach (var group in byNamespace)
        {
            writer.WriteTextString(group.Key);
            writer.WriteStartMap(group.Count());
            foreach (var (_, id, digest) in group)
            {
                writer.WriteInt64(id);
                writer.WriteByteString(digest);
            }
            writer.WriteEndMap();
        }
        writer.WriteEndMap();
        writer.WriteTextString("deviceKeyInfo");
        writer.WriteStartMap(1);
        writer.WriteTextString("deviceKey");
        MobileSecurityObject.WriteKey(writer, devicePublicKey);
        writer.WriteEndMap();
        writer.WriteTextString("validityInfo");
        writer.WriteStartMap(3);
        foreach (var (name, date) in new[] { ("signed", validity.Signed), ("validFrom", validity.ValidFrom), ("validUntil", validity.ValidUntil) })
        {
            writer.WriteTextString(name);
            writer.WriteTag(CborTag.DateTimeString);
            writer.WriteTextString(date.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture));
        }
        writer.WriteEndMap();
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>A <c>Document</c> that shows the credential, with the device's signature over <c>DeviceAuthentication</c> for this transcript.</summary>
    /// <param name="docType">What the wallet states. By default the credential's own.</param>
    /// <param name="mac">Write a <c>deviceMac</c> instead of a signature, as a wallet with a key shared with the verifier would.</param>
    /// <param name="deviceNamespaces">The device's own elements, as <c>24(map)</c>. By default <c>24({})</c>.</param>
    public static async Task<byte[]> CreateDocumentAsync(byte[] issuerSigned, ISigningKey device, byte[] transcript, string? docType = null, bool mac = false,
        byte[]? deviceNamespaces = null, CancellationToken ct = default)
    {
        var credential = IssuerSigned.Parse(issuerSigned);
        docType ??= credential.DocType;
        deviceNamespaces ??= StrictCbor.Embed([0xa0]);
        var authentication = DeviceResponse.DeviceAuthentication(transcript, docType, deviceNamespaces);

        var writer = StrictCbor.Writer();
        writer.WriteStartMap(3);
        writer.WriteTextString("docType");
        writer.WriteTextString(docType);
        writer.WriteTextString("issuerSigned");
        writer.WriteEncodedValue(issuerSigned);
        writer.WriteTextString("deviceSigned");
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        writer.WriteEncodedValue(deviceNamespaces);
        writer.WriteTextString("deviceAuth");
        writer.WriteStartMap(1);
        if (mac)
        {
            writer.WriteTextString("deviceMac");
            writer.WriteStartArray(4);
            writer.WriteByteString([0xa1, 0x01, 0x05]); // HMAC 256/256
            writer.WriteStartMap(0);
            writer.WriteEndMap();
            writer.WriteNull();
            writer.WriteByteString(HMACSHA256.HashData(RandomNumberGenerator.GetBytes(32), authentication));
            writer.WriteEndArray();
        }
        else
        {
            writer.WriteTextString("deviceSignature");
            writer.WriteEncodedValue(await CoseSign1.CreateAsync(device, authentication, detached: true, certificateDer: null, ct).ConfigureAwait(false));
        }
        writer.WriteEndMap();
        writer.WriteEndMap();
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>A <c>DeviceResponse</c> with these documents, and these zero-knowledge proofs if any.</summary>
    public static byte[] WriteResponse(IReadOnlyList<byte[]> documents, IReadOnlyList<byte[]>? proofs = null)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(proofs is { Count: > 0 } ? 4 : 3);
        writer.WriteTextString("version");
        writer.WriteTextString("1.0");
        writer.WriteTextString("documents");
        writer.WriteStartArray(documents.Count);
        foreach (var document in documents) writer.WriteEncodedValue(document);
        writer.WriteEndArray();
        if (proofs is { Count: > 0 })
        {
            writer.WriteTextString("zkDocuments");
            writer.WriteStartArray(proofs.Count);
            foreach (var proof in proofs) writer.WriteEncodedValue(proof);
            writer.WriteEndArray();
        }
        writer.WriteTextString("status");
        writer.WriteInt32(0);
        writer.WriteEndMap();
        return writer.Encode();
    }
}
