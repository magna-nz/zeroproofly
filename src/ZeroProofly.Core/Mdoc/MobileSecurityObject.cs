using System.Formats.Cbor;
using System.Globalization;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Mdoc;

/// <summary>The MSO: the part of a credential that the issuer signs.</summary>
internal sealed class MobileSecurityObject
{
    public const string FixedVersion = "1.0";
    public const string FixedHash = "SHA-256";
    public const int KeyType = 2; // An elliptic curve with x and y.
    public const int Curve = 1; // P-256
    private const string Path = "mso";
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    public MobileSecurityObject(ReadOnlyMemory<byte> cbor, List<string> unknown)
    {
        var fields = new CborFields(cbor, Path);
        Version = fields.Take("version").ReadTextString();
        HashAlgorithm = fields.Take("digestAlgorithm").ReadTextString();
        DocType = fields.Take("docType").ReadTextString();
        ReadDigests(fields.Take("valueDigests"));

        var keyInfo = fields.TakeMap("deviceKeyInfo");
        var key = keyInfo.TakeMap("deviceKey");
        DeviceKeyType = key.Take(1).ReadInt64();
        DeviceKeyCurve = key.Take(-1).ReadInt64();
        var (x, y) = (key.Take(-2).ReadByteString(), key.Take(-3).ReadByteString());
        if (x.Length != P256.PartSize || y.Length != P256.PartSize) throw new MalformedMdocException("Each part of the device key must be 32 bytes.");
        DevicePublicKey = [.. x, .. y];

        var validity = fields.TakeMap("validityInfo");
        Validity = new(ReadDate(validity.Take("signed")), ReadDate(validity.Take("validFrom")), ReadDate(validity.Take("validUntil")));

        foreach (var map in new[] { fields, keyInfo, key, validity }) map.ReportRest(unknown);
    }

    public string Version { get; }
    public string HashAlgorithm { get; }
    public string DocType { get; }
    public int DigestNamespaceCount { get; private set; }
    public Dictionary<(string Namespace, long DigestId), byte[]> Digests { get; } = [];
    public long DeviceKeyType { get; }
    public long DeviceKeyCurve { get; }
    public byte[] DevicePublicKey { get; }
    public ValidityPeriod Validity { get; }

    public static byte[] Encode(MdocClaim claim, byte[] itemDigest, byte[] devicePublicKey, ValidityPeriod validity) =>
        Encode(claim.DocType, claim.Namespace, [itemDigest], devicePublicKey, validity);

    /// <summary>With a digest for each element of one namespace, whose digest IDs are their places in the list, from 0.</summary>
    public static byte[] Encode(string docType, string nameSpace, IReadOnlyList<byte[]> itemDigests, byte[] devicePublicKey, ValidityPeriod validity)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(6);
        writer.WriteTextString("version");
        writer.WriteTextString(FixedVersion);
        writer.WriteTextString("digestAlgorithm");
        writer.WriteTextString(FixedHash);
        writer.WriteTextString("docType");
        writer.WriteTextString(docType);

        writer.WriteTextString("valueDigests");
        writer.WriteStartMap(1);
        writer.WriteTextString(nameSpace);
        writer.WriteStartMap(itemDigests.Count);
        for (var i = 0; i < itemDigests.Count; i++)
        {
            writer.WriteInt32(i);
            writer.WriteByteString(itemDigests[i]);
        }
        writer.WriteEndMap();
        writer.WriteEndMap();

        writer.WriteTextString("deviceKeyInfo");
        writer.WriteStartMap(1);
        writer.WriteTextString("deviceKey");
        WriteKey(writer, devicePublicKey);
        writer.WriteEndMap();

        writer.WriteTextString("validityInfo");
        writer.WriteStartMap(3);
        WriteDate(writer, "signed", validity.Signed);
        WriteDate(writer, "validFrom", validity.ValidFrom);
        WriteDate(writer, "validUntil", validity.ValidUntil);
        writer.WriteEndMap();
        writer.WriteEndMap();
        return writer.Encode();
    }

    internal static void WriteKey(CborWriter writer, byte[] publicKey)
    {
        writer.WriteStartMap(4);
        writer.WriteInt32(1);
        writer.WriteInt32(KeyType);
        writer.WriteInt32(-1);
        writer.WriteInt32(Curve);
        writer.WriteInt32(-2);
        writer.WriteByteString(publicKey.AsSpan(0, P256.PartSize));
        writer.WriteInt32(-3);
        writer.WriteByteString(publicKey.AsSpan(P256.PartSize));
        writer.WriteEndMap();
    }

    private void ReadDigests(CborReader reader)
    {
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            var name = reader.ReadTextString();
            DigestNamespaceCount++;
            reader.ReadStartMap();
            while (reader.PeekState() != CborReaderState.EndMap)
                Digests.Add((name, ReadDigestId(reader)), reader.ReadByteString());
            reader.ReadEndMap();
        }
    }

    public static long ReadDigestId(CborReader reader)
    {
        var id = reader.ReadInt64();
        return id >= 0 ? id : throw new MalformedMdocException("A digest ID cannot be negative.");
    }

    private static DateTimeOffset ReadDate(CborReader reader)
    {
        if (reader.ReadTag() != CborTag.DateTimeString) throw new MalformedMdocException("Expected a date.");
        return DateTimeOffset.TryParseExact(reader.ReadTextString(), DateFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)
            ? date : throw new MalformedMdocException("Dates must look like 2026-12-21T00:00:00Z.");
    }

    private static void WriteDate(CborWriter writer, string name, DateTimeOffset date)
    {
        writer.WriteTextString(name);
        writer.WriteTag(CborTag.DateTimeString);
        writer.WriteTextString(date.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture));
    }
}
