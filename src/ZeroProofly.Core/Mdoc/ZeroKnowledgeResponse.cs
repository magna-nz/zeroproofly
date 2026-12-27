using System.Formats.Cbor;
using System.Globalization;

namespace ZeroProofly.Core.Mdoc;

/// <summary>A device response with one zero-knowledge proof of one fact. Nothing in it is true until the proof is checked.</summary>
internal sealed class ZeroKnowledgeResponse
{
    /// <summary>More than the largest proof that the one-fact circuits make, about 360 KB.</summary>
    public const int MaxSize = 512 * 1024;
    private const string Path = "zkDocument";
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    private ZeroKnowledgeResponse(ReadOnlyMemory<byte> cbor)
    {
        var unknown = new List<string>();
        var response = new CborFields(cbor, "deviceResponse");
        Require(response.Take("version").ReadTextString() == "1.0", "version");
        Require(response.Take("status").ReadInt64() == 0, "status");
        var document = new CborFields(One(response.Take("zkDocuments")), Path);
        Proof = document.Take("proof").ReadByteString();

        var data = new CborFields(StrictCbor.ReadEmbedded(document.Take("documentData")), $"{Path}.documentData");
        SystemId = data.Take("zkSystemId").ReadTextString();
        var docType = data.Take("docType").ReadTextString();
        var time = data.Take("timestamp");
        Require(time.ReadTag() == CborTag.DateTimeString, "timestamp");
        Timestamp = time.ReadTextString();
        Require(DateTimeOffset.TryParseExact(Timestamp, DateFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at), "timestamp");
        Time = at;
        CertificateDer = data.Take("msoX5chain").ReadByteString();

        var namespaces = data.Take("issuerSigned");
        Require(namespaces.ReadStartMap() == 1, "issuerSigned");
        var name = namespaces.ReadTextString();
        var item = new CborFields(One(namespaces), $"{Path}.item");
        Claim = new MdocClaim(docType, name, item.Take("elementIdentifier").ReadTextString());
        var value = item.Take("elementValue");
        IsTrue = value.PeekState() == CborReaderState.Boolean && value.ReadBoolean();

        // Refused, because anything extra could tell the site who this is.
        foreach (var map in new[] { response, document, data, item }) map.ReportRest(unknown);
        Require(unknown.Count == 0, unknown.FirstOrDefault() ?? "");
    }

    public string SystemId { get; }
    public MdocClaim Claim { get; }
    public bool IsTrue { get; }
    /// <summary>Exactly as sent, because the proof covers the text.</summary>
    public string Timestamp { get; }
    public DateTimeOffset Time { get; }
    public byte[] CertificateDer { get; }
    public byte[] Proof { get; }

    /// <exception cref="MalformedMdocException"></exception>
    public static ZeroKnowledgeResponse Parse(ReadOnlyMemory<byte> cbor) => StrictCbor.Parse(cbor, bytes => new ZeroKnowledgeResponse(bytes), MaxSize);

    private static CborReader One(CborReader array)
    {
        Require(array.ReadStartArray() == 1, "one entry");
        return new CborReader(array.ReadEncodedValue(), CborConformanceMode.Strict);
    }

    private static void Require(bool condition, string field)
    {
        if (!condition) throw new MalformedMdocException($"Not one zero-knowledge proof of one fact: {field}.");
    }
}
