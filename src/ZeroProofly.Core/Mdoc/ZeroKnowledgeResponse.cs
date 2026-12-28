using System.Formats.Cbor;
using System.Globalization;

namespace ZeroProofly.Core.Mdoc;

/// <summary>One zero-knowledge proof of one fact, from a device response. Nothing in it is true until the proof is checked.</summary>
internal sealed class ZeroKnowledgeResponse
{
    /// <summary>More than the largest proof that the one-fact circuits make, about 360 KB.</summary>
    public const int MaxSize = 512 * 1024;
    private const string Path = "zkDocument";
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    private ZeroKnowledgeResponse(CborFields document, bool allowRequestId)
    {
        Proof = document.Take("proof").ReadByteString();
        if (allowRequestId && document.Has("docRequestIds")) RequestId = One(document.Take("docRequestIds")).ReadInt32();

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
        // Older Multipaz versions, such as the one in the EU's app, always write it.
        if (data.Has("deviceSigned")) Require(data.Take("deviceSigned").ReadStartMap() == 0, "deviceSigned");

        RequireNothingElse(document, data, item);
    }

    /// <summary>The number of the request that it answers, if it says so.</summary>
    public int? RequestId { get; }
    public string SystemId { get; }
    public MdocClaim Claim { get; }
    public bool IsTrue { get; }
    /// <summary>Exactly as sent, because the proof covers the text.</summary>
    public string Timestamp { get; }
    public DateTimeOffset Time { get; }
    public byte[] CertificateDer { get; }
    public byte[] Proof { get; }

    /// <exception cref="MalformedMdocException"></exception>
    public static ZeroKnowledgeResponse Parse(ReadOnlyMemory<byte> cbor) => StrictCbor.Parse(cbor, bytes => Read(bytes, 1, allowRequestIds: false)[0], MaxSize);

    /// <summary>A response with a proof for each of several requests, as <c>org-iso-mdoc</c> has it.</summary>
    /// <exception cref="MalformedMdocException"></exception>
    public static IReadOnlyList<ZeroKnowledgeResponse> ParseAll(ReadOnlyMemory<byte> cbor, int maxCount) =>
        StrictCbor.Parse(cbor, bytes => Read(bytes, maxCount, allowRequestIds: true), maxCount * MaxSize);

    /// <summary>
    /// The same, where the request also allowed credentials without a proof, which come as <c>documents</c> (SPEC.md section 13). Either list may be missing or
    /// empty, but together they hold 1 to <paramref name="maxCount"/>.
    /// </summary>
    /// <exception cref="MalformedMdocException"></exception>
    public static (IReadOnlyList<ZeroKnowledgeResponse> Proofs, IReadOnlyList<PlainDocument> Plain) ParseWithPlain(ReadOnlyMemory<byte> cbor, int maxCount) =>
        StrictCbor.Parse(cbor, bytes => ReadWithPlain(bytes, maxCount), maxCount * MaxSize);

    private static (IReadOnlyList<ZeroKnowledgeResponse>, IReadOnlyList<PlainDocument>) ReadWithPlain(ReadOnlyMemory<byte> cbor, int maxCount)
    {
        var response = new CborFields(cbor, "deviceResponse");
        Require(response.Take("version").ReadTextString() == "1.0", "version");
        Require(response.Take("status").ReadInt64() == 0, "status");
        var proofs = new List<ZeroKnowledgeResponse>();
        var plain = new List<PlainDocument>();
        if (response.Has("zkDocuments"))
        {
            var documents = response.Take("zkDocuments");
            var count = documents.ReadStartArray();
            Require(count <= maxCount, "zkDocuments");
            for (var i = 0; i < count; i++) proofs.Add(new(new CborFields(new CborReader(documents.ReadEncodedValue(), CborConformanceMode.Strict), Path), allowRequestId: true));
        }
        if (response.Has("documents"))
        {
            var documents = response.Take("documents");
            var count = documents.ReadStartArray();
            Require(count <= maxCount, "documents");
            for (var i = 0; i < count; i++) plain.Add(new PlainDocument(documents.ReadEncodedValue()));
        }
        RequireNothingElse(response);
        Require(proofs.Count + plain.Count >= 1 && proofs.Count + plain.Count <= maxCount, "documents");
        return (proofs, plain);
    }

    private static List<ZeroKnowledgeResponse> Read(ReadOnlyMemory<byte> cbor, int maxCount, bool allowRequestIds)
    {
        var response = new CborFields(cbor, "deviceResponse");
        Require(response.Take("version").ReadTextString() == "1.0", "version");
        Require(response.Take("status").ReadInt64() == 0, "status");
        var documents = response.Take("zkDocuments");
        RequireNothingElse(response);
        var count = documents.ReadStartArray();
        Require(count >= 1 && count <= maxCount, "zkDocuments");
        var read = new List<ZeroKnowledgeResponse>();
        for (var i = 0; i < count; i++) read.Add(new(new CborFields(new CborReader(documents.ReadEncodedValue(), CborConformanceMode.Strict), Path), allowRequestIds));
        return read;
    }

    /// <summary>Anything extra could tell the verifier who this is.</summary>
    private static void RequireNothingElse(params CborFields[] maps)
    {
        var unknown = new List<string>();
        foreach (var map in maps) map.ReportRest(unknown);
        Require(unknown.Count == 0, unknown.FirstOrDefault() ?? "");
    }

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
