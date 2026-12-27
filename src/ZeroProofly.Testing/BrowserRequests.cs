using System.Formats.Cbor;
using System.Text;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;

namespace ZeroProofly.Testing;

/// <param name="Facts">In the order of the requests for them.</param>
/// <param name="EncryptionInfo">Exactly as received, because the transcript covers it.</param>
internal sealed record IsoSiteRequest(AskedFact[] Facts, string EncryptionInfo, byte[] Transcript);

/// <summary>What a page gives to the browser's Digital Credentials API, read as a strict wallet would.</summary>
internal static class BrowserRequests
{
    private const string Signed = "openid4vp-v1-signed";
    private const int MaxSize = 256 * 1024;
    private const int MaxFacts = 8;
    private const string Where = "The request";

    /// <param name="protocol">Null for the first that this wallet knows.</param>
    public static (string Protocol, JsonElement Data) Choose(string requests, string? protocol)
    {
        try
        {
            foreach (var request in StrictJson.ParseObject(Encoding.UTF8.GetBytes(requests), MaxSize).Required("requests", JsonValueKind.Array, Where).EnumerateArray())
            {
                var name = request.RequiredText("protocol", Where);
                if (name is IsoEncryption.Protocol or Signed && (protocol ?? name) == name) return (name, request.Required("data", JsonValueKind.Object, Where));
            }
        }
        catch (MalformedJoseException e)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
        throw Json.Refuse($"The page asks in no way that this wallet knows: {IsoEncryption.Protocol} or {Signed}.");
    }

    public static IsoSiteRequest ReadIso(JsonElement data, string origin)
    {
        var info = data.RequiredText("encryptionInfo", Where);
        try
        {
            var facts = StrictCbor.Parse(Base64Url.Decode(data.RequiredText("deviceRequest", Where)), ReadFacts);
            IsoEncryption.ReadKey(info); // Before the user is asked, because a credential is used up once they agree.
            Json.Require(facts.DistinctBy(f => f.Claim).Count() == facts.Length, "It asks for the same fact twice.");
            return new(facts, info, SessionTranscript.ForIsoBrowserApi(origin, info));
        }
        catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
    }

    private static AskedFact[] ReadFacts(ReadOnlyMemory<byte> cbor)
    {
        var request = new CborFields(cbor, "deviceRequest");
        Json.Require(request.Take("version").ReadTextString() == "1.0", "The version must be 1.0.");
        var list = request.Take("docRequests");
        var count = list.ReadStartArray();
        Json.Require(count is >= 1 and <= MaxFacts, $"{Where} must ask for 1 to {MaxFacts} facts.");
        return [.. Enumerable.Range(0, count!.Value).Select(i => new AskedFact($"{i}", ReadClaim(new CborFields(new CborReader(list.ReadEncodedValue(), CborConformanceMode.Strict), "docRequest"))))];
    }

    private static MdocClaim ReadClaim(CborFields request)
    {
        var items = new CborFields(StrictCbor.ReadEmbedded(request.Take("itemsRequest")), "itemsRequest");
        var docType = items.Take("docType").ReadTextString();
        var names = items.Take("nameSpaces");
        Json.Require(names.ReadStartMap() == 1, "Every request must be for one namespace.");
        var name = names.ReadTextString();
        Json.Require(names.ReadStartMap() == 1, "Every request must be for exactly one fact.");
        var element = names.ReadTextString();

        var proof = items.TakeMap("requestInfo").TakeMap("zkRequest");
        Json.Require(proof.Take("zkRequired").ReadBoolean(), "zkRequired must be true. This wallet never shows a credential itself.");
        var systems = proof.Take("systemSpecs");
        var accepted = false;
        systems.ReadStartArray();
        while (systems.PeekState() != CborReaderState.EndArray)
        {
            var system = new CborFields(new CborReader(systems.ReadEncodedValue(), CborConformanceMode.Strict), "systemSpec");
            accepted |= system.Take("zkSystemId").ReadTextString() == PretendProofs.SystemId;
        }
        Json.Require(accepted, "The site does not accept pretend proofs. In tests, set its Proofs to PretendProofs.");
        return new(docType, name, element);
    }
}
