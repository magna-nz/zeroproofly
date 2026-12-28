using System.Formats.Cbor;
using System.Text;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;

namespace ZeroProofly.Testing;

/// <param name="Facts">In the order of the requests for them.</param>
/// <param name="EncryptionInfo">Exactly as received, because the transcript covers it.</param>
/// <param name="ZkRequired">False if the verifier takes a credential itself from a phone that cannot make a proof, as the EU's profile allows for its issuers.</param>
/// <param name="AcceptsPretendProofs">The verifier lists <see cref="PretendProofs"/>.</param>
internal sealed record IsoVerifierRequest(AskedFact[] Facts, string EncryptionInfo, byte[] Transcript, bool ZkRequired, bool AcceptsPretendProofs);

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

    public static IsoVerifierRequest ReadIso(JsonElement data, string origin)
    {
        var info = data.RequiredText("encryptionInfo", Where);
        try
        {
            var asked = StrictCbor.Parse(Base64Url.Decode(data.RequiredText("deviceRequest", Where)), ReadFacts);
            IsoEncryption.ReadKey(info); // Before the user is asked, because a credential is used up once they agree.
            var facts = asked.Select(a => a.Fact).ToArray();
            Json.Require(facts.DistinctBy(f => f.Claim).Count() == facts.Length, "It asks for the same fact twice.");
            var zkRequired = asked.Any(a => a.ZkRequired);
            var acceptsPretend = asked.All(a => a.AcceptsPretend);
            Json.Require(acceptsPretend || !zkRequired, "The verifier does not accept pretend proofs. In tests, set its Proofs to PretendProofs.");
            return new(facts, info, SessionTranscript.ForIsoBrowserApi(origin, info), zkRequired, acceptsPretend);
        }
        catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
    }

    private static (AskedFact Fact, bool ZkRequired, bool AcceptsPretend)[] ReadFacts(ReadOnlyMemory<byte> cbor)
    {
        var request = new CborFields(cbor, "deviceRequest");
        Json.Require(request.Take("version").ReadTextString() == "1.0", "The version must be 1.0.");
        var list = request.Take("docRequests");
        var count = list.ReadStartArray();
        Json.Require(count is >= 1 and <= MaxFacts, $"{Where} must ask for 1 to {MaxFacts} facts.");
        return [.. Enumerable.Range(0, count!.Value).Select(i => ReadClaim(new CborFields(new CborReader(list.ReadEncodedValue(), CborConformanceMode.Strict), "docRequest")))
            .Select((read, i) => (new AskedFact($"{i}", read.Claim), read.ZkRequired, read.AcceptsPretend))];
    }

    private static (MdocClaim Claim, bool ZkRequired, bool AcceptsPretend) ReadClaim(CborFields request)
    {
        var items = new CborFields(StrictCbor.ReadEmbedded(request.Take("itemsRequest")), "itemsRequest");
        var docType = items.Take("docType").ReadTextString();
        var names = items.Take("nameSpaces");
        Json.Require(names.ReadStartMap() == 1, "Every request must be for one namespace.");
        var name = names.ReadTextString();
        Json.Require(names.ReadStartMap() == 1, "Every request must be for exactly one fact.");
        var element = names.ReadTextString();

        var proof = items.TakeMap("requestInfo").TakeMap("zkRequest");
        // False only allows the credential itself, which this wallet shows only from an issuer with an authority.
        var zkRequired = proof.Take("zkRequired").ReadBoolean();
        var systems = proof.Take("systemSpecs");
        var accepted = false;
        systems.ReadStartArray();
        while (systems.PeekState() != CborReaderState.EndArray)
        {
            var system = new CborFields(new CborReader(systems.ReadEncodedValue(), CborConformanceMode.Strict), "systemSpec");
            accepted |= system.Take("zkSystemId").ReadTextString() == PretendProofs.SystemId;
        }
        return (new(docType, name, element), zkRequired, accepted);
    }
}
