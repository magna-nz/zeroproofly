using System.Formats.Cbor;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Mdoc;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>The <c>DeviceRequest</c> of section 13, for <c>org-iso-mdoc</c>.</summary>
internal static class IsoRequest
{
    /// <param name="claims">One request for each, because each is in a credential of its own.</param>
    /// <param name="zkRequired">False only where a credential shown without a proof is allowed: for the EU's issuers, as its profile says. A proof is still preferred.</param>
    public static byte[] Create(IReadOnlyList<MdocClaim> claims, IReadOnlyList<string> systemIds, bool zkRequired = true)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(2);
        writer.WriteTextString("version");
        writer.WriteTextString("1.0");
        writer.WriteTextString("docRequests");
        writer.WriteStartArray(claims.Count);
        foreach (var claim in claims)
        {
            writer.WriteStartMap(1);
            writer.WriteTextString("itemsRequest");
            writer.WriteEncodedValue(StrictCbor.Embed(CreateItems(claim, systemIds, zkRequired)));
            writer.WriteEndMap();
        }
        writer.WriteEndArray();
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static byte[] CreateItems(MdocClaim claim, IReadOnlyList<string> systemIds, bool zkRequired)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(3);
        writer.WriteTextString("docType");
        writer.WriteTextString(claim.DocType);
        writer.WriteTextString("nameSpaces");
        writer.WriteStartMap(1);
        writer.WriteTextString(claim.Namespace);
        writer.WriteStartMap(1);
        writer.WriteTextString(claim.Element);
        writer.WriteBoolean(false); // The verifier does not keep it.
        writer.WriteEndMap();
        writer.WriteEndMap();
        writer.WriteTextString("requestInfo");
        writer.WriteStartMap(1);
        writer.WriteTextString("zkRequest");
        writer.WriteStartMap(2);
        writer.WriteTextString("systemSpecs");
        writer.WriteStartArray(systemIds.Count);
        foreach (var systemId in systemIds) WriteSystem(writer, RequestObject.Describe(systemId));
        writer.WriteEndArray();
        writer.WriteTextString("zkRequired");
        writer.WriteBoolean(zkRequired);
        writer.WriteEndMap();
        writer.WriteEndMap();
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static void WriteSystem(CborWriter writer, JsonObject system)
    {
        writer.WriteStartMap(3);
        writer.WriteTextString("zkSystemId");
        writer.WriteTextString(system["id"]!.GetValue<string>());
        writer.WriteTextString("system");
        writer.WriteTextString(system["system"]!.GetValue<string>());
        writer.WriteTextString("params");
        writer.WriteStartMap(5);
        writer.WriteTextString("circuit_hash");
        writer.WriteTextString(system["circuit_hash"]!.GetValue<string>());
        foreach (var name in new[] { "version", "block_enc_hash", "block_enc_sig" })
        {
            writer.WriteTextString(name);
            writer.WriteInt64(system[name]!.GetValue<long>());
        }
        writer.WriteTextString("num_attributes");
        writer.WriteInt64(1);
        writer.WriteEndMap();
        writer.WriteEndMap();
    }
}
