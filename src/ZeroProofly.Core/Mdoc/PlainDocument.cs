using System.Formats.Cbor;

namespace ZeroProofly.Core.Mdoc;

/// <summary>
/// A credential shown without a proof, as one <c>Document</c> of an ISO 18013-5 <c>DeviceResponse</c>: the credential, and the device's signature for one session.
/// The EU's age verification profile allows this for its issuers when a phone cannot make a proof (SPEC.md section 13). Nothing in it is true until it is checked.
/// </summary>
internal sealed class PlainDocument
{
    /// <summary><c>24({})</c>: the device adds no elements of its own.</summary>
    private static readonly byte[] NoDeviceElements = [0xd8, 0x18, 0x41, 0xa0];

    private readonly ReadOnlyMemory<byte> _deviceNamespaces;
    private readonly CoseSign1? _deviceSignature;
    private readonly List<string> _unknown = [];

    /// <param name="cbor">Already checked as strict CBOR, and must not change afterwards.</param>
    internal PlainDocument(ReadOnlyMemory<byte> cbor)
    {
        var document = new CborFields(cbor, "document");
        DocType = document.Take("docType").ReadTextString();
        IssuerSigned = new IssuerSigned(document.TakeEncoded("issuerSigned"));

        var deviceSigned = document.TakeMap("deviceSigned");
        _deviceNamespaces = deviceSigned.TakeEncoded("nameSpaces");
        var deviceAuth = deviceSigned.TakeMap("deviceAuth");
        if (deviceAuth.Has("deviceMac"))
        {
            // Needs a key that the verifier shares with the device, which neither of the EU's ways of asking gives. A signature found next to it is reported as unknown.
            UsesMac = true;
            deviceAuth.TakeEncoded("deviceMac");
        }
        else
        {
            _deviceSignature = new CoseSign1(deviceAuth.Take("deviceSignature"), "deviceSignature", hasCertificate: false, _unknown);
        }
        foreach (var map in new[] { document, deviceSigned, deviceAuth }) map.ReportRest(_unknown);
    }

    /// <summary>As the wallet states it, outside the signed part. Compare it with <c>IssuerSigned.DocType</c>.</summary>
    public string DocType { get; }
    public IssuerSigned IssuerSigned { get; }
    /// <summary>The device authenticated with a MAC, which is refused, in place of a signature.</summary>
    public bool UsesMac { get; }
    /// <summary>The device signed no elements of its own, as <c>24({})</c> exactly.</summary>
    public bool HasNoDeviceElements => _deviceNamespaces.Span.SequenceEqual(NoDeviceElements);
    /// <summary>The device signed with ES256, over a payload that it left out (detached), as ISO 18013-5 says. Anything else is refused.</summary>
    public bool HasDetachedEs256Signature => _deviceSignature is { Payload: null, Algorithm: Crypto.P256.CoseAlgorithm };
    /// <summary>Also those of the credential.</summary>
    public IReadOnlyList<string> UnknownFields => [.. _unknown, .. IssuerSigned.UnknownFields];

    /// <summary>
    /// Checks the device signature with the credential's device key, over <c>24(["DeviceAuthentication", transcript, docType, 24({})])</c> with this session's
    /// transcript, over the received bytes. False for a MAC, an attached payload, or anything but ES256.
    /// </summary>
    /// <param name="sessionTranscript">The verifier's own, never one from the answer.</param>
    public bool VerifyDevice(byte[] sessionTranscript)
    {
        if (_deviceSignature is not { Payload: null } signature || !HasNoDeviceElements) return false;
        try
        {
            StrictCbor.Open(sessionTranscript);
        }
        catch (Exception e) when (e is MalformedMdocException or CborContentException or InvalidOperationException)
        {
            return false;
        }
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteTextString("DeviceAuthentication");
        writer.WriteEncodedValue(sessionTranscript);
        writer.WriteTextString(DocType);
        writer.WriteEncodedValue(_deviceNamespaces.Span);
        writer.WriteEndArray();
        return signature.Verify(IssuerSigned.DevicePublicKey, StrictCbor.Embed(writer.Encode()));
    }
}
