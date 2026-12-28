using System.Formats.Cbor;
using System.Globalization;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Testing;

/// <summary>
/// Stands in for a real proof system, to test a verifier with <see cref="TestWallet"/>. It checks what a real one would, so a wrong answer still fails. But each
/// proof holds the whole credential, so it hides nothing. No real wallet can use it.
/// </summary>
public sealed class PretendProofs : IZeroKnowledgeProofs
{
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    /// <summary>In the form of a real one, with version 0 and a hash that no circuit has.</summary>
    internal const string SystemId = "longfellow-libzk-v1_0_1_0_0_0000000000000000000000000000000000000000000000000000000000000000";

    public IReadOnlyList<string> SystemIds => [SystemId];

    public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proof);
        return Task.FromResult(Holds(proof));
    }

    /// <summary>
    /// Like a real proof, this does not say which document type or namespace the credential has. The namespace can be changed by anyone, and the type is only what
    /// the holder says it is. The verifier must find both out from the issuer's key.
    /// </summary>
    private static bool Holds(ZeroKnowledgeProof proof)
    {
        try
        {
            var response = DeviceResponse.Parse(proof.Proof);
            var stated = response.RequireProfile();
            var time = DateTimeOffset.ParseExact(proof.Timestamp, DateFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            var credential = response.IssuerSigned;
            return proof.SystemId == SystemId && stated.Element == proof.Claim.Element
                && credential.Validity.ValidFrom <= time && time < credential.Validity.ValidUntil
                && credential.VerifyIssuer() && credential.VerifyIssuer(proof.IssuerKey) && response.VerifyDevice(Bind(proof.SessionTranscript, proof.Timestamp, proof.Claim.DocType));
        }
        catch (Exception e) when (e is MalformedMdocException or ProfileViolationException or FormatException)
        {
            return false;
        }
    }

    /// <summary>A zkDocument for one of the wallet's credentials.</summary>
    /// <param name="requestId">The number of the request that it answers, for <c>org-iso-mdoc</c>.</param>
    internal static async Task<byte[]> CreateDocumentAsync(WalletCredential credential, byte[] transcript, DateTimeOffset now, int? requestId, CancellationToken ct) =>
        WriteDocument(await ProveAsync(credential.IssuerSigned, credential.Key, credential.Claim, transcript, now, ct).ConfigureAwait(false), credential.Claim, credential.CertificateDer, now, requestId);

    /// <summary>A whole response, for one fact.</summary>
    internal static async Task<byte[]> CreateAsync(byte[] issuerSigned, ISigningKey device, MdocClaim claim, byte[] certificateDer, byte[] transcript, DateTimeOffset now, CancellationToken ct = default) =>
        Write(await ProveAsync(issuerSigned, device, claim, transcript, now, ct).ConfigureAwait(false), claim, certificateDer, now);

    private static Task<byte[]> ProveAsync(byte[] issuerSigned, ISigningKey device, MdocClaim claim, byte[] transcript, DateTimeOffset now, CancellationToken ct) =>
        DeviceResponse.CreateAsync(issuerSigned, device, Bind(transcript, Format(now), claim.DocType), ct);

    /// <summary>What the device signs. A real proof covers the time and the stated document type as well as the transcript.</summary>
    internal static byte[] Bind(byte[] transcript, string timestamp, string docType)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(3);
        writer.WriteEncodedValue(transcript);
        writer.WriteTextString(timestamp);
        writer.WriteTextString(docType);
        writer.WriteEndArray();
        return writer.Encode();
    }

    internal static string Format(DateTimeOffset now) => now.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture);

    /// <summary>What a wallet sends for one fact: the proof, and what it is about.</summary>
    internal static byte[] Write(byte[] proof, MdocClaim claim, byte[] certificateDer, DateTimeOffset now) => WriteResponse([WriteDocument(proof, claim, certificateDer, now)]);

    internal static byte[] WriteDocument(byte[] proof, MdocClaim claim, byte[] certificateDer, DateTimeOffset now, int? requestId = null)
    {
        var data = StrictCbor.Writer();
        data.WriteStartMap(5);
        data.WriteTextString("zkSystemId");
        data.WriteTextString(SystemId);
        data.WriteTextString("docType");
        data.WriteTextString(claim.DocType);
        data.WriteTextString("timestamp");
        data.WriteTag(CborTag.DateTimeString);
        data.WriteTextString(Format(now));
        data.WriteTextString("msoX5chain");
        data.WriteByteString(certificateDer);
        data.WriteTextString("issuerSigned");
        data.WriteStartMap(1);
        data.WriteTextString(claim.Namespace);
        data.WriteStartArray(1);
        data.WriteStartMap(2);
        data.WriteTextString("elementIdentifier");
        data.WriteTextString(claim.Element);
        data.WriteTextString("elementValue");
        data.WriteBoolean(true);
        data.WriteEndMap();
        data.WriteEndArray();
        data.WriteEndMap();
        data.WriteEndMap();

        var writer = StrictCbor.Writer();
        writer.WriteStartMap(requestId is null ? 2 : 3);
        writer.WriteTextString("proof");
        writer.WriteByteString(proof);
        writer.WriteTextString("documentData");
        writer.WriteEncodedValue(StrictCbor.Embed(data.Encode()));
        if (requestId is { } id)
        {
            writer.WriteTextString("docRequestIds");
            writer.WriteStartArray(1);
            writer.WriteInt32(id);
            writer.WriteEndArray();
        }
        writer.WriteEndMap();
        return writer.Encode();
    }

    internal static byte[] WriteResponse(IReadOnlyList<byte[]> documents)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(3);
        writer.WriteTextString("version");
        writer.WriteTextString("1.0");
        writer.WriteTextString("status");
        writer.WriteInt32(0);
        writer.WriteTextString("zkDocuments");
        writer.WriteStartArray(documents.Count);
        foreach (var document in documents) writer.WriteEncodedValue(document);
        writer.WriteEndArray();
        writer.WriteEndMap();
        return writer.Encode();
    }
}
