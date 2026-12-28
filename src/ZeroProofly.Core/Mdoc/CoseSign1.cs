using System.Formats.Cbor;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;

namespace ZeroProofly.Core.Mdoc;

/// <summary>A COSE_Sign1 without tag 18: [ protected, unprotected, payload, signature ].</summary>
internal sealed class CoseSign1
{
    public const int AlgorithmLabel = 1;
    public const int CertificateLabel = 33;

    private readonly byte[] _protected;
    private readonly byte[] _signature;

    /// <param name="unknown">Receives the name of every header that is not in the contract.</param>
    public CoseSign1(CborReader reader, string path, bool hasCertificate, List<string> unknown)
    {
        reader.ReadStartArray();
        _protected = reader.ReadByteString();
        var unprotectedHeaders = new CborFields(reader, $"{path}.unprotected");
        if (reader.PeekState() == CborReaderState.Null) reader.ReadNull();
        else Payload = reader.ReadByteString();
        _signature = reader.ReadByteString();
        reader.ReadEndArray(); // Refuses a fifth part.

        var protectedHeaders = new CborFields(_protected, $"{path}.protected");
        Algorithm = protectedHeaders.Take(AlgorithmLabel).ReadInt64();
        if (hasCertificate) CertificateDer = unprotectedHeaders.Take(CertificateLabel).ReadByteString();
        protectedHeaders.ReportRest(unknown);
        unprotectedHeaders.ReportRest(unknown);
    }

    public long Algorithm { get; }
    public byte[]? CertificateDer { get; }
    /// <summary>Null when the payload is detached.</summary>
    public byte[]? Payload { get; }

    /// <summary>Checks the signature over the protected header as received.</summary>
    public bool Verify(byte[] publicKey, byte[] payload) =>
        Algorithm == P256.CoseAlgorithm && P256.Verify(publicKey, SignedBytes(_protected, payload), _signature);

    /// <param name="certificateDer">Null for a device signature.</param>
    /// <param name="fromAuthority">The certificate is an authority's document signing certificate, not one of section 4's own.</param>
    public static async Task<byte[]> CreateAsync(ISigningKey key, byte[] payload, bool detached, byte[]? certificateDer, CancellationToken ct, bool fromAuthority = false)
    {
        var headers = StrictCbor.Writer();
        headers.WriteStartMap(1);
        headers.WriteInt32(AlgorithmLabel);
        headers.WriteInt32(P256.CoseAlgorithm); // Nothing else, because the zero-knowledge circuits accept no other header.
        headers.WriteEndMap();
        var protectedBytes = headers.Encode();
        var signature = await key.SignCheckedAsync(SignedBytes(protectedBytes, payload), certificateDer, ct, fromAuthority).ConfigureAwait(false);

        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteByteString(protectedBytes);
        writer.WriteStartMap(certificateDer is null ? 0 : 1);
        if (certificateDer is not null)
        {
            writer.WriteInt32(CertificateLabel);
            writer.WriteByteString(certificateDer);
        }
        writer.WriteEndMap();
        if (detached) writer.WriteNull();
        else writer.WriteByteString(payload);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return writer.Encode();
    }

    internal static byte[] SignedBytes(byte[] protectedBytes, byte[] payload)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(protectedBytes);
        writer.WriteByteString([]);
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }
}
