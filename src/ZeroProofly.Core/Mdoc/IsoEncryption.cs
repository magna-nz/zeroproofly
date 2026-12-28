using System.Formats.Cbor;
using System.Security.Cryptography;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Core.Mdoc;

/// <summary>How an answer is encrypted for <c>org-iso-mdoc</c> in the browser's API (ISO 18013-7 Annex C). See section 13.</summary>
internal static class IsoEncryption
{
    public const string Protocol = "org-iso-mdoc";
    internal const string Name = "dcapi";
    private const int MaxInfoChars = 4096;

    /// <summary>The <c>encryptionInfo</c> of a request, in base64url. The transcript covers exactly this text.</summary>
    public static string CreateInfo(byte[] nonce, byte[] publicKey)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(2);
        writer.WriteTextString(Name);
        writer.WriteStartMap(2);
        writer.WriteTextString("nonce");
        writer.WriteByteString(nonce);
        writer.WriteTextString("recipientPublicKey");
        MobileSecurityObject.WriteKey(writer, publicKey);
        writer.WriteEndMap();
        writer.WriteEndArray();
        return Base64Url.Encode(writer.Encode());
    }

    /// <summary>For a wallet: the verifier's key, x and y.</summary>
    /// <exception cref="MalformedMdocException">The request's <c>encryptionInfo</c> is not allowed.</exception>
    public static byte[] ReadKey(string info)
    {
        try
        {
            var key = StrictCbor.Parse(Read(info, MaxInfoChars), ReadRecipient);
            P256.RequirePublicKey(key);
            return key;
        }
        catch (Exception e) when (e is ArgumentException or MalformedJoseException)
        {
            throw new MalformedMdocException("encryptionInfo has no P-256 key.");
        }
    }

    /// <summary>For a wallet.</summary>
    /// <exception cref="MalformedMdocException">The request's <c>encryptionInfo</c> is not allowed.</exception>
    public static string Encrypt(string info, byte[] transcript, ReadOnlySpan<byte> response)
    {
        var (encapsulated, ciphertext) = Hpke.Seal(ReadKey(info), transcript, response);

        var writer = StrictCbor.Writer();
        writer.WriteStartArray(2);
        writer.WriteTextString(Name);
        writer.WriteStartMap(2);
        writer.WriteTextString("enc");
        writer.WriteByteString(encapsulated);
        writer.WriteTextString("cipherText");
        writer.WriteByteString(ciphertext);
        writer.WriteEndMap();
        writer.WriteEndArray();
        return Base64Url.Encode(writer.Encode());
    }

    /// <exception cref="MalformedMdocException">Anything is wrong. The reason never depends on the plaintext.</exception>
    public static byte[] Decrypt(byte[] privateKey, byte[] transcript, string response, int maxChars)
    {
        try
        {
            return DecryptCore(privateKey, transcript, response, maxChars);
        }
        catch (Exception)
        {
            // One message and no inner exception, so that a sender cannot learn which check failed.
            throw new MalformedMdocException("The answer could not be decrypted.");
        }
    }

    /// <summary>For health checks. Throws the real reason, because no sender has any part in it.</summary>
    public static void CheckWorks()
    {
        var text = "ZeroProofly health check."u8;
        var key = P256.GeneratePrivateKey();
        var answer = Encrypt(CreateInfo([], P256.GetPublicKey(key)), [], text);
        if (!text.SequenceEqual(DecryptCore(key, [], answer, 1024))) throw new CryptographicException("Encryption does not give back the same text.");
    }

    private static byte[] DecryptCore(byte[] privateKey, byte[] transcript, string response, int maxChars)
    {
        var (encapsulated, ciphertext) = StrictCbor.Parse(Read(response, maxChars), cbor =>
        {
            var fields = ReadFields(cbor);
            var parts = (fields.Take("enc").ReadByteString(), fields.Take("cipherText").ReadByteString());
            RequireNothingElse(fields);
            return parts;
        }, maxChars);
        return Hpke.Open(privateKey, encapsulated, transcript, ciphertext);
    }

    private static byte[] Read(string text, int maxChars) => text.Length <= maxChars ? Base64Url.Decode(text) : throw new MalformedMdocException("Too large.");

    private static byte[] ReadRecipient(ReadOnlyMemory<byte> cbor)
    {
        var key = ReadFields(cbor).TakeMap("recipientPublicKey");
        if (key.Take(1).ReadInt64() != MobileSecurityObject.KeyType || key.Take(-1).ReadInt64() != MobileSecurityObject.Curve) throw new MalformedMdocException("Not a P-256 key.");
        var (x, y) = (key.Take(-2).ReadByteString(), key.Take(-3).ReadByteString());
        return x.Length == P256.PartSize && y.Length == P256.PartSize ? [.. x, .. y] : throw new MalformedMdocException("Each part of the key must be 32 bytes.");
    }

    /// <summary>The map in <c>["dcapi", {...}]</c>.</summary>
    private static CborFields ReadFields(ReadOnlyMemory<byte> cbor)
    {
        var reader = StrictCbor.Open(cbor);
        if (reader.ReadStartArray() != 2 || reader.ReadTextString() != Name) throw new MalformedMdocException($"Not from {Name}.");
        return new CborFields(new CborReader(reader.ReadEncodedValue(), CborConformanceMode.Strict), Name);
    }

    private static void RequireNothingElse(CborFields fields)
    {
        var unknown = new List<string>();
        fields.ReportRest(unknown);
        if (unknown.Count > 0) throw new MalformedMdocException(unknown[0]);
    }
}
