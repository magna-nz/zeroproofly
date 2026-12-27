using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ZeroProofly.Core.Crypto;

/// <summary>
/// RFC 9180 in base mode, for one message to a key: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, and nothing else. It is what ISO 18013-7 Annex C uses.
/// Neither .NET nor BouncyCastle has it.
/// </summary>
internal static class Hpke
{
    private const int HashSize = 32;
    private const int KeySize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const byte BaseMode = 0;

    // The numbers name the three algorithms.
    private static readonly byte[] KemSuite = [.. "KEM"u8, 0x00, 0x10];
    private static readonly byte[] Suite = [.. "HPKE"u8, 0x00, 0x10, 0x00, 0x01, 0x00, 0x01];

    /// <param name="recipient">x and y.</param>
    /// <exception cref="ArgumentException">Not a key on the curve.</exception>
    public static (byte[] Encapsulated, byte[] Ciphertext) Seal(byte[] recipient, ReadOnlySpan<byte> info, ReadOnlySpan<byte> plaintext)
    {
        var ephemeral = P256.GeneratePrivateKey(); // Never reused, so neither are the key and nonce made from it.
        var encapsulated = P256.ToCertificateKey(P256.GetPublicKey(ephemeral));
        var (key, nonce) = DeriveKey(ephemeral, recipient, encapsulated, recipient, info);
        try
        {
            var ciphertext = new byte[plaintext.Length + TagSize];
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, ciphertext.AsSpan(..plaintext.Length), ciphertext.AsSpan(plaintext.Length));
            return (encapsulated, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ephemeral);
        }
    }

    /// <exception cref="CryptographicException">Anything is wrong.</exception>
    public static byte[] Open(byte[] privateKey, byte[] encapsulated, ReadOnlySpan<byte> info, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> additionalData = default)
    {
        if (ciphertext.Length < TagSize) throw new CryptographicException("Too short.");
        var (key, nonce) = DeriveKey(privateKey, ReadSender(encapsulated), encapsulated, P256.GetPublicKey(privateKey), info);
        try
        {
            var plaintext = new byte[ciphertext.Length - TagSize];
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, ciphertext[..^TagSize], ciphertext[^TagSize..], plaintext, additionalData);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] ReadSender(byte[] encapsulated)
    {
        try
        {
            var sender = P256.ReadCertificateKey(encapsulated);
            P256.RequirePublicKey(sender);
            return sender;
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            throw new CryptographicException("Not a P-256 key.");
        }
    }

    private static (byte[] Key, byte[] Nonce) DeriveKey(byte[] mine, byte[] theirs, byte[] encapsulated, byte[] recipient, ReadOnlySpan<byte> info)
    {
        var agreed = P256.Agree(mine, theirs);
        byte[] context = [.. encapsulated, .. P256.ToCertificateKey(recipient)];
        var shared = Expand(KemSuite, Extract(KemSuite, [], "eae_prk"u8, agreed), "shared_secret"u8, context, HashSize);
        byte[] schedule = [BaseMode, .. Extract(Suite, [], "psk_id_hash"u8, []), .. Extract(Suite, [], "info_hash"u8, info)];
        var secret = Extract(Suite, shared, "secret"u8, []);
        CryptographicOperations.ZeroMemory(agreed);
        CryptographicOperations.ZeroMemory(shared);
        return (Expand(Suite, secret, "key"u8, schedule, KeySize), Expand(Suite, secret, "base_nonce"u8, schedule, NonceSize));
    }

    /// <summary>LabeledExtract of section 4.</summary>
    private static byte[] Extract(byte[] suite, byte[] salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> material) =>
        HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. suite, .. label, .. material], salt);

    /// <summary>LabeledExpand of section 4.</summary>
    private static byte[] Expand(byte[] suite, byte[] secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, int size)
    {
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)size);
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, size, [.. length, .. "HPKE-v1"u8, .. suite, .. label, .. info]);
    }
}
