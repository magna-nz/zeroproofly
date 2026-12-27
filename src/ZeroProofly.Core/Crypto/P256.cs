using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Math;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Core.Crypto;

/// <summary>
/// ES256: ECDSA on P-256 with SHA-256, and how its keys and signatures are written in each format. It is the only algorithm, because the circuits that
/// make zero-knowledge proofs accept nothing else. A public key is its x and y, a signature its r and s, and a private key one number: 32 bytes each.
/// </summary>
internal static class P256
{
    /// <summary>The name in JSON tokens.</summary>
    public const string JoseName = "ES256";
    public const int CoseAlgorithm = -7;
    public const int PartSize = 32;
    public const int PublicKeySize = 2 * PartSize;
    public const int PrivateKeySize = PartSize;

    private const string KeyType = "EC";
    private const string Curve = "P-256";
    private const byte Uncompressed = 4;
    private static readonly X9ECParameters Parameters = SecNamedCurves.GetByOid(SecObjectIdentifiers.SecP256r1);

    public static AlgorithmIdentifier SignatureIdentifier { get; } = new(X9ObjectIdentifiers.ECDsaWithSha256);
    public static AlgorithmIdentifier KeyIdentifier { get; } = new(X9ObjectIdentifiers.IdECPublicKey, X9ObjectIdentifiers.Prime256v1);

    public static byte[] GeneratePrivateKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportParameters(includePrivateParameters: true).D!;
    }

    /// <exception cref="ArgumentException">Not a P-256 private key.</exception>
    public static byte[] GetPublicKey(byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        var number = new BigInteger(1, privateKey);
        if (privateKey.Length != PrivateKeySize || number.SignValue == 0 || number.CompareTo(Parameters.N) >= 0)
            throw new ArgumentException("Not a P-256 private key, which is 32 bytes.", nameof(privateKey));
        return Parameters.G.Multiply(number).Normalize().GetEncoded(compressed: false)[1..];
    }

    public static byte[] Sign(byte[] privateKey, byte[] publicKey, ReadOnlySpan<byte> message)
    {
        using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = privateKey, Q = Point(publicKey) });
        return key.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <summary>The x coordinate that both key pairs arrive at. Clear it after use.</summary>
    /// <exception cref="ArgumentException">Not a point on the curve.</exception>
    public static byte[] Agree(byte[] privateKey, byte[] otherPublicKey)
    {
        RequirePublicKey(otherPublicKey);
        using var mine = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = privateKey, Q = Point(GetPublicKey(privateKey)) });
        using var other = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = Point(otherPublicKey) });
        using var otherPublic = other.PublicKey;
        return mine.DeriveRawSecretAgreement(otherPublic);
    }

    /// <exception cref="ArgumentException">Not a point on the curve.</exception>
    public static void RequirePublicKey(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.Length != PublicKeySize) throw new ArgumentException($"A public key must be {PublicKeySize} bytes: x and y.", nameof(publicKey));
        if (!IsOnCurve(publicKey)) throw new ArgumentException("The public key is not a point on P-256.", nameof(publicKey));
    }

    /// <summary>False, never an exception, for a bad key, signature or size.</summary>
    public static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        Verify(publicKey, message, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public static JsonObject ToJwk(byte[] publicKey) => new() { ["kty"] = KeyType, ["crv"] = Curve, ["x"] = X(publicKey), ["y"] = Y(publicKey) };

    /// <summary>The fields that RFC 7638 hashes.</summary>
    public static string ToThumbprintText(byte[] publicKey) => $$"""{"crv":"{{Curve}}","kty":"{{KeyType}}","x":"{{X(publicKey)}}","y":"{{Y(publicKey)}}"}""";

    /// <exception cref="MalformedJoseException"></exception>
    public static byte[] ReadJwk(JsonElement jwk)
    {
        if (jwk.TryGetProperty("d", out _)) throw new MalformedJoseException("The key includes its private part.");
        if (StrictJson.Text(jwk, "kty") != KeyType || StrictJson.Text(jwk, "crv") != Curve) throw new MalformedJoseException("Not a P-256 key.");
        byte[] publicKey = [.. Part("x"), .. Part("y")];
        return IsOnCurve(publicKey) ? publicKey : throw new MalformedJoseException("The key is not a point on P-256.");

        byte[] Part(string name) => Base64Url.Decode(StrictJson.Text(jwk, name) ?? throw new MalformedJoseException($"The key has no {name}.")) is { Length: PartSize } part
            ? part : throw new MalformedJoseException($"The key's {name} must be {PartSize} bytes.");
    }

    public static byte[] ToCertificateKey(byte[] publicKey) => [Uncompressed, .. publicKey];

    /// <exception cref="FormatException"></exception>
    public static byte[] ReadCertificateKey(byte[] bits) =>
        bits.Length == 1 + PublicKeySize && bits[0] == Uncompressed ? bits[1..] : throw new FormatException("Certificate refused: not a P-256 key.");

    /// <exception cref="ArgumentException">Not a signature of this kind.</exception>
    public static byte[] ToCertificateSignature(byte[] signature) => signature is { Length: 2 * PartSize }
        ? new DerSequence(new DerInteger(new BigInteger(1, signature[..PartSize])), new DerInteger(new BigInteger(1, signature[PartSize..]))).GetDerEncoded()
        : throw new ArgumentException($"A signature must be {2 * PartSize} bytes: r and s.", nameof(signature));

    public static bool VerifyCertificate(byte[] publicKey, ReadOnlySpan<byte> message, byte[] signature) =>
        Verify(publicKey, message, signature, DSASignatureFormat.Rfc3279DerSequence);

    private static string X(byte[] publicKey) => Base64Url.Encode(publicKey[..PartSize]);
    private static string Y(byte[] publicKey) => Base64Url.Encode(publicKey[PartSize..]);
    private static ECPoint Point(byte[] publicKey) => new() { X = publicKey[..PartSize], Y = publicKey[PartSize..] };

    /// <summary>Not left to the operating system, because each one refuses a false point with another exception.</summary>
    private static bool IsOnCurve(byte[]? publicKey)
    {
        if (publicKey is not { Length: PublicKeySize }) return false;
        try
        {
            Parameters.Curve.ValidatePoint(new BigInteger(1, publicKey[..PartSize]), new BigInteger(1, publicKey[PartSize..]));
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, DSASignatureFormat format)
    {
        if (!IsOnCurve(publicKey)) return false;
        using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = Point(publicKey) });
        try
        {
            return key.VerifyData(message, signature, HashAlgorithmName.SHA256, format);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
