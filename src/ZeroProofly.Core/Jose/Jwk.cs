using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Jose;

/// <summary>Public keys as JSON: P-256 (RFC 7518).</summary>
internal static class Jwk
{
    /// <exception cref="ArgumentException">Not a P-256 key.</exception>
    public static JsonObject FromPublicKey(byte[] publicKey)
    {
        P256.RequirePublicKey(publicKey);
        return P256.ToJwk(publicKey);
    }

    /// <summary>Ignores other fields, such as kid. Refuses a private key.</summary>
    /// <exception cref="MalformedJoseException"></exception>
    public static byte[] ToPublicKey(JsonElement jwk) => jwk.ValueKind == JsonValueKind.Object ? P256.ReadJwk(jwk) : throw new MalformedJoseException("The key is not an object.");

    /// <summary>The RFC 7638 thumbprint.</summary>
    /// <exception cref="ArgumentException">Not a P-256 key.</exception>
    public static byte[] Thumbprint(byte[] publicKey)
    {
        P256.RequirePublicKey(publicKey);
        return SHA256.HashData(Encoding.ASCII.GetBytes(P256.ToThumbprintText(publicKey)));
    }
}
