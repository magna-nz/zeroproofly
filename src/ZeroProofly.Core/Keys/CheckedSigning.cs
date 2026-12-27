using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Keys;

internal static class CheckedSigning
{
    /// <summary>
    /// Signs, and checks the result before anyone gets it. A key service that is set up wrongly, or that answers in DER, would otherwise use up a user's
    /// token for credentials that no wallet accepts.
    /// </summary>
    /// <exception cref="SigningKeyException">The signature does not match the key.</exception>
    public static async Task<byte[]> SignCheckedAsync(this ISigningKey key, byte[] data, CancellationToken ct)
    {
        byte[] publicKey = [.. key.PublicKey]; // Before it signs, because this is the key that the certificate was chosen for.
        var signature = await key.SignAsync([.. data], ct).ConfigureAwait(false); // A copy, because the key may change it.
        return signature is not null && P256.Verify(publicKey, data, signature) ? [.. signature]
            : throw new SigningKeyException("The key made a signature that does not match its public key. It must be 64 bytes, r and then s, and not DER.");
    }
}
