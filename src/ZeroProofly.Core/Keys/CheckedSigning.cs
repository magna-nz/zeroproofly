using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Keys;

internal static class CheckedSigning
{
    /// <summary>
    /// Signs, and checks the result before anyone gets it. A key service that is set up wrongly, or that answers in DER, would otherwise use up a user's
    /// token for credentials that no wallet accepts.
    /// </summary>
    /// <param name="certificateDer">What the receiver will check the signature against. A key service may have moved to another key since it was chosen. Null if there is none.</param>
    /// <param name="fromAuthority">The certificate is an authority's document signing certificate, not one of section 4's own.</param>
    /// <exception cref="SigningKeyException">The signature does not match the key.</exception>
    public static async Task<byte[]> SignCheckedAsync(this ISigningKey key, byte[] data, byte[]? certificateDer, CancellationToken ct, bool fromAuthority = false)
    {
        // Copies, because the key may change what it was given, and may reuse the array that it answers in.
        var publicKey = certificateDer is null ? [.. key.PublicKey]
            : fromAuthority ? AuthorityCertificates.Read(certificateDer).PublicKey ?? throw new SigningKeyException("The certificate's key is not P-256.")
            : Certificates.Read(certificateDer).PublicKey;
        byte[] signature = [.. await key.SignAsync([.. data], ct).ConfigureAwait(false) ?? []];
        return P256.Verify(publicKey, data, signature) ? signature
            : throw new SigningKeyException("The key made a signature that does not match its public key. It must be 64 bytes, r and then s, and not DER.");
    }
}
