namespace ZeroProofly.Core.Crypto;

/// <summary>A P-256 key held in memory. For one in a key service, write an <see cref="ISigningKey"/> of your own.</summary>
public sealed class SoftwareSigningKey : ISigningKey
{
    private readonly byte[] _privateKey;

    /// <param name="privateKey">The 32-byte number, such as from <see cref="Keys.NewKey"/>.</param>
    /// <exception cref="ArgumentException">Not a P-256 private key.</exception>
    public SoftwareSigningKey(byte[] privateKey)
    {
        PublicKey = P256.GetPublicKey(privateKey);
        _privateKey = [.. privateKey];
    }

    public byte[] PublicKey { get; }

    public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Task.FromResult(P256.Sign(_privateKey, PublicKey, message));
}
