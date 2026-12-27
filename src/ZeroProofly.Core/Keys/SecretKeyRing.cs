using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Keys;

/// <summary>Matches 32-byte private keys in a secret store to public certificates. Certificates with no key count as retired.</summary>
/// <remarks>Wrap a remote secret store in <see cref="CachedSecretSource"/> first: this asks for the keys on every call.</remarks>
public sealed class SecretKeyRing : IKeyRing
{
    private sealed record Loaded(byte[][] Secrets, byte[][] Certificates, KeySet Keys);

    private readonly ISecretSource _secrets;
    private readonly string _secretName;
    private readonly Func<IReadOnlyList<byte[]>> _certificates;
    private readonly Lock _lock = new();
    private Loaded? _loaded;

    /// <param name="certificates">Asked on every call. May return a longer list later, to add a key without a restart.</param>
    public SecretKeyRing(ISecretSource secrets, string secretName, Func<IReadOnlyList<byte[]>> certificates)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentException.ThrowIfNullOrEmpty(secretName);
        ArgumentNullException.ThrowIfNull(certificates);
        (_secrets, _secretName, _certificates) = (secrets, secretName, certificates);
    }

    /// <exception cref="SecretUnavailableException">The keys cannot be read, or one is not a P-256 private key.</exception>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public async ValueTask<KeySet> GetAsync(CancellationToken ct = default)
    {
        var secrets = await _secrets.GetAsync(_secretName, ct).ConfigureAwait(false);
        var certificates = _certificates();
        lock (_lock)
        {
            // Making a key and checking a certificate are slow, so both happen only when something changed.
            if (_loaded is null || !SecretVersions.Same(_loaded.Secrets, secrets) || !SecretVersions.Same(_loaded.Certificates, certificates)) _loaded = Load(secrets, certificates);
            return _loaded.Keys;
        }
    }

    private Loaded Load(IReadOnlyList<byte[]> secrets, IReadOnlyList<byte[]> certificates)
    {
        byte[][] secretCopies = SecretVersions.Copy(secrets), certificateCopies = SecretVersions.Copy(certificates);
        SoftwareSigningKey[] signers;
        try
        {
            signers = [.. secretCopies.Select(key => new SoftwareSigningKey(key))];
        }
        catch (ArgumentException)
        {
            throw new SecretUnavailableException($"A version of the secret '{_secretName}' is not a P-256 private key of 32 bytes.");
        }
        var keys = KeySet.Match(signers, certificateCopies);
        return new Loaded(secretCopies, certificateCopies, keys);
    }
}
