using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.AspNetCore.Tests.Support;

/// <summary>A store that can be switched off, as when Redis cannot be reached.</summary>
internal sealed class BreakableStore : ITransactionStore
{
    private readonly InMemoryTransactionStore _inner = new();
    public bool IsDown { get; set; }

    /// <summary>As when the store did what it was asked, and its reply never arrived.</summary>
    public bool LosesReplies { get; set; }

    private int _asked;

    /// <summary>How many times the store was asked for anything, whether or not it answered.</summary>
    public int Asked => Volatile.Read(ref _asked);

    private InMemoryTransactionStore Inner
    {
        get
        {
            Interlocked.Increment(ref _asked);
            return IsDown ? throw new TimeoutException("private detail") : _inner;
        }
    }
    public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => Inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => Inner.RemoveOwnerAsync(owner, ct);
    public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => Inner.GetAsync(key, ct);
    public async Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        var taken = await Inner.TakeAsync(key, ct);
        return LosesReplies ? throw new TimeoutException("private detail") : taken;
    }

    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => Inner.TryMarkUsedAsync(key, expiresAt, ct);
}

/// <summary>A key in a key service that can be switched off.</summary>
internal sealed class BreakableKey(ISigningKey inner) : ISigningKey
{
    public bool IsDown { get; set; }
    public byte[] PublicKey => inner.PublicKey;
    public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => IsDown ? throw new HttpRequestException("private detail") : inner.SignAsync(message, ct);
}

/// <summary>The real time, and however much a test adds.</summary>
internal sealed class MovedClock : TimeProvider
{
    public TimeSpan Ahead { get; set; }
    public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + Ahead;
}
