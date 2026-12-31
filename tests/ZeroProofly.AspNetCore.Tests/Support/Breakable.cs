using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.AspNetCore.Tests.Support;

/// <summary>A store that can be switched off, as when Redis cannot be reached.</summary>
internal sealed class BreakableStore : ITransactionStore
{
    private readonly InMemoryTransactionStore _inner = new();
    public bool IsDown { get; set; }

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
    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => Inner.TakeAsync(key, ct);
    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => Inner.TryMarkUsedAsync(key, expiresAt, ct);
}

/// <summary>A store with which a test does something at one of its calls, for example fails it.</summary>
internal sealed class SteppedStore(TimeProvider? clock = null) : ITransactionStore
{
    private readonly InMemoryTransactionStore _inner = new(clock);
    private int _step, _at;
    private Func<Task>? _before, _after;

    /// <summary>Does something at one call only. The next call to the store is step 1.</summary>
    /// <param name="before">Before the store does what it is asked.</param>
    /// <param name="after">When it has done it, and has not replied yet.</param>
    public void At(int step, Func<Task>? before = null, Func<Task>? after = null) => (_step, _at, _before, _after) = (0, step, before, after);

    /// <summary>Fails one call: the store never does what it is asked, or it does it and its reply never arrives.</summary>
    public void FailAt(int step, bool afterItsWork)
    {
        Func<Task> fail = () => throw new TimeoutException("private detail");
        At(step, afterItsWork ? null : fail, afterItsWork ? fail : null);
    }

    private async Task<T> RunAsync<T>(Func<Task<T>> work)
    {
        var isNow = Interlocked.Increment(ref _step) == _at;
        if (isNow && _before is not null) await _before();
        var done = await work();
        if (isNow && _after is not null) await _after();
        return done;
    }

    public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) =>
        RunAsync(() => _inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct));

    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => _inner.RemoveOwnerAsync(owner, ct);
    public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => RunAsync(() => _inner.GetAsync(key, ct));
    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => RunAsync(() => _inner.TakeAsync(key, ct));
    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => RunAsync(() => _inner.TryMarkUsedAsync(key, expiresAt, ct));
}

/// <summary>A key in a key service that can be switched off.</summary>
internal sealed class BreakableKey(ISigningKey inner) : ISigningKey
{
    public bool IsDown { get; set; }
    public byte[] PublicKey => inner.PublicKey;
    public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => IsDown ? throw new HttpRequestException("private detail") : inner.SignAsync(message, ct);
}

/// <summary>A time that stands still until a test moves it, for what must be right at one exact moment.</summary>
internal sealed class StoppedClock : TimeProvider
{
    private long _ticks = DateTimeOffset.UtcNow.Ticks;
    public DateTimeOffset Now
    {
        get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
    }
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>The real time, and however much a test adds.</summary>
internal sealed class MovedClock : TimeProvider
{
    public TimeSpan Ahead { get; set; }
    public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + Ahead;
}
