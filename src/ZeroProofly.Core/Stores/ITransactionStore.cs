namespace ZeroProofly.Core;

public sealed class StoreFullException() : Exception("The store is full. Try again later.");

/// <summary>Short-lived server state. Several servers need a shared implementation.</summary>
public interface ITransactionStore
{
    /// <summary>
    /// Atomically saves a value if the key does not exist: of any calls with one key, however many servers make them at the same time, exactly one returns
    /// true until the entry expires or is removed. False if the key exists. At the owner's limit, drops that owner's oldest entry, and otherwise never drops
    /// an entry before it expires, even one that expires in the year 9999: the issuer keeps which kind of certificate each key signs with like that.
    /// </summary>
    /// <exception cref="StoreFullException">No room is left.</exception>
    /// <param name="ownerLimit">The most entries this owner may have afterwards, at least 1. A lower limit than last time drops several.</param>
    Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default);

    /// <summary>Removes everything saved for an owner. Marks are kept.</summary>
    Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default);

    Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default);

    /// <summary>Atomically removes and returns. Never returns one entry twice, or an expired one.</summary>
    Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);

    /// <summary>Atomically marks something used. False if already marked. Marks are never dropped before they expire.</summary>
    /// <exception cref="StoreFullException">No room is left. Never drops a mark to make room.</exception>
    Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default);
}
