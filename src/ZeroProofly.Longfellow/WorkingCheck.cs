namespace ZeroProofly.Longfellow;

/// <summary>Finds out whether proofs can be checked now, and seldom does any work for it, because strangers may be able to open a health page.</summary>
internal sealed class WorkingCheck(Func<Task<bool>> checkStoredProof, TimeProvider clock)
{
    /// <summary>A visitor's check is given up after the same time.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan GoodFor = TimeSpan.FromMinutes(1);

    private readonly Lock _lock = new();
    private long? _answered;
    private long? _worked;
    private Task<bool>? _running;

    /// <summary>After every check. A proof that holds, also a visitor's, shows that the library works.</summary>
    public void Answered(bool holds)
    {
        lock (_lock)
        {
            _answered = clock.GetTimestamp();
            if (holds) _worked = _answered;
        }
    }

    /// <summary>False if the library still answers, but is too busy to do it in time.</summary>
    /// <exception cref="Exception">Proofs cannot be checked.</exception>
    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        Task<bool> check;
        lock (_lock)
        {
            if (IsWithin(_worked, GoodFor)) return true;
            // At most one at a time, also if it never ends.
            check = _running is { IsCompleted: false } ? _running : _running = Task.Run(checkStoredProof, CancellationToken.None);
        }
        try
        {
            return await check.WaitAsync(Patience, clock, ct).ConfigureAwait(false) ? true : throw new InvalidOperationException("The library refused a stored proof that holds.");
        }
        catch (TimeoutException)
        {
            lock (_lock)
            {
                if (IsWithin(_answered, Patience)) return false;
            }
            throw;
        }
    }

    private bool IsWithin(long? then, TimeSpan time) => then is { } at && clock.GetElapsedTime(at) < time;
}
