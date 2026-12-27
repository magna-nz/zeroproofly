namespace ZeroProofly.Longfellow;

/// <summary>Finds out whether proofs can be checked now, and seldom does any work for it, because strangers may be able to open a health page.</summary>
/// <param name="checkAnswers">Asks the library about stored proofs. Throws if an answer is wrong.</param>
internal sealed class WorkingCheck(Func<Task> checkAnswers, TimeProvider clock)
{
    /// <summary>A visitor's check is given up after the same time.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan GoodFor = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan BadFor = TimeSpan.FromSeconds(10);

    private readonly Lock _lock = new();
    private Task? _last;
    private long _ended;
    private long? _answered;

    /// <summary>After every check, also of a bad proof. It shows that the library is not stuck, and nothing more.</summary>
    public void Answered()
    {
        lock (_lock) _answered = clock.GetTimestamp();
    }

    public Task CheckNowAsync()
    {
        lock (_lock) return _last = RunAsync();
    }

    /// <summary>False if the library still answers, but is too busy to do it in time.</summary>
    /// <exception cref="Exception">Proofs cannot be checked.</exception>
    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        Task check;
        lock (_lock)
        {
            // At most one at a time, also if it never ends.
            var isRecent = _last is not null && (!_last.IsCompleted || IsWithin(_ended, _last.IsCompletedSuccessfully ? GoodFor : BadFor));
            check = isRecent ? _last! : CheckNowAsync();
        }
        try
        {
            await check.WaitAsync(Patience, clock, ct).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException) when (!check.IsCompleted)
        {
            lock (_lock)
            {
                if (IsWithin(_answered, Patience)) return false;
            }
            throw;
        }
    }

    private async Task RunAsync()
    {
        try
        {
            await Task.Run(checkAnswers).ConfigureAwait(false);
        }
        finally
        {
            lock (_lock) _ended = clock.GetTimestamp();
        }
    }

    private bool IsWithin(long? then, TimeSpan time) => then is { } at && clock.GetElapsedTime(at) < time;
}
