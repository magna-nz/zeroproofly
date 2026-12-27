namespace ZeroProofly.Longfellow.Tests;

/// <summary>Moves only when told to.</summary>
internal sealed class Clock : TimeProvider
{
    private readonly Lock _lock = new();
    private readonly List<Timer> _timers = [];
    private long _now = TimeSpan.TicksPerHour; // Not 0, which would hide a time that was never set.

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => Interlocked.Read(ref _now);

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new Timer(() => callback(state), GetTimestamp() + dueTime.Ticks);
        lock (_lock) _timers.Add(timer);
        return timer;
    }

    public void Pass(TimeSpan time)
    {
        var now = Interlocked.Add(ref _now, time.Ticks);
        Timer[] due;
        lock (_lock)
        {
            due = [.. _timers.Where(t => t.At <= now)];
            _timers.RemoveAll(t => t.At <= now);
        }
        foreach (var timer in due) timer.Ring();
    }

    private sealed class Timer(Action ring, long at) : ITimer
    {
        private volatile bool _isStopped;
        public long At => at;
        public void Ring() { if (!_isStopped) ring(); }
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;
        public void Dispose() => _isStopped = true;
        public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
    }
}
