namespace ZeroProofly.Longfellow.Tests;

public class WorkingCheckTests
{
    private readonly Clock _clock = new();
    private int _checks;

    private WorkingCheck Create(Func<Task> check) => new(() =>
    {
        Interlocked.Increment(ref _checks);
        return check();
    }, _clock);

    [Fact]
    public async Task Right_answers_count_for_a_minute()
    {
        var working = Create(() => Task.CompletedTask);
        for (var i = 0; i < 100; i++) Assert.True(await working.IsReadyAsync(default));
        Assert.Equal(1, _checks);
        _clock.Pass(WorkingCheck.GoodFor - TimeSpan.FromSeconds(1));
        Assert.True(await working.IsReadyAsync(default));
        Assert.Equal(1, _checks);
        _clock.Pass(TimeSpan.FromSeconds(1));
        Assert.True(await working.IsReadyAsync(default));
        Assert.Equal(2, _checks);
    }

    [Fact]
    public async Task Answers_to_visitors_do_not_show_that_the_library_is_right()
    {
        var working = Create(() => throw new InvalidOperationException());
        working.Answered();
        await Assert.ThrowsAsync<InvalidOperationException>(() => working.IsReadyAsync(default));
    }

    [Fact]
    public async Task A_wrong_answer_counts_for_ten_seconds()
    {
        var isBroken = true;
        var working = Create(() => isBroken ? throw new OutOfMemoryException() : Task.CompletedTask);
        for (var i = 0; i < 100; i++) await Assert.ThrowsAsync<OutOfMemoryException>(() => working.IsReadyAsync(default));
        Assert.Equal(1, _checks);
        isBroken = false;
        _clock.Pass(WorkingCheck.BadFor - TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<OutOfMemoryException>(() => working.IsReadyAsync(default));
        _clock.Pass(TimeSpan.FromSeconds(1));
        Assert.True(await working.IsReadyAsync(default));
        Assert.Equal(2, _checks);
    }

    /// <summary>Not the same as one that this gave up.</summary>
    [Fact]
    public async Task A_check_that_ends_with_a_timeout_of_its_own_is_an_error()
    {
        var working = Create(() => throw new TimeoutException());
        working.Answered();
        await Assert.ThrowsAsync<TimeoutException>(() => working.IsReadyAsync(default));
    }

    [Fact]
    public async Task A_library_that_hangs_is_found_and_only_one_check_ever_waits_for_it()
    {
        var started = new TaskCompletionSource();
        var hangs = Create(() =>
        {
            started.TrySetResult();
            return new TaskCompletionSource().Task;
        });
        for (var i = 0; i < 3; i++)
        {
            var ready = hangs.IsReadyAsync(default);
            await started.Task;
            _clock.Pass(WorkingCheck.Patience);
            await Assert.ThrowsAsync<TimeoutException>(() => ready);
        }
        await Task.Delay(100, TestContext.Current.CancellationToken); // A second check, if there is one, starts on another thread.
        Assert.Equal(1, _checks);
    }

    [Fact]
    public async Task One_that_blocks_its_thread_is_found_too()
    {
        using var release = new ManualResetEventSlim();
        var blocks = Create(() =>
        {
            release.Wait();
            return Task.CompletedTask;
        });
        var ready = blocks.IsReadyAsync(default);
        _clock.Pass(WorkingCheck.Patience);
        await Assert.ThrowsAsync<TimeoutException>(() => ready);
        release.Set();
    }

    [Fact]
    public async Task Busy_is_not_the_same_as_broken()
    {
        var busy = Create(() => new TaskCompletionSource().Task);
        var ready = busy.IsReadyAsync(default);
        _clock.Pass(TimeSpan.FromSeconds(5));
        busy.Answered(); // Someone else's proof.
        _clock.Pass(TimeSpan.FromSeconds(5));
        Assert.False(await ready);

        // Nothing more is answered.
        ready = busy.IsReadyAsync(default);
        _clock.Pass(WorkingCheck.Patience);
        await Assert.ThrowsAsync<TimeoutException>(() => ready);
    }

    [Fact]
    public async Task Whoever_asks_can_stop_waiting()
    {
        using var stop = new CancellationTokenSource();
        var ready = Create(() => new TaskCompletionSource().Task).IsReadyAsync(stop.Token);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ready);
    }

    /// <summary>Moves only when told to.</summary>
    private sealed class Clock : TimeProvider
    {
        private readonly Lock _lock = new();
        private readonly List<Timer> _timers = [];
        private long _now;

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
}
