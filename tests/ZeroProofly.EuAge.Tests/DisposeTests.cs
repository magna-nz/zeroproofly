using ZeroProofly.EuAge.Tests.Support;

namespace ZeroProofly.EuAge.Tests;

/// <summary>An app may stop what it made itself, and then its container stops it again, perhaps on another thread. Only the first counts.</summary>
public class DisposeTests
{
    /// <summary>Counts how often its timer is stopped. The first stop waits until the test lets it go on.</summary>
    private sealed class StopClock : TimeProvider
    {
        public int Stops;
        public ManualResetEventSlim Stopping { get; } = new(false);
        public ManualResetEventSlim MayStop { get; } = new(true);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new StopTimer(this);

        private sealed class StopTimer(StopClock clock) : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose()
            {
                if (Interlocked.Increment(ref clock.Stops) > 1) return;
                clock.Stopping.Set();
                Assert.True(clock.MayStop.Wait(TimeSpan.FromSeconds(30)));
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return default;
            }
        }
    }

    private sealed class Owned : IDisposable
    {
        public int Stops;
        public void Dispose() => Interlocked.Increment(ref Stops);
    }

    private static IDisposable New(Type type, StopClock clock, Owned? owned = null) => type == typeof(CrlRevocationCheck)
        ? new CrlRevocationCheck(new FakeWeb().Client(), clock, null, null, background: true)
        : new EuAgeTrustSource(new FakeWeb().Client(), EuAgeList.Test, Lists.Checks(), null, clock, background: true, owned is null ? [] : [owned]);

    [Theory]
    [InlineData(typeof(CrlRevocationCheck))]
    [InlineData(typeof(EuAgeTrustSource))]
    public void Disposing_again_does_nothing(Type type)
    {
        var clock = new StopClock();
        var disposed = New(type, clock);
        for (var i = 0; i < 3; i++) disposed.Dispose();
        Assert.Equal(1, clock.Stops);
    }

    /// <summary>What <c>TrustEuAgeList</c> makes for the source, such as its own <see cref="CrlRevocationCheck"/>, stops with it.</summary>
    [Fact]
    public void What_a_source_owns_is_disposed_once()
    {
        var owned = new Owned();
        var source = New(typeof(EuAgeTrustSource), new StopClock(), owned);
        source.Dispose();
        Assert.Equal(1, owned.Stops);
        source.Dispose();
        Assert.Equal(1, owned.Stops);
    }

    /// <summary>The second thread comes while the first is half way.</summary>
    [Theory]
    [InlineData(typeof(CrlRevocationCheck))]
    [InlineData(typeof(EuAgeTrustSource))]
    public async Task Disposing_while_another_thread_does_is_fine(Type type)
    {
        var clock = new StopClock();
        clock.MayStop.Reset();
        var disposed = New(type, clock);
        var first = Task.Run(disposed.Dispose, TestContext.Current.CancellationToken);
        Assert.True(clock.Stopping.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        disposed.Dispose();
        clock.MayStop.Set();
        await first;
        Assert.Equal(1, clock.Stops);
    }

    /// <summary>Both threads start together, many times.</summary>
    [Theory]
    [InlineData(typeof(CrlRevocationCheck))]
    [InlineData(typeof(EuAgeTrustSource))]
    public async Task Two_threads_that_dispose_at_once_dispose_once(Type type)
    {
        const int rounds = 5000;
        var clocks = Enumerable.Range(0, rounds).Select(_ => new StopClock()).ToArray();
        var all = clocks.Select(c => New(type, c)).ToArray();
        using var together = new Barrier(2);
        // Each thread goes on after a failure, so that the other never waits for it.
        int DisposeAll() => all.Count(one =>
        {
            Assert.True(together.SignalAndWait(TimeSpan.FromSeconds(30)));
            return Record.Exception(one.Dispose) is not null;
        });
        var failures = await Task.WhenAll(Task.Factory.StartNew(DisposeAll, TaskCreationOptions.LongRunning), Task.Factory.StartNew(DisposeAll, TaskCreationOptions.LongRunning));
        Assert.Equal([0, 0], failures);
        Assert.Equal(rounds, clocks.Count(c => c.Stops == 1));
    }
}
