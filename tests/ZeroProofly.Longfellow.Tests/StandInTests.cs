using System.Collections.Concurrent;
using Tessio.Verifier.Core.Mdoc;
using ZeroProofly.Core;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow.Tests;

/// <summary>What the package does around the library, with a stand-in for it. So these run on any system, and can hold a check for as long as they like.</summary>
public class StandInTests
{
    private readonly ConcurrentQueue<ZkProofRequest> _asked = [];
    private TaskCompletionSource<bool> _visitors = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>So that a mistake fails a test, and does not make it wait for ever.</summary>
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(30);

    private static readonly ZeroKnowledgeProof Visitor = new(Real.Older.SystemId, new MdocClaim("type", "space", "element"), "2026-12-28T01:02:03Z",
        [.. Enumerable.Range(0, 64).Select(i => (byte)i)], [1, 2, 3], [4, 5]);

    private LongfellowProofs Create(int atOnce = 1, Func<bool, bool>? answer = null, TimeProvider? clock = null, Task<bool>? never = null) => new(new LongfellowProofs.Library((request, ct) =>
    {
        _asked.Enqueue(request);
        if (request.Proof.Length == Visitor.Proof.Length) return _visitors.Task.WaitAsync(ct);
        if (never is not null) return never;
        var isRight = request.Timestamp == Real.Newest.Timestamp;
        return Task.FromResult(answer is null ? isRight : answer(isRight));
    }, [Real.Older.SystemId, Real.Newest.SystemId], atOnce), clock ?? TimeProvider.System);

    [Fact]
    public async Task Every_value_is_passed_on_and_so_is_the_answer()
    {
        var proofs = Create();
        _visitors.SetResult(true);
        Assert.True(await proofs.VerifyAsync(Visitor));
        var request = _asked.Last();
        Assert.Equal(Visitor.SystemId, request.ZkSystemId);
        Assert.Equal("137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6", request.CircuitHash);
        Assert.Equal(("type", "2026-12-28T01:02:03Z"), (request.DocType, request.Timestamp));
        Assert.Equal(Visitor.IssuerKey[..32], request.IssuerKeyX.ToArray());
        Assert.Equal(Visitor.IssuerKey[32..], request.IssuerKeyY.ToArray());
        Assert.Equal([1, 2, 3], request.SessionTranscript.ToArray());
        Assert.Equal([4, 5], request.Proof.ToArray());
        var fact = Assert.Single(request.Disclosures);
        Assert.Equal(("space", "element"), (fact.NameSpace, fact.ElementIdentifier));
        Assert.Equal([0xf5], fact.EncodedValue.ToArray());

        _visitors = new();
        _visitors.SetResult(false);
        Assert.False(await proofs.VerifyAsync(Visitor));
    }

    [Theory, InlineData(1), InlineData(3)]
    public async Task For_each_that_is_checked_100_may_wait_and_every_place_is_given_back(int atOnce)
    {
        var proofs = Create(atOnce);
        foreach (var end in new[] { "cancelled", "failed", "answered", "answered" })
        {
            using var stop = new CancellationTokenSource();
            var inside = Enumerable.Range(0, 101 * atOnce).Select(_ => proofs.VerifyAsync(Visitor, stop.Token)).ToArray();
            for (var i = 0; i < 20; i++) await Assert.ThrowsAsync<InvalidOperationException>(() => proofs.VerifyAsync(Visitor).WaitAsync(Soon));
            Assert.All(inside, t => Assert.False(t.IsCompleted));

            // Strangers can fill the queue, and that does not make the library look broken.
            await proofs.Working.CheckNowAsync().WaitAsync(Soon);

            if (end == "cancelled") await stop.CancelAsync();
            else if (end == "failed") _visitors.SetException(new OutOfMemoryException());
            else _visitors.SetResult(true);
            foreach (var task in inside)
            {
                if (end == "answered") Assert.True(await task.WaitAsync(Soon));
                else if (end == "failed") await Assert.ThrowsAsync<OutOfMemoryException>(() => task.WaitAsync(Soon));
                else await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(Soon));
            }
            _visitors = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    [Theory, InlineData(true), InlineData(false)]
    public void A_library_that_always_gives_the_same_answer_is_not_used(bool answer) => Assert.Throws<InvalidOperationException>(() => Create(answer: _ => answer));

    [Fact]
    public void A_library_that_fails_at_the_start_is_not_used() => Assert.Throws<OutOfMemoryException>(() => Create(answer: _ => throw new OutOfMemoryException()));

    [Fact]
    public async Task A_library_that_starts_to_accept_everything_is_found()
    {
        var isBroken = false;
        var proofs = Create(answer: isRight => isRight || isBroken);
        Assert.True(proofs.Working.IsReadyAsync(default).IsCompletedSuccessfully); // The constructor asked, so this need not.
        Assert.Equal(2, _asked.Count);
        isBroken = true;
        await Assert.ThrowsAsync<InvalidOperationException>(proofs.Working.CheckNowAsync);
        await Assert.ThrowsAsync<InvalidOperationException>(() => proofs.Working.IsReadyAsync(default));
    }

    /// <summary>The health check needs this to tell a busy library from one that is stuck.</summary>
    [Fact]
    public async Task Answers_to_visitors_are_reported()
    {
        var clock = new Clock();
        var proofs = Create(clock: clock);
        clock.Pass(TimeSpan.FromSeconds(11));
        Assert.False(proofs.Working.HasAnsweredLately);
        _visitors.SetResult(false);
        await proofs.VerifyAsync(Visitor);
        Assert.True(proofs.Working.HasAnsweredLately);
    }

    [Fact]
    public async Task A_library_that_hangs_at_the_start_is_not_used()
    {
        var clock = new Clock();
        var start = Task.Factory.StartNew(() => Create(clock: clock, never: new TaskCompletionSource<bool>().Task), TaskCreationOptions.LongRunning);
        for (var i = 0; i < 10_000 && !start.IsCompleted; i++)
        {
            clock.Pass(TimeSpan.FromSeconds(1)); // It may not have begun to wait yet.
            await Task.Delay(1, TestContext.Current.CancellationToken);
        }
        Assert.True(start.IsCompleted, "It waits for ever.");
        Assert.Contains("in a minute", (await Assert.ThrowsAsync<InvalidOperationException>(() => start)).Message);
    }
}
