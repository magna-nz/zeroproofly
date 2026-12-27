using System.Diagnostics;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow.Tests;

/// <summary>Real proofs. Each value of the request must reach the library, so changing any one of them must make a good proof fail.</summary>
public class ProofTests
{
    private static readonly byte[] OtherKey = new SoftwareSigningKey([.. Enumerable.Repeat((byte)7, 32)]).PublicKey;

    private static byte[] Flip(byte[] bytes, int at)
    {
        var changed = bytes.ToArray();
        changed[at] ^= 1;
        return changed;
    }

    [Theory, InlineData("newest"), InlineData("older")]
    public async Task A_real_proof_holds(string circuit) => Assert.True(await Real.Proofs.VerifyAsync(Real.Of(circuit)));

    private static readonly Dictionary<string, Func<ZeroKnowledgeProof, ZeroKnowledgeProof>> Changes = new()
    {
        ["a second later"] = p => p with { Timestamp = DateTimeOffset.Parse(p.Timestamp).AddSeconds(1).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") },
        ["a year later"] = p => p with { Timestamp = $"{int.Parse(p.Timestamp[..4]) + 1}{p.Timestamp[4..]}" },
        ["another transcript, first byte"] = p => p with { SessionTranscript = Flip(p.SessionTranscript, 0) },
        ["another transcript, last byte"] = p => p with { SessionTranscript = Flip(p.SessionTranscript, p.SessionTranscript.Length - 1) },
        ["a longer transcript"] = p => p with { SessionTranscript = [.. p.SessionTranscript, 0] },
        ["a shorter transcript"] = p => p with { SessionTranscript = p.SessionTranscript[..^1] },
        ["no transcript"] = p => p with { SessionTranscript = [] },
        ["another issuer"] = p => p with { IssuerKey = OtherKey },
        ["another issuer's x"] = p => p with { IssuerKey = [.. OtherKey[..32], .. p.IssuerKey[32..]] },
        ["another issuer's y"] = p => p with { IssuerKey = [.. p.IssuerKey[..32], .. OtherKey[32..]] },
        ["the issuer's x and y the wrong way round"] = p => p with { IssuerKey = [.. p.IssuerKey[32..], .. p.IssuerKey[..32]] },
        ["another document type"] = p => p with { Claim = p.Claim with { DocType = "eu.europa.ec.av.2" } },
        ["a longer document type"] = p => p with { Claim = p.Claim with { DocType = p.Claim.DocType + "1" } },
        ["no document type"] = p => p with { Claim = p.Claim with { DocType = "" } },
        ["another element"] = p => p with { Claim = p.Claim with { Element = "age_over_21" } },
        ["a longer element"] = p => p with { Claim = p.Claim with { Element = p.Claim.Element + "1" } },
        ["a shorter element"] = p => p with { Claim = p.Claim with { Element = p.Claim.Element[..^1] } },
        ["no element"] = p => p with { Claim = p.Claim with { Element = "" } },
        ["the other circuit"] = p => p with { SystemId = p.SystemId == Real.Newest.SystemId ? Real.Older.SystemId : Real.Newest.SystemId },
        ["the other circuit's proof"] = p => p with { Proof = p.SystemId == Real.Newest.SystemId ? Real.Older.Proof : Real.Newest.Proof },
    };

    public static TheoryData<string, string> EveryChange => [.. from circuit in new[] { "newest", "older" } from change in Changes.Keys select (circuit, change)];

    [Theory, MemberData(nameof(EveryChange))]
    public async Task It_does_not_hold_for(string circuit, string change) => Assert.False(await Real.Proofs.VerifyAsync(Changes[change](Real.Of(circuit))));

    /// <summary>The proof does not say its namespace, so a site must know it from the issuer. If this fails, Longfellow has changed, and SPEC.md section 4 may say too much.</summary>
    [Fact]
    public async Task It_holds_for_any_namespace_which_is_a_known_limit() =>
        Assert.True(await Real.Proofs.VerifyAsync(Real.Newest with { Claim = Real.Newest.Claim with { Namespace = "any.namespace" } }));

    /// <summary>Longer than the library has room for. It shows that the namespace is passed on, though the proof does not depend on it.</summary>
    [Fact]
    public async Task A_namespace_that_is_too_long_is_refused()
    {
        Assert.True(await Real.Proofs.VerifyAsync(Real.Newest with { Claim = Real.Newest.Claim with { Namespace = new string('n', 64) } }));
        Assert.False(await Real.Proofs.VerifyAsync(Real.Newest with { Claim = Real.Newest.Claim with { Namespace = new string('n', 65) } }));
    }

    [Theory, InlineData("newest"), InlineData("older")]
    public async Task It_does_not_hold_with_one_bit_changed(string circuit)
    {
        var good = Real.Of(circuit);
        var step = good.Proof.Length / 32;
        // The first and last bytes, and 32 others from start to end.
        var places = Enumerable.Range(0, 32).Select(i => (i * step) + (step / 2)).Append(0).Append(good.Proof.Length - 1);
        var holds = await Task.WhenAll(places.Select(at => Real.Proofs.VerifyAsync(good with { Proof = Flip(good.Proof, at) })));
        Assert.All(holds, Assert.False);
    }

    [Theory, InlineData("newest"), InlineData("older")]
    public async Task A_proof_that_is_too_short_or_too_long_is_refused(string circuit)
    {
        var good = Real.Of(circuit);
        byte[][] others = [[], [0], good.Proof[..100], good.Proof[..19_999], good.Proof[..20_000], good.Proof[..^1], [.. good.Proof, 0], [.. good.Proof, .. good.Proof[..100_000]]];
        foreach (var other in others) Assert.False(await Real.Proofs.VerifyAsync(good with { Proof = other }));
    }

    /// <summary>A crash in the library would end the test run, so this also shows that these do not cause one.</summary>
    [Fact]
    public async Task Nonsense_is_refused()
    {
        var random = new Random(1);
        foreach (var size in new[] { 1, 1000, 20_000, Real.Newest.Proof.Length, 512 * 1024 })
        {
            var noise = new byte[size];
            Assert.False(await Real.Proofs.VerifyAsync(Real.Newest with { Proof = noise }));
            noise.AsSpan().Fill(0xff);
            Assert.False(await Real.Proofs.VerifyAsync(Real.Newest with { Proof = noise }));
            random.NextBytes(noise);
            Assert.False(await Real.Proofs.VerifyAsync(Real.Newest with { Proof = noise }));
        }
        foreach (var good in new[] { Real.Newest, Real.Older })
        {
            // Noise in the middle of a real one gets further into the library.
            var damaged = await Task.WhenAll(Enumerable.Range(0, 24).Select(i =>
            {
                var proof = good.Proof.ToArray();
                random.NextBytes(proof.AsSpan(random.Next(proof.Length - 400), random.Next(1, 400)));
                return Real.Proofs.VerifyAsync(good with { Proof = proof });
            }));
            Assert.All(damaged, Assert.False);
        }
    }

    [Fact]
    public async Task Very_large_input_is_refused_at_once()
    {
        var proofs = Real.Proofs;
        var huge = new byte[100_000_000];
        Real.Newest.Proof.CopyTo(huge, 0);
        var text = new string('a', 10_000_000);
        var good = Real.Newest;
        var began = Stopwatch.GetTimestamp();
        ZeroKnowledgeProof[] all =
        [
            good with { Proof = huge }, good with { SessionTranscript = huge }, good with { SessionTranscript = new byte[65_536] }, good with { Timestamp = text }, good with { SystemId = text },
            good with { Claim = good.Claim with { DocType = text } }, good with { Claim = good.Claim with { Namespace = text } }, good with { Claim = good.Claim with { Element = text } },
        ];
        foreach (var one in all) Assert.False(await proofs.VerifyAsync(one));
        Assert.InRange(Stopwatch.GetElapsedTime(began), TimeSpan.Zero, TimeSpan.FromSeconds(5));
    }

    [Theory]
    [InlineData("")]
    [InlineData("longfellow")]
    [InlineData("longfellow-libzk-v1_7_1_4151_4096_0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")] // Only the hash.
    [InlineData("longfellow-libzk-v1_7_2_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")] // Says two facts.
    [InlineData("longfellow-libzk-v1_7_1_4151_4096_8D079211715200FF06C5109639245502BFE94AA869908D31176AAE4016182121")]
    [InlineData("other_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")]
    public async Task An_unknown_circuit_is_refused(string systemId) => Assert.False(await Real.Proofs.VerifyAsync(Real.Newest with { SystemId = systemId }));

    [Fact]
    public void The_newest_circuit_is_offered_first() => Assert.Equal([Real.Newest.SystemId, Real.Older.SystemId], Real.Proofs.SystemIds);

    [Fact]
    public async Task What_the_library_would_read_only_in_part_is_refused()
    {
        var good = Real.Newest;
        Assert.False(await Real.Proofs.VerifyAsync(good with { Timestamp = good.Timestamp + "Z" }));
        Assert.False(await Real.Proofs.VerifyAsync(good with { Claim = good.Claim with { DocType = good.Claim.DocType + "\0.other" } }));
    }

    [Fact]
    public async Task A_check_that_is_cancelled_while_it_waits_never_runs()
    {
        Real.Require();
        var one = new LongfellowProofs(maxAtOnce: 1);
        using var stop = new CancellationTokenSource();
        var running = one.VerifyAsync(Real.Newest);
        var waiting = one.VerifyAsync(Real.Newest, stop.Token);
        await Task.Delay(30);
        Assert.False(running.IsCompleted, "Too fast to show anything.");
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting); // With room for two, it would have started, and then nothing stops it.
        Assert.False(running.IsCompleted);
        Assert.True(await running);
        Assert.True(await one.VerifyAsync(Real.Newest)); // Its place is free again.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => one.VerifyAsync(Real.Newest, stop.Token));
    }

    [Fact]
    public async Task Many_at_once_each_get_their_own_answer()
    {
        var proofs = Real.Proofs;
        var bad = new[] { "a second later", "another issuer", "another element", "the other circuit" }.Select(c => Changes[c]).ToArray();
        var asked = Enumerable.Range(0, 32).Select(i => (Holds: i % 2 == 0, Proof: Real.Of(i % 4 < 2 ? "newest" : "older"), Change: bad[i / 2 % bad.Length])).ToArray();
        var answers = await Task.WhenAll(asked.Select(a => Task.Run(() => proofs.VerifyAsync(a.Holds ? a.Proof : a.Change(a.Proof)))));
        Assert.Equal(asked.Select(a => a.Holds), answers);
    }

    [Fact]
    public async Task Only_so_many_may_wait()
    {
        Real.Require();
        var one = new LongfellowProofs(maxAtOnce: 1);
        using var stop = new CancellationTokenSource();
        var asked = Enumerable.Range(0, LongfellowProofs.MostWaiting + 51).Select(_ => one.VerifyAsync(Real.Newest, stop.Token)).ToArray();
        var refused = asked.Where(a => a.IsFaulted).ToArray();
        Assert.InRange(refused.Length, 40, 50); // A few could be done already.
        Assert.All(refused, r => Assert.IsType<InvalidOperationException>(r.Exception!.InnerException));

        // They do not count as a broken library, and their places are free again.
        var ready = one.Working.CheckNowAsync();
        await stop.CancelAsync();
        await Task.WhenAll(asked).ContinueWith(_ => { }, TestContext.Current.CancellationToken);
        await ready;
        Assert.All(await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => one.VerifyAsync(Real.Newest))), Assert.True);
    }

    /// <summary>The constructor asked, so the health check need not.</summary>
    [Fact]
    public void The_library_is_asked_at_the_start()
    {
        Real.Require();
        Assert.True(new LongfellowProofs(1).Working.IsReadyAsync(default).IsCompletedSuccessfully); // Without any wait.
    }

    [Fact]
    public async Task Null_is_a_mistake_in_the_app() => await Assert.ThrowsAsync<ArgumentNullException>(() => Real.Proofs.VerifyAsync(null!));
}
