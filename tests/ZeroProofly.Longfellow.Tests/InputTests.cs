using System.Runtime.InteropServices;
using ZeroProofly.Core;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow.Tests;

/// <summary>What is decided before the library is asked. These run on any system.</summary>
public class InputTests
{
    [Fact]
    public void Only_these_types_are_public() =>
        Assert.Equal(["ZeroProofly.Longfellow.LongfellowProofs", "ZeroProofly.Longfellow.LongfellowSetup"], typeof(LongfellowProofs).Assembly.GetExportedTypes().Select(t => t.FullName).Order(StringComparer.Ordinal));

    [Fact]
    public void The_stored_proofs_are_whole_and_are_for_the_age_fact()
    {
        foreach (var proof in new[] { Real.Newest, Real.Older })
        {
            Assert.True(LongfellowProofs.IsReadable(proof));
            Assert.Equal(MdocClaim.AgeOver18, proof.Claim);
            Assert.InRange(proof.Proof.Length, 300_000, 400_000);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("2026-12-27T13:19:00")]
    [InlineData("2026-12-27T13:19:00ZZ")]
    [InlineData("2026-12-27T13:19:00Z\0")]
    [InlineData(" 2026-12-27T13:19:00Z")]
    [InlineData("2026-12-27T13:19:00z")]
    [InlineData("2026-12-27 13:19:00Z")]
    [InlineData("2026-12-27T13:19:60Z")]
    [InlineData("2026-02-30T13:19:00Z")]
    [InlineData("2026-12-27T13:19:0٠Z")]
    [InlineData("2026-12-27T13:19:00+00:00")]
    public void A_time_in_any_other_form_is_refused(string time) => Assert.False(LongfellowProofs.IsReadable(Real.Newest with { Timestamp = time }));

    [Theory, InlineData(0), InlineData(32), InlineData(63), InlineData(65), InlineData(128)]
    public void A_key_of_another_size_is_refused(int size) => Assert.False(LongfellowProofs.IsReadable(Real.Newest with { IssuerKey = new byte[size] }));

    [Fact]
    public void Proofs_have_a_largest_size()
    {
        Assert.True(LongfellowProofs.IsReadable(Real.Newest with { Proof = new byte[512 * 1024] }));
        Assert.False(LongfellowProofs.IsReadable(Real.Newest with { Proof = new byte[(512 * 1024) + 1] }));
    }

    [Theory, InlineData("\0"), InlineData("eu.europa.ec.av.1\0"), InlineData("eu.europa.ec.av.1\0x")]
    public void A_document_type_with_a_zero_is_refused(string docType) => Assert.False(LongfellowProofs.IsReadable(Real.Newest with { Claim = MdocClaim.AgeOver18 with { DocType = docType } }));

    [Fact]
    public async Task A_library_that_accepts_or_refuses_everything_is_found()
    {
        await LongfellowProofs.CheckAnswersAsync(proof => Task.FromResult(proof == Real.Newest));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LongfellowProofs.CheckAnswersAsync(_ => Task.FromResult(true)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LongfellowProofs.CheckAnswersAsync(_ => Task.FromResult(false)));
    }

    [Theory]
    [InlineData(150, 1, 1)] // Too little for even one, but a site with none would be useless.
    [InlineData(768, 2, 1)] // A container with 1 GB.
    [InlineData(3_072, 2, 1)]
    [InlineData(3_072, 4, 3)]
    [InlineData(3_072, 64, 8)]
    [InlineData(16_000, 8, 7)]
    [InlineData(1_000_000, 4, 3)]
    [InlineData(0, 0, 1)]
    public void The_usual_limit_fits_the_server(long megabytes, int processors, int expected) => Assert.Equal(expected, LongfellowProofs.DefaultAtOnce(megabytes << 20, processors));

    [Theory, InlineData(0), InlineData(-1), InlineData(int.MinValue)]
    public void A_limit_below_one_is_refused_on_any_system(int limit) => Assert.Throws<ArgumentOutOfRangeException>("maxAtOnce", () => new LongfellowProofs(limit));

    [Theory]
    [InlineData(true, Architecture.X64, "linux-x64", null)]
    [InlineData(true, Architecture.X64, "ubuntu.24.04-x64", null)]
    [InlineData(false, Architecture.X64, "win-x64", "this is win-x64")]
    [InlineData(false, Architecture.Arm64, "osx-arm64", "this is osx-arm64")]
    [InlineData(true, Architecture.Arm64, "linux-arm64", "this is linux-arm64")]
    [InlineData(true, Architecture.X64, "linux-musl-x64", "Alpine")]
    [InlineData(true, Architecture.X64, "alpine.3.22-x64", "Alpine")]
    public void Another_system_is_named_and_the_message_says_what_to_do(bool isLinux, Architecture processor, string runtime, string? expected)
    {
        var reason = LongfellowProofs.WhyUnsupported(isLinux, processor, runtime);
        if (expected is null)
        {
            Assert.Null(reason);
            return;
        }
        Assert.Contains(expected, reason);
        Assert.Contains("PretendProofs", reason);
        Assert.Contains("mcr.microsoft.com/dotnet/aspnet:10.0-noble", reason);
    }
}
