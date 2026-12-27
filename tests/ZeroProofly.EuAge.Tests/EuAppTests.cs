using System.Reflection;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.EuAge.Tests;

/// <summary>
/// The EU age app's real answer, from the EU's reference issuer, checked by a site that trusts the EU's saved lists. A stand-in says that the mathematics
/// holds: ZeroProofly.Longfellow.Tests checks it for real. See EuAgeAppTests in ZeroProofly.Verifier.Tests.
/// </summary>
public class EuAppTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);

    private sealed class Circuits : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } =
        [
            "longfellow-libzk-v1_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121",
            "longfellow-libzk-v1_6_1_4096_2945_137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6",
        ];

        public int Asked { get; private set; }

        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            Asked++;
            return Task.FromResult(true);
        }
    }

    /// <summary>The site's own checker, which is internal to ZeroProofly.Verifier, so that the saved answer needs no new request.</summary>
    private static async Task<ProofResult> CheckAsync(ITrustSource trust, Circuits circuits, ProofPolicy? policy = null)
    {
        var type = typeof(OpenIdVerifier).Assembly.GetType("ZeroProofly.Verifier.OpenId.AnswerChecker", throwOnError: true)!;
        var checker = Activator.CreateInstance(type, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance, null, [trust, new Clock(EuApp.AnsweredAt), circuits], null)!;
        var check = type.GetMethod("CheckIsoAsync", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)!;
        return await (Task<ProofResult>)check.Invoke(checker, [policy ?? Over18, EuApp.Transcript, EuApp.Response, true, Ct])!;
    }

    private static async Task<EuAgeTrustSource> TrustingAsync(EuAgeList list, byte[] xml, AuthorityChecks checks, EuAgeTrustOptions? options = null)
    {
        var web = new FakeWeb();
        web.Serve(list.Address.AbsoluteUri, xml);
        var source = Lists.Source(web, list, new Clock(EuApp.AnsweredAt), checks, options);
        Assert.True(await source.RefreshAsync(Ct));
        return source;
    }

    [Fact]
    public async Task A_site_that_trusts_the_eus_test_list_accepts_it()
    {
        var warnings = new List<string>();
        using var source = await TrustingAsync(EuAgeList.Test, Lists.Test, Lists.Checks(warnings));
        var circuits = new Circuits();
        var result = await CheckAsync(source, circuits);
        Assert.Equal((ProofFailure.None, "eu-av:IS:edacf96827f6dfc2", 1), (result.Failure, Assert.Single(result.Facts).IssuerId, circuits.Asked));
        // No revocation check was given, so it is accepted with a warning, as the EU says.
        Assert.Contains(warnings, w => w.Contains("eu-av:IS:edacf96827f6dfc2") && w.Contains("unknown"));
    }

    [Fact]
    public async Task With_revocation_lists_it_is_unknown_until_the_list_is_fetched_and_refused_if_the_site_says_so()
    {
        var web = new FakeWeb();
        using var revocation = new CrlRevocationCheck(web.Client(), new Clock(EuApp.AnsweredAt), null, null, background: false);
        using var source = await TrustingAsync(EuAgeList.Test, Lists.Test, Lists.Checks(revocation: revocation) with { RefuseUnknownRevocation = true });
        var circuits = new Circuits();
        Assert.Equal(ProofFailure.TrustUnavailable, (await CheckAsync(source, circuits)).Failure);
        Assert.Equal(0, circuits.Asked);
        Assert.DoesNotContain(web.Asked, a => a.Contains("issuer.ageverification.dev", StringComparison.Ordinal)); // Not while the visitor waited.
    }

    [Fact]
    public async Task A_site_that_trusts_the_live_list_refuses_it()
    {
        using var source = await TrustingAsync(EuAgeList.Live, Lists.Live, Lists.Checks());
        var circuits = new Circuits();
        var result = await CheckAsync(source, circuits);
        Assert.Equal((ProofFailure.UntrustedIssuer, 0, 0), (result.Failure, result.Facts.Count, circuits.Asked));
    }

    [Fact]
    public async Task A_site_that_trusts_only_other_countries_or_other_ages_refuses_it()
    {
        var circuits = new Circuits();
        using (var source = await TrustingAsync(EuAgeList.Test, Lists.Test, Lists.Checks(), new EuAgeTrustOptions { Countries = ["DK"] }))
            Assert.Equal(ProofFailure.UntrustedIssuer, (await CheckAsync(source, circuits)).Failure);
        using (var source = await TrustingAsync(EuAgeList.Test, Lists.Test, Lists.Checks(), new EuAgeTrustOptions { Ages = [21] }))
            Assert.Equal(ProofFailure.UntrustedIssuer, (await CheckAsync(source, circuits)).Failure);
        Assert.Equal(0, circuits.Asked);
    }
}
