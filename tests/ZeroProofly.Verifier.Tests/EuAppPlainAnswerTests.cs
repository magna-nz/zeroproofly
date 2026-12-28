using System.Globalization;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// Real answers from the EU's age verification app to our <c>av://</c> link, with a credential and no proof. The app was a debug build of release 2026.11-1,
/// on an Android 17 emulator, on 28 December 2026. In vectors/eu-app-plain, <c>answers.json</c> has each link that a test site made and the app's answer to it.
/// The sites had temporary addresses that are gone. The person was made up, and so were both issuers: <c>test-authority.der</c> is the authority of an issuer
/// made with ZeroProofly.EuAge.Issuer, and <c>our-issuer.der</c> the certificate of a normal weekly issuer. See design/eu-age-trust.md.
/// </summary>
public class EuAppPlainAnswerTests
{
    private const string EuIssuerId = "eu-av:XX:test";
    private static readonly byte[] Authority = Read("test-authority.der");
    private static readonly byte[] OurCertificate = Read("our-issuer.der");
    private static readonly JsonElement Answers = JsonElement.Parse(Read("answers.json"));

    private static byte[] Read(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "eu-app-plain", name));

    private sealed class NoProofs : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = ["none"];
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => throw new InvalidOperationException("No proof was sent.");
    }

    /// <summary>A site that trusts the test authority, and our own issuer too if asked.</summary>
    private sealed class Site(string answer, bool trustsOurs)
    {
        private readonly JsonElement _answer = Answers.GetProperty(answer);
        private readonly TestClock _clock = new(DateTimeOffset.Parse(Answers.GetProperty(answer).GetProperty("answeredAt").GetString()!, CultureInfo.InvariantCulture));
        private UsedCredentials? _used;

        public Task<ProofResult> CheckAsync(string? nonce = null)
        {
            var link = _answer.GetProperty("link").GetString()!;
            var values = link[(link.IndexOf('?', StringComparison.Ordinal) + 1)..].Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
            var transcript = SessionTranscript.ForRedirect(values["client_id"], nonce ?? values["nonce"], null, values["response_uri"]);
            _used ??= new UsedCredentials(new InMemoryTransactionStore(_clock), "shop.example");
            var trust = new TrustSnapshot(trustsOurs ? [new TrustedIssuer(new IssuerDescription("https://issuer.example", 2, [OurCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })] : [], [])
            {
                AuthorityIssuers = [new AuthorityIssuer(EuIssuerId, new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, [Authority])],
                AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(_clock), Warn = _ => { } },
            };
            return new AnswerChecker(new StaticTrustSource(trust), _clock, new NoProofs(), _used)
                .CheckTokenAsync(ProofPolicy.Require(MdocClaim.AgeOver18), transcript, _answer.GetProperty("vpToken"), relayProtected: true, TestContext.Current.CancellationToken, plainOnly: true);
        }
    }

    [Theory, InlineData(false), InlineData(true)]
    public async Task A_credential_from_an_eu_issuer_is_accepted_once(bool trustsOurs)
    {
        var site = new Site("eu issuer", trustsOurs);
        var result = await site.CheckAsync();
        Assert.Equal((ProofFailure.None, MdocClaim.AgeOver18, EuIssuerId), (result.Failure, Assert.Single(result.Facts).Claim, result.Facts[0].IssuerId));
        Assert.Equal(ProofFailure.AlreadyUsed, (await site.CheckAsync()).Failure);
    }

    /// <summary>Its certificate and dates could mark the person, so our own issuers' credentials need a proof.</summary>
    [Fact]
    public async Task A_credential_from_our_own_issuer_is_refused_because_it_came_without_a_proof()
    {
        var result = await new Site("our issuer", trustsOurs: true).CheckAsync();
        Assert.Equal((ProofFailure.ProfileViolation, 0), (result.Failure, result.Facts.Count));
        // (control) Where our issuer is not known, it is only an issuer that nobody trusts. So the answer itself was read, and that rule refused it above.
        Assert.Equal(ProofFailure.UntrustedIssuer, (await new Site("our issuer", trustsOurs: false).CheckAsync()).Failure);
    }

    /// <summary>The app ticks every credential that fits, and sends them all. OpenID4VP allows one, unless the site asks for more. The site can tell why, and ask the person to untick one.</summary>
    [Fact]
    public async Task Two_credentials_for_one_question_are_refused()
    {
        Assert.Equal(2, Answers.GetProperty("both").GetProperty("vpToken").GetProperty("proof").GetArrayLength());
        var result = await new Site("both", trustsOurs: true).CheckAsync();
        Assert.Equal((ProofFailure.SeveralCredentials, 0), (result.Failure, result.Facts.Count));
    }

    [Fact]
    public async Task An_answer_to_another_request_is_refused() =>
        Assert.Equal(ProofFailure.InvalidProof, (await new Site("eu issuer", trustsOurs: false).CheckAsync(nonce: "another")).Failure);
}
