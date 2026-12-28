using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// The examples of credentials shown without a proof in the EU's age verification profile, Annex A section A.11 (av-doc-technical-specification, commit 8b97287),
/// signed by "Age Verification DS - 001" of the EU reference issuer, whose authority is <c>vectors/eu-age-app/issuer-ca.der</c>. In vectors/eu-av-profile:
/// <c>openid4vp-response.cbor</c> is the example's vp_token, decoded from base64url as it is. <c>dcapi-response.cbor</c> is the example "W3C Digital Credentials
/// API" response, written from its diagnostic notation, and <c>dcapi-transcript.cbor</c> the transcript printed with it. The example's encrypted form cannot be
/// read, because its private key is not given.
/// </summary>
public class EuProfileExampleTests
{
    private static readonly byte[] Authority = Read("eu-age-app", "issuer-ca.der");
    private static readonly byte[] DcApiResponse = Read("eu-av-profile", "dcapi-response.cbor");
    private static readonly byte[] DcApiTranscript = Read("eu-av-profile", "dcapi-transcript.cbor");
    private static readonly byte[] OpenIdResponse = Read("eu-av-profile", "openid4vp-response.cbor");
    /// <summary>Within the examples' credentials' dates, 5 February to 6 May 2026, and the certificate's.</summary>
    private static readonly DateTimeOffset At = DateTimeOffset.Parse("2026-03-01T12:00:00Z", CultureInfo.InvariantCulture);
    private static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);
    private const string EuIssuerId = "eu-av:EU:reference";

    /// <summary>The example request's response_uri and nonce, from which OpenID4VP 1.0 makes the transcript.</summary>
    private const string ResponseUri = "https://verifier-backend.ageverification.dev/wallet/direct_post/X2b8D86wXoyQIzFcIC3o8vpq_ebw_u2Ulzjx0JrcmNNYlaNGb2cf0GYubMlwWM2XD0UWL8Zhz1z0RfimJd3oKg";
    private const string Nonce = "a541f48f-e31c-4244-9b10-86af3150d454";
    private static readonly byte[] OpenIdTranscript = SessionTranscript.ForRedirect("redirect_uri:" + ResponseUri, Nonce, null, ResponseUri);

    private static byte[] Read(string folder, string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", folder, name));

    private sealed class NoProofs : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = ["longfellow-libzk-v1_6_1_4096_2945_137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6"];
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => throw new InvalidOperationException("No proof was sent.");
    }

    private static AnswerChecker Checker(TestClock clock, InMemoryTransactionStore used) => new(new StaticTrustSource(new TrustSnapshot([], [])
    {
        AuthorityIssuers = [new AuthorityIssuer(EuIssuerId, new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, [Authority])],
        AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(clock), Warn = _ => { } },
    }), clock, new NoProofs(), new UsedCredentials(used, "shop.example"));

    private static Task<ProofResult> CheckDcApiAsync(AnswerChecker checker, byte[]? transcript = null, bool allowPlain = true) =>
        checker.CheckIsoAsync(Over18, transcript ?? DcApiTranscript, DcApiResponse, relayProtected: true, TestContext.Current.CancellationToken, allowPlain);

    private static Task<ProofResult> CheckOpenIdAsync(AnswerChecker checker, byte[]? transcript = null) =>
        checker.CheckTokenAsync(Over18, transcript ?? OpenIdTranscript, JsonElement.Parse(new JsonObject { ["proof"] = new JsonArray(Base64Url.Encode(OpenIdResponse)) }.ToJsonString()),
            relayProtected: false, TestContext.Current.CancellationToken, plainOnly: true);

    [Fact]
    public void Our_transcripts_are_the_examples()
    {
        Assert.Equal("83f6f682714f70656e494434565048616e646f76657258205d5454853ef21216f8c5dfe774aeb35029cf2e860bbe59aaf79afce879897331", Convert.ToHexStringLower(OpenIdTranscript));
        Assert.Equal("83f6f68265646361706958204a292708fcf38ad55a7969f1c97ead9decf7756b7e9d8cfee942fe9f31b8db0a", Convert.ToHexStringLower(DcApiTranscript));
    }

    [Fact]
    public async Task The_digital_credentials_api_example_is_accepted_once()
    {
        var clock = new TestClock(At);
        var checker = Checker(clock, new InMemoryTransactionStore(clock));
        var result = await CheckDcApiAsync(checker);
        Assert.Equal((ProofFailure.None, MdocClaim.AgeOver18, EuIssuerId), (result.Failure, Assert.Single(result.Facts).Claim, result.Facts[0].IssuerId));
        Assert.Equal(ProofFailure.AlreadyUsed, (await CheckDcApiAsync(checker)).Failure); // Single-use.
    }

    [Fact]
    public async Task The_openid4vp_example_is_accepted_once()
    {
        var clock = new TestClock(At);
        var checker = Checker(clock, new InMemoryTransactionStore(clock));
        var result = await CheckOpenIdAsync(checker);
        Assert.Equal((ProofFailure.None, EuIssuerId), (result.Failure, Assert.Single(result.Facts).IssuerId));
        Assert.Equal(ProofFailure.AlreadyUsed, (await CheckOpenIdAsync(checker)).Failure);
    }

    /// <summary>(control) So that the tests above do not pass by accident.</summary>
    [Fact]
    public async Task The_examples_are_refused_with_another_transcript_after_they_end_or_where_a_proof_was_required()
    {
        var clock = new TestClock(At);
        var checker = Checker(clock, new InMemoryTransactionStore(clock));
        Assert.Equal(ProofFailure.InvalidProof, (await CheckDcApiAsync(checker, OpenIdTranscript)).Failure);
        Assert.Equal(ProofFailure.InvalidProof, (await CheckOpenIdAsync(checker, DcApiTranscript)).Failure);
        // Today, at the dates of the credentials' own.
        clock.Now = DateTimeOffset.Parse("2026-05-06T00:05:01Z", CultureInfo.InvariantCulture);
        Assert.Equal(ProofFailure.NotValidNow, (await CheckDcApiAsync(checker)).Failure);
        clock.Now = At;
        // A request for a proof only reads zkDocuments, as before.
        Assert.Equal(ProofFailure.Malformed, (await CheckDcApiAsync(checker, allowPlain: false)).Failure);
        Assert.Equal(ProofFailure.None, (await CheckDcApiAsync(checker)).Failure); // Nothing above used it up.
    }

    [Fact]
    public async Task Our_own_issuers_and_another_authority_do_not_make_the_example_trusted()
    {
        var clock = new TestClock(At);
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([new(new IssuerDescription("https://id.example", 2, [TestKeys.IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], [])),
            clock, new NoProofs(), new UsedCredentials(new InMemoryTransactionStore(clock), "shop.example"));
        Assert.Equal(ProofFailure.UntrustedIssuer, (await CheckDcApiAsync(checker)).Failure);
    }
}
