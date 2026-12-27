using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// A real answer from the EU's age verification app, a debug build of release 2026.11-1, on 28 December 2026. It answered our sample site's request
/// through Chrome's Digital Credentials API, with <c>org-iso-mdoc</c>. Its credential came from the EU's test issuer, with no personal data.
/// In vectors/eu-age-app, <c>response.cbor</c> is the answer after the site decrypted it, and <c>transcript.cbor</c> the session transcript of that request.
/// ZeroProofly.Longfellow.Tests checks the same proof's mathematics, from <c>eu-age-app.json</c>. See design/eu-age-trust.md.
/// </summary>
public class EuAgeAppTests
{
    private static readonly byte[] Response = Read("response.cbor");
    private static readonly byte[] Transcript = Read("transcript.cbor");
    private static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);
    private static readonly DateTimeOffset AnsweredAt = DateTimeOffset.Parse("2026-12-27T20:36:48Z", CultureInfo.InvariantCulture);

    /// <summary>"Age Verification DS - 003", from the EU reference issuer, which is on the EU's test list of age issuers.</summary>
    private const string SignerSha256 = "73cef758f3486965cd84679380c5dc02a4b0cce4686fb46e8baf6fbc9ce60476";

    private static byte[] Read(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "eu-age-app", name));

    private static ZeroKnowledgeResponse Answer() => Assert.Single(ZeroKnowledgeResponse.ParseAll(Response, 1));

    /// <summary>The circuits that ZeroProofly.Longfellow accepts, newest first, as a site asks for them. Says that every proof holds, and counts them.</summary>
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

    [Fact]
    public void The_session_transcript_is_the_one_that_the_eu_profile_describes()
    {
        // [null, null, ["dcapi", 32 bytes]], as in the EU's Annex A, section A.11.
        Assert.Equal(44, Transcript.Length);
        Assert.Equal(Convert.FromHexString("83f6f6826564636170695820"), Transcript[..12]);
    }

    [Fact]
    public void Its_answer_reads_as_one_proof_of_over_18_with_the_newest_circuit()
    {
        var proof = Answer();
        Assert.Equal((new Circuits().SystemIds[0], MdocClaim.AgeOver18, true, AnsweredAt, 360_372),
            (proof.SystemId, proof.Claim, proof.IsTrue, proof.Time, proof.Proof.Length));
    }

    /// <summary>So that the two tests of this answer, here and in ZeroProofly.Longfellow.Tests, cannot drift apart.</summary>
    [Fact]
    public void It_is_the_same_proof_that_the_longfellow_tests_check()
    {
        var answer = Answer();
        using var signer = X509CertificateLoader.LoadCertificate(answer.CertificateDer);
        using var key = signer.GetECDsaPublicKey()!;
        var point = key.ExportParameters(false).Q;
        var stored = JsonSerializer.Deserialize<ZeroKnowledgeProof>(Read("proof.json"))!;
        Assert.Equal(new ZeroKnowledgeProof(answer.SystemId, answer.Claim, answer.Timestamp, [.. point.X!, .. point.Y!], Transcript, answer.Proof), stored, new ProofComparer());
    }

    private sealed class ProofComparer : IEqualityComparer<ZeroKnowledgeProof>
    {
        public bool Equals(ZeroKnowledgeProof? a, ZeroKnowledgeProof? b) => a is not null && b is not null && a.SystemId == b.SystemId && a.Claim == b.Claim
            && a.Timestamp == b.Timestamp && a.IssuerKey.SequenceEqual(b.IssuerKey) && a.SessionTranscript.SequenceEqual(b.SessionTranscript) && a.Proof.SequenceEqual(b.Proof);

        public int GetHashCode(ZeroKnowledgeProof proof) => proof.SystemId.GetHashCode(StringComparison.Ordinal);
    }

    [Fact]
    public void Its_credential_is_signed_by_the_eu_reference_issuers_test_certificate()
    {
        var der = Answer().CertificateDer;
        using var signer = X509CertificateLoader.LoadCertificate(der);
        Assert.Equal(("Age Verification DS - 003", "Age Verification Issuer CA 01", SignerSha256),
            (signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false), signer.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
             Convert.ToHexStringLower(SHA256.HashData(der))));
    }

    public static TheoryData<string> Trusts => ["no issuer", "our own age issuer and others"];

    /// <summary>
    /// When ZeroProofly can trust the EU's issuers, this test must change. Until then, a site must refuse the answer before the mathematics, also when it
    /// trusts another issuer for the same fact.
    /// </summary>
    [Theory, MemberData(nameof(Trusts))]
    public async Task A_site_reads_all_of_it_and_refuses_it_because_it_does_not_trust_the_eus_issuers(string trusts)
    {
        var circuits = new Circuits();
        var snapshot = trusts == "no issuer" ? new TrustSnapshot([], []) : new Site().Trust;
        var checker = new AnswerChecker(new StaticTrustSource(snapshot), new TestClock(AnsweredAt), circuits);
        var result = await checker.CheckIsoAsync(Over18, Transcript, Response, relayProtected: true, TestContext.Current.CancellationToken);
        Assert.Equal((ProofFailure.UntrustedIssuer, false, 0, 0), (result.Failure, result.IsValid, result.Facts.Count, circuits.Asked));
    }

    /// <summary>(control) The same answer is refused for another reason if it has been damaged, so the test above does not pass by accident.</summary>
    [Fact]
    public async Task A_damaged_copy_is_refused_as_malformed()
    {
        var damaged = Response.ToArray();
        damaged[0] ^= 0x20; // The map at the start becomes something else.
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([], [])), new TestClock(AnsweredAt), new Circuits());
        Assert.Equal(ProofFailure.Malformed, (await checker.CheckIsoAsync(Over18, Transcript, damaged, relayProtected: true, TestContext.Current.CancellationToken)).Failure);
    }

    [Fact]
    public async Task A_site_that_asks_for_another_fact_refuses_it()
    {
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([], [])), new TestClock(AnsweredAt), new Circuits());
        var result = await checker.CheckIsoAsync(ProofPolicy.Require(MdocClaim.AgeOver18 with { Element = "age_over_21" }), Transcript, Response, relayProtected: true, TestContext.Current.CancellationToken);
        Assert.Equal(ProofFailure.WrongClaim, result.Failure);
    }
}
