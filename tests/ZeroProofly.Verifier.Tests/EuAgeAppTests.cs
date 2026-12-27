using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// A real answer from the EU's age verification app, a debug build of release 2026.11-1, on 28 December 2026. It answered our sample site's request
/// through Chrome's Digital Credentials API, with <c>org-iso-mdoc</c>. Its credential came from the EU's test issuer, with no personal data.
/// In vectors/eu-age-app, <c>response.cbor</c> is the answer after the site decrypted it, and <c>transcript.cbor</c> the session transcript of that request.
/// ZeroProofly.Longfellow.Tests checks the same proof's mathematics. See design/eu-age-trust.md.
/// </summary>
public class EuAgeAppTests
{
    private static readonly byte[] Response = Read("response.cbor");
    private static readonly byte[] Transcript = Read("transcript.cbor");
    private static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);

    private static byte[] Read(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "eu-age-app", name));

    /// <summary>The circuits that ZeroProofly.Longfellow accepts, newest first, as a site asks for them.</summary>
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
        Assert.Equal(Convert.FromHexString("83f6f68265646361706958"), Transcript[..11]);
        Assert.Equal(0x20, Transcript[11]);
    }

    [Fact]
    public void Its_answer_reads_as_one_proof_of_over_18_with_the_newest_circuit()
    {
        var proof = Assert.Single(ZeroKnowledgeResponse.ParseAll(Response, 1));
        Assert.Equal((new Circuits().SystemIds[0], MdocClaim.AgeOver18, true, "2026-12-27T20:36:48Z", 360_372),
            (proof.SystemId, proof.Claim, proof.IsTrue, proof.Timestamp, proof.Proof.Length));
    }

    /// <summary>The EU reference issuer's authority, which is on the EU's test list of age issuers.</summary>
    [Fact]
    public void Its_credential_is_signed_under_the_eu_reference_issuers_authority()
    {
        using var signer = X509CertificateLoader.LoadCertificate(Assert.Single(ZeroKnowledgeResponse.ParseAll(Response, 1)).CertificateDer);
        Assert.Equal(("Age Verification DS - 003", "Age Verification Issuer CA 01"),
            (signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false), signer.GetNameInfo(X509NameType.SimpleName, forIssuer: true)));
    }

    /// <summary>When ZeroProofly can trust the EU's issuers, this test must change. Until then, a site must refuse the answer, and before the mathematics.</summary>
    [Fact]
    public async Task A_site_reads_all_of_it_and_refuses_it_because_it_does_not_trust_the_eus_issuers()
    {
        var circuits = new Circuits();
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([], [])), TimeProvider.System, circuits);
        var result = await checker.CheckIsoAsync(Over18, Transcript, Response, relayProtected: true, TestContext.Current.CancellationToken);
        Assert.Equal((ProofFailure.UntrustedIssuer, 0), (result.Failure, circuits.Asked));
    }

    /// <summary>(control) The same answer is refused for another reason if it has been damaged, so the test above does not pass by accident.</summary>
    [Fact]
    public async Task A_damaged_copy_is_refused_as_malformed()
    {
        var damaged = Response.ToArray();
        damaged[0] ^= 0x20; // The map at the start becomes something else.
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([], [])), TimeProvider.System, new Circuits());
        Assert.Equal(ProofFailure.Malformed, (await checker.CheckIsoAsync(Over18, Transcript, damaged, relayProtected: true, TestContext.Current.CancellationToken)).Failure);
    }

    [Fact]
    public async Task A_site_that_asks_for_another_fact_refuses_it()
    {
        var checker = new AnswerChecker(new StaticTrustSource(new TrustSnapshot([], [])), TimeProvider.System, new Circuits());
        var result = await checker.CheckIsoAsync(ProofPolicy.Require(MdocClaim.AgeOver18 with { Element = "age_over_21" }), Transcript, Response, relayProtected: true, TestContext.Current.CancellationToken);
        Assert.Equal(ProofFailure.WrongClaim, result.Failure);
    }
}
