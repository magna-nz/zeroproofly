using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;

namespace ZeroProofly.Verifier.Tests;

/// <summary>What an answer can prove. Each check is made to fail alone, with everything else valid.</summary>
public class AnswerTests
{
    private readonly TestVerifier _site = new();

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_good_proof_says_only_what_was_asked(bool encrypt)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypt };
        var asked = await _site.AskAsync();
        var result = await _site.CompleteAsync(Asked.Code(await asked.SendAsync(await asked.ProveAsync())));
        Assert.True(result.IsValid);
        Assert.True(result.RelayProtected);
        Assert.Equal([new ProvedFact(MdocClaim.AgeOver18, TestVerifier.IssuerId)], result.Facts);
        Assert.Equal(["Failure", "Facts", "RelayProtected", "IsValid"], typeof(ProofResult).GetProperties().Select(p => p.Name));
        Assert.Equal(["Claim", "IssuerId"], typeof(ProvedFact).GetProperties().Select(p => p.Name));
    }

    [Fact]
    public async Task A_proof_from_another_device_is_marked()
    {
        var asked = await _site.AskAsync(flow: ProofFlow.OtherDevice);
        var reply = await asked.SendAsync(await asked.ProveAsync());
        Assert.Equal((200, "{}"), (reply.Status, reply.Body));
        var result = await _site.CompleteAsync(null);
        Assert.True(result.IsValid);
        Assert.False(result.RelayProtected);
    }

    private async Task AssertResultAsync(ProofFailure expected, ProtocolReply reply, ProofPolicy? policy = null)
    {
        var result = await _site.CompleteAsync(Asked.Code(reply), policy);
        Assert.Equal((expected, expected == ProofFailure.None), (result.Failure, result.IsValid));
        if (!result.IsValid) Assert.Empty(result.Facts);
        Assert.True(result.RelayProtected);
    }

    [Fact]
    public async Task Only_the_exact_certificates_on_the_list_are_trusted()
    {
        // The same key, name and type, in another certificate.
        var lookalike = await Certificates.CreateIssuerAsync(TestKeys.Issuer, "Test issuer", MdocClaim.AgeOver18.DocType, TestKeys.NotBefore, TestKeys.NotAfter.AddDays(1));
        foreach (var trust in new[] { TestVerifier.Trusting(lookalike, MdocClaim.AgeOver18), TestVerifier.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18 with { Element = "age_over_21" }), new TrustSnapshot([], []) })
        {
            _site.Trust = trust;
            var asked = await _site.AskAsync();
            await AssertResultAsync(ProofFailure.UntrustedIssuer, await asked.SendAsync(await asked.ProveAsync()));
        }
    }

    [Fact]
    public async Task A_credential_signed_before_a_replacement_started_is_still_accepted()
    {
        var other = await Certificates.CreateIssuerAsync(TestKeys.Site, "Newer", MdocClaim.AgeOver18.DocType, TestKeys.NotBefore.AddDays(7), TestKeys.NotAfter);
        _site.Trust = new([new Core.TrustedIssuer(new IssuerDescription(TestVerifier.IssuerId, 2, [other, TestKeys.IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);
        _site.Clock.Now += TimeSpan.FromDays(8);
        _site.Keys = new([new CertifiedKey(TestKeys.Site, _site.Keys.Keys[0].CertificateDer)], []);
        var asked = await _site.AskAsync();
        await AssertResultAsync(ProofFailure.None, await asked.SendAsync(await asked.ProveAsync()));
    }

    [Fact]
    public async Task Without_a_trust_list_nothing_is_valid()
    {
        foreach (var failure in new Exception[] { new TrustUnavailableException("down"), new HttpRequestException(), new TaskCanceledException() })
        {
            _site.TrustFailure = failure;
            var asked = await _site.AskAsync();
            await AssertResultAsync(ProofFailure.TrustUnavailable, await asked.SendAsync(await asked.ProveAsync()));
        }
    }

    [Theory]
    [InlineData("2026-12-20T23:59:59Z", ProofFailure.UntrustedIssuer)] // The issuer's certificate has not started either.
    [InlineData("2026-12-21T00:00:00Z", ProofFailure.None)]
    [InlineData("2027-01-10T23:59:59Z", ProofFailure.None)]
    [InlineData("2027-01-11T00:00:00Z", ProofFailure.InvalidProof)] // The dates are hidden, so only the proof can fail.
    public async Task A_credential_works_from_its_first_second_until_its_last(string time, ProofFailure expected)
    {
        // A site certificate that is good for all of these times.
        _site.Keys = new([new CertifiedKey(TestKeys.Site, await Certificates.CreateVerifierAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore.AddDays(-7), TestKeys.NotAfter))], []);
        _site.Clock.Now = DateTimeOffset.Parse(time);
        var asked = await _site.AskAsync();
        await AssertResultAsync(expected, await asked.SendAsync(await asked.ProveAsync()));
    }

    public static TheoryData<string, ProofFailure> Tokens => new()
    {
        { "null", ProofFailure.Malformed }, { "[]", ProofFailure.Malformed }, { "\"x\"", ProofFailure.Malformed }, { "{}", ProofFailure.WrongClaim },
        { """{"proof":"RESPONSE"}""", ProofFailure.Malformed }, { """{"proof":[]}""", ProofFailure.Malformed }, { """{"proof":[1]}""", ProofFailure.Malformed },
        { """{"proof":["RESPONSE","RESPONSE"]}""", ProofFailure.SeveralCredentials }, { """{"proof":["RESPONSE="]}""", ProofFailure.Malformed }, { """{"proof":[""]}""", ProofFailure.Malformed },
        { """{"proof":["RESPONSE",1]}""", ProofFailure.Malformed }, { """{"proof":["RESPONSE",""]}""", ProofFailure.SeveralCredentials },
        { """{"other":["RESPONSE"]}""", ProofFailure.WrongClaim }, { """{"f0":["RESPONSE"]}""", ProofFailure.WrongClaim }, { """{"proof":["RESPONSE"],"more":["RESPONSE"]}""", ProofFailure.WrongClaim },
        { """{"proof":["RESPONSE"]}""", ProofFailure.None },
    };

    [Theory, MemberData(nameof(Tokens))]
    public async Task The_token_must_have_exactly_the_right_shape(string token, ProofFailure expected)
    {
        foreach (var encrypt in new[] { true, false })
        {
            _site.Options = _site.Options with { EncryptAnswers = encrypt };
            var site = new TestVerifier { Options = _site.Options };
            var asked = await site.AskAsync();
            var text = token.Replace("RESPONSE", Base64Url.Encode(await asked.ProveAsync()));
            var form = encrypt
                ? asked.Form(JsonNode.Parse(text))
                : new() { ["state"] = asked.Text("state"), ["vp_token"] = text };
            Assert.Equal(expected, (await site.CompleteAsync(Asked.Code(await asked.PostAsync(form)))).Failure);
        }
    }

    [Fact]
    public async Task Every_changed_bit_and_every_cut_is_refused()
    {
        _site.Options = _site.Options with { EncryptAnswers = false };
        var random = new Random(3);
        var length = (await (await _site.AskAsync()).ProveAsync()).Length;
        Assert.InRange(length, 1000, 4000);
        for (var index = 0; index < length - 4; index++) // The length can differ by a few bytes.
        {
            var asked = await _site.AskAsync();
            var response = await asked.ProveAsync(device: TestKeys.Device);
            response = index % 4 == 3 ? response[..index] : TestKeys.Flip(response, index, random.Next(8));
            Assert.False((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(response)))).IsValid, $"byte {index}");
        }
    }

    [Fact]
    public async Task Random_answers_are_refused()
    {
        var random = new Random(5);
        for (var i = 0; i < 200; i++)
        {
            var bytes = new byte[random.Next(300)];
            random.NextBytes(bytes);
            var asked = await _site.AskAsync();
            Assert.Equal(400, (await asked.PostBytesAsync(bytes)).Status);
            Assert.False((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(bytes)))).IsValid);
        }
    }
}

public class SeveralFactsTests
{
    private static readonly ProofPolicy Both = ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member);
    private static readonly ProofPolicy Either = ProofPolicy.AnyOf(Both, ProofPolicy.Require(TestVerifier.Resident));
    private readonly TestVerifier _site = new();

    private async Task<ProofResult> SendAsync(ProofPolicy policy, Func<Asked, Task<(string, byte[])[]>> make)
    {
        var asked = await _site.AskAsync(policy);
        return await _site.CompleteAsync(Asked.Code(await asked.SendAsync(Asked.Token(await make(asked)))), policy);
    }

    [Fact]
    public async Task Every_fact_of_a_group_is_proved()
    {
        var result = await SendAsync(Both, async a => [("f0", await a.ProveAsync()), ("f1", await a.ProveAsync(TestVerifier.Member))]);
        Assert.True(result.IsValid);
        Assert.Equal([MdocClaim.AgeOver18, TestVerifier.Member], result.Facts.Select(f => f.Claim));
    }

    [Fact]
    public async Task Either_group_is_enough_and_the_result_says_which()
    {
        var first = await SendAsync(Either, async a => [("f1", await a.ProveAsync(TestVerifier.Member)), ("f0", await a.ProveAsync())]);
        Assert.Equal([MdocClaim.AgeOver18, TestVerifier.Member], first.Facts.Select(f => f.Claim));
        var second = await SendAsync(Either, async a => [("f2", await a.ProveAsync(TestVerifier.Resident))]);
        Assert.Equal([TestVerifier.Resident], second.Facts.Select(f => f.Claim));
    }

    [Fact]
    public async Task Part_of_a_group_or_more_than_one_group_is_refused()
    {
        foreach (var ids in new[] { "f0", "f1", "f0 f2", "f0 f1 f2", "proof", "" })
        {
            var result = await SendAsync(Either, async a => await Task.WhenAll(ids.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Select(async id => (id, await a.ProveAsync(id switch { "f1" => TestVerifier.Member, "f2" => TestVerifier.Resident, _ => MdocClaim.AgeOver18 })))));
            Assert.Equal(ProofFailure.WrongClaim, result.Failure);
        }
    }

    [Fact]
    public async Task Facts_in_each_others_place_are_refused() => Assert.Equal(ProofFailure.WrongClaim,
        (await SendAsync(Both, async a => [("f1", await a.ProveAsync()), ("f0", await a.ProveAsync(TestVerifier.Member))])).Failure);

    [Fact]
    public async Task One_bad_fact_spoils_the_rest()
    {
        for (var bad = 0; bad < 2; bad++)
        {
            var result = await SendAsync(Both, async a =>
            [
                ("f0", await a.ProveAsync(transcript: bad == 0 ? ResponseBuilder.Transcript : null)),
                ("f1", await a.ProveAsync(TestVerifier.Member, transcript: bad == 1 ? ResponseBuilder.Transcript : null)),
            ]);
            Assert.Equal(ProofFailure.InvalidProof, result.Failure);
            Assert.Empty(result.Facts);
        }
        _site.Trust = TestVerifier.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await SendAsync(Both, async a => [("f0", await a.ProveAsync()), ("f1", await a.ProveAsync(TestVerifier.Member))])).Failure);
    }

    [Fact]
    public async Task Each_fact_names_its_own_issuer()
    {
        var result = await SendAsync(Both, async a => [("f0", await a.ProveAsync()), ("f1", await a.ProveAsync(TestVerifier.Member))]);
        Assert.Equal([new(MdocClaim.AgeOver18, TestVerifier.IssuerId), new(TestVerifier.Member, TestVerifier.ClubId)], result.Facts);
    }

    /// <summary>A proof cannot say which type it came from. So only the key of the issuer that is trusted for a fact can prove it, even with the same words in it.</summary>
    [Fact]
    public async Task An_issuer_cannot_prove_a_fact_of_another_type()
    {
        var clubsAge = MdocClaim.AgeOver18 with { DocType = TestVerifier.Member.DocType, Namespace = TestVerifier.Member.Namespace };
        var device = new SoftwareSigningKey(TestKeys.Seed(80));
        var credential = await IssuerSigned.CreateAsync(TestVerifier.Club, clubsAge, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        foreach (var (certificate, expected) in new[] { (TestVerifier.Club.CertificateDer, ProofFailure.UntrustedIssuer), (TestKeys.IssuerCertificate, ProofFailure.InvalidProof) })
        {
            var asked = await _site.AskAsync();
            var answer = await PretendProofs.CreateAsync(credential, device, MdocClaim.AgeOver18, certificate, asked.Transcript, TestKeys.Now);
            Assert.Equal(expected, (await _site.CompleteAsync(Asked.Code(await asked.SendAsync(answer)))).Failure);
        }
    }
}
