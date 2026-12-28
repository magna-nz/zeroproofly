using System.Collections.Specialized;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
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

/// <summary>The EU's ways of asking: its profile of OpenID4VP, and <c>org-iso-mdoc</c> that also takes a credential without a proof (SPEC.md sections 7 and 13).</summary>
public class EuAgeRequestTests
{
    private static readonly TestAgeAuthority Eu = new("eu-av:XX:test", new TestClock(TestKeys.Now));

    /// <summary>A site that trusts the EU's test authority for over 18, and our own issuers as before.</summary>
    private static TestVerifier EuTestVerifier(bool ownAgeIssuer = true)
    {
        var site = new TestVerifier { Options = new TestVerifier().Options with { Origin = BrowserAsked.Origin } };
        var own = ownAgeIssuer ? site.Trust.Issuers : [.. site.Trust.Issuers.Where(i => i.Issuer.IssuerId != TestVerifier.IssuerId)];
        site.Trust = site.Trust with
        {
            Issuers = own,
            AuthorityIssuers = [Eu.Issuer()],
            AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(site.Clock), Warn = _ => { } },
        };
        return site;
    }

    private static NameValueCollection Query(ProofRequest request) => HttpUtility.ParseQueryString(new Uri(request.Link).Query);

    private static async Task<(NameValueCollection Query, byte[] Transcript)> AskAsync(TestVerifier site, ProofFlow flow = ProofFlow.SameDevice)
    {
        var query = Query(await site.Verifier.CreateEuAgeRequestAsync(TestVerifier.Session, TestVerifier.Over18, flow));
        return (query, SessionTranscript.ForRedirect(query["client_id"]!, query["nonce"]!, null, query["response_uri"]!));
    }

    private static async Task<byte[]> ShowAsync(byte[] transcript, SoftwareSigningKey? device = null, byte[]? credential = null)
    {
        device ??= new SoftwareSigningKey(P256.GeneratePrivateKey());
        credential ??= Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, AuthorityCredentials.Dates(TestKeys.Now));
        return AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, transcript)]);
    }

    private static Task<ProtocolReply> PostAsync(TestVerifier site, NameValueCollection query, Dictionary<string, string> form) =>
        site.Verifier.ReceiveAnswerAsync(query["response_uri"]!.Split('/')[^1], "application/x-www-form-urlencoded", Asked.Encode(form));

    private static Dictionary<string, string> Form(NameValueCollection query, byte[] response) =>
        new() { ["vp_token"] = Asked.Token(("proof", response)).ToJsonString(), ["state"] = query["state"]! };

    [Fact]
    public async Task The_link_is_the_eus_profile_of_openid4vp()
    {
        var site = EuTestVerifier();
        var request = await site.Verifier.CreateEuAgeRequestAsync(TestVerifier.Session, TestVerifier.Over18, ProofFlow.SameDevice);
        Assert.StartsWith("av://?", request.Link);
        var query = Query(request);
        Assert.Equal(["response_type", "response_mode", "client_id", "response_uri", "dcql_query", "nonce", "state"], query.AllKeys);
        Assert.Equal(("vp_token", "direct_post"), (query["response_type"], query["response_mode"]));
        var responseUri = query["response_uri"]!;
        Assert.StartsWith("https://shop.example/zeroproofly/response/", responseUri);
        Assert.Equal("redirect_uri:" + responseUri, query["client_id"]);
        Assert.Equal(43, query["nonce"]!.Length);
        Assert.Equal("""{"credentials":[{"id":"proof","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.av.1"},"claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}]}""",
            query["dcql_query"]);
        Assert.Equal(0, (await site.Verifier.GetRequestObjectAsync(responseUri.Split('/')[^1])).Status - 404); // Nothing to fetch: the link holds it all.
    }

    public static TheoryData<string> NotEuFacts => ["our own fact", "no authority", "two facts", "two options", "an authority for another age"];

    [Theory, MemberData(nameof(NotEuFacts))]
    public async Task The_link_is_only_for_one_age_fact_that_an_authority_is_trusted_for(string problem)
    {
        var site = EuTestVerifier();
        var over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };
        var policy = problem switch
        {
            "our own fact" => ProofPolicy.Require(TestVerifier.Member),
            "two facts" => ProofPolicy.AllOf(MdocClaim.AgeOver18, over21),
            "two options" => ProofPolicy.AnyOf(TestVerifier.Over18, ProofPolicy.Require(over21)),
            "an authority for another age" => ProofPolicy.Require(over21),
            _ => TestVerifier.Over18,
        };
        if (problem == "no authority") site = new TestVerifier();
        if (problem == "two facts" || problem == "two options") site.Trust = site.Trust with { AuthorityIssuers = [Eu.Issuer(MdocClaim.AgeOver18, over21)] };
        await Assert.ThrowsAsync<InvalidOperationException>(() => site.Verifier.CreateEuAgeRequestAsync(TestVerifier.Session, policy, ProofFlow.SameDevice));
        Assert.Equal(0, site.Store.Added);
    }

    [Theory]
    [InlineData(ProofFlow.SameDevice)]
    [InlineData(ProofFlow.OtherDevice)]
    public async Task A_credential_shown_for_the_link_is_accepted_once(ProofFlow flow)
    {
        var site = EuTestVerifier();
        var (query, transcript) = await AskAsync(site, flow);
        var form = Form(query, await ShowAsync(transcript));
        var reply = await PostAsync(site, query, form);
        var result = flow == ProofFlow.SameDevice ? await site.CompleteAsync(Asked.Code(reply)) : await site.CompleteAsync(null);
        Assert.Equal((ProofFailure.None, Eu.IssuerId, flow == ProofFlow.SameDevice), (result.Failure, Assert.Single(result.Facts).IssuerId, result.RelayProtected));
        Assert.Equal(400, (await PostAsync(site, query, form)).Status); // The request is used up.
    }

    [Fact]
    public async Task The_answer_must_have_the_state_be_unencrypted_and_come_in_time()
    {
        var site = EuTestVerifier();
        var (query, transcript) = await AskAsync(site);
        var response = await ShowAsync(transcript);
        Assert.Equal(400, (await PostAsync(site, query, Form(query, response).Where(f => f.Key != "state").ToDictionary())).Status);
        var wrongState = Form(query, response);
        wrongState["state"] = "x";
        Assert.Equal(400, (await PostAsync(site, query, wrongState)).Status);
        var key = AnswerEncryption.CreateKey();
        var encrypted = new Dictionary<string, string> { ["response"] = AnswerEncryption.Encrypt(JsonElement.Parse(key.PublicJwk.ToJsonString()), [.. "{}"u8]) };
        Assert.Equal(400, (await PostAsync(site, query, encrypted)).Status);
        site.Clock.Now += TimeSpan.FromMinutes(3); // After the request's 2 minutes.
        Assert.Equal(400, (await PostAsync(site, query, Form(query, response))).Status);
    }

    [Fact]
    public async Task The_link_takes_only_a_credential_and_only_for_its_own_transcript()
    {
        var site = EuTestVerifier();
        var (query, transcript) = await AskAsync(site);
        var signedTranscript = SessionTranscript.ForRedirect("x509_san_dns:shop.example", query["nonce"]!, null, query["response_uri"]!);
        Assert.Equal(ProofFailure.InvalidProof, (await site.CompleteAsync(Asked.Code(await PostAsync(site, query, Form(query, await ShowAsync(signedTranscript)))))).Failure);

        // A zero-knowledge proof, for the right transcript, was not asked for.
        (query, transcript) = await AskAsync(site);
        var proof = await new Asked(site, "", "", null!).ProveAsync(transcript: transcript);
        Assert.Equal(ProofFailure.ProfileViolation, (await site.CompleteAsync(Asked.Code(await PostAsync(site, query, Form(query, proof))))).Failure);
    }

    [Fact]
    public async Task A_new_request_replaces_the_links()
    {
        var site = EuTestVerifier();
        var (query, transcript) = await AskAsync(site);
        await site.AskAsync();
        Assert.Equal(400, (await PostAsync(site, query, Form(query, await ShowAsync(transcript)))).Status);
    }

    [Fact]
    public async Task Our_signed_link_still_takes_only_proofs()
    {
        var site = EuTestVerifier();
        site.Options = site.Options with { EncryptAnswers = false };
        var asked = await site.AskAsync();
        var result = await site.CompleteAsync(Asked.Code(await asked.SendAsync(await ShowAsync(asked.Transcript))));
        Assert.Equal(ProofFailure.Malformed, result.Failure);
    }

    /// <summary>Every entry of <c>docRequests</c>, in order, and whether it requires a proof.</summary>
    private static bool[] ZkRequired(BrowserAsked asked)
    {
        var request = CborNode.Decode(Base64Url.Decode(asked.Data(BrowserAsked.Iso).GetProperty("deviceRequest").GetString()!));
        var entries = request.Children[request.Keys.FindIndex(k => k.AsSpan().SequenceEqual(Cbor.Text("docRequests")))];
        return [.. entries.Children.Select(entry => entry.All().Single(n => n.Path.EndsWith("/zkRequest/zkRequired", StringComparison.Ordinal)).Encode() switch
        {
            [0xf5] => true,
            [0xf4] => false,
            _ => throw new InvalidOperationException(),
        })];
    }

    [Fact]
    public async Task The_browsers_request_allows_a_credential_only_for_facts_that_an_authority_is_trusted_for()
    {
        var site = EuTestVerifier();
        var over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };
        Assert.Equal((bool[])[false], ZkRequired(await BrowserAsked.AskAsync(site)));
        Assert.Equal((bool[])[true], ZkRequired(await BrowserAsked.AskAsync(site, ProofPolicy.Require(TestVerifier.Member))));
        Assert.Equal((bool[])[true, true], ZkRequired(await BrowserAsked.AskAsync(site, ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member))));
        // Two ages, the authority trusted for one of them only, and then for both.
        Assert.Equal((bool[])[true, true], ZkRequired(await BrowserAsked.AskAsync(site, ProofPolicy.AllOf(MdocClaim.AgeOver18, over21))));
        site.Trust = site.Trust with { AuthorityIssuers = [Eu.Issuer(MdocClaim.AgeOver18, over21)] };
        Assert.Equal((bool[])[false, false], ZkRequired(await BrowserAsked.AskAsync(site, ProofPolicy.AllOf(MdocClaim.AgeOver18, over21))));
        Assert.Equal((bool[])[false, false], ZkRequired(await BrowserAsked.AskAsync(site, ProofPolicy.AllOf(over21, MdocClaim.AgeOver18))));
        var plain = new TestVerifier { Options = site.Options };
        Assert.Equal((bool[])[true], ZkRequired(await BrowserAsked.AskAsync(plain)));
        site.TrustFailure = new TrustUnavailableException("down");
        Assert.Equal((bool[])[true], ZkRequired(await BrowserAsked.AskAsync(site)));
    }

    [Fact]
    public async Task The_browsers_iso_answer_may_be_a_credential_only_where_its_request_allowed_one()
    {
        var site = EuTestVerifier();
        var asked = await BrowserAsked.AskAsync(site);
        var response = await ShowAsync(asked.Transcript(BrowserAsked.Iso));
        var result = await asked.ResultAsync(asked.IsoBody(response));
        Assert.Equal((ProofFailure.None, Eu.IssuerId, true), (result.Failure, Assert.Single(result.Facts).IssuerId, result.RelayProtected));

        // Asked when the site did not yet trust the authority, so a proof was required.
        site = EuTestVerifier();
        var authorities = site.Trust;
        site.Trust = new TestVerifier().Trust;
        asked = await BrowserAsked.AskAsync(site);
        site.Trust = authorities;
        Assert.Equal(ProofFailure.Malformed, (await asked.ResultAsync(asked.IsoBody(await ShowAsync(asked.Transcript(BrowserAsked.Iso))))).Failure);

        // (control) A proof still works where a credential would have done.
        site = EuTestVerifier();
        asked = await BrowserAsked.AskAsync(site);
        Assert.True((await asked.ResultAsync(await asked.AnswerAsync(BrowserAsked.Iso))).IsValid);
    }

    [Fact]
    public async Task The_browsers_signed_request_takes_only_proofs()
    {
        var site = EuTestVerifier();
        site.Options = site.Options with { EncryptAnswers = false };
        var asked = await BrowserAsked.AskAsync(site);
        var body = asked.OpenIdBody(Asked.Token(("proof", await ShowAsync(asked.Transcript(BrowserAsked.Signed)))));
        Assert.Equal(ProofFailure.Malformed, (await asked.ResultAsync(body)).Failure);
    }

    [Fact]
    public async Task A_link_uses_the_eus_profile_only_where_no_issuer_of_ours_could_answer()
    {
        Assert.True(await EuTestVerifier(ownAgeIssuer: false).Verifier.PrefersEuAgeAsync(TestVerifier.Over18, default));
        Assert.False(await EuTestVerifier().Verifier.PrefersEuAgeAsync(TestVerifier.Over18, default));
        Assert.False(await EuTestVerifier(ownAgeIssuer: false).Verifier.PrefersEuAgeAsync(ProofPolicy.Require(TestVerifier.Member), default));
        Assert.False(await new TestVerifier().Verifier.PrefersEuAgeAsync(TestVerifier.Over18, default));
    }

    /// <summary>Then nobody can say that none of our own issuers could answer, so our signed link is used, which a proof answers.</summary>
    [Fact]
    public async Task A_link_uses_our_signed_link_where_the_trust_is_incomplete()
    {
        var site = EuTestVerifier(ownAgeIssuer: false);
        Assert.StartsWith("av://", (await site.Verifier.CreateLinkRequestAsync(TestVerifier.Session, TestVerifier.Over18, ProofFlow.SameDevice)).Link); // (control)
        var whole = site.Trust;
        site.Trust = whole with { Issuers = null! };
        Assert.StartsWith("openid4vp://", (await site.Verifier.CreateLinkRequestAsync(TestVerifier.Session, TestVerifier.Over18, ProofFlow.SameDevice)).Link);
        site.Trust = whole with { Issuers = [.. whole.Issuers, new Core.TrustedIssuer(null!, new HashSet<MdocClaim> { MdocClaim.AgeOver18 })] };
        Assert.StartsWith("openid4vp://", (await site.Verifier.CreateLinkRequestAsync(TestVerifier.Session, TestVerifier.Over18, ProofFlow.SameDevice)).Link);
        site.Trust = whole with { AuthorityIssuers = [.. whole.AuthorityIssuers, null!] };
        Assert.StartsWith("openid4vp://", (await site.Verifier.CreateLinkRequestAsync(TestVerifier.Session, TestVerifier.Over18, ProofFlow.SameDevice)).Link);
    }

    /// <summary>Only one <c>age_over_NN</c> fact can use the EU's link, so other policies never wait for or depend on the trust source to get a link.</summary>
    [Fact]
    public async Task Other_policies_never_read_the_trust_source_for_a_link()
    {
        var site = EuTestVerifier(ownAgeIssuer: false);
        site.TrustFailure = new TrustUnavailableException("down");
        foreach (var policy in new[] { ProofPolicy.Require(TestVerifier.Member), ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member), ProofPolicy.AnyOf(ProofPolicy.Require(MdocClaim.AgeOver18), ProofPolicy.Require(TestVerifier.Member)) })
        {
            Assert.StartsWith("openid4vp://", (await site.Verifier.CreateLinkRequestAsync(TestVerifier.Session, policy, ProofFlow.SameDevice)).Link);
            await Assert.ThrowsAsync<InvalidOperationException>(() => site.Verifier.CreateEuAgeRequestAsync(TestVerifier.Session, policy, ProofFlow.SameDevice));
        }
        Assert.Equal(0, site.TrustReads);
    }
}
