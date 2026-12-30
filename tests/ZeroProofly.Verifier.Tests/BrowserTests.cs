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
using static ZeroProofly.Verifier.Tests.Support.BrowserAsked;

namespace ZeroProofly.Verifier.Tests;

/// <summary>Section 13: proofs through the browser's Digital Credentials API.</summary>
public class BrowserTests
{
    private const string Session = TestVerifier.Session;
    private static readonly ProofPolicy Two = ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member);
    private static readonly ProofPolicy Either = ProofPolicy.AnyOf(TestVerifier.Over18, ProofPolicy.Require(TestVerifier.Member));
    private readonly TestVerifier _site = new();

    public BrowserTests() => _site.Options = _site.Options with { Origin = Origin };

    private Task<BrowserAsked> AskAsync(ProofPolicy? policy = null, string session = Session) => BrowserAsked.AskAsync(_site, policy, session);
    private static void AssertRefused(ProtocolReply reply) => Assert.Equal((400, "application/json", "{\"error\":\"invalid_request\"}"), (reply.Status, reply.ContentType, reply.Body));

    private static byte[] Response(params byte[][] documents) => PretendProofs.WriteResponse(documents);

    // The request.

    [Fact]
    public async Task The_iso_request_is_the_specs_example_and_comes_first()
    {
        var asked = await AskAsync(Two);
        Assert.Equal(Both, asked.Requests.EnumerateArray().Select(r => r.GetProperty("protocol").GetString()));
        var data = asked.Data(Iso);
        Assert.Equal(["deviceRequest", "encryptionInfo"], data.EnumerateObject().Select(p => p.Name));

        static byte[] Items(MdocClaim claim)
        {
            var parameters = new Fields().Set("circuit_hash", Cbor.Text(new string('0', 64))).Set("version", Cbor.Int(0)).Set("block_enc_hash", Cbor.Int(0)).Set("block_enc_sig", Cbor.Int(0))
                .Set("num_attributes", Cbor.Int(1));
            var system = new Fields().Set("zkSystemId", Cbor.Text($"longfellow-libzk-v1_0_1_0_0_{new string('0', 64)}")).Set("system", Cbor.Text("longfellow-libzk-v1")).Set("params", parameters.Encode());
            var proof = new Fields().Set("systemSpecs", Cbor.List(system.Encode())).Set("zkRequired", Cbor.True);
            var items = new Fields().Set("docType", Cbor.Text(claim.DocType)).Set("nameSpaces", Cbor.Map((Cbor.Text(claim.Namespace), Cbor.Map((Cbor.Text(claim.Element), Cbor.False)))))
                .Set("requestInfo", Cbor.Map((Cbor.Text("zkRequest"), proof.Encode())));
            return Cbor.Map((Cbor.Text("itemsRequest"), Cbor.Embedded(items.Encode())));
        }
        var expected = new Fields().Set("version", Cbor.Text("1.0")).Set("docRequests", Cbor.List(Items(MdocClaim.AgeOver18), Items(TestVerifier.Member))).Encode();
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(Base64Url.Decode(data.GetProperty("deviceRequest").GetString()!)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_signed_request_is_only_for_this_origin(bool encrypt)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypt };
        var asked = await AskAsync();
        Assert.Equal(["request"], asked.Data(Signed).EnumerateObject().Select(p => p.Name));
        var claims = asked.Jwt.Claims;
        // The rest is as in a link's request, which RequestTests checks in full.
        var link = (await _site.AskAsync()).Jwt.Claims;
        Assert.Equal(link.EnumerateObject().Select(p => p.Name).Except(["response_uri", "state"]).Append("expected_origins").Order(), claims.EnumerateObject().Select(p => p.Name).Order());
        foreach (var name in new[] { "client_id", "response_type", "aud", "iat", "exp", "dcql_query" }) Assert.True(JsonElement.DeepEquals(link.GetProperty(name), claims.GetProperty(name)), name);
        Assert.Equal("""["https://shop.example"]""", claims.GetProperty("expected_origins").GetRawText());
        Assert.Equal(encrypt ? "dc_api.jwt" : "dc_api", claims.GetProperty("response_mode").GetString());
        Assert.Equal(encrypt, asked.Key is not null);
        var certificate = Certificates.Read(Convert.FromBase64String(asked.Jwt.Header.GetProperty("x5c")[0].GetString()!));
        Assert.True(asked.Jwt.Verify(certificate.PublicKey));
    }

    [Fact]
    public async Task A_policy_with_options_is_offered_only_over_OpenID4VP()
    {
        var asked = await AskAsync(Either);
        Assert.Equal([Signed], asked.Requests.EnumerateArray().Select(r => r.GetProperty("protocol").GetString()));
        var response = Response(await asked.ProveAsync(asked.Transcript(Signed), TestVerifier.Member));
        var result = await asked.ResultAsync(asked.OpenIdBody(Asked.Token(("f1", response))), Either);
        Assert.Equal((ProofFailure.None, TestVerifier.Member), (result.Failure, result.Facts.Single().Claim));
    }

    [Fact]
    public async Task Every_random_value_is_separate_and_new()
    {
        var values = new List<string>();
        for (var i = 0; i < 10; i++)
        {
            var asked = await AskAsync();
            var info = CborNode.Decode(Base64Url.Decode(asked.Info)).All();
            values.AddRange(info.Where(n => n.Major == 2).Select(n => Convert.ToHexString(n.Encode()))); // The nonce, x and y.
            values.AddRange([asked.Jwt.Claims.GetProperty("nonce").GetString()!, asked.Key!.Value.GetProperty("kid").GetString()!, asked.Key.Value.GetProperty("x").GetString()!]);
        }
        Assert.Equal(60, values.Distinct().Count());
        Assert.DoesNotContain(Session, (await AskAsync()).Text);
    }

    [Fact]
    public async Task It_is_off_without_an_origin()
    {
        _site.Options = _site.Options with { Origin = null };
        await Assert.ThrowsAsync<InvalidOperationException>(() => AskAsync());
        Assert.Empty(_site.Store.Written);
    }

    [Theory]
    [InlineData("")]
    [InlineData("shop.example")]
    [InlineData("http://shop.example")]
    [InlineData("https://shop.example/")]
    [InlineData("https://shop.example/age")]
    [InlineData("https://Shop.example")]
    [InlineData("https://shop.example:443")]
    [InlineData("https://user@shop.example")]
    [InlineData("https://shop.example.")]
    [InlineData("https://evil.example")]
    [InlineData("https://www.shop.example")]
    [InlineData("null")]
    public void The_origin_must_be_the_sites_own_in_the_form_that_browsers_use(string origin) =>
        Assert.Throws<ArgumentException>(() => new OpenIdVerifier(_site.Options with { Origin = origin }, _site, _site, _site.Store, _site.Clock));

    [Fact]
    public async Task An_origin_can_have_a_port()
    {
        _site.Options = _site.Options with { Origin = "https://shop.example:8443" };
        var asked = await AskAsync();
        foreach (var protocol in Both)
        {
            asked = await AskAsync();
            Assert.True((await asked.ResultAsync(protocol == Iso
                ? asked.IsoBody(Response(await asked.ProveAsync(asked.Transcript(Iso, "https://shop.example:8443"))), asked.Transcript(Iso, "https://shop.example:8443"))
                : await asked.AnswerAsync(Signed, transcript: asked.Transcript(Signed, "https://shop.example:8443")))).IsValid);
        }
    }

    // Good answers.

    [Theory]
    [InlineData(Iso, true)]
    [InlineData(Iso, false)]
    [InlineData(Signed, true)]
    [InlineData(Signed, false)]
    public async Task Accepts_a_proof_once(string protocol, bool encrypts)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypts };
        var asked = await AskAsync();
        var body = await asked.AnswerAsync(protocol);
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync("early")).Failure);
        var code = Code(await asked.PostAsync(body));
        AssertRefused(await asked.PostAsync(body));
        foreach (var other in Both) AssertRefused(await asked.PostAsync(await asked.AnswerAsync(other)));

        // The code is needed, as for a link.
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(null)).Failure);
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code + "A")).Failure);
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code, Two)).Failure);
        var result = await _site.CompleteAsync(code);
        Assert.Equal((ProofFailure.None, new ProvedFact(MdocClaim.AgeOver18, TestVerifier.IssuerId), true), (result.Failure, result.Facts.Single(), result.RelayProtected));
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code)).Failure);
    }

    [Theory]
    [InlineData(false, null, null)]
    [InlineData(false, 0, 1)]
    [InlineData(true, null, null)]
    [InlineData(true, 0, 1)]
    public async Task Accepts_two_facts_over_iso_in_any_order(bool reversed, int? firstId, int? secondId)
    {
        var asked = await AskAsync(Two);
        var transcript = asked.Transcript(Iso);
        byte[][] documents = [await asked.ProveAsync(transcript, requestId: firstId), await asked.ProveAsync(transcript, TestVerifier.Member, secondId)];
        var result = await asked.ResultAsync(asked.IsoBody(Response(reversed ? [documents[1], documents[0]] : documents)), Two);
        Assert.Equal([MdocClaim.AgeOver18, TestVerifier.Member], result.Facts.Select(f => f.Claim));
        Assert.Equal([TestVerifier.IssuerId, TestVerifier.ClubId], result.Facts.Select(f => f.IssuerId));
    }

    [Fact]
    public async Task Accepts_two_facts_over_OpenID4VP()
    {
        var asked = await AskAsync(Two);
        var transcript = asked.Transcript(Signed);
        var token = Asked.Token(("f0", Response(await asked.ProveAsync(transcript))), ("f1", Response(await asked.ProveAsync(transcript, TestVerifier.Member))));
        Assert.Equal(2, (await asked.ResultAsync(asked.OpenIdBody(token), Two)).Facts.Count);
    }

    // What ties an answer to the site, the session and the request.

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task A_proof_made_on_another_page_is_refused(string protocol)
    {
        foreach (var origin in new[] { "https://evil.example", "https://www.shop.example", "https://shop.example:8443", "http://shop.example", "https://shop.example/", "" })
        {
            var asked = await AskAsync();
            // Whoever read it on that page can encrypt it again for us, so the proof itself must fail.
            var moved = Response(await asked.ProveAsync(asked.Transcript(protocol, origin)));
            var result = await asked.ResultAsync(protocol == Iso ? asked.IsoBody(moved) : asked.OpenIdBody(Asked.Token(("proof", moved))));
            Assert.Equal((ProofFailure.InvalidProof, 0), (result.Failure, result.Facts.Count));
        }
    }

    [Fact]
    public async Task What_a_wallet_encrypts_on_another_page_cannot_be_read_and_uses_up_nothing()
    {
        var asked = await AskAsync();
        var evil = asked.Transcript(Iso, "https://evil.example");
        AssertRefused(await asked.PostAsync(asked.IsoBody(Response(await asked.ProveAsync(evil)), evil)));
        Assert.True((await asked.ResultAsync(await asked.AnswerAsync(Iso))).IsValid);
    }

    [Theory]
    [InlineData(Iso, true)]
    [InlineData(Signed, true)]
    [InlineData(Signed, false)] // Then only the nonce ties the proof to the request.
    public async Task An_answer_works_only_in_the_session_that_asked(string protocol, bool encrypts)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypts };
        var (mine, theirs) = (await AskAsync(session: "mine"), await AskAsync(session: "theirs"));
        var body = await mine.AnswerAsync(protocol);
        if (encrypts) AssertRefused(await mine.PostAsync(body, toSession: "theirs"));
        AssertRefused(await mine.PostAsync(body, toSession: "nobody"));
        // The same proof, encrypted for the other session's request.
        var proof = Response(await mine.ProveAsync(mine.Transcript(protocol)));
        Assert.Equal(ProofFailure.InvalidProof, (await theirs.ResultAsync(protocol == Iso ? theirs.IsoBody(proof) : theirs.OpenIdBody(Asked.Token(("proof", proof))))).Failure);

        var code = Code(await mine.PostAsync(body));
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code, session: "theirs")).Failure);
        Assert.True((await _site.CompleteAsync(code, session: "mine")).IsValid);
    }

    [Theory]
    [InlineData(Iso, true)]
    [InlineData(Signed, true)]
    [InlineData(Signed, false)]
    public async Task An_answer_to_an_earlier_request_is_refused(string protocol, bool encrypts)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypts };
        var old = await AskAsync();
        var body = await old.AnswerAsync(protocol);
        var oldProof = Response(await old.ProveAsync(old.Transcript(protocol)));
        var current = await AskAsync();
        if (encrypts) AssertRefused(await old.PostAsync(body)); // Without encryption it can be read, which the next test is about.
        Assert.Equal(ProofFailure.InvalidProof, (await current.ResultAsync(protocol == Iso ? current.IsoBody(oldProof) : current.OpenIdBody(Asked.Token(("proof", oldProof))))).Failure);
    }

    /// <summary>
    /// The page gets no ID for its request, so an answer that needs no key cannot say which request it is for. It counts as an answer to the session's newest
    /// one. With encryption on, that is only a decline that was not encrypted. A visitor with two tabs then starts again in one of them.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(false, false)] // A proof for the earlier request, which holds for that one.
    public async Task A_readable_answer_to_an_earlier_request_uses_up_the_new_one(bool encrypts, bool declines)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypts };
        var old = await AskAsync();
        var error = new JsonObject { ["error"] = "access_denied" };
        var body = declines ? Body(Signed, error) : await old.AnswerAsync(Signed);
        var hidden = encrypts ? EncryptedBody(error.DeepClone().AsObject(), old.Key!.Value) : null;
        var current = await AskAsync();

        // The same decline, encrypted for the earlier request, cannot be read and uses up nothing.
        if (hidden is not null) AssertRefused(await old.PostAsync(hidden));
        var code = Code(await old.PostAsync(body));
        foreach (var protocol in Both) AssertRefused(await current.PostAsync(await current.AnswerAsync(protocol))); // Used up.

        // Never a proof: the earlier request's nonce is not this one's.
        var result = await _site.CompleteAsync(code);
        Assert.Equal((declines ? ProofFailure.Declined : ProofFailure.InvalidProof, 0), (result.Failure, result.Facts.Count));
    }

    [Fact]
    public async Task One_protocols_answer_does_not_pass_as_the_others()
    {
        var asked = await AskAsync();
        var (iso, openId) = (JsonNode.Parse(await asked.AnswerAsync(Iso))!["data"]!.AsObject(), JsonNode.Parse(await asked.AnswerAsync(Signed))!["data"]!.AsObject());
        AssertRefused(await asked.PostAsync(Body(Signed, iso.DeepClone().AsObject())));
        AssertRefused(await asked.PostAsync(Body(Iso, openId.DeepClone().AsObject())));

        // A proof for one, sent as the other.
        var isoProof = Response(await asked.ProveAsync(asked.Transcript(Iso)));
        Assert.Equal(ProofFailure.InvalidProof, (await asked.ResultAsync(asked.OpenIdBody(Asked.Token(("proof", isoProof))))).Failure);
        asked = await AskAsync();
        Assert.Equal(ProofFailure.InvalidProof, (await asked.ResultAsync(asked.IsoBody(Response(await asked.ProveAsync(asked.Transcript(Signed)))))).Failure);
    }

    [Fact]
    public async Task A_protocol_that_was_not_offered_is_refused()
    {
        var asked = await AskAsync();
        var iso = JsonNode.Parse(await asked.AnswerAsync(Iso))!["data"]!;
        foreach (var name in new[] { "", "org.iso.mdoc", "ORG-ISO-MDOC", "openid4vp-v1-unsigned", "openid4vp-v1-multisigned", "openid4vp" }) AssertRefused(await asked.PostAsync(Body(name, iso.DeepClone().AsObject())));

        var either = await AskAsync(Either); // Has no ISO request.
        AssertRefused(await either.PostAsync(Body(Iso, iso.DeepClone().AsObject())));
    }

    /// <summary>A link and the browser's API each have their own request, although both end in a code.</summary>
    [Fact]
    public async Task An_answer_to_a_link_does_not_pass_through_the_browser_or_the_other_way_round()
    {
        var link = await _site.AskAsync();
        var linkProof = await link.ProveAsync();
        var linkForm = link.Form(Asked.Token(("proof", linkProof)));
        AssertRefused(await _site.Verifier.ReceiveBrowserAnswerAsync(Session, "application/json", Encoding.UTF8.GetBytes(Body(Signed, new() { ["response"] = linkForm["response"] }))));

        var asked = await AskAsync(); // Replaces the link.
        AssertRefused(await link.PostAsync(linkForm));
        Assert.Equal(404, (await _site.Verifier.GetRequestObjectAsync(link.RequestId)).Status);
        Assert.Equal(ProofFailure.InvalidProof, (await asked.ResultAsync(asked.OpenIdBody(Asked.Token(("proof", linkProof))))).Failure);

        asked = await AskAsync();
        var (body, browserProof) = (await asked.AnswerAsync(Signed), Response(await asked.ProveAsync(asked.Transcript(Signed))));
        link = await _site.AskAsync(); // Replaces the browser's request.
        AssertRefused(await asked.PostAsync(body));
        Assert.Equal(ProofFailure.InvalidProof, (await _site.CompleteAsync(Asked.Code(await link.SendAsync(browserProof)))).Failure);
    }

    [Fact]
    public async Task A_result_is_gone_after_a_new_request_of_any_kind()
    {
        foreach (var next in new Func<Task>[] { () => AskAsync(), () => _site.AskAsync(), () => _site.AskAsync(flow: ProofFlow.OtherDevice) })
        {
            var asked = await AskAsync();
            var code = Code(await asked.PostAsync(await asked.AnswerAsync(Iso)));
            await next();
            foreach (var given in new[] { code, null }) Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(given)).Failure);
        }
    }

    /// <summary>The new request comes before each store call of the old answer in turn.</summary>
    [Fact]
    public async Task An_answer_that_is_half_done_when_its_request_is_replaced_is_never_readable()
    {
        for (var at = 1; at <= 4; at++)
        {
            var old = await AskAsync();
            var body = await old.AnswerAsync(Iso);
            _site.Store.Reset();
            _site.Store.Before = async call =>
            {
                if (call != at) return;
                _site.Store.Before = null;
                await AskAsync();
            };
            var reply = await old.PostAsync(body);
            Assert.Null(_site.Store.Before);
            Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(reply.Status == 200 ? Code(reply) : null)).Failure);
        }
    }

    [Fact]
    public async Task Many_answers_at_once_on_two_servers_give_one_result()
    {
        for (var round = 0; round < 5; round++)
        {
            var asked = await AskAsync();
            var other = _site.NewVerifier();
            var bodies = new[] { await asked.AnswerAsync(Iso), await asked.AnswerAsync(Signed) };
            var replies = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => asked.PostAsync(bodies[i % 2], i % 4 < 2 ? _site.Verifier : other))));
            Assert.True((await _site.CompleteAsync(Code(Assert.Single(replies, r => r.Status == 200)))).IsValid);
        }
    }

    [Fact]
    public async Task Two_sites_can_share_a_store()
    {
        var asked = await AskAsync();
        var other = new OpenIdVerifier(_site.Options with { Host = "other.example", ResponseUriBase = "https://other.example/r", Origin = "https://other.example" }, _site, _site, _site.Store, _site.Clock);
        AssertRefused(await asked.PostAsync(await asked.AnswerAsync(Iso), other));
        Assert.True((await asked.ResultAsync(await asked.AnswerAsync(Iso))).IsValid);
    }

    [Theory]
    [InlineData(119, true)]
    [InlineData(120, false)]
    public async Task A_request_lasts_two_minutes(int seconds, bool works)
    {
        var asked = await AskAsync();
        var body = await asked.AnswerAsync(Iso);
        _site.Clock.Now += TimeSpan.FromSeconds(seconds);
        if (works) Assert.True((await asked.ResultAsync(body)).IsValid);
        else AssertRefused(await asked.PostAsync(body));
    }

    // Bad answers.

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_wallet_can_decline_over_OpenID4VP(bool sendEncrypted)
    {
        var asked = await AskAsync();
        var error = new JsonObject { ["error"] = "access_denied" };
        var result = await asked.ResultAsync(sendEncrypted ? EncryptedBody(error, asked.Key!.Value) : Body(Signed, error));
        Assert.Equal((ProofFailure.Declined, true), (result.Failure, result.RelayProtected));
        AssertRefused(await asked.PostAsync(await asked.AnswerAsync(Signed))); // Used up.
    }

    public static TheoryData<string> MalformedBodies =>
    [
        "", "[]", "{", "{}", """{"protocol":"org-iso-mdoc"}""", """{"protocol":1,"data":{}}""", """{"protocol":"org-iso-mdoc","data":"x"}""", """{"protocol":"org-iso-mdoc","data":{}}""",
        """{"protocol":"org-iso-mdoc","data":{"response":1}}""", """{"protocol":"org-iso-mdoc","data":{"response":"x"}}""", """{"protocol":"org-iso-mdoc","data":{"error":"access_denied"}}""",
        """{"protocol":"openid4vp-v1-signed","data":{}}""", """{"protocol":"openid4vp-v1-signed","data":{"response":"x"}}""", """{"protocol":"openid4vp-v1-signed","data":{"vp_token":{}}}""",
        """{"protocol":"openid4vp-v1-signed","data":{"response":"x","error":"y"}}""", """{"protocol":"openid4vp-v1-signed","data":{"vp_token":{},"error":"y"}}""",
        """{"protocol":"org-iso-mdoc","protocol":"openid4vp-v1-signed","data":{"error":"y"}}""",
    ];

    [Theory, MemberData(nameof(MalformedBodies))]
    public async Task Malformed_answers_are_a_400_and_the_request_survives(string body)
    {
        var asked = await AskAsync();
        AssertRefused(await asked.PostAsync(body));
        Assert.True((await asked.ResultAsync(await asked.AnswerAsync(Iso))).IsValid);
    }

    [Fact]
    public async Task With_encryption_on_a_readable_token_is_refused_and_the_request_survives()
    {
        var asked = await AskAsync();
        var token = Asked.Token(("proof", Response(await asked.ProveAsync(asked.Transcript(Signed)))));
        AssertRefused(await asked.PostAsync(Body(Signed, new() { ["vp_token"] = token.DeepClone() })));
        var both = JsonNode.Parse(asked.OpenIdBody(token.DeepClone()))!;
        both["data"]!["vp_token"] = token.DeepClone();
        AssertRefused(await asked.PostAsync(both.ToJsonString()));
        Assert.True((await asked.ResultAsync(asked.OpenIdBody(token))).IsValid);
    }

    [Fact]
    public async Task With_encryption_off_an_encrypted_answer_is_refused()
    {
        _site.Options = _site.Options with { EncryptAnswers = false };
        var asked = await AskAsync();
        var key = JsonElement.Parse(AnswerEncryption.CreateKey().PublicJwk.ToJsonString());
        AssertRefused(await asked.PostAsync(EncryptedBody(new() { ["vp_token"] = new JsonObject() }, key)));
    }

    public static TheoryData<string, ProofFailure> BadIsoAnswers => new()
    {
        { "another claim", ProofFailure.WrongClaim },
        { "one of two", ProofFailure.WrongClaim },
        { "the same twice", ProofFailure.WrongClaim },
        { "one more", ProofFailure.Malformed },
        { "none", ProofFailure.Malformed },
        { "the other request's number", ProofFailure.Malformed },
        { "a number that was not asked", ProofFailure.Malformed },
        { "numbers swapped", ProofFailure.Malformed },
        { "two numbers", ProofFailure.Malformed },
        { "no numbers", ProofFailure.Malformed },
        { "a text number", ProofFailure.Malformed },
        { "a huge number", ProofFailure.Malformed },
        { "device data", ProofFailure.Malformed },
        { "extra in a document", ProofFailure.Malformed },
        { "a shown credential", ProofFailure.Malformed },
        { "a shown credential next to the proofs", ProofFailure.Malformed },
        { "not CBOR", ProofFailure.Malformed },
        { "nothing", ProofFailure.Malformed },
    };

    [Theory, MemberData(nameof(BadIsoAnswers))]
    public async Task Refuses_over_iso(string problem, ProofFailure expected)
    {
        var asked = await AskAsync(Two);
        var transcript = asked.Transcript(Iso);
        async Task<byte[]> Age(int? id = null) => await asked.ProveAsync(transcript, requestId: id);
        async Task<byte[]> Club(int? id = null) => await asked.ProveAsync(transcript, TestVerifier.Member, id);
        static byte[] With(byte[] document, string name, byte[] value) => [(byte)(document[0] + 1), .. document[1..], .. Cbor.Text(name), .. value];
        async Task<byte[]> Shown()
        {
            var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, TestKeys.Device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
            return await DeviceResponse.CreateAsync(credential, TestKeys.Device, transcript);
        }
        var response = problem switch
        {
            "another claim" => Response(await Age(), await asked.ProveAsync(transcript, TestVerifier.Resident)),
            "one of two" => Response(await Age()),
            "the same twice" => Response(await Age(), await Age()),
            "one more" => Response(await Age(), await Club(), await Club()),
            "none" => Response(),
            "the other request's number" => Response(await Age(1), await Club()),
            "a number that was not asked" => Response(await Age(), await Club(2)),
            "numbers swapped" => Response(await Age(1), await Club(0)),
            "two numbers" => Response(With(await Age(), "docRequestIds", Cbor.List(Cbor.Int(0), Cbor.Int(1))), await Club()),
            "no numbers" => Response(With(await Age(), "docRequestIds", Cbor.List()), await Club()),
            "a text number" => Response(With(await Age(), "docRequestIds", Cbor.List(Cbor.Text("0"))), await Club()),
            "a huge number" => Response(With(await Age(), "docRequestIds", Cbor.List([0x1b, 0, 0, 0, 1, 0, 0, 0, 0])), await Club()),
            "device data" => Response(await WithDeviceSigned(asked, transcript, Cbor.Map((Cbor.Text("eu.europa.ec.av.1"), Cbor.List()))), await Club()),
            "extra in a document" => Response(With(await Age(), "id", Cbor.Text("serial-1")), await Club()),
            "a shown credential" => await Shown(),
            "a shown credential next to the proofs" => With(Response(await Age(), await Club()), "documents", Cbor.List(await Shown())),
            "not CBOR" => [0xff],
            "nothing" => [],
            _ => throw new ArgumentException(problem),
        };
        Assert.Equal((expected, 0), await Read(response));

        // The control.
        asked = await AskAsync(Two);
        transcript = asked.Transcript(Iso);
        Assert.Equal((ProofFailure.None, 2), await Read(Response(With(await Age(), "docRequestIds", Cbor.List(Cbor.Int(0))), await Club(1))));

        async Task<(ProofFailure, int)> Read(byte[] bytes)
        {
            var result = await asked.ResultAsync(asked.IsoBody(bytes), Two);
            return (result.Failure, result.Facts.Count);
        }
    }

    /// <summary>A document whose data has this <c>deviceSigned</c>.</summary>
    private static async Task<byte[]> WithDeviceSigned(BrowserAsked asked, byte[] transcript, byte[] value)
    {
        var document = CborNode.Decode(await asked.ProveAsync(transcript));
        var data = document.All().Single(n => n.IsMap && n.Keys.Any(k => k.AsSpan().SequenceEqual(Cbor.Text("zkSystemId"))));
        data.Keys.Add(Cbor.Text("deviceSigned"));
        data.Children.Add(CborNode.Decode(value));
        return document.Encode();
    }

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task An_empty_deviceSigned_is_allowed(string protocol) // Multipaz 0.99, which the EU's app uses, always writes it.
    {
        var asked = await AskAsync();
        var response = Response(await WithDeviceSigned(asked, asked.Transcript(protocol), Cbor.Map()));
        Assert.True((await asked.ResultAsync(protocol == Iso ? asked.IsoBody(response) : asked.OpenIdBody(Asked.Token(("proof", response))))).IsValid);
    }

    [Fact]
    public async Task Request_numbers_are_only_for_iso()
    {
        var asked = await AskAsync();
        var response = Response(await asked.ProveAsync(asked.Transcript(Signed), requestId: 0));
        Assert.Equal(ProofFailure.Malformed, (await asked.ResultAsync(asked.OpenIdBody(Asked.Token(("proof", response))))).Failure);
    }

    [Fact]
    public async Task The_other_checks_are_the_same_as_for_a_link()
    {
        foreach (var protocol in Both)
        {
            var asked = await AskAsync();
            Assert.Equal(ProofFailure.WrongClaim, (await asked.ResultAsync(await asked.AnswerAsync(protocol, TestVerifier.Member))).Failure);
            asked = await AskAsync();
            var body = await asked.AnswerAsync(protocol);
            var trust = _site.Trust;
            _site.Trust = new(trust.Issuers.Skip(1).ToList(), []);
            Assert.Equal(ProofFailure.UntrustedIssuer, (await asked.ResultAsync(body)).Failure);
            _site.Trust = trust;
            asked = await AskAsync();
            body = await asked.AnswerAsync(protocol);
            _site.TrustFailure = new TrustUnavailableException("down");
            Assert.Equal(ProofFailure.TrustUnavailable, (await asked.ResultAsync(body)).Failure);
            _site.TrustFailure = null;
        }
    }

    [Fact]
    public async Task Only_json_of_a_limited_size_is_read()
    {
        var asked = await AskAsync();
        var body = await asked.AnswerAsync(Iso);
        foreach (var type in new[] { null, "", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data" }) AssertRefused(await asked.PostAsync(body, contentType: type));
        AssertRefused(await asked.PostAsync(body + new string(' ', 768 * 1024 - body.Length + 1)));
        Code(await asked.PostAsync(body + new string(' ', 768 * 1024 - body.Length), contentType: "application/json; charset=utf-8"));
    }

    // Failures of our own.

    [Fact]
    public async Task Store_failures_never_give_a_valid_result()
    {
        foreach (var failure in new Exception[] { new StoreFullException(), new TimeoutException(), new OperationCanceledException() })
        {
            for (var at = 1; at <= 3; at++)
            {
                Fail(at, failure);
                await Assert.ThrowsAsync(failure.GetType(), () => AskAsync());
                _site.Store.Reset();
            }
            for (var at = 1; at <= 4; at++)
            {
                var asked = await AskAsync();
                var body = await asked.AnswerAsync(Iso);
                var before = _site.Store.Added;
                Fail(at, failure);
                var reply = await asked.PostAsync(body);
                Assert.Equal((503, "{\"error\":\"temporarily_unavailable\"}"), (reply.Status, reply.Body));
                _site.Store.Reset();
                Assert.Equal(before, _site.Store.Added); // No result was kept, so no code can read one.
            }
        }

        void Fail(int at, Exception failure)
        {
            _site.Store.Reset();
            _site.Store.Before = call => call == at ? throw failure : Task.CompletedTask;
        }
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, true)] // The answer may be used up from here on.
    [InlineData(4, true)]
    public async Task A_browser_that_hangs_up_does_not_lose_the_users_proof(int at, bool isFinished)
    {
        var asked = await AskAsync();
        var body = Encoding.UTF8.GetBytes(await asked.AnswerAsync(Iso));
        using var caller = new CancellationTokenSource();
        _site.Store.Reset();
        _site.Store.Before = call => call == at ? caller.CancelAsync() : Task.CompletedTask;
        _site.Store.HonoursCancel = true;
        var answer = _site.Verifier.ReceiveBrowserAnswerAsync(Session, "application/json", body, caller.Token);
        if (isFinished) Code(await answer);
        else await Assert.ThrowsAnyAsync<OperationCanceledException>(() => answer);
        _site.Store.Reset();
        if (!isFinished) Code(await _site.Verifier.ReceiveBrowserAnswerAsync(Session, "application/json", body));
    }

    [Fact]
    public async Task Secrets_are_stored_only_as_hashes_and_identifiers_not_at_all()
    {
        var asked = await AskAsync();
        var body = await asked.AnswerAsync(Iso);
        var before = _site.Store.Written.Count;
        var code = Code(await asked.PostAsync(body));
        await _site.CompleteAsync(code);
        foreach (var secret in new[] { Session, code }) Assert.DoesNotContain(_site.Store.Written, w => w.AsSpan().IndexOf(Encoding.ASCII.GetBytes(secret)) >= 0);
        foreach (var trace in new[] { TestKeys.IssuerCertificate, Encoding.ASCII.GetBytes("2026") }) Assert.DoesNotContain(_site.Store.Written.Skip(before), w => w.AsSpan().IndexOf(trace) >= 0);
    }

    [Fact]
    public async Task The_health_check_tries_the_iso_encryption_only_if_it_is_used()
    {
        foreach (var origin in new[] { Origin, null })
        {
            var tried = 0;
            var verifier = new OpenIdVerifier(_site.Options with { Origin = origin }, _site, _site, _site.Store, _site.Clock) { CheckIsoEncryption = () => tried++ };
            await verifier.CheckReadyAsync();
            Assert.Equal(origin is null ? 0 : 1, tried);
        }
    }

    [Fact]
    public async Task A_session_is_required()
    {
        foreach (var bad in new[] { "", new string('a', 1025) })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => _site.Verifier.CreateBrowserRequestAsync(bad, TestVerifier.Over18));
            await Assert.ThrowsAsync<ArgumentException>(() => _site.Verifier.ReceiveBrowserAnswerAsync(bad, "application/json", new byte[2]));
        }
    }
}
