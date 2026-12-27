using System.Text;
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
using ZeroProofly.Testing.Tests.Support;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Attacks.Tests;

/// <summary>What a real attacker would try, against the real issuer, wallet and sites together. Each test names the attacker's goal.</summary>
public class AttackTests
{
    private const string Form = "application/x-www-form-urlencoded";
    private static readonly byte[] AttackerSeed = TestKeys.Seed(90);
    private static readonly SoftwareSigningKey AttackerKey = new(AttackerSeed);

    private static string LastPart(string url) => url.Split('/')[^1];

    /// <summary>Reads a request the way an attacker's own program would.</summary>
    private static async Task<JsonElement> OpenAsync(OpenIdVerifier site, string link)
    {
        var reply = await site.GetRequestObjectAsync(LastPart(HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]!));
        return SignedJwt.Parse(reply.Body, "oauth-authz-req+jwt", 100_000).Claims;
    }

    private static string Text(JsonElement json, string name) => json.GetProperty(name).GetString()!;

    /// <summary>Answers an unencrypted request with any credential and key.</summary>
    private static async Task<ProtocolReply> AnswerAsync(Net net, OpenIdVerifier site, JsonElement request, byte[] credential, ISigningKey key)
    {
        var transcript = SessionTranscript.ForRedirect(Text(request, "client_id"), Text(request, "nonce"), null, Text(request, "response_uri"));
        return await PostAsync(site, request, await ProveAsync(net, credential, key, transcript));
    }

    /// <summary>A pretend proof, from the attacker's own program. It says what a site wants to hear, whatever the credential says.</summary>
    private static Task<byte[]> ProveAsync(Net net, byte[] credential, ISigningKey key, byte[] transcript) =>
        PretendProofs.CreateAsync(credential, key, IssuerSigned.Parse(credential).RequireProfile(), IssuerSigned.Parse(credential).CertificateDer, transcript, net.Clock.Now);

    private static async Task<ProtocolReply> PostAsync(OpenIdVerifier site, JsonElement request, byte[] response)
    {
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["state"] = Text(request, "state"), ["vp_token"] = new JsonObject { ["proof"] = new JsonArray(Base64Url.Encode(response)) }.ToJsonString(),
        });
        return await site.ReceiveAnswerAsync(LastPart(Text(request, "response_uri")), Form, await form.ReadAsByteArrayAsync());
    }

    private static async Task<ProofResult> FinishAsync(OpenIdVerifier site, ProtocolReply reply, ProofPolicy? policy = null, string session = Net.Session)
    {
        Assert.Equal(200, reply.Status);
        return await site.CompleteAsync(session, policy ?? Net.Policy, Text(JsonElement.Parse(reply.Body), "redirect_uri").Split("#response_code=")[1]);
    }

    // --- Pretending to be over 18 ---

    [Fact]
    public async Task A_proof_seen_by_a_site_is_useless_to_it()
    {
        using var net = new Net(encrypt: false);
        await net.CollectAsync();
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
        var stolen = Assert.Single(net.Answers());

        // Sent again as it is, to a new request at this site and at another.
        foreach (var site in new[] { net.Site, net.Bank })
        {
            var request = await OpenAsync(site, (await site.CreateRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link);
            Assert.Equal(ProofFailure.InvalidProof, (await FinishAsync(site, await PostAsync(site, request, stolen))).Failure);
        }
        // Even a stolen credential needs the key in the phone.
        var credential = (await ReadPartsAsync(net)).Credential;
        var again = await OpenAsync(net.Site, await net.AskAsync());
        Assert.Equal(ProofFailure.InvalidProof, (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, again, credential, AttackerKey))).Failure);
    }

    /// <summary>A credential for a key we do not hold, made by the real issuer.</summary>
    private static async Task<(byte[] Credential, ISigningKey Key)> ReadPartsAsync(Net net, MdocClaim? claim = null)
    {
        var key = new SoftwareSigningKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        return (await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, claim ?? MdocClaim.AgeOver18, key.PublicKey, ValidityPeriod.For(net.Clock.Now, 2)), key);
    }

    [Fact]
    public async Task Making_your_own_issuer_does_not_work()
    {
        using var net = new Net(encrypt: false);
        async Task<ProofFailure> TryAsync(byte[] signingKey, byte[] certificate)
        {
            // By hand, because the library does not sign with a key that is not the certificate's.
            var credential = new CredentialBuilder { Seed = signingKey };
            credential.UnprotectedHeaders.Set(33, Cbor.Bytes(certificate));
            return (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential.Build(), TestKeys.Device))).Failure;
        }

        Assert.Equal(ProofFailure.None, await TryAsync(TestKeys.IssuerSeed, TestKeys.IssuerCertificate)); // The method works for the real issuer.
        var own = await Certificates.CreateIssuerAsync(AttackerKey, "Test issuer", MdocClaim.AgeOver18.DocType, TestKeys.NotBefore, TestKeys.NotAfter);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(AttackerSeed, own));
        // The real issuer's certificate, with the attacker's signature.
        Assert.Equal(ProofFailure.InvalidProof, await TryAsync(AttackerSeed, TestKeys.IssuerCertificate));
    }

    [Fact]
    public async Task A_trusted_issuer_cannot_state_a_fact_it_was_not_trusted_with()
    {
        using var net = new Net(encrypt: false);
        net.Trust = Net.Trusting(TestKeys.IssuerCertificate, Net.Over21.Claim);
        var (credential, key) = await ReadPartsAsync(net);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential, key))).Failure);
    }

    [Fact]
    public async Task Taking_an_issuer_off_the_list_ends_its_credentials_at_once()
    {
        using var net = new Net();
        await net.CollectAsync();
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
        net.Trust = new TrustSnapshot([], []);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).Failure);
    }

    [Fact]
    public async Task A_stolen_old_key_is_useless_soon_after_its_replacement_starts()
    {
        var week = TimeSpan.FromDays(7);
        var replacement = TestKeys.NotBefore + (4 * week);
        var newKey = new SoftwareSigningKey(TestKeys.Seed(91));
        var next = new CertifiedKey(newKey, await Certificates.CreateIssuerAsync(newKey, "Test issuer", MdocClaim.AgeOver18.DocType, replacement, replacement.AddYears(1)));
        using var net = new Net(encrypt: false, null, TestKeys.CertifiedIssuer, next);
        net.Trust = new([new Core.TrustedIssuer(await net.Issuer.GetDescriptionAsync(), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);

        async Task<bool> TryAsync(DateTimeOffset signed, int weeks)
        {
            var device = new SoftwareSigningKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(signed, weeks));
            return (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential, device))).IsValid;
        }

        // The thief may choose any date and lifetime, because a proof hides them. That works while the issuer's own last credentials do, for 2 weeks, and then never again.
        foreach (var weeksLater in new[] { 0, 1, 2, 8 })
        {
            net.Clock.Now = replacement + (weeksLater * week);
            for (var back = 0; back <= weeksLater + 4; back++)
                for (var weeks = 1; weeks <= 12; weeks++)
                    Assert.Equal(weeksLater < 2 && back <= weeks, await TryAsync(net.Clock.Now - (back * week), weeks));
        }
    }

    [Fact]
    public async Task Another_fact_does_not_pass_for_over_18()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net, Net.Over21.Claim);
        Assert.Equal(ProofFailure.WrongClaim, (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential, key))).Failure);

        // Or: ask for the easy fact, then finish on the page that needs the hard one. The browser controls both steps.
        var easy = ProofPolicy.Require(Net.Over21.Claim);
        var reply = await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync(easy)), credential, key);
        Assert.Equal(ProofFailure.NotAnswered, (await FinishAsync(net.Site, reply)).Failure);
        Assert.True((await FinishAsync(net.Site, reply, easy)).IsValid);
    }

    /// <summary>The words around a proof are the attacker's own.</summary>
    [Fact]
    public async Task Another_fact_with_a_false_label_does_not_either()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net, MdocClaim.AgeOver18 with { Element = "age_over_16" });
        var request = await OpenAsync(net.Site, await net.AskAsync());
        var transcript = SessionTranscript.ForRedirect(Text(request, "client_id"), Text(request, "nonce"), null, Text(request, "response_uri"));
        var answer = await PretendProofs.CreateAsync(credential, key, MdocClaim.AgeOver18, TestKeys.IssuerCertificate, transcript, net.Clock.Now);
        Assert.Equal(ProofFailure.InvalidProof, (await FinishAsync(net.Site, await PostAsync(net.Site, request, answer))).Failure);
    }

    [Fact]
    public async Task An_expired_credential_does_not_work_even_with_a_false_time()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        net.Clock.Now += TimeSpan.FromDays(30);
        foreach (var (time, expected) in new[] { (net.Clock.Now, ProofFailure.InvalidProof), (TestKeys.Now, ProofFailure.NotValidNow) })
        {
            var request = await OpenAsync(net.Site, await net.AskAsync());
            var transcript = SessionTranscript.ForRedirect(Text(request, "client_id"), Text(request, "nonce"), null, Text(request, "response_uri"));
            var answer = await PretendProofs.CreateAsync(credential, key, MdocClaim.AgeOver18, TestKeys.IssuerCertificate, transcript, time);
            Assert.Equal(expected, (await FinishAsync(net.Site, await PostAsync(net.Site, request, answer))).Failure);
        }
    }

    [Fact]
    public async Task One_credential_cannot_stand_in_for_two_people_or_two_facts()
    {
        using var net = new Net(encrypt: false);
        var both = ProofPolicy.AllOf(Net.Over18.Claim, Net.Over21.Claim);
        var request = await OpenAsync(net.Site, await net.AskAsync(both));
        var (credential, key) = await ReadPartsAsync(net);
        var transcript = SessionTranscript.ForRedirect(Text(request, "client_id"), Text(request, "nonce"), null, Text(request, "response_uri"));
        var response = Base64Url.Encode(await ProveAsync(net, credential, key, transcript));
        var ids = request.GetProperty("dcql_query").GetProperty("credentials").EnumerateArray().Select(c => Text(c, "id"));
        var token = new JsonObject(ids.Select(id => KeyValuePair.Create(id, (JsonNode?)new JsonArray(response))));
        var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["state"] = Text(request, "state"), ["vp_token"] = token.ToJsonString() });
        var reply = await net.Site.ReceiveAnswerAsync(LastPart(Text(request, "response_uri")), Form, await form.ReadAsByteArrayAsync());
        Assert.NotEqual(ProofFailure.None, (await FinishAsync(net.Site, reply, both)).Failure);
    }

    [Fact]
    public async Task No_changed_bit_in_an_answer_is_accepted()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        var length = 0;
        for (var bit = 0; bit == 0 || bit < length * 8; bit += 37) // A prime, so that every position in a byte is tried.
        {
            var request = await OpenAsync(net.Site, await net.AskAsync());
            var transcript = SessionTranscript.ForRedirect(Text(request, "client_id"), Text(request, "nonce"), null, Text(request, "response_uri"));
            var response = await ProveAsync(net, credential, key, transcript);
            length = response.Length;
            response[bit / 8] ^= (byte)(1 << (bit % 8));
            Assert.False((await FinishAsync(net.Site, await PostAsync(net.Site, request, response))).IsValid, $"Bit {bit} can be changed.");
        }
        Assert.True(length > 1_000);
    }

    // --- Getting someone else to prove it for you ---

    [Fact]
    public async Task Sending_your_link_to_someone_else_does_not_let_you_in()
    {
        using var net = new Net();
        await net.CollectAsync();
        var link = await net.AskAsync(session: "attacker");
        var next = await net.Wallet.PresentAsync(link, _ => true); // The victim is tricked. Their browser gets the code.

        Assert.Equal(ProofFailure.NotAnswered, (await net.CompleteAsync(null, session: "attacker")).Failure);
        Assert.Equal(ProofFailure.NotAnswered, (await net.CompleteAsync(next, session: "victim")).Failure);
    }

    /// <summary>Not stopped, and we say so. The site can see it, and choose to refuse.</summary>
    [Fact]
    public async Task Known_limit_a_QR_code_can_be_shown_to_someone_else_and_the_site_is_told()
    {
        using var net = new Net();
        await net.CollectAsync();
        await net.Wallet.PresentAsync(await net.AskAsync(flow: ProofFlow.OtherDevice, session: "attacker"), _ => true);
        var result = await net.CompleteAsync(null, session: "attacker");
        Assert.True(result.IsValid);
        Assert.False(result.RelayProtected);
    }

    /// <summary>Not stopped: the wallet needs what is in the request, so whoever sees the code can read it too. With no credential of their own, they can only end the request.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Known_limit_anyone_who_sees_a_QR_code_can_cancel_that_proof(bool whileUserDecides)
    {
        using var net = new Net();
        var both = ProofPolicy.AllOf(Net.Over18.Claim, Net.Over21.Claim);
        await net.CollectAsync(3);
        await net.CollectAsync(3, Net.Over21);
        var link = await net.AskAsync(both, ProofFlow.OtherDevice);
        var request = await OpenAsync(net.Site, link);
        ProtocolReply Cancel(string state) => net.Site.ReceiveAnswerAsync(LastPart(Text(request, "response_uri")), Form, Encoding.ASCII.GetBytes($"error=access_denied&state={state}")).Result;

        Assert.Equal(400, Cancel("wrong").Status); // Not without the state in the request.
        if (!whileUserDecides) Assert.Equal(200, Cancel(Text(request, "state")).Status);
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(link, _ => Cancel(Text(request, "state")) is { Status: 200, Body: "{}" }));

        // A wallet deletes credentials before it sends them, so an answer that comes too late costs the user one for each fact.
        Assert.All([Net.Over18.Claim, Net.Over21.Claim], c => Assert.Equal(whileUserDecides ? 2 : 3, net.Wallet.CredentialsLeft(c)));
        Assert.Equal(ProofFailure.NotAnswered, (await net.CompleteAsync(null, both, "attacker")).Failure);
        Assert.Equal(ProofFailure.Declined, (await net.CompleteAsync(null, both)).Failure); // The site cannot tell it from the user saying no.

        await net.Wallet.PresentAsync(await net.AskAsync(both, ProofFlow.OtherDevice), _ => true);
        Assert.True((await net.CompleteAsync(null, both)).IsValid); // Starting again works.
    }

    [Fact]
    public async Task A_fake_site_cannot_pass_on_a_real_sites_request_as_its_own()
    {
        using var net = new Net();
        await net.CollectAsync();
        var real = await net.AskAsync(session: "attacker");

        // Unchanged, the user sees the real site's name, not the page they think they are on.
        await net.Wallet.PresentAsync(real, c => { Assert.Equal("shop.example", c.Host); return false; });

        // With the fake name in the link, or in the request, the wallet refuses before asking.
        static bool Asked(ConsentRequest c) => throw new InvalidOperationException("The user was asked.");
        await Assert.ThrowsAsync<WalletRefusedException>(async () => await net.Wallet.PresentAsync((await net.AskAsync()).Replace("shop.example&", "fake.example&"), Asked));
        net.ChangeRequest(claims => claims["client_id"] = "x509_san_dns:fake.example", key: AttackerKey);
        await Assert.ThrowsAsync<WalletRefusedException>(async () => await net.Wallet.PresentAsync(await net.AskAsync(), Asked));
        // Or with the answer sent to the fake site.
        net.ChangeRequest(claims => claims["response_uri"] = "https://fake.example/response");
        await Assert.ThrowsAsync<WalletRefusedException>(async () => await net.Wallet.PresentAsync(await net.AskAsync(), Asked));
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Fact]
    public async Task An_answer_for_one_site_does_not_work_at_another_even_with_shared_storage()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        var shop = await OpenAsync(net.Site, await net.AskAsync());
        var bank = await OpenAsync(net.Bank, (await net.Bank.CreateRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link);

        var forShop = await ProveAsync(net, credential, key, SessionTranscript.ForRedirect(Text(shop, "client_id"), Text(shop, "nonce"), null, Text(shop, "response_uri")));
        Assert.Equal(ProofFailure.InvalidProof, (await FinishAsync(net.Bank, await PostAsync(net.Bank, bank, forShop))).Failure);
        Assert.Equal(400, (await PostAsync(net.Bank, shop, forShop)).Status); // The bank does not know the shop's request.
        var reply = await PostAsync(net.Site, shop, forShop);
        Assert.Equal(ProofFailure.NotAnswered, (await FinishAsync(net.Bank, reply)).Failure);
        Assert.True((await FinishAsync(net.Site, reply)).IsValid);
    }

    // --- Using something twice ---

    [Fact]
    public async Task The_same_answer_sent_many_times_at_once_counts_once()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        var request = await OpenAsync(net.Site, await net.AskAsync());
        var replies = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => AnswerAsync(net, net.Site, request, credential, key))));
        var accepted = Assert.Single(replies, r => r.Status == 200);
        var code = Text(JsonElement.Parse(accepted.Body), "redirect_uri").Split("#response_code=")[1];
        var results = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => net.Site.CompleteAsync(Net.Session, Net.Policy, code))));
        Assert.Single(results, r => r.IsValid);
    }

    /// <summary>Not stopped: a proof hides which credential it came from, so nobody can recognise one. Anyone given its key can do the same.</summary>
    [Fact]
    public async Task Known_limit_a_dishonest_holder_can_use_one_credential_again_and_at_another_site()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        foreach (var site in new[] { net.Site, net.Site, net.Bank })
        {
            var request = await OpenAsync(site, (await site.CreateRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link);
            Assert.True((await FinishAsync(site, await AnswerAsync(net, site, request, credential, key))).IsValid);
        }
    }

    [Fact]
    public async Task A_late_answer_is_refused()
    {
        using var net = new Net(encrypt: false);
        var (credential, key) = await ReadPartsAsync(net);
        var request = await OpenAsync(net.Site, await net.AskAsync());
        net.Clock.Now += TimeSpan.FromMinutes(2);
        Assert.Equal(400, (await AnswerAsync(net, net.Site, request, credential, key)).Status);
    }

    // --- Stealing credentials from the issuer ---

    [Fact]
    public async Task Stolen_requests_to_the_issuer_give_nothing()
    {
        using var net = new Net();
        await net.CollectAsync();
        Task<ProtocolReply> TokenAsync(Sent sent, string? dpop = null) => net.Issuer.TokenAsync(Form, Encoding.UTF8.GetBytes(sent.Body), [dpop ?? sent.Headers["DPoP"]]);
        var (token, credential) = (net.SentTo("/token").Single(), net.SentTo("/credential").Single());

        // Everything the wallet sent, sent again.
        Assert.Equal(400, (await TokenAsync(token)).Status);
        Assert.Equal(401, (await net.Issuer.CredentialAsync("application/json", Encoding.UTF8.GetBytes(credential.Body), [credential.Headers["Authorization"]], [credential.Headers["DPoP"]])).Status);

        // A stolen refresh token, with the attacker's own key.
        await net.Wallet.RefillAsync(MdocClaim.AgeOver18, 1);
        var refill = net.SentTo("/token")[^1];
        var dpop = await SignedJwt.CreateAsync(AttackerKey, "dpop+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(AttackerKey.PublicKey) },
            new JsonObject { ["htm"] = "POST", ["htu"] = Net.IssuerId + "/token", ["iat"] = net.Clock.Now.ToUnixTimeSeconds(), ["jti"] = "attacker" });
        Assert.StartsWith("grant_type=refresh_token", refill.Body);
        Assert.Contains("invalid_grant", (await TokenAsync(refill, dpop)).Body);
        Assert.Equal(1, await net.Wallet.RefillAsync(MdocClaim.AgeOver18, 1)); // The owner's still works.
    }

    [Fact]
    public async Task Guessing_the_transaction_code_ends_the_offer()
    {
        using var net = new Net();
        var offer = await net.OfferAsync();
        for (var i = 0; i < 3; i++)
            await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.CollectAsync(offer.Link, offer.TransactionCode == $"0000000{i}" ? "99999999" : $"0000000{i}"));
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.CollectAsync(offer.Link, offer.TransactionCode));
    }

    // --- Recognising or following a user ---

    /// <summary>Two people collect in the same week. Outside the proof itself, their answers must be the same. That the proof hides the rest is for the real proof system.</summary>
    [Fact]
    public async Task Sites_comparing_notes_find_nothing_outside_the_proof()
    {
        using var net = new Net(encrypt: false);
        var other = new TestWallet(net, net, net.Clock);
        await net.CollectAsync(3);
        net.Clock.Now += TimeSpan.FromDays(2);
        var offer = (await net.Issuer.CreateOfferAsync("someone else", Net.Over18.Id))!;
        await other.CollectAsync(offer.Link, offer.TransactionCode, 3);

        foreach (var wallet in new[] { net.Wallet, other })
            foreach (var site in new[] { net.Site, net.Bank })
                await wallet.PresentAsync((await site.CreateRequestAsync(Net.Session, Net.Policy, ProofFlow.OtherDevice)).Link, _ => true);

        var answers = net.Answers();
        Assert.Equal(4, answers.Length);
        Assert.Single(answers.Select(a => Convert.ToHexString(a).Replace(Convert.ToHexString(Net.ProofIn(a)), "")).Distinct());
        // The credentials that they came from are all different, so no site was ever told about the same one.
        Assert.Equal(4, answers.Select(a => Convert.ToHexString(DeviceResponse.Parse(Net.ProofIn(a)).IssuerSigned.DevicePublicKey)).Distinct().Count());
    }

    /// <summary>The certificate is outside the proof. With one for each person, an issuer and a site together could follow someone.</summary>
    [Fact]
    public async Task An_issuer_cannot_mark_someone_with_a_certificate_of_their_own()
    {
        using var net = new Net(encrypt: false);
        var marked = await Certificates.CreateIssuerAsync(TestKeys.Issuer, "Test issuer", MdocClaim.AgeOver18.DocType, TestKeys.NotBefore, TestKeys.NotAfter);
        Assert.NotEqual(TestKeys.IssuerCertificate, marked); // Only the serial number differs.
        var key = new SoftwareSigningKey(TestKeys.Seed(92));
        var credential = await IssuerSigned.CreateAsync(new CertifiedKey(TestKeys.Issuer, marked), MdocClaim.AgeOver18, key.PublicKey, ValidityPeriod.For(net.Clock.Now, 2));
        Assert.Equal(ProofFailure.UntrustedIssuer, (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential, key))).Failure);

        // Nor by putting both on the list, because then two start on one day. The app is told, and not that the wallet did something wrong.
        net.Trust = new([new Core.TrustedIssuer(new IssuerDescription(Net.IssuerId, 2, [TestKeys.IssuerCertificate, marked]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);
        Assert.Equal(ProofFailure.TrustUnavailable, (await FinishAsync(net.Site, await AnswerAsync(net, net.Site, await OpenAsync(net.Site, await net.AskAsync()), credential, key))).Failure);
    }

    [Fact]
    public async Task The_issuer_hears_nothing_when_a_proof_is_made()
    {
        using var net = new Net();
        await net.CollectAsync();
        var before = net.Requests.Count(r => r.Url.StartsWith(Net.IssuerId));
        for (var i = 0; i < 2; i++) Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
        Assert.Equal(before, net.Requests.Count(r => r.Url.StartsWith(Net.IssuerId)));
    }

    [Fact]
    public async Task The_result_gives_the_site_only_the_fact_and_who_stated_it()
    {
        using var net = new Net();
        await net.CollectAsync();
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true));
        Assert.Equal("""{"Failure":0,"Facts":[{"Claim":{"DocType":"eu.europa.ec.av.1","Namespace":"eu.europa.ec.av.1","Element":"age_over_18"},"IssuerId":"https://id.example"}],"RelayProtected":true,"IsValid":true}""",
            JsonSerializer.Serialize(result));
    }
}
