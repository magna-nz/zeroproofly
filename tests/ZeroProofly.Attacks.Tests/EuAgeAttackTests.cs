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

/// <summary>
/// Attacks on the EU's ways of asking, where a credential is shown without a proof (SPEC.md sections 7 and 13). The EU accepts that its requests are not
/// signed and its answers not encrypted, so a site that swaps a request sees the credential. Each test names the attacker's goal.
/// </summary>
public class EuAgeAttackTests
{
    private const string Form = "application/x-www-form-urlencoded";

    private static (Net Net, TestAgeAuthority Eu) Setup()
    {
        var net = new Net(encrypt: false);
        var eu = new TestAgeAuthority(clock: net.Clock);
        net.Trust = net.Trust with
        {
            AuthorityIssuers = [eu.Issuer()],
            AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(net.Clock), Warn = _ => { } },
        };
        return (net, eu);
    }

    private static async Task<System.Collections.Specialized.NameValueCollection> AskAsync(OpenIdVerifier site) =>
        HttpUtility.ParseQueryString(new Uri((await site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link).Query);

    private static async Task<ProofResult> SendAsync(OpenIdVerifier site, System.Collections.Specialized.NameValueCollection query, byte[] response)
    {
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["vp_token"] = new JsonObject { ["proof"] = new JsonArray(Base64Url.Encode(response)) }.ToJsonString(), ["state"] = query["state"]!,
        });
        var reply = await site.ReceiveAnswerAsync(query["response_uri"]!.Split('/')[^1], Form, await form.ReadAsByteArrayAsync());
        Assert.Equal(200, reply.Status);
        return await site.CompleteAsync(Net.Session, Net.Policy, JsonNode.Parse(reply.Body)!["redirect_uri"]!.GetValue<string>().Split("#response_code=")[1]);
    }

    private static byte[] Transcript(System.Collections.Specialized.NameValueCollection query) =>
        SessionTranscript.ForRedirect(query["client_id"]!, query["nonce"]!, null, query["response_uri"]!);

    [Fact]
    public async Task A_credential_seen_by_one_site_is_useless_to_it_at_another_or_again()
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, MdocClaim.AgeOver18, 1);
        var link = (await net.Site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(link, _ => true))).IsValid);
        var seen = Assert.Single(net.SentTo("/response/"));
        var stolen = Base64Url.Decode((string)JsonNode.Parse(HttpUtility.ParseQueryString(seen.Body)["vp_token"]!)!["proof"]![0]!);

        // The device signed this request's transcript only.
        foreach (var site in new[] { net.Site, net.Bank })
            Assert.Equal(ProofFailure.InvalidProof, (await SendAsync(site, await AskAsync(site), stolen)).Failure);
    }

    [Fact]
    public async Task A_wallet_that_breaks_the_single_use_rule_cannot_show_a_credential_twice()
    {
        var (net, eu) = Setup();
        var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
        var credential = eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, AuthorityCredentials.Dates(net.Clock.Now));
        async Task<byte[]> ShowAsync(System.Collections.Specialized.NameValueCollection query) =>
            AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, Transcript(query))]);

        var first = await AskAsync(net.Site);
        Assert.True((await SendAsync(net.Site, first, await ShowAsync(first))).IsValid);
        var second = await AskAsync(net.Site);
        Assert.Equal(ProofFailure.AlreadyUsed, (await SendAsync(net.Site, second, await ShowAsync(second))).Failure);
        // Nor at any later request: the mark lasts as long as the credential.
        net.Clock.Now += TimeSpan.FromDays(80);
        var third = await AskAsync(net.Site);
        Assert.Equal(ProofFailure.AlreadyUsed, (await SendAsync(net.Site, third, await ShowAsync(third))).Failure);
    }

    /// <summary>The EU accepts that its requests can be swapped. The swapper sees the credential, but cannot pass it on to the real site.</summary>
    [Fact]
    public async Task A_site_that_swaps_the_request_cannot_pass_the_credential_on()
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, MdocClaim.AgeOver18, 1);
        // The attacker's site is the bank here. The visitor meant to prove their age to the shop, and got the bank's link instead.
        var real = await AskAsync(net.Site);
        var swapped = (await net.Bank.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        await net.Wallet.PresentAsync(swapped, _ => true);
        var seen = net.SentTo("/response/").Single(r => new Uri(r.Url).Host == "bank.example");
        var relayed = Base64Url.Decode((string)JsonNode.Parse(HttpUtility.ParseQueryString(seen.Body)["vp_token"]!)!["proof"]![0]!);
        Assert.Equal(ProofFailure.InvalidProof, (await SendAsync(net.Site, real, relayed)).Failure);
    }

    /// <summary>Our own issuers' credentials have weekly certificates and dates, and are never shown, so that nobody can be marked by them.</summary>
    [Fact]
    public async Task A_stolen_credential_of_our_own_issuer_cannot_be_shown_without_a_proof()
    {
        var (net, _) = Setup();
        var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
        var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(net.Clock.Now, 2));
        var query = await AskAsync(net.Site);
        var response = AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, Transcript(query))]);
        Assert.Equal(ProofFailure.ProfileViolation, (await SendAsync(net.Site, query, response)).Failure);

        // Nor in answer to our signed link, which takes only proofs.
        var request = await net.AskAsync();
        var signed = HttpUtility.ParseQueryString(new Uri(request).Query);
        var jwt = SignedJwt.Parse((await net.Site.GetRequestObjectAsync(signed["request_uri"]!.Split('/')[^1])).Body, "oauth-authz-req+jwt", 100_000).Claims;
        var claims = HttpUtility.ParseQueryString("");
        foreach (var name in new[] { "client_id", "nonce", "response_uri", "state" }) claims[name] = jwt.GetProperty(name).GetString();
        var answer = AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, Transcript(claims))]);
        Assert.Equal(ProofFailure.Malformed, (await SendAsync(net.Site, claims, answer)).Failure);
    }

    [Fact]
    public async Task A_credential_from_an_authority_that_the_site_does_not_trust_is_refused()
    {
        var (net, _) = Setup();
        using var attacker = new TestAgeAuthority("eu-av:XX:test", net.Clock); // The same name, another key.
        var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
        var credential = attacker.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, AuthorityCredentials.Dates(net.Clock.Now));
        var query = await AskAsync(net.Site);
        var response = AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, Transcript(query))]);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await SendAsync(net.Site, query, response)).Failure);
    }
}
