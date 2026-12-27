using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing.Tests.Support;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Testing.Tests;

/// <summary>The pretend wallet with credentials from an issuer with an authority, in the EU's ways (SPEC.md sections 7 and 13).</summary>
public class EuAgeWalletTests
{
    private const string Origin = "https://shop.example";
    private static readonly MdocClaim Over18 = MdocClaim.AgeOver18;

    /// <summary>A site that trusts our own issuer for over 21 only, and the authority for over 18.</summary>
    private static (Net Net, TestAgeAuthority Eu) Setup()
    {
        var net = new Net();
        var eu = new TestAgeAuthority(clock: net.Clock);
        net.Trust = Net.Trusting(Core.Tests.Support.TestKeys.IssuerCertificate, Net.Over21.Claim) with
        {
            AuthorityIssuers = [eu.Issuer()],
            AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(net.Clock), Warn = _ => { } },
        };
        return (net, eu);
    }

    private static TestWallet Wallet(Net net, bool canMakeProofs) => new(net, net, net.Clock) { CanMakeProofs = canMakeProofs };

    [Fact]
    public async Task Answers_the_eus_link_with_a_credential_from_the_authority_once()
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, Over18, 2);
        ConsentRequest? seen = null;
        var link = (await net.Site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(link, c => { seen = c; return true; }));
        Assert.Equal((ProofFailure.None, eu.IssuerId), (result.Failure, Assert.Single(result.Facts).IssuerId));
        Assert.Equal(("shop.example", eu.IssuerId), (seen!.Host, Assert.Single(seen.Facts).IssuerId));
        Assert.Equal(1, net.Wallet.CredentialsLeft(Over18));
        // Sent as the EU's profile says: unencrypted, with the state.
        var sent = HttpUtility.ParseQueryString(Assert.Single(net.SentTo("/response/")).Body);
        Assert.Equal(["vp_token", "state"], sent.AllKeys);
    }

    [Fact]
    public async Task Saying_no_to_the_eus_link_is_sent_as_declined()
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, Over18, 1);
        var link = (await net.Site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(link, _ => false));
        Assert.Equal(ProofFailure.Declined, result.Failure);
        Assert.Equal(1, net.Wallet.CredentialsLeft(Over18));
    }

    [Fact]
    public async Task Never_shows_a_credential_of_our_own_issuers()
    {
        var (net, _) = Setup();
        net.Trust = net.Trust with { Issuers = Net.Trusting(Core.Tests.Support.TestKeys.IssuerCertificate, Net.Over18.Claim, Net.Over21.Claim).Issuers };
        await net.CollectAsync(1);
        var link = (await net.Site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(link, _ => throw new InvalidOperationException("The user was asked.")));
        Assert.Contains("not enough unused credentials", e.Message);
        Assert.Empty(net.SentTo("/response/"));
        Assert.Equal(1, net.Wallet.CredentialsLeft(Over18));
    }

    public static TheoryData<string, string, string> Links => new()
    {
        { "client_id", "redirect_uri:https://evil.example/response/x", "client_id" },
        { "response_uri", "http://shop.example/response/x", "HTTPS" },
        { "response_mode", "direct_post.jwt", "response_mode" },
        { "response_type", "code", "response_type" },
        { "request_uri", "https://shop.example/request/x", "request_uri" },
        { "nonce", "", "nonce" },
        { "dcql_query", """{"credentials":[{"id":"proof","format":"mso_mdoc_zk","meta":{"doctype_value":"eu.europa.ec.av.1"},"claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]}]}""", "mso_mdoc" },
        { "dcql_query", """{"credentials":[{"id":"a","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.av.1"},"claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]},{"id":"b","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.av.1"},"claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]}]}""", "one credential" },
        { "dcql_query", """{"credentials":[{"id":"proof","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.av.1"},"claims":[{"path":["eu.europa.ec.av.1","age_over_18"]},{"path":["eu.europa.ec.av.1","age_over_21"]}]}]}""", "exactly one claim" },
    };

    [Theory, MemberData(nameof(Links))]
    public async Task Refuses_an_eu_link_that_breaks_its_profile(string field, string value, string message)
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, Over18, 1);
        var link = (await net.Site.CreateEuAgeRequestAsync(Net.Session, Net.Policy, ProofFlow.SameDevice)).Link;
        var query = HttpUtility.ParseQueryString(new Uri(link).Query);
        query[field] = value;
        var changed = "av://?" + string.Join('&', query.AllKeys.Select(k => $"{k}={Uri.EscapeDataString(query[k]!)}"));
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(changed, _ => throw new InvalidOperationException("The user was asked.")));
        Assert.Contains(message, e.Message);
        Assert.Equal(1, net.Wallet.CredentialsLeft(Over18));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Answers_the_browsers_iso_request_with_a_credential_from_the_authority(bool canMakeProofs)
    {
        var (net, eu) = Setup();
        var wallet = Wallet(net, canMakeProofs);
        eu.IssueTo(wallet, Over18, 1);
        var answer = (await wallet.AnswerBrowserAsync((await net.Site.CreateBrowserRequestAsync(Net.Session, Net.Policy)).Json, Origin, _ => true))!;
        var reply = await net.Site.ReceiveBrowserAnswerAsync(Net.Session, "application/json", Encoding.UTF8.GetBytes(answer));
        var result = await net.Site.CompleteAsync(Net.Session, Net.Policy, (string)JsonNode.Parse(reply.Body)!["response_code"]!);
        Assert.Equal((ProofFailure.None, eu.IssuerId), (result.Failure, Assert.Single(result.Facts).IssuerId));
        Assert.Equal(0, wallet.CredentialsLeft(Over18));
    }

    [Fact]
    public async Task A_phone_that_cannot_make_proofs_answers_nothing_else()
    {
        var (net, eu) = Setup();
        var wallet = Wallet(net, canMakeProofs: false);
        var offer = await net.OfferAsync(Net.Over21);
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        eu.IssueTo(wallet, Over18, 1);
        // Our own fact needs a proof, which this phone cannot make.
        var policy = ProofPolicy.Require(Net.Over21.Claim);
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.AnswerBrowserAsync(net.Site.CreateBrowserRequestAsync(Net.Session, policy).Result.Json, Origin, _ => true));
        await Assert.ThrowsAsync<WalletRefusedException>(async () => await wallet.PresentAsync(await net.AskAsync(policy), _ => true));
        Assert.Equal(1, wallet.CredentialsLeft(Over18));
    }

    [Fact]
    public async Task Does_not_show_an_authoritys_credential_where_the_site_asked_for_a_proof()
    {
        var (net, eu) = Setup();
        eu.IssueTo(net.Wallet, Over18, 1);
        net.Trust = net.Trust with { AuthorityIssuers = [], AuthorityChecks = null }; // At the time of the request.
        var request = (await net.Site.CreateBrowserRequestAsync(Net.Session, Net.Policy)).Json;
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.AnswerBrowserAsync(request, Origin, _ => true));
        Assert.Equal(1, net.Wallet.CredentialsLeft(Over18));
    }

    /// <summary>A site that trusts both our own issuer and the authority for over 18, so its request has zkRequired false.</summary>
    private static (Net Net, TestAgeAuthority Eu) SetupBoth()
    {
        var (net, eu) = Setup();
        net.Trust = net.Trust with { Issuers = Net.Trusting(Core.Tests.Support.TestKeys.IssuerCertificate, Net.Over18.Claim, Net.Over21.Claim).Issuers };
        return (net, eu);
    }

    private static async Task<ProofResult> AnswerIsoAsync(Net net, TestWallet wallet)
    {
        var answer = (await wallet.AnswerBrowserAsync((await net.Site.CreateBrowserRequestAsync(Net.Session, Net.Policy)).Json, Origin, _ => true))!;
        var reply = await net.Site.ReceiveBrowserAnswerAsync(Net.Session, "application/json", Encoding.UTF8.GetBytes(answer));
        return await net.Site.CompleteAsync(Net.Session, Net.Policy, (string)JsonNode.Parse(reply.Body)!["response_code"]!);
    }

    [Fact]
    public async Task Proves_with_our_own_credential_where_a_shown_one_would_also_do()
    {
        var (net, eu) = SetupBoth();
        await net.CollectAsync(1);
        var result = await AnswerIsoAsync(net, net.Wallet);
        Assert.Equal(ProofFailure.None, result.Failure);
        Assert.NotEqual(eu.IssuerId, Assert.Single(result.Facts).IssuerId);
        Assert.Equal(0, net.Wallet.CredentialsLeft(Over18));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Shows_the_authoritys_credential_only_when_it_cannot_prove(bool canMakeProofs)
    {
        var (net, eu) = SetupBoth();
        var wallet = Wallet(net, canMakeProofs);
        eu.IssueTo(wallet, Over18, 1); // First, so that order does not choose.
        var offer = await net.OfferAsync(Net.Over18);
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        var result = await AnswerIsoAsync(net, wallet);
        Assert.Equal(ProofFailure.None, result.Failure);
        Assert.Equal(canMakeProofs, Assert.Single(result.Facts).IssuerId != eu.IssuerId);
        Assert.Equal(1, wallet.CredentialsLeft(Over18));
    }

    [Fact]
    public void Its_credentials_are_trusted_through_its_authority_only()
    {
        using var eu = new TestAgeAuthority("eu-av:XX:test");
        var issuer = eu.Issuer(Over18, Over18 with { Element = "age_over_21" });
        Assert.Equal(("eu-av:XX:test", 2), (issuer.IssuerId, issuer.AllowedClaims.Count));
        Assert.Equal(eu.AuthorityCertificate, Assert.Single(issuer.Anchors));
        Assert.NotEqual(eu.AuthorityCertificate, eu.SignerCertificate);
    }
}
