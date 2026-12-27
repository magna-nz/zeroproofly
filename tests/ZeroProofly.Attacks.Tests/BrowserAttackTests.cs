using System.Text;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Testing;
using ZeroProofly.Testing.Tests.Support;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Attacks.Tests;

/// <summary>What an attacker with a page, a program or another site of their own would try through the browser's Digital Credentials API.</summary>
public class BrowserAttackTests
{
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";
    private const string Shop = "https://shop.example", Bank = "https://bank.example", Evil = "https://evil.example";
    private static readonly string[] Both = [Iso, Signed];

    private static async Task<string> AskAsync(OpenIdVerifier site, string session, ProofPolicy? policy = null) => (await site.CreateBrowserRequestAsync(session, policy ?? Net.Policy)).Json;
    private static Task<ProtocolReply> PostAsync(OpenIdVerifier site, string session, string answer) => site.ReceiveBrowserAnswerAsync(session, "application/json", Encoding.UTF8.GetBytes(answer));

    private static async Task<ProofResult> FinishAsync(OpenIdVerifier site, string session, ProtocolReply reply, ProofPolicy? policy = null) =>
        await site.CompleteAsync(session, policy ?? Net.Policy, reply.Status == 200 ? (string)JsonNode.Parse(reply.Body)!["response_code"]! : null);

    private static JsonObject Data(string requests, string protocol) => JsonNode.Parse(requests)!["requests"]!.AsArray().Single(r => (string)r!["protocol"]! == protocol)!["data"]!.AsObject();

    /// <summary>
    /// The attacker starts a check at the shop, shows that request on their own page, and gets a victim with a real credential to agree there. A browser tells the
    /// wallet which page asked, so the proof is for the wrong one.
    /// </summary>
    [Fact]
    public async Task Showing_a_sites_request_on_your_own_page_does_not_let_you_in()
    {
        using var net = new Net();
        await net.CollectAsync();
        var requests = await AskAsync(net.Site, "attacker");

        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.AnswerBrowserAsync(requests, Evil, _ => throw new InvalidOperationException("The user was asked."), Signed));

        // The ISO request is not signed, so the wallet cannot know. It names the page, and the answer is useless.
        var answer = await net.Wallet.AnswerBrowserAsync(requests, Evil, c => { Assert.Equal("evil.example", c.Host); return true; }, Iso);
        var reply = await PostAsync(net.Site, "attacker", answer!);
        Assert.Equal(400, reply.Status);
        Assert.False((await FinishAsync(net.Site, "attacker", reply)).IsValid);
    }

    /// <summary>
    /// The same with a request of the attacker's own, which they can read, but with the shop's nonce and key where it has any. They open the proof and encrypt it again
    /// for the shop.
    /// </summary>
    [Fact]
    public async Task Opening_a_proof_on_your_own_page_and_sending_it_on_does_not_work()
    {
        using var net = new Net();
        await net.CollectAsync();
        var info = (string)Data(await AskAsync(net.Site, "attacker"), Iso)["encryptionInfo"]!;
        var nonce = new byte[16];
        var key = P256.GeneratePrivateKey();
        var ownInfo = IsoEncryption.CreateInfo(nonce, P256.GetPublicKey(key));
        var own = new JsonObject { ["requests"] = new JsonArray(new JsonObject { ["protocol"] = Iso, ["data"] = Data(await AskAsync(net.Site, "other"), Iso).DeepClone() }) };
        own["requests"]![0]!["data"]!["encryptionInfo"] = ownInfo;

        var answer = JsonNode.Parse((await net.Wallet.AnswerBrowserAsync(own.ToJsonString(), Evil, _ => true, Iso))!)!;
        var opened = IsoEncryption.Decrypt(key, SessionTranscript.ForIsoBrowserApi(Evil, ownInfo), (string)answer["data"]!["response"]!, 1_000_000);
        answer["data"]!["response"] = IsoEncryption.Encrypt(info, SessionTranscript.ForIsoBrowserApi(Shop, info), opened);
        var reply = await PostAsync(net.Site, "attacker", answer.ToJsonString());
        Assert.Equal(200, reply.Status); // It can be read.
        Assert.Equal(ProofFailure.InvalidProof, (await FinishAsync(net.Site, "attacker", reply)).Failure);
    }

    [Fact]
    public async Task An_honest_answer_at_one_site_does_not_work_at_another_even_with_shared_storage()
    {
        using var net = new Net(encrypt: false);
        await net.CollectAsync();
        foreach (var protocol in Both)
        {
            var answer = (await net.Wallet.AnswerBrowserAsync(await AskAsync(net.Site, protocol), Shop, _ => true, protocol))!; // The protocol is the session too.
            Assert.Equal(400, (await PostAsync(net.Bank, protocol, answer)).Status); // The bank does not know the shop's request.
            await AskAsync(net.Bank, protocol);
            Assert.False((await FinishAsync(net.Bank, protocol, await PostAsync(net.Bank, protocol, answer))).IsValid);
            var reply = await PostAsync(net.Site, protocol, answer);
            Assert.False((await FinishAsync(net.Bank, protocol, reply)).IsValid);
            Assert.True((await FinishAsync(net.Site, protocol, reply)).IsValid);
        }
        var good = await net.Wallet.AnswerBrowserAsync(await AskAsync(net.Bank, Net.Session), Bank, _ => true);
        Assert.True((await FinishAsync(net.Bank, Net.Session, await PostAsync(net.Bank, Net.Session, good!))).IsValid);
    }

    /// <summary>For example a proof that a friend made in their own browser, and sent as text.</summary>
    [Fact]
    public async Task Someone_elses_answer_does_not_work_in_your_session()
    {
        using var net = new Net();
        await net.CollectAsync();
        foreach (var protocol in Both)
        {
            var friends = (await net.Wallet.AnswerBrowserAsync(await AskAsync(net.Site, "friend"), Shop, _ => true, protocol))!;
            await AskAsync(net.Site, "attacker");
            Assert.Equal(400, (await PostAsync(net.Site, "attacker", friends)).Status);
            var reply = await PostAsync(net.Site, "friend", friends);
            Assert.Equal(ProofFailure.NotAnswered, (await FinishAsync(net.Site, "attacker", reply)).Failure);
            Assert.True((await FinishAsync(net.Site, "friend", reply)).IsValid);
        }
    }

    /// <summary>
    /// Not stopped by this library: a person who hands their own request to a friend, whose changed browser says that it is on the shop's page, gets a proof. So does
    /// one who borrows the friend's phone. No protocol can tell these apart.
    /// </summary>
    [Fact]
    public async Task Known_limit_a_friend_with_a_changed_browser_can_answer_for_you()
    {
        using var net = new Net();
        await net.CollectAsync();
        var answer = await net.Wallet.AnswerBrowserAsync(await AskAsync(net.Site, "attacker"), Shop, _ => true);
        Assert.True((await FinishAsync(net.Site, "attacker", await PostAsync(net.Site, "attacker", answer!))).IsValid);
    }

    [Fact]
    public async Task The_same_answer_sent_many_times_at_once_counts_once()
    {
        using var net = new Net();
        await net.CollectAsync();
        var answer = (await net.Wallet.AnswerBrowserAsync(await AskAsync(net.Site, Net.Session), Shop, _ => true))!;
        var replies = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => PostAsync(net.Site, Net.Session, answer))));
        var accepted = Assert.Single(replies, r => r.Status == 200);
        var results = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => FinishAsync(net.Site, Net.Session, accepted))));
        Assert.Single(results, r => r.IsValid);
        // Nor for the next check.
        await AskAsync(net.Site, Net.Session);
        Assert.Equal(400, (await PostAsync(net.Site, Net.Session, answer)).Status);
    }

    [Fact]
    public async Task No_changed_bit_in_an_answer_is_accepted()
    {
        using var net = new Net();
        var device = new SoftwareSigningKey(P256.GeneratePrivateKey());
        var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(net.Clock.Now, 2));
        var length = 0;
        for (var bit = 0; bit == 0 || bit < length * 8; bit += 37)
        {
            var info = (string)Data(await AskAsync(net.Site, Net.Session), Iso)["encryptionInfo"]!;
            var transcript = SessionTranscript.ForIsoBrowserApi(Shop, info);
            var response = await PretendProofs.CreateAsync(credential, device, MdocClaim.AgeOver18, TestKeys.IssuerCertificate, transcript, net.Clock.Now);
            length = response.Length;
            response[bit / 8] ^= (byte)(1 << (bit % 8));
            var reply = await PostAsync(net.Site, Net.Session, new JsonObject { ["protocol"] = Iso, ["data"] = new JsonObject { ["response"] = IsoEncryption.Encrypt(info, transcript, response) } }.ToJsonString());
            Assert.False((await FinishAsync(net.Site, Net.Session, reply)).IsValid, $"Bit {bit} can be changed.");
        }
        Assert.True(length > 1_000);
    }
}
