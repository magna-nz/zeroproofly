using System.Text;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Testing.Tests.Support;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Testing.Tests;

/// <summary>The pretend wallet behind the browser's Digital Credentials API.</summary>
public class BrowserTests
{
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed", Origin = "https://shop.example";

    private static async Task<string> AskAsync(Net net, ProofPolicy? policy = null) => (await net.Site.CreateBrowserRequestAsync(Net.Session, policy ?? Net.Policy)).Json;

    private static async Task<ProofResult> SendAsync(Net net, string answer, ProofPolicy? policy = null)
    {
        var reply = await net.Site.ReceiveBrowserAnswerAsync(Net.Session, "application/json", Encoding.UTF8.GetBytes(answer));
        Assert.Equal(200, reply.Status);
        return await net.Site.CompleteAsync(Net.Session, policy ?? Net.Policy, (string)JsonNode.Parse(reply.Body)!["response_code"]!);
    }

    private static JsonObject Data(JsonNode requests, string protocol) => requests["requests"]!.AsArray().Single(r => (string)r!["protocol"]! == protocol)!["data"]!.AsObject();

    [Theory]
    [InlineData(Iso, true)]
    [InlineData(Iso, false)]
    [InlineData(Signed, true)]
    [InlineData(Signed, false)]
    [InlineData(null, true)]
    public async Task Answers_a_page(string? protocol, bool encrypt)
    {
        using var net = new Net(encrypt);
        await net.CollectAsync(1);
        await net.CollectAsync(1, Net.Over21);
        var both = ProofPolicy.AllOf(Net.Over18.Claim, Net.Over21.Claim);
        var sent = net.Requests.Count;
        ConsentRequest? seen = null;
        var answer = (await net.Wallet.AnswerBrowserAsync(await AskAsync(net, both), Origin, c => { seen = c; return true; }, protocol))!;
        Assert.Equal(protocol ?? Iso, (string)JsonNode.Parse(answer)!["protocol"]!); // The first that is offered.
        Assert.Equal(sent, net.Requests.Count); // The page sends it, not the wallet.
        Assert.Equal(("shop.example", 2), (seen!.Host, seen.Facts.Count));
        Assert.Equal([Net.Over18.Claim, Net.Over21.Claim], (await SendAsync(net, answer, both)).Facts.Select(f => f.Claim));
        Assert.Equal((0, 0), (net.Wallet.CredentialsLeft(Net.Over18.Claim), net.Wallet.CredentialsLeft(Net.Over21.Claim)));
    }

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task Saying_no_gives_nothing_and_uses_nothing(string protocol)
    {
        using var net = new Net();
        await net.CollectAsync(1);
        Assert.Null(await net.Wallet.AnswerBrowserAsync(await AskAsync(net), Origin, _ => false, protocol));
        Assert.Equal(1, net.Wallet.CredentialsLeft(Net.Over18.Claim));
    }

    /// <summary>The user must not even be asked, and nothing used up.</summary>
    private static async Task AssertRefusedAsync(Net net, string requests, string message, string? protocol = null, string origin = Origin)
    {
        if (net.Wallet.CredentialsLeft(Net.Over18.Claim) == 0) await net.CollectAsync(1);
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.AnswerBrowserAsync(requests, origin, _ => throw new InvalidOperationException("The user was asked."), protocol));
        Assert.Contains(message, e.Message);
        Assert.Equal(1, net.Wallet.CredentialsLeft(Net.Over18.Claim));
    }

    public static TheoryData<string, Action<JsonObject>, string> Claims() => new()
    {
        { "another origin", j => j["expected_origins"] = new JsonArray("https://evil.example"), "not for https://shop.example" },
        { "a longer origin", j => j["expected_origins"] = new JsonArray("https://shop.example/"), "not for https://shop.example" },
        { "no origins", j => j["expected_origins"] = new JsonArray(), "not for https://shop.example" },
        { "origins missing", j => j.Remove("expected_origins"), "expected_origins" },
        { "an address to post to", j => j["response_uri"] = "https://shop.example/response/x", "response_uri" },
        { "a link's mode", j => j["response_mode"] = "direct_post.jwt", "response_mode" },
        { "readable but with a mode for encryption", j => j["client_metadata"]!.AsObject().Remove("jwks"), "jwks" },
        { "expired", j => j["exp"] = TestKeys.Now.ToUnixTimeSeconds(), "expired" },
        { "no nonce", j => j.Remove("nonce"), "nonce" },
        { "aud", j => j["aud"] = Origin, "aud" },
    };

    [Theory, MemberData(nameof(Claims), DisableDiscoveryEnumeration = true)]
    public async Task Refuses_a_wrong_signed_request(string name, Action<JsonObject> change, string message)
    {
        Assert.NotEmpty(name);
        using var net = new Net();
        async Task<string> Changed(Action<JsonObject> with, bool isSite = true)
        {
            var requests = JsonNode.Parse(await AskAsync(net))!;
            var data = Data(requests, Signed);
            var parts = ((string)data["request"]!).Split('.');
            JsonObject Part(int i) => JsonNode.Parse(Base64Url.Decode(parts[i]))!.AsObject();
            var claims = Part(1);
            with(claims);
            data["request"] = await SignedJwt.CreateAsync(isSite ? TestKeys.Site : TestKeys.Issuer, "oauth-authz-req+jwt", Part(0), claims);
            return requests.ToJsonString();
        }
        await AssertRefusedAsync(net, await Changed(change), message, Signed);
        await AssertRefusedAsync(net, await Changed(_ => { }, isSite: false), "wrong signature", Signed);
        Assert.True((await SendAsync(net, (await net.Wallet.AnswerBrowserAsync(await Changed(_ => { }), Origin, _ => true, Signed))!)).IsValid);
    }

    /// <summary>For the ISO request there is no signature, so only its text can be wrong. The replacements keep every length.</summary>
    [Theory]
    [InlineData("version", "1.0", "9.0", "1.0")]
    [InlineData("no zkRequired", "zkRequired", "zkRequirex", "zkRequired")]
    [InlineData("other proof systems", "longfellow-libzk-v1_0_1", "longfellow-libzk-v1_0_7", "does not accept pretend proofs")]
    [InlineData("another fact", "age_over_18", "age_over_65", "not enough unused")]
    public async Task Refuses_a_wrong_iso_request(string name, string old, string next, string message)
    {
        Assert.NotEmpty(name);
        using var net = new Net();
        var requests = JsonNode.Parse(await AskAsync(net))!;
        var data = Data(requests, Iso);
        var text = Encoding.Latin1.GetString(Base64Url.Decode((string)data["deviceRequest"]!));
        Assert.Contains(old, text);
        data["deviceRequest"] = Base64Url.Encode(Encoding.Latin1.GetBytes(text.Replace(old, next)));
        await AssertRefusedAsync(net, requests.ToJsonString(), message, Iso);
    }

    /// <summary>Found only when it is time to encrypt, the credential would be lost.</summary>
    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task Refuses_a_request_with_a_bad_key_before_asking(string protocol)
    {
        using var net = new Net();
        async Task RefusesAsync(Func<byte[], byte[]> change)
        {
            var requests = JsonNode.Parse(await AskAsync(net))!;
            var data = Data(requests, protocol);
            if (protocol == Iso)
            {
                data["encryptionInfo"] = Base64Url.Encode(change(Base64Url.Decode((string)data["encryptionInfo"]!)));
            }
            else
            {
                var parts = ((string)data["request"]!).Split('.');
                JsonObject Part(int i) => JsonNode.Parse(Base64Url.Decode(parts[i]))!.AsObject();
                var claims = Part(1);
                var key = claims["client_metadata"]!["jwks"]!["keys"]![0]!;
                key["y"] = Base64Url.Encode(change(Base64Url.Decode((string)key["y"]!)));
                data["request"] = await SignedJwt.CreateAsync(TestKeys.Site, "oauth-authz-req+jwt", Part(0), claims);
            }
            await AssertRefusedAsync(net, requests.ToJsonString(), "", protocol);
        }
        await RefusesAsync(bytes => bytes[..^1]);
        if (protocol == Iso)
        {
            // x loses its last byte to y, so that together they are still right.
            await RefusesAsync(bytes =>
            {
                var (x, y) = (bytes.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x21, 0x58, 0x20]), bytes.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x22, 0x58, 0x20]));
                Assert.Equal(x + 35, y);
                return [.. bytes[..(x + 2)], 31, .. bytes[(x + 3)..(y - 1)], 0x22, 0x58, 33, bytes[y - 1], .. bytes[(y + 3)..]];
            });
        }
        await RefusesAsync(bytes => [.. bytes[..^1], (byte)(bytes[^1] ^ 1)]); // Not on the curve.
    }

    private static async Task<string> AskWithoutZkRequiredAsync(Net net)
    {
        var requests = JsonNode.Parse(await AskAsync(net))!;
        var data = Data(requests, Iso);
        var bytes = Base64Url.Decode((string)data["deviceRequest"]!);
        var at = bytes.AsSpan().IndexOf("zkRequired"u8) + "zkRequired".Length;
        Assert.Equal(0xf5, bytes[at]); // True.
        bytes[at] = 0xf4;
        data["deviceRequest"] = Base64Url.Encode(bytes);
        return requests.ToJsonString();
    }

    /// <summary>Such a site would get the credential itself from a wallet that cannot make a proof. Our own issuers' credentials are never shown.</summary>
    [Fact]
    public async Task Refuses_an_iso_request_that_would_take_a_shown_credential_when_it_cannot_prove()
    {
        using var net = new Net();
        var wallet = new TestWallet(net, net, net.Clock) { CanMakeProofs = false };
        var offer = await net.OfferAsync(Net.Over18);
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        var e = await Assert.ThrowsAsync<WalletRefusedException>(async () => await wallet.AnswerBrowserAsync(await AskWithoutZkRequiredAsync(net), Origin, _ => throw new InvalidOperationException("The user was asked.")));
        Assert.Contains("never shows a credential", e.Message);
        Assert.Equal(1, wallet.CredentialsLeft(Net.Over18.Claim));
    }

    /// <summary>zkRequired false allows a credential without a proof, and does not forbid a proof.</summary>
    [Fact]
    public async Task Proves_where_the_iso_request_would_also_take_a_shown_credential()
    {
        using var net = new Net();
        await net.CollectAsync(1);
        var answer = (await net.Wallet.AnswerBrowserAsync(await AskWithoutZkRequiredAsync(net), Origin, _ => true, Iso))!;
        Assert.Equal(Net.Over18.Claim, Assert.Single((await SendAsync(net, answer)).Facts).Claim);
        Assert.Equal(0, net.Wallet.CredentialsLeft(Net.Over18.Claim));
    }

    [Fact]
    public async Task Refuses_an_iso_request_for_the_same_fact_twice()
    {
        using var net = new Net();
        var requests = JsonNode.Parse(await AskAsync(net))!;
        var data = Data(requests, Iso);
        var request = CborNode.Decode(Base64Url.Decode((string)data["deviceRequest"]!));
        var list = request.Children[request.Keys.FindIndex(k => k.AsSpan().SequenceEqual(Cbor.Text("docRequests")))];
        list.Children.Add(list.Children[0]);
        data["deviceRequest"] = Base64Url.Encode(request.Encode());
        await AssertRefusedAsync(net, requests.ToJsonString(), "same fact twice", Iso);
    }

    [Theory]
    [InlineData("", "not allowed")]
    [InlineData("[]", "not allowed")]
    [InlineData("{}", "requests")]
    [InlineData("""{"requests":[]}""", "no way")]
    [InlineData("""{"requests":[{"protocol":"openid4vp-v1-unsigned","data":{}}]}""", "no way")]
    [InlineData("""{"requests":[{"protocol":"org-iso-mdoc"}]}""", "data")]
    [InlineData("""{"requests":[{"protocol":"org-iso-mdoc","data":{}}]}""", "encryptionInfo")]
    [InlineData("""{"requests":[{"protocol":"org-iso-mdoc","data":{"encryptionInfo":"gA","deviceRequest":"gA"}}]}""", "not allowed")]
    [InlineData("""{"requests":[{"protocol":"openid4vp-v1-signed","data":{}}]}""", "request")]
    [InlineData("""{"requests":[{"protocol":"openid4vp-v1-signed","data":{"request":"a.b.c"}}]}""", "not allowed")]
    public async Task Refuses_text_that_is_not_a_request(string requests, string message)
    {
        using var net = new Net();
        if (requests is "") await Assert.ThrowsAsync<ArgumentException>(() => net.Wallet.AnswerBrowserAsync(requests, Origin, _ => true));
        else await AssertRefusedAsync(net, requests, message);
    }

    [Fact]
    public async Task Bad_arguments_are_refused()
    {
        using var net = new Net();
        var requests = await AskAsync(net);
        await Assert.ThrowsAsync<ArgumentException>(() => net.Wallet.AnswerBrowserAsync(requests, "shop.example", _ => true));
        await Assert.ThrowsAsync<ArgumentNullException>(() => net.Wallet.AnswerBrowserAsync(requests, Origin, null!));
    }
}
