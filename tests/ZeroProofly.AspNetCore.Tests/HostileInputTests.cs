using System.Net;
using System.Text;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Testing;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Anyone can send anything to a wallet's addresses. It must be refused, never crash anything, and leave real visits alone.</summary>
public class HostileInputTests
{
    private const string Form = "application/x-www-form-urlencoded";
    private const string Canary = "canary-7391";

    [Fact]
    public async Task Strange_requests_are_refused_and_real_visits_go_on()
    {
        await using var app = await LiveApp.StartAsync();
        var wallet = app.Wallet();
        using HttpClient browser = app.Browser(), attacker = app.Browser();
        // Both under way while the strange requests arrive.
        var (first, offer) = ((await app.OfferAsync())!, (await app.OfferAsync())!);
        await wallet.CollectAsync(first.Link, first.TransactionCode, 1);
        var link = await LiveApp.PostAsync(browser, "/ask?flow=SameDevice");
        var requestUri = new Uri(System.Web.HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]!);
        var claims = System.Text.Json.JsonElement.Parse(System.Buffers.Text.Base64Url.DecodeFromChars((await attacker.GetStringAsync(requestUri)).Split('.')[1]));

        string[] addresses =
        [
            "https://id.example/token", "https://id.example/credential", "https://id.example/nonce",
            "https://id.example/.well-known/openid-credential-issuer", "https://id.example/.well-known/oauth-authorization-server",
            requestUri.AbsoluteUri, claims.GetProperty("response_uri").GetString()!, "https://shop.example/zeroproofly/request/%00", "https://shop.example/zeroproofly/response/x",
            "https://shop.example/zeroproofly/response/%F0%9F%98%80", "https://shop.example/zeroproofly/response/" + new string('a', 4000),
        ];
        var deep = string.Concat(Enumerable.Repeat("[", 5000));
        byte[][] bodies =
        [
            [], [0], [0xFF, 0xFE, 0xFD], Encoding.UTF8.GetBytes(deep), Encoding.UTF8.GetBytes($$"""{"proofs":{"jwt":{{deep}}"""), "null"u8.ToArray(), "{\"proofs\":null}"u8.ToArray(),
            Encoding.UTF8.GetBytes($"grant_type=refresh_token&refresh_token={Canary}"), "grant_type=%ZZ&grant_type=%00&=&&&"u8.ToArray(), "a=1&a=2"u8.ToArray(),
            Encoding.UTF8.GetBytes($"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code={Canary}&tx_code=%F0%9F"),
            Encoding.UTF8.GetBytes($"response={Canary}.e30..e30.e30&state={Canary}"), Encoding.UTF8.GetBytes(string.Join('&', Enumerable.Range(0, 1500).Select(n => $"a{n}=1"))),
        ];
        string?[] types = [Form, "application/json", "multipart/form-data; boundary=x", ";;;", null];
        string[] proofs = ["", Canary, $"{Canary}.e30.e30", "e30.e30.e30", "eyJhbGciOiJub25lIn0.e30.", new string('a', 8000), "a, b"];

        var replies = 0;
        foreach (var address in addresses)
        {
            foreach (var method in new[] { "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "ODD" })
            {
                // Every body with every type when posted, because the wrong type is refused before the body is read.
                for (var n = 0; n < bodies.Length * (method == "POST" ? types.Length : 1); n++)
                {
                    var i = n % bodies.Length;
                    using var request = new HttpRequestMessage(new HttpMethod(method), address);
                    if (method != "HEAD") request.Content = new ByteArrayContent(bodies[i]);
                    if (request.Content is not null && types[(i + (n / bodies.Length)) % types.Length] is { } type) request.Content.Headers.TryAddWithoutValidation("Content-Type", type);
                    request.Headers.TryAddWithoutValidation("DPoP", proofs[n % proofs.Length]);
                    request.Headers.TryAddWithoutValidation("Authorization", $"{(n % 2 == 0 ? "DPoP" : "Bearer")} {proofs[(n + 1) % proofs.Length]}");
                    using var reply = await attacker.SendAsync(request);
                    Assert.True((int)reply.StatusCode < 500, $"{method} {address} with body {i} gave {reply.StatusCode}.");
                    // Only what anyone may read is given out.
                    if (reply.IsSuccessStatusCode) Assert.True(method == "GET" || address.EndsWith("/nonce"), $"{method} {address} worked.");
                    Assert.DoesNotContain(Canary, await reply.Content.ReadAsStringAsync());
                    replies++;
                }
            }
        }
        Assert.Equal(addresses.Length * bodies.Length * (7 + types.Length), replies);
        Assert.Empty(app.Logs.From(LogLevel.Error).Concat(app.Logs.From(LogLevel.Critical)));
        Assert.DoesNotContain(Canary, app.Logs.All);

        // Nothing was used up.
        var next = await wallet.PresentAsync(link, _ => true);
        Assert.Equal("None", await LiveApp.PostAsync(browser, "/finish?code=" + next!.Split("#response_code=")[1]));
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
    }

    /// <summary>Before each real message, sends copies of it with one character changed.</summary>
    private sealed class Meddler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private const string Letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        private readonly Random _random = new(7);
        public List<(string Path, HttpStatusCode Status)> Replies { get; } = [];

        private string Damage(string text, int from)
        {
            var at = _random.Next(from, text.Length);
            char letter;
            do letter = Letters[_random.Next(Letters.Length)]; while (letter == text[at]);
            return text[..at] + letter + text[(at + 1)..];
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method != HttpMethod.Post || path == "/nonce") return await base.SendAsync(request, ct);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            for (var i = 0; i < 40; i++)
            {
                var copy = new HttpRequestMessage(HttpMethod.Post, request.RequestUri) { Content = new ByteArrayContent(body) };
                // An answer's whole form is protected. The issuer's messages are protected by the signed header.
                if (path.StartsWith("/zeroproofly/")) copy.Content = new ByteArrayContent(Encoding.ASCII.GetBytes(Damage(Encoding.ASCII.GetString(body), "response=".Length)));
                copy.Content.Headers.ContentType = request.Content.Headers.ContentType;
                foreach (var (name, values) in request.Headers) copy.Headers.TryAddWithoutValidation(name, name == "DPoP" ? Damage(values.Single(), 0) : values.Single());
                using var reply = await base.SendAsync(copy, ct);
                Replies.Add((path.StartsWith("/zeroproofly/") ? "answer" : path, reply.StatusCode));
            }
            return await base.SendAsync(request, ct);
        }
    }

    [Fact]
    public async Task Changed_copies_of_real_messages_are_refused_and_the_real_ones_still_work()
    {
        await using var app = await LiveApp.StartAsync();
        var meddler = new Meddler(app.Handler());
        var wallet = new TestWallet(meddler, app.Trust);
        var offer = (await app.OfferAsync())!;
        Assert.Equal(2, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 2));
        using var browser = app.Browser();
        var next = await wallet.PresentAsync(await LiveApp.PostAsync(browser, "/ask?flow=SameDevice"), _ => true);
        Assert.Equal("None", await LiveApp.PostAsync(browser, "/finish?code=" + next!.Split("#response_code=")[1]));

        Assert.Equal(["/credential", "/token", "answer"], meddler.Replies.Select(r => r.Path).Distinct().Order());
        Assert.All(meddler.Replies, r => Assert.True(r.Status is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized, r.ToString()));
    }
}
