using ZeroProofly.Core.Tests.Support;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.AspNetCore.Tests;

public class HostingTests
{
    [Theory]
    [InlineData("SameDevice")]
    [InlineData("OtherDevice")]
    public async Task Over_18_over_real_https(string flow)
    {
        await using var app = await LiveApp.StartAsync();
        var wallet = app.Wallet();
        var user = $"user-{flow}";
        var offer = (await app.OfferAsync(user))!;
        Assert.Equal(3, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 3));
        Assert.Equal(2, await wallet.RefillAsync(MdocClaim.AgeOver18, 2));

        using var browser = app.Browser();
        var link = await LiveApp.PostAsync(browser, $"/ask?flow={flow}");
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, "/finish"));
        var next = await wallet.PresentAsync(link, _ => true);
        Assert.Equal(flow == "SameDevice", next is not null);
        var finish = next is null ? "/finish" : "/finish?code=" + next.Split("#response_code=")[1];

        using (var stranger = app.Browser()) Assert.Equal("NotAnswered", await LiveApp.PostAsync(stranger, finish));
        Assert.Equal("None", await LiveApp.PostAsync(browser, finish));
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, finish));

        // The user's records were asked for in a new scope each time, which was then closed.
        Assert.True(Users.Disposed[user] >= 5);
        // Nothing secret in any log, at any level, from the libraries. ASP.NET itself logs addresses, which hold only the random IDs.
        foreach (var secret in new[] { offer.TransactionCode!, user, "eyJ" }) Assert.DoesNotContain(secret, app.Logs.All);
    }

    [Fact]
    public async Task Every_reply_forbids_caching_and_guessing_the_type()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        var form = new StringContent("grant_type=x", Encoding.UTF8, "application/x-www-form-urlencoded");
        foreach (var (reply, status, type) in new[]
        {
            (await http.GetAsync("https://id.example/.well-known/openid-credential-issuer"), 200, "application/json"),
            (await http.GetAsync("https://id.example/.well-known/oauth-authorization-server"), 200, "application/json"),
            (await http.PostAsync("https://id.example/nonce", null), 200, "application/json"),
            (await http.PostAsync("https://id.example/token", form), 400, "application/json"),
            (await http.PostAsync("https://id.example/credential", null), 401, "application/json"),
            (await http.GetAsync("/zeroproofly/request/x"), 404, "application/json"),
            (await http.PostAsync("/zeroproofly/response/x", form), 400, "application/json"),
            (await http.GetAsync(System.Web.HttpUtility.ParseQueryString(new Uri(await LiveApp.PostAsync(http, "/ask?flow=SameDevice")).Query)["request_uri"]), 200, "application/oauth-authz-req+jwt"),
        })
        {
            Assert.Equal((status, type), ((int)reply.StatusCode, reply.Content.Headers.ContentType!.ToString()));
            Assert.Equal("no-store", reply.Headers.CacheControl!.ToString());
            Assert.Equal("nosniff", reply.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.NotEmpty(await reply.Content.ReadAsStringAsync());
            Assert.Equal(status == 401 ? "DPoP algs=\"ES256\"" : null, reply.Headers.WwwAuthenticate.SingleOrDefault()?.ToString());
        }
    }

    private sealed class NoProofs : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds => ["longfellow-libzk-v1_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121"];
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => Task.FromResult(false);
    }

    [Fact]
    public async Task An_answer_may_be_as_large_as_two_facts_and_no_more()
    {
        var (builder, logs) = LiveApp.CreateBuilder("Development");
        var issuer = await NewKeyAsync(k => Certificates.CreateIssuerAsync(k, "Test", MdocClaim.AgeOver18.DocType, Monday, Monday.AddYears(1)));
        var site = await NewKeyAsync(k => Certificates.CreateVerifierAsync(k, "shop.example", Monday, Monday.AddYears(1)));
        var trust = new StaticTrustSource(new([], []));
        builder.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["zeroproofly-nonce-keys"] = [new byte[32]] }));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddZeroProoflyIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)] }, _ => new StaticKeyRing(issuer));
        builder.Services.AddZeroProoflyVerifier(new()
        {
            Host = "shop.example", RequestUriBase = "https://shop.example/zeroproofly/request", ResponseUriBase = "https://shop.example/zeroproofly/response",
            ReturnUri = "https://shop.example/back", Proofs = new NoProofs(),
        }, _ => new StaticKeyRing(site));
        var web = builder.Build();
        web.MapZeroProoflyIssuer();
        web.MapZeroProoflyVerifier();
        await using var app = await LiveApp.ServeAsync(web, logs, trust);

        using var http = app.Browser();
        var login = await http.PostAsync("https://id.example/credential", null);
        Assert.Equal((HttpStatusCode.Unauthorized, "DPoP algs=\"ES256\""), (login.StatusCode, login.Headers.WwwAuthenticate.Single().ToString()));
        var asked = await web.Services.GetRequiredService<OpenIdVerifier>().CreateRequestAsync("session", ProofPolicy.Require(MdocClaim.AgeOver18), ProofFlow.SameDevice);
        var known = await AnswerPathAsync(http, asked.Link);
        // An unknown one is refused before its body is read, so even a body that is too large gets the same answer.
        foreach (var (path, size, status) in new[] { (known, 1536 * 1024, HttpStatusCode.BadRequest), (known, 1536 * 1024 + 1, HttpStatusCode.RequestEntityTooLarge), ("/zeroproofly/response/x", 1536 * 1024 + 1, HttpStatusCode.BadRequest) })
        {
            var body = new ByteArrayContent(new byte[size]) { Headers = { ContentType = new("application/x-www-form-urlencoded") } };
            Assert.Equal(status, (await http.PostAsync(path, body)).StatusCode);
        }

        static async Task<CertifiedKey> NewKeyAsync(Func<ISigningKey, Task<byte[]>> certify)
        {
            var key = new SoftwareSigningKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            return new CertifiedKey(key, await certify(key));
        }
    }

    [Fact]
    public async Task A_store_that_fails_is_reported_before_the_body_is_read()
    {
        var (builder, logs) = LiveApp.CreateBuilder("Development");
        var trust = new StaticTrustSource(new([], []));
        builder.Services.AddSingleton<ITransactionStore>(new Broken());
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddZeroProoflyVerifier(new()
        {
            Host = "shop.example", RequestUriBase = "https://shop.example/zeroproofly/request", ResponseUriBase = "https://shop.example/zeroproofly/response",
            ReturnUri = "https://shop.example/back", Proofs = new NoProofs(),
        }, _ => new Broken());
        var web = builder.Build();
        web.MapZeroProoflyVerifier();
        await using var app = await LiveApp.ServeAsync(web, logs, trust);
        using var http = app.Browser();
        // Larger than allowed, so any other reply would be a 413.
        var body = new ByteArrayContent(new byte[1536 * 1024 + 1]) { Headers = { ContentType = new("application/x-www-form-urlencoded") } };
        var reply = await http.PostAsync("/zeroproofly/response/x", body);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""), (reply.StatusCode, await reply.Content.ReadAsStringAsync()));
    }

    /// <summary>Where a wallet would send its answer to a request.</summary>
    private static async Task<string> AnswerPathAsync(HttpClient http, string link)
    {
        var request = System.Web.HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]!;
        var claims = (await http.GetStringAsync(new Uri(request).AbsolutePath)).Split('.')[1];
        return new Uri(System.Text.Json.JsonElement.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(claims)).GetProperty("response_uri").GetString()!).AbsolutePath;
    }

    /// <summary>Uses up each DPoP proof for a credential, so that the real request is refused only after its body is read.</summary>
    private sealed class Spender(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public List<(HttpStatusCode, string?)> Replies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/credential") return await base.SendAsync(request, ct);
            var first = new HttpRequestMessage(HttpMethod.Post, request.RequestUri) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            foreach (var name in new[] { "Authorization", "DPoP" }) first.Headers.TryAddWithoutValidation(name, request.Headers.GetValues(name));
            var replies = new[] { await base.SendAsync(first, ct), await base.SendAsync(request, ct) };
            Replies.AddRange(replies.Select(r => (r.StatusCode, r.Headers.WwwAuthenticate.SingleOrDefault()?.ToString())));
            return replies[1];
        }
    }

    [Fact]
    public async Task A_refusal_after_the_body_also_says_which_algorithm_to_use()
    {
        await using var app = await LiveApp.StartAsync();
        var spender = new Spender(app.Handler());
        var offer = (await app.OfferAsync())!;
        await Assert.ThrowsAnyAsync<Exception>(() => new TestWallet(spender, app.Trust).CollectAsync(offer.Link, offer.TransactionCode, 1));
        Assert.Equal([(HttpStatusCode.BadRequest, null), (HttpStatusCode.Unauthorized, "DPoP algs=\"ES256\"")], spender.Replies.Take(2));
    }

    private static DateTimeOffset Monday => Core.Mdoc.ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;

    [Theory]
    [InlineData("https://id.example/token", 16 * 1024)]
    public async Task Large_bodies_are_refused_with_or_without_a_stated_length(string url, int limit)
    {
        await using var app = await LiveApp.StartAsync();
        foreach (var isChunked in new[] { false, true })
        {
            foreach (var (size, isTooLarge) in new[] { (limit, false), (limit + 1, true) })
            {
                using var http = app.Browser();
                using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(new byte[size]) };
                request.Content.Headers.ContentType = new("application/x-www-form-urlencoded");
                if (isChunked) request.Headers.TransferEncodingChunked = true;
                using var reply = await http.SendAsync(request);
                Assert.Equal(isTooLarge, reply.StatusCode == HttpStatusCode.RequestEntityTooLarge);
                if (isTooLarge) Assert.Equal("""{"error":"invalid_request"}""", await reply.Content.ReadAsStringAsync());
            }
        }
    }

    [Fact]
    public async Task A_batch_request_may_be_1_MiB_and_no_more()
    {
        await using var app = await LiveApp.StartAsync();
        foreach (var isChunked in new[] { false, true })
        {
            var size = 1024 * 1024 + 1;
            var credentials = new ChangedCredentialRequests(app.Handler(), body => new ByteArrayContent([.. body, .. Enumerable.Repeat((byte)' ', size - body.Length)]), isChunked);
            var wallet = new TestWallet(credentials, app.Trust);
            var offer = (await app.OfferAsync())!;
            await Assert.ThrowsAnyAsync<Exception>(() => wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, credentials.Status);

            size--;
            offer = (await app.OfferAsync())!;
            Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        }
    }

    /// <summary>Otherwise anyone could fill the memory by starting many large requests and finishing none.</summary>
    [Theory]
    [InlineData("/credential", 1024 * 1024, "401")]
    [InlineData("/token", 16 * 1024 + 1, "413")]
    public async Task A_stranger_is_refused_before_a_large_body_is_read(string path, int size, string status)
    {
        await using var app = await LiveApp.StartAsync();
        await using var connection = await StartRequestAsync(app, $"POST {path} HTTP/1.1\r\nHost: id.example\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n");
        Assert.StartsWith($"HTTP/1.1 {status} ", await ReadStartAsync(connection));
    }

    /// <summary>
    /// Such a refusal leaves while a proxy is still sending the body. Caddy may then close the connection to the app as soon as it has the text, and cuts off
    /// a reply whose end has not come yet. So the reply says how long it is, and nothing comes after its text.
    /// </summary>
    [Theory]
    [InlineData("id.example", "/token", "413", """{"error":"invalid_request"}""")]
    [InlineData("id.example", "/credential", "401", """{"error":"invalid_token"}""")]
    [InlineData("shop.example", "/zeroproofly/response/x", "400", """{"error":"invalid_request"}""")]
    public async Task A_refusal_before_the_body_is_read_says_how_long_it_is(string host, string path, string status, string text)
    {
        await using var app = await LiveApp.StartAsync();
        await using var connection = await StartRequestAsync(app, $"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {1024 * 1024}\r\n\r\n");
        using var reader = new StreamReader(connection, Encoding.ASCII);
        var headers = new List<string>();
        while (await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20)) is { Length: > 0 } line) headers.Add(line);

        Assert.StartsWith($"HTTP/1.1 {status} ", headers[0]);
        Assert.Contains($"Content-Length: {text.Length}", headers);
        Assert.DoesNotContain(headers, h => h.StartsWith("Transfer-Encoding", StringComparison.OrdinalIgnoreCase));
        var body = new char[text.Length];
        await reader.ReadBlockAsync(body).AsTask().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal(text, new string(body));
    }

    /// <summary>
    /// A host can give up on a call by itself, as with a time limit of its own, and then answer in the library's place. The library must not have promised a
    /// length for a text that it never sent, or the web server makes the host's answer a 500.
    /// </summary>
    [Fact]
    public async Task A_host_that_gives_up_before_the_reply_can_still_answer_itself()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.AddSingleton<IStartupFilter>(new GivesUp()));
        using var http = app.Browser();
        using var reply = await http.GetAsync("https://id.example/.well-known/openid-credential-issuer");
        Assert.Equal((499, ""), ((int)reply.StatusCode, await reply.Content.ReadAsStringAsync()));
        foreach (var level in new[] { LogLevel.Error, LogLevel.Critical }) Assert.Empty(app.Logs.From(level));
    }

    /// <summary>What ASP.NET Core's own exception handler does with a call whose time is over.</summary>
    private sealed class GivesUp : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, handle) =>
            {
                context.RequestAborted = new CancellationToken(true);
                try
                {
                    await handle(context);
                }
                catch (OperationCanceledException)
                {
                    context.Response.StatusCode = 499;
                }
            });
            next(app);
        };
    }

    /// <summary>Nothing more is sent after the first few bytes. The clock runs 100 times too fast.</summary>
    [Theory]
    [InlineData("id.example")]
    [InlineData("shop.example")]
    public async Task An_unfinished_body_is_given_up_after_30_seconds(string host)
    {
        var clock = new FastClock();
        await using var app = await LiveApp.StartAsync(b => UseOnlyOurTimeLimit(b, clock));
        using var http = app.Browser();
        var path = host == "id.example" ? "/token" : await AnswerPathAsync(http, await LiveApp.PostAsync(http, "/ask?flow=SameDevice"));
        await using var connection = await StartRequestAsync(app, $"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\ngrant_type=");
        Assert.StartsWith("HTTP/1.1 408 ", await ReadStartAsync(connection));
        Assert.Contains(TimeSpan.FromSeconds(30), clock.Timers);
    }

    /// <summary>
    /// A body that the web server cannot read, such as a chunk whose size is not a number, is the sender's mistake, like one that is too large or too
    /// slow. It is refused with a 400, and it is no failure of the app: anyone can send one, and each would otherwise be an error in the app's log.
    /// </summary>
    [Theory]
    [InlineData("id.example", "ZZ")]
    [InlineData("shop.example", "ZZ")]
    // Larger than any number. The web server fails on this one in another way.
    [InlineData("id.example", "FFFFFFFFFFFFFFFFFF")]
    [InlineData("shop.example", "FFFFFFFFFFFFFFFFFF")]
    public async Task A_body_that_the_web_server_cannot_read_is_refused_and_is_no_failure(string host, string size)
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        var path = host == "id.example" ? "/token" : await AnswerPathAsync(http, await LiveApp.PostAsync(http, "/ask?flow=SameDevice"));
        await using var connection = await StartRequestAsync(app,
            $"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\ngrant_type=x\r\n0\r\n\r\n");
        using var reader = new StreamReader(connection, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(30));

        Assert.StartsWith("HTTP/1.1 400 ", answer);
        Assert.Contains("""{"error":"invalid_request"}""", answer);
        foreach (var level in new[] { LogLevel.Error, LogLevel.Critical }) Assert.Empty(app.Logs.From(level));
        Assert.DoesNotContain("An unhandled exception", app.Logs.All);
    }

    [Fact]
    public async Task An_unfinished_batch_request_is_given_up_too_and_the_token_still_works()
    {
        await using var app = await LiveApp.StartAsync(b => UseOnlyOurTimeLimit(b, new FastClock()));
        var captured = new CapturedCredentialRequest(app.Handler());
        var offer = (await app.OfferAsync())!;
        await Assert.ThrowsAnyAsync<Exception>(() => new TestWallet(captured, app.Trust).CollectAsync(offer.Link, offer.TransactionCode, 1));
        var half = captured.Body.Length / 2;

        await using (var slow = await StartRequestAsync(app, captured.Head + captured.Body[..half])) Assert.StartsWith("HTTP/1.1 408 ", await ReadStartAsync(slow));
        await using (var whole = await StartRequestAsync(app, captured.Head + captured.Body)) Assert.StartsWith("HTTP/1.1 200 ", await ReadStartAsync(whole));
    }

    [Theory]
    [InlineData("application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("application/x-www-form-urlencoded, application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("application/x-www-form-urlencoded, text/plain", "invalid_request")]
    [InlineData("text/plain", "invalid_request")]
    [InlineData(null, "invalid_request")]
    public async Task The_content_type_may_be_repeated_but_not_changed(string? type, string error)
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        var content = new ByteArrayContent("grant_type=x"u8.ToArray());
        if (type is not null) content.Headers.TryAddWithoutValidation("Content-Type", type);
        using var reply = await http.PostAsync("https://id.example/token", content);
        Assert.Equal($$"""{"error":"{{error}}"}""", await reply.Content.ReadAsStringAsync());
    }

    /// <summary>As two header lines, which HttpClient cannot send.</summary>
    [Theory]
    [InlineData("application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("text/plain", "invalid_request")]
    public async Task The_content_type_may_come_on_two_lines(string second, string error)
    {
        await using var app = await LiveApp.StartAsync();
        await using var tls = await StartRequestAsync(app, "POST /token HTTP/1.1\r\nHost: id.example\r\nConnection: close\r\nContent-Length: 12\r\n"
            + $"Content-Type: application/x-www-form-urlencoded\r\nContent-Type: {second}\r\n\r\ngrant_type=x");
        Assert.Contains($$"""{"error":"{{error}}"}""", await new StreamReader(tls).ReadToEndAsync());
    }

    [Fact]
    public async Task Refusals_are_logged()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        await http.PostAsync("https://id.example/credential", null);
        Assert.Contains(app.Logs.From(LogLevel.Information), l => l.StartsWith("Refused a wallet's request with invalid_token."));

        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        var next = await wallet.PresentAsync(await LiveApp.PostAsync(http, "/ask?flow=SameDevice"), _ => false);
        Assert.Equal("Declined", await LiveApp.PostAsync(http, "/finish?code=" + next!.Split('=')[1]));
        Assert.Contains("A proof failed with Declined.", app.Logs.From(LogLevel.Information));
    }

    [Fact]
    public async Task Wallets_get_in_even_if_every_page_needs_a_sign_in()
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            b.Services.AddAuthentication("none").AddCookie("none");
            b.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        }, a => { a.UseAuthentication(); a.UseAuthorization(); });
        using var http = app.Browser();
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("https://id.example/.well-known/openid-credential-issuer")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/zeroproofly/request/x")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await http.PostAsync("/ask?flow=SameDevice", null)).StatusCode);
    }

    [Fact]
    public async Task A_rate_limit_can_be_added()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("wallets", w => (w.PermitLimit, w.Window) = (2, TimeSpan.FromHours(1)))),
            a => a.UseRateLimiter(), onEndpoints: e => e.RequireRateLimiting("wallets"));
        using var http = app.Browser();
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++) statuses.Add((await http.PostAsync("https://id.example/nonce", null)).StatusCode);
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.ServiceUnavailable], statuses);
    }

    [Fact]
    public async Task Health_shows_what_is_ready_without_details()
    {
        await using (var app = await LiveApp.StartAsync())
        {
            using var http = app.Browser();
            Assert.Equal("zeroproofly-issuer: Healthy \nzeroproofly-verifier: Healthy ", await http.GetStringAsync("/health"));
        }
        foreach (var (change, issuer, verifier) in new (Action<IServiceCollection>, string, string)[]
        {
            (s => s.Replace(ServiceDescriptor.Singleton<ISecretSource>(new Broken())), "Unhealthy Not ready: SecretUnavailableException.", "Healthy "),
            (s => s.Replace(ServiceDescriptor.Singleton<Core.Trust.ITrustSource>(new Broken())), "Healthy ", "Unhealthy Not ready: TrustUnavailableException."),
            (s => s.Replace(ServiceDescriptor.Singleton<ITransactionStore>(new Broken())), "Unhealthy Not ready: TimeoutException.", "Unhealthy Not ready: TimeoutException."),
            (s => { s.RemoveAll<OpenIdIssuer>(); s.AddZeroProoflyIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Core.Rules.Fact.AgeAtLeast(18)] }, _ => new Broken()); }, "Unhealthy Not ready: SigningKeyException.", "Healthy "),
            (s => { s.RemoveAll<OpenIdVerifier>(); s.AddZeroProoflyVerifier(LiveApp.Site, _ => new Broken()); }, "Healthy ", "Unhealthy Not ready: SigningKeyException."),
        })
        {
            await using var app = await LiveApp.StartAsync(b => change(b.Services));
            using var http = app.Browser();
            using var reply = await http.GetAsync("/health");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, reply.StatusCode);
            Assert.Equal($"zeroproofly-issuer: {issuer}\nzeroproofly-verifier: {verifier}", await reply.Content.ReadAsStringAsync());
            Assert.DoesNotContain("private detail", app.Logs.All);
        }
    }

    [Fact]
    public async Task The_log_says_why_a_key_is_not_ready()
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            b.Services.RemoveAll<OpenIdIssuer>();
            b.Services.RemoveAll<OpenIdVerifier>();
            b.Services.AddZeroProoflyIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Core.Rules.Fact.AgeAtLeast(18)] }, _ => new Broken());
            b.Services.AddZeroProoflyVerifier(LiveApp.Site, _ => new Broken());
        });
        using var http = app.Browser();
        using var reply = await http.GetAsync("/health");
        foreach (var name in new[] { "zeroproofly-issuer", "zeroproofly-verifier" })
            Assert.Contains(app.Logs.From(LogLevel.Warning), l => l.StartsWith($"{name} is not ready. No certificate has started by this Monday."));
    }

    [Fact]
    public async Task Our_own_failures_are_logged_as_warnings()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.Replace(ServiceDescriptor.Singleton<ISecretSource>(new Broken())));
        using var http = app.Browser();
        await http.PostAsync("https://id.example/nonce", null);
        Assert.Contains("Refused a wallet's request with temporarily_unavailable. Something the issuer depends on failed with SecretUnavailableException.", app.Logs.From(LogLevel.Warning));
    }

    [Theory]
    [InlineData("Production", true)]
    [InlineData("Staging", true)]
    [InlineData("Development", false)]
    public async Task In_memory_storage_warns_outside_development(string environment, bool isWarned)
    {
        await using var app = await LiveApp.StartAsync(environment: environment);
        Assert.Equal(isWarned ? 2 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("in-memory storage")));
    }

    [Fact]
    public async Task Other_storage_does_not_warn()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.Replace(ServiceDescriptor.Singleton<ITransactionStore>(new Broken())));
        Assert.DoesNotContain(app.Logs.From(LogLevel.Warning), l => l.Contains("in-memory storage"));
    }

    [Theory]
    [InlineData("Production", true, false, true)]
    [InlineData("Staging", true, false, true)]
    [InlineData("Development", true, false, false)]
    [InlineData("Production", true, true, false)]
    [InlineData("Production", false, false, false)] // Another trust source has no sequence to forget.
    public async Task A_trust_list_without_a_history_warns_outside_development(string environment, bool isList, bool hasHistory, bool isWarned)
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            if (!isList) return;
            b.Services.Replace(ServiceDescriptor.Singleton<Core.Trust.ITrustSource>(new Core.Trust.TrustListSource(
                new HttpClient(), new Uri("https://list.example/list.jwt"), "https://list.example", new SoftwareSigningKey([.. Enumerable.Repeat((byte)1, 32)]).PublicKey) { History = hasHistory ? new MemoryHistory() : null }));
        }, environment: environment);
        Assert.Equal(isWarned ? 1 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("trust list has no History")));
    }

    [Fact]
    public async Task A_bad_setup_stops_the_app_from_starting()
    {
        await Assert.ThrowsAnyAsync<ArgumentException>(() => LiveApp.StartAsync(site: LiveApp.Site with { ResponseUriBase = "https://other.example/x" }));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<ITransactionStore>()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<ISecretSource>()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<Core.Trust.ITrustSource>()));
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => services.AddZeroProoflyIssuer<Users>(null!, _ => new Broken()));
        Assert.Throws<ArgumentNullException>(() => services.AddZeroProoflyVerifier(LiveApp.Site, null!));
    }

    [Theory]
    [InlineData("https://shop.example/a%20b/%7Bc%7D")]
    [InlineData("https://shop.example")]
    public async Task Any_allowed_address_is_mapped(string address)
    {
        await using var app = await LiveApp.StartAsync(site: LiveApp.Site with { RequestUriBase = address + "/request", ResponseUriBase = address + "/response" });
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var browser = app.Browser();
        await wallet.PresentAsync(await LiveApp.PostAsync(browser, "/ask?flow=OtherDevice"), _ => true);
        Assert.Equal("None", await LiveApp.PostAsync(browser, "/finish"));

        // Ours says why in JSON. An address that is not ours has an empty reply.
        Assert.NotEmpty(await (await browser.GetAsync(address + "/request/x")).Content.ReadAsStringAsync());
        Assert.Empty(await (await browser.GetAsync("/a%20b/other/request/x")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task The_cookie_is_random_locked_down_and_kept()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = new HttpClient(new SocketsHttpHandlerWithoutCookies(app.Handler())) { BaseAddress = new("https://shop.example") };
        async Task<string?> AskAsync(string? cookie)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/ask?flow=SameDevice");
            if (cookie is not null) request.Headers.Add("Cookie", cookie);
            using var reply = await http.SendAsync(request);
            return reply.Headers.TryGetValues("Set-Cookie", out var values) ? values.Single() : null;
        }

        var first = (await AskAsync(null))!;
        Assert.Matches("^__Host-zeroproofly=[A-Za-z0-9_-]{43}; path=/; secure; samesite=lax; httponly$", first);
        Assert.NotEqual(first, await AskAsync(null));
        Assert.Null(await AskAsync(first.Split(';')[0]));
        foreach (var bad in new[] { "__Host-zeroproofly=", "__Host-zeroproofly=short", "zeroproofly=" + new string('a', 43) }) Assert.NotNull(await AskAsync(bad));
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(http, "/finish"));
    }

    [Fact]
    public void Only_these_types_are_public()
    {
        Assert.Equal(["AuthoritySetup", "IssuerHosting", "IssuerSetup"], typeof(IssuerHosting).Assembly.GetExportedTypes().Select(t => t.Name).Order());
        Assert.Equal(["BrowserProofs", "HandOverOptions", "VerifierHosting", "VerifierSetup"], typeof(VerifierHosting).Assembly.GetExportedTypes().Select(t => t.Name).Order());
    }

    /// <summary>Sends exactly this text, which HttpClient would not.</summary>
    private static async Task<SslStream> StartRequestAsync(LiveApp app, string text)
    {
        var socket = new TcpClient();
        await socket.ConnectAsync(IPAddress.Loopback, app.Port);
        var tls = new SslStream(socket.GetStream(), false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("id.example");
        await tls.WriteAsync(Encoding.ASCII.GetBytes(text));
        return tls;
    }

    private static async Task<string> ReadStartAsync(SslStream connection)
    {
        var buffer = new byte[64];
        var length = await connection.ReadAtLeastAsync(buffer, 13).AsTask().WaitAsync(TimeSpan.FromSeconds(20));
        return Encoding.ASCII.GetString(buffer, 0, length);
    }

    /// <summary>The web server's own limit is off. It gives up only on a sender who averages under 240 bytes a second, so 1 MiB sent at once would buy over an hour.</summary>
    private static void UseOnlyOurTimeLimit(WebApplicationBuilder builder, FastClock clock)
    {
        builder.Services.AddSingleton<TimeProvider>(clock);
        builder.WebHost.ConfigureKestrel(k => k.Limits.MinRequestBodyDataRate = null);
    }

    /// <summary>Its timers go off 100 times too early, and are remembered.</summary>
    private sealed class FastClock : TimeProvider
    {
        public ConcurrentQueue<TimeSpan> Timers { get; } = [];

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Timers.Enqueue(dueTime);
            return base.CreateTimer(callback, state, dueTime > TimeSpan.Zero ? dueTime / 100 : dueTime, period);
        }
    }

    /// <summary>Changes the body of each request for credentials on its way, and remembers the last status.</summary>
    private sealed class ChangedCredentialRequests(HttpMessageHandler inner, Func<byte[], HttpContent> change, bool isChunked) : DelegatingHandler(inner)
    {
        public HttpStatusCode Status { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/credential") return await base.SendAsync(request, ct);
            var type = request.Content!.Headers.ContentType;
            request.Content = change(await request.Content.ReadAsByteArrayAsync(ct));
            request.Content.Headers.ContentType = type;
            if (isChunked) request.Headers.TransferEncodingChunked = true;
            var reply = await base.SendAsync(request, ct);
            Status = reply.StatusCode;
            return reply;
        }
    }

    /// <summary>Keeps the request for credentials instead of sending it.</summary>
    private sealed class CapturedCredentialRequest(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public string Head { get; private set; } = "";
        public string Body { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/credential") return await base.SendAsync(request, ct);
            Body = await request.Content!.ReadAsStringAsync(ct);
            var headers = request.Headers.Concat(request.Content.Headers).Where(h => h.Key != "Content-Length").Select(h => $"{h.Key}: {h.Value.Single()}\r\n");
            Head = $"POST /credential HTTP/1.1\r\nHost: id.example\r\nContent-Length: {Body.Length}\r\n{string.Concat(headers)}\r\n";
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }
    }

    private sealed class SocketsHttpHandlerWithoutCookies : DelegatingHandler
    {
        public SocketsHttpHandlerWithoutCookies(SocketsHttpHandler inner) : base(inner) => inner.UseCookies = false;
    }

    private sealed class Broken : ISecretSource, Core.Trust.ITrustSource, ITransactionStore, IKeyRing
    {
        ValueTask<IReadOnlyList<byte[]>> ISecretSource.GetAsync(string name, CancellationToken ct) => throw new SecretUnavailableException("private detail");
        ValueTask<Core.Trust.TrustSnapshot> Core.Trust.ITrustSource.GetAsync(CancellationToken ct) => throw new Core.Trust.TrustUnavailableException("private detail");
        ValueTask<KeySet> IKeyRing.GetAsync(CancellationToken ct) => ValueTask.FromResult(new KeySet([], []));
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => throw new TimeoutException("private detail");
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => throw new TimeoutException();
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => throw new TimeoutException();
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => throw new TimeoutException();
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => throw new TimeoutException();
    }
}
