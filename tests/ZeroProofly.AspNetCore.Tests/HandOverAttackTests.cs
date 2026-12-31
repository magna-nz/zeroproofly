using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using static ZeroProofly.AspNetCore.Tests.Support.HandOverSite;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>
/// What a stranger, another visitor or another site can try against the hand-over of SPEC.md section 14. Each test names the rule that stops it. They are
/// here, beside the other tests with a web server, because each one needs the two listeners.
/// </summary>
public class HandOverAttackTests
{
    private const string Refused = """{"error":"invalid_token"}""";
    private const string Declined = """{"valid":false,"failure":"Declined","relay_protected":true,"facts":[]}""";

    private static FormUrlEncodedContent Form(string code) => new([new("code", code)]);

    // A code is good for 60 seconds after it is used.

    /// <summary>
    /// An address with a code stays in the browser's history. Someone who uses the same browser later, with the same session, gets nothing for it, however
    /// often they try in the 60 seconds and after them.
    /// </summary>
    [Fact]
    public async Task A_code_that_was_used_is_worth_nothing_after_60_seconds_however_often_it_is_tried()
    {
        var clock = new MovedClock();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: new InMemoryTransactionStore(clock));
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        for (var i = 0; i < 5; i++)
        {
            clock.Ahead += TimeSpan.FromSeconds(10);
            Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        }
        for (var i = 0; i < 15; i++)
        {
            clock.Ahead += TimeSpan.FromSeconds(10);
            Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
        }
    }

    /// <summary>As when a visitor opens the app's page twice at once. Each call gets the result, and none of them makes it last longer.</summary>
    [Fact]
    public async Task A_code_used_by_many_at_the_same_moment_gives_each_the_result()
    {
        var clock = new MovedClock();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: new InMemoryTransactionStore(clock));
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        Task<(HttpStatusCode, string)[]> ManyAsync() => Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => site.RedeemAsync(code, browser.Session))));
        Assert.All(await ManyAsync(), r => Assert.Equal((HttpStatusCode.OK, Over18), r));
        clock.Ahead += TimeSpan.FromSeconds(60);
        Assert.All(await ManyAsync(), r => Assert.Equal((HttpStatusCode.OK, NotAnswered), r));
    }

    // A code is bound to the browser that made the check.

    /// <summary>Someone who sees the address of the app's page, in a history or a log, has the code. Without the visitor's cookie it is worth nothing.</summary>
    [Fact]
    public async Task A_code_with_another_browsers_session_gives_nothing_and_uses_nothing_up()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using Visitor visitor = site.Browser(), thief = site.Browser();
        var code = CodeIn(await VisitAsync(visitor, wallet));
        using var own = await thief.PostAsync(Check, null); // The thief has a real session too.
        Assert.NotNull(thief.Session);
        Assert.NotEqual(visitor.Session, thief.Session);

        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, thief.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, ""));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
    }

    /// <summary>An adult makes a check, and gives the address with the code to a child. The app's server sends the child's cookie, so it learns nothing.</summary>
    [Fact]
    public async Task A_code_that_is_given_to_another_visitor_does_not_work_for_them()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(2); // The second is only asked for, and refused.
        using Visitor adult = site.Browser(), child = site.Browser();
        var code = CodeIn(await VisitAsync(adult, wallet));
        var childs = CodeIn(await VisitAsync(child, wallet, agree: false)); // The child's own check fails, and has a code of its own.

        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, child.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(childs, adult.Session));
        Assert.Equal((HttpStatusCode.OK, Declined), await site.RedeemAsync(childs, child.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, adult.Session)); // The control.
    }

    /// <summary>
    /// A subdomain can set a cookie for the whole site, but not one whose name starts with exactly <c>__Host-</c>. If the name were read in any case, a
    /// subdomain could give a visitor a session that it knows.
    /// </summary>
    [Theory]
    [InlineData("__host-zeroproofly")]
    [InlineData("__HOST-ZEROPROOFLY")]
    [InlineData("__Host-Zeroproofly")]
    [InlineData("__Host-zeroproofly ")]
    [InlineData("\t__Host-zeroproofly")]
    public async Task A_cookie_named_in_other_letters_is_not_the_session(string name)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        var handler = site.Handler();
        handler.UseCookies = false; // Each Cookie header is written by hand.
        using var http = new HttpClient(handler) { BaseAddress = new(Origin) };
        using var attacker = site.Browser();
        using var own = await attacker.PostAsync(Check, null);
        var planted = attacker.Session!; // A real session, which the attacker knows.

        HttpRequestMessage Post(string path, string cookies, HttpContent? content = null)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };
            request.Headers.TryAddWithoutValidation("Cookie", cookies);
            return request;
        }

        // With only the planted cookie, the browser has no session: finishing gives no code, and starting opens a new session.
        using var finish = await http.SendAsync(Post($"{Check}/finish", $"theme=dark; {name}={planted}", Form("x")));
        Assert.Equal((HttpStatusCode.SeeOther, Return), (finish.StatusCode, finish.Headers.Location!.OriginalString));
        using var start = await http.SendAsync(Post(Check, $"theme=dark; {name}={planted}"));
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var session = Assert.Single(start.Headers.GetValues("Set-Cookie"), c => c.StartsWith(BrowserProofs.CookieName + "=", StringComparison.Ordinal)).Split(';')[0].Split('=', 2)[1];
        var check = Assert.Single(start.Headers.GetValues("Set-Cookie"), c => c.StartsWith("__Host-zeroproofly-check=", StringComparison.Ordinal)).Split(';')[0];
        Assert.NotEqual(planted, session);

        // With both, before and after, the result belongs to the real one.
        var back = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=");
        using var done = await http.SendAsync(Post($"{Check}/finish", $"theme=dark; {name}={planted}; {BrowserProofs.CookieName}={session}; {check}; {name}={planted}", Form(back[1])));
        var code = CodeIn(done.Headers.Location!.OriginalString);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, planted));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, session));
    }

    // A code is bound to the check that made it.

    /// <summary>The visitor proves to be over 18, and takes the code to the app's page for the discount, which needs over 65.</summary>
    [Fact]
    public async Task A_proof_of_over_18_gives_nothing_at_the_check_that_needs_over_65()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session, check: Discount));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session)); // It was not used up.
    }

    /// <summary>The same, one step earlier: the proof was asked for at one check, and the browser finishes at the other.</summary>
    [Theory]
    [InlineData("link")]
    [InlineData("browser")]
    public async Task A_proof_that_is_finished_at_another_check_is_not_valid_there(string flow)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        string responseCode;
        if (flow == "link") responseCode = (await AnswerAsync(browser, wallet))[1];
        else
        {
            using var started = await browser.SendAsync(FromOwnPage($"{Check}/browser", "{}"));
            using var reply = await browser.SendAsync(FromOwnPage($"{Check}/browser/answer", (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), Origin, _ => true))!));
            responseCode = JsonNode.Parse(await reply.Content.ReadAsStringAsync())!["response_code"]!.GetValue<string>();
        }

        // Nothing is read at the other check, so there is no code for it.
        using var finish = await browser.PostAsync($"{Discount}/finish", Form(responseCode));
        Assert.Equal((HttpStatusCode.SeeOther, DiscountReturn), (finish.StatusCode, finish.Headers.Location!.OriginalString));

        // The proof is still unread at its own check, and its code is for that check only.
        using var own = await browser.PostAsync($"{Check}/finish", Form(responseCode));
        var code = CodeIn(own.Headers.Location!.OriginalString);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session, check: Discount));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    private static HttpRequestMessage FromOwnPage(string path, string json) =>
        new(HttpMethod.Post, path) { Content = new StringContent(json, Encoding.UTF8, "application/json"), Headers = { { "Sec-Fetch-Site", "same-origin" } } };

    // A wrong guess costs the visitor nothing.

    [Fact]
    public async Task A_wrong_code_session_or_check_leaves_the_result_as_it_is()
    {
        var clock = new StoppedClock();
        var store = new WatchedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(2, clock);
        using Visitor browser = site.Browser(), other = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var session = browser.Session!;
        var others = CodeIn(await VisitAsync(other, wallet));
        string Changed(string text) => (text[0] == 'A' ? 'B' : 'A') + text[1..];
        var wrongs = new[]
        {
            (others, session, Check), (Changed(code), session, Check), ("", session, Check), (code.ToUpperInvariant(), session, Check), (code + "=", session, Check), (code[..^1], session, Check),
            (code, other.Session!, Check), (code, Changed(session), Check), (code, "", Check), (code, session.ToLowerInvariant(), Check), (code, session + " ", Check),
            (code, session, Discount), (code, session, "/AGE-CHECK"), (code, session, Check + "/"), (code, session, Check[1..]), (code, session, ""), (code, session, Origin + Check),
            (code, session, Return), (code, session, Check + "/finish"),
            (session, code, Check), // Swapped.
            (code + session[..1], session[1..], Check), (code[..^1], code[^1..] + session, Check), // The same letters, cut in another place.
        };
        async Task TryAllAsync()
        {
            var saved = store.Added;
            foreach (var (wrongCode, wrongSession, wrongCheck) in wrongs)
                Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(wrongCode, wrongSession, wrongCheck));
            Assert.Equal(saved, store.Added);
        }

        // Before the first read, none of them starts its 60 seconds. After it, none of them gets the result that the right call still gets.
        await TryAllAsync();
        clock.Now = clock.Now.AddSeconds(100);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, session));
        clock.Now = clock.Now.AddSeconds(59);
        await TryAllAsync();
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, session));
        clock.Now = clock.Now.AddSeconds(1);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, session));
    }

    /// <summary>What a repeat needs is all that the first call needed: the secret too.</summary>
    [Fact]
    public async Task A_repeat_without_the_secret_or_on_the_public_port_gives_nothing()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));

        Assert.Equal((HttpStatusCode.Unauthorized, Refused), await site.RedeemAsync(code, browser.Session, secret: NewSecret()));
        using var request = Ask(new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString(), site.Secret);
        using var reply = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.NotFound, reply.StatusCode);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>Each session has one result waiting, so a stranger's checks drop only the stranger's own.</summary>
    [Fact]
    public async Task A_stranger_cannot_drop_a_visitors_unread_result()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(2); // The second is only asked for, and refused each time.
        using Visitor visitor = site.Browser(), stranger = site.Browser(), nobody = site.Browser();
        var code = CodeIn(await VisitAsync(visitor, wallet));

        string? last = null;
        for (var i = 0; i < 20; i++)
        {
            // A result of the stranger's own drops only the stranger's earlier one.
            var own = CodeIn(await VisitAsync(stranger, wallet, agree: false));
            if (last is not null) Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(last, stranger.Session));
            last = own;
            // The visitor's code is not a response code, so the stranger has nothing to show with it, with a session or without.
            using var finish = await stranger.PostAsync($"{Check}/finish", Form(code));
            Assert.Equal(Return, finish.Headers.Location!.OriginalString);
            using var none = await nobody.PostAsync($"{Check}/finish", Form(code));
            Assert.Equal(Return, none.Headers.Location!.OriginalString);
        }
        Assert.Equal((HttpStatusCode.OK, Declined), await site.RedeemAsync(last!, stranger.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
    }

    /// <summary>Otherwise any page that the visitor opens could finish a check in their name, which drops the result that is waiting.</summary>
    [Theory]
    [InlineData("cross-site")]
    [InlineData("same-site")] // A subdomain.
    public async Task A_page_of_another_site_cannot_finish_a_visitors_check(string from)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var visitor = site.Browser();
        var code = CodeIn(await VisitAsync(visitor, wallet));

        foreach (var path in new[] { Check, $"{Check}/finish", $"{Check}/browser" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = Form("x"), Headers = { { "Sec-Fetch-Site", from } } };
            using var reply = await visitor.SendAsync(request);
            Assert.Equal(HttpStatusCode.Forbidden, reply.StatusCode);
            Assert.Null(reply.Headers.Location);
        }
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
    }

    /// <summary>
    /// Another site cannot post to the last step, but it can send the visitor to the return page, whose own script then posts from this site. That finish
    /// has nothing to show, so it must save nothing: a saved result would drop the one that is waiting.
    /// </summary>
    [Fact]
    public async Task Another_site_that_opens_the_return_page_cannot_drop_a_visitors_unread_result()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var visitor = site.Browser();
        var code = CodeIn(await VisitAsync(visitor, wallet));

        // The other site's link, with a response code that it chose. The cookie that names the check is still in the browser.
        using var open = new HttpRequestMessage(HttpMethod.Get, "/zeroproofly/return") { Headers = { { "Sec-Fetch-Site", "cross-site" }, { "Sec-Fetch-Mode", "navigate" } } };
        using var page = await visitor.SendAsync(open);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var action = WebUtility.HtmlDecode(Regex.Match(await page.Content.ReadAsStringAsync(), "action=\"([^\"]*)\"").Groups[1].Value);
        Assert.Equal($"{Check}/finish", action);
        // The page's own script posts it, so this request comes from the site itself.
        using var post = new HttpRequestMessage(HttpMethod.Post, action) { Content = Form("chosen by the other site"), Headers = { { "Sec-Fetch-Site", "same-origin" } } };
        using var finish = await visitor.SendAsync(post);

        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
        Assert.Equal((HttpStatusCode.SeeOther, Return), (finish.StatusCode, finish.Headers.Location!.OriginalString));
    }

    /// <summary>For example a visitor who goes back to the return page, or a browser that sends the last step again, at this check or at another one.</summary>
    [Theory]
    [InlineData("link")]
    [InlineData("browser")]
    public async Task A_finish_with_nothing_to_show_saves_nothing_and_drops_nothing(string flow)
    {
        var store = new WatchedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var visitor = site.Browser();
        var code = CodeIn(flow == "link" ? await VisitAsync(visitor, wallet) : await VisitThroughBrowserAsync(visitor, wallet));
        var saved = store.Added;

        var sent = new List<(HttpStatusCode, string, string)>();
        foreach (var (check, back) in new[] { (Check, Return), (Discount, DiscountReturn) })
        {
            foreach (var responseCode in new[] { "", "wrong", code })
            {
                using var finish = await visitor.PostAsync($"{check}/finish", Form(responseCode));
                sent.Add((finish.StatusCode, finish.Headers.Location!.OriginalString, back));
            }
        }

        Assert.Equal(saved, store.Added);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
        Assert.All(sent, finish => Assert.Equal((HttpStatusCode.SeeOther, finish.Item3), (finish.Item1, finish.Item2))); // Back to the app's page, with no code.
    }

    /// <summary>A browser can send the last step twice, for example when the visitor presses twice. Only one of the two reads the result.</summary>
    [Fact]
    public async Task The_last_step_sent_twice_at_the_same_moment_does_not_lose_the_result()
    {
        const int Visits = 10;
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(Visits);
        for (var i = 0; i < Visits; i++)
        {
            using var visitor = site.Browser();
            var responseCode = (await AnswerAsync(visitor, wallet))[1];
            async Task<string> PostAsync()
            {
                using var finish = await visitor.PostAsync($"{Check}/finish", Form(responseCode));
                Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
                return finish.Headers.Location!.OriginalString;
            }

            var sent = await Task.WhenAll(PostAsync(), PostAsync());
            // One read the result, and has the code for it. The other had nothing to show, so it saved nothing.
            Assert.Single(sent, location => location == Return);
            var code = CodeIn(Assert.Single(sent, location => location != Return));
            Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, visitor.Session));
        }
    }

    // A code ends.

    [Fact]
    public async Task A_code_ends_after_two_minutes()
    {
        var clock = new MovedClock();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: new InMemoryTransactionStore(clock));
        var wallet = await site.WalletAsync(2, clock);
        using Visitor early = site.Browser(), late = site.Browser();

        var code = CodeIn(await VisitAsync(early, wallet));
        clock.Ahead += TimeSpan.FromSeconds(119);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, early.Session));

        code = CodeIn(await VisitAsync(late, wallet));
        clock.Ahead += TimeSpan.FromSeconds(121);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, late.Session));
    }

    // Only the app's server is told a result.

    public static TheoryData<string, string?> WrongSecrets() => new()
    {
        { "no header", null },
        { "another secret", "Bearer " + NewSecret() },
        { "no secret", "Bearer" },
        { "an empty secret", "Bearer " },
        { "no scheme", "{0}" },
        { "another scheme", "Basic {0}" },
        { "the scheme twice", "Bearer Bearer {0}" },
        { "in lower case", "Bearer {lower}" },
        { "cut short", "Bearer {short}" },
        { "with more after it", "Bearer {0}A" },
        { "with more before it", "Bearer A{0}" },
        { "in quotes", "Bearer \"{0}\"" },
        { "two in one header", "Bearer {0}, Bearer {0}" },
        { "as a name and password", "Basic {basic}" },
    };

    [Theory]
    [MemberData(nameof(WrongSecrets))]
    public async Task Without_the_secret_nothing_is_told_and_nothing_is_used_up(string what, string? header)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        using var app = site.AppServer();

        using var request = Ask(new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session, ["secret"] = site.Secret }.ToJsonString(), secret: null);
        request.RequestUri = new($"{HandOverOptions.ResultPath}?access_token={Uri.EscapeDataString(site.Secret)}&secret={Uri.EscapeDataString(site.Secret)}", UriKind.Relative);
        if (header is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", header.Replace("{0}", site.Secret).Replace("{lower}", site.Secret.ToLowerInvariant()).Replace("{short}", site.Secret[..^1])
                .Replace("{basic}", Convert.ToBase64String(Encoding.UTF8.GetBytes("app:" + site.Secret))));
        }
        using var reply = await app.SendAsync(request);
        Assert.True(reply.StatusCode == HttpStatusCode.Unauthorized, $"{what} gave {reply.StatusCode}.");
        Assert.Equal(Refused, await reply.Content.ReadAsStringAsync());
        Assert.Equal("Bearer", reply.Headers.WwwAuthenticate.ToString());
        Assert.Equal("no-store", reply.Headers.CacheControl?.ToString());

        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>The whole request as bytes, so that it can hold what an HTTP client would not send. Gives the whole reply.</summary>
    private static async Task<string> SendRawAsync(int port, string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), TestContext.Current.CancellationToken);
        using var reader = new StreamReader(stream, Encoding.ASCII);
        return await reader.ReadToEndAsync(TestContext.Current.CancellationToken).WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task The_secret_given_twice_is_refused()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var body = new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString();
        string Request(string authorization) =>
            $"POST {HandOverOptions.ResultPath} HTTP/1.1\r\nHost: verifier\r\nConnection: close\r\n{authorization}Content-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n{body}";

        foreach (var second in new[] { site.Secret, NewSecret() })
        {
            Assert.StartsWith("HTTP/1.1 401 ", await SendRawAsync(site.PrivatePort, Request($"Authorization: Bearer {site.Secret}\r\nAuthorization: Bearer {second}\r\n")));
            Assert.StartsWith("HTTP/1.1 401 ", await SendRawAsync(site.PrivatePort, Request($"Authorization: Bearer {second}\r\nAuthorization: Bearer {site.Secret}\r\n")));
        }
        // The control: the same bytes with the secret once.
        var reply = await SendRawAsync(site.PrivatePort, Request($"Authorization: Bearer {site.Secret}\r\n"));
        Assert.StartsWith("HTTP/1.1 200 ", reply);
        Assert.Contains(Over18, reply);
    }

    /// <summary>A megabyte is promised and none of it is sent. The refusal comes anyway, so no body was waited for.</summary>
    [Theory]
    [InlineData("wrong")]
    [InlineData("none")]
    public async Task Without_the_secret_the_body_is_not_read(string secret)
    {
        await using var site = await StartAsync();
        var authorization = secret == "none" ? "" : $"Authorization: Bearer {NewSecret()}\r\n";
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, site.PrivatePort, TestContext.Current.CancellationToken);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST {HandOverOptions.ResultPath} HTTP/1.1\r\nHost: verifier\r\n{authorization}Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n"), TestContext.Current.CancellationToken);

        var buffer = new byte[1024];
        var read = await stream.ReadAsync(buffer, TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.StartsWith("HTTP/1.1 401 ", Encoding.ASCII.GetString(buffer, 0, read));
    }

    /// <summary>The control for the test above: with the secret, the same request is not answered until its body has come.</summary>
    [Fact]
    public async Task With_the_secret_the_body_is_waited_for()
    {
        await using var site = await StartAsync();
        var body = """{"check":"/age-check","code":"c","session":"s"}""";
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, site.PrivatePort, TestContext.Current.CancellationToken);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST {HandOverOptions.ResultPath} HTTP/1.1\r\nHost: verifier\r\nAuthorization: Bearer {site.Secret}\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n"), TestContext.Current.CancellationToken);

        var buffer = new byte[1024];
        var reading = stream.ReadAsync(buffer, TestContext.Current.CancellationToken).AsTask();
        await Task.Delay(TimeSpan.FromMilliseconds(700), TestContext.Current.CancellationToken);
        Assert.False(reading.IsCompleted);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(body), TestContext.Current.CancellationToken);
        var read = await reading.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.StartsWith("HTTP/1.1 200 ", Encoding.ASCII.GetString(buffer, 0, read));
    }

    /// <summary>
    /// A body that the web server cannot read at all, such as a chunk whose size is not a number. With the secret, it is refused like any other body that
    /// cannot be used: a 400. It is not a failure of the verifier: nothing goes to the app's own error handling, and no error to the log, which anyone
    /// could otherwise fill through the last step of a check, with no secret and no cookie.
    /// </summary>
    [Theory]
    [InlineData(true, "ZZ\r\n{}")]
    [InlineData(false, "ZZ\r\ncode=x")]
    // A chunk that is longer than its size says.
    [InlineData(true, "2\r\n{}XX")]
    [InlineData(false, "4\r\ncode=x")]
    // A size that is larger than any number. The web server fails on this one in another way.
    [InlineData(true, "FFFFFFFFFFFFFFFFFF\r\n{}")]
    [InlineData(false, "FFFFFFFFFFFFFFFFFF\r\ncode=x")]
    [InlineData(true, "80000000\r\n{}")]
    [InlineData(false, "80000000\r\ncode=x")]
    public async Task A_body_that_the_web_server_cannot_read_is_refused_and_is_no_failure(bool isResult, string chunk)
    {
        await using var site = await StartAsync();
        var warnings = site.Logs.From(Microsoft.Extensions.Logging.LogLevel.Warning).Count();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, isResult ? site.PrivatePort : site.PublicPort, TestContext.Current.CancellationToken);
        Stream stream = client.GetStream();
        if (!isResult)
        {
            var tls = new System.Net.Security.SslStream(stream, false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync("shop.example");
            stream = tls;
        }
        var head = isResult
            ? $"POST {HandOverOptions.ResultPath} HTTP/1.1\r\nHost: verifier\r\nAuthorization: Bearer {site.Secret}\r\nContent-Type: application/json\r\n"
            : $"POST {Check}/finish HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\n";
        // A second request follows on the same connection. Where the first one's body ends is not known, so nothing after it may be read as a request.
        var second = $"GET /known HTTP/1.1\r\nHost: {(isResult ? "verifier" : "shop.example")}\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"{head}Transfer-Encoding: chunked\r\n\r\n{chunk}\r\n0\r\n\r\n{second}"), TestContext.Current.CancellationToken);

        using var reader = new StreamReader(stream, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync(TestContext.Current.CancellationToken).WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.StartsWith("HTTP/1.1 400 ", answer);
        if (isResult) Assert.EndsWith("""{"error":"invalid_request"}""", answer.TrimEnd('\r', '\n', '0'));
        Assert.Single(Regex.Matches(answer, "HTTP/1.1 "));
        Assert.DoesNotContain("A page.", answer);

        foreach (var level in new[] { Microsoft.Extensions.Logging.LogLevel.Error, Microsoft.Extensions.Logging.LogLevel.Critical }) Assert.Empty(site.Logs.From(level));
        Assert.Equal(warnings, site.Logs.From(Microsoft.Extensions.Logging.LogLevel.Warning).Count());
        Assert.DoesNotContain("An unhandled exception", site.Logs.All);
        // The verifier is as well as before.
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync("c", "s"));
    }

    // The two listeners.

    private static async Task<string> ShapeAsync(HttpResponseMessage reply) =>
        $"{(int)reply.StatusCode} [{string.Join(",", reply.Headers.Concat(reply.Content.Headers).Select(h => h.Key).Where(h => h != "Date").Order())}] {await reply.Content.ReadAsStringAsync()}";

    /// <summary>
    /// Which listener a call came in on is read from the connection. The caller chooses the <c>Host</c> header and every forwarded header, so none of them
    /// can make the public listener give a result.
    /// </summary>
    [Theory]
    [InlineData("POST")]
    [InlineData("GET")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData("OPTIONS")]
    public async Task On_the_public_port_the_result_address_does_not_exist(string method)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var body = new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString();

        using var stranger = site.Stranger();
        using var unknown = new HttpRequestMessage(new(method), "/zeroproofly/no-such-address");
        using var missing = await stranger.SendAsync(unknown);
        var expected = await ShapeAsync(missing);
        Assert.StartsWith("404 ", expected);

        foreach (var host in new[] { null, $"127.0.0.1:{site.PrivatePort}", $"localhost:{site.PrivatePort}", $"verifier:{site.PrivatePort}", $"shop.example:{site.PrivatePort}" })
        {
            using var request = Ask(body, site.Secret);
            request.Method = new(method);
            if (method is "GET" or "OPTIONS") request.Content = null;
            if (host is not null)
            {
                request.Headers.Host = host;
                foreach (var (name, value) in new[]
                {
                    ("X-Forwarded-Host", host), ("X-Forwarded-Port", $"{site.PrivatePort}"), ("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Proto", "http"), ("X-Real-IP", "127.0.0.1"),
                    ("Forwarded", $"for=127.0.0.1;host={host};proto=http"), ("X-Original-URL", HandOverOptions.ResultPath), ("X-Forwarded-Server", "verifier"),
                })
                {
                    request.Headers.TryAddWithoutValidation(name, value);
                }
            }
            if (host is not null) request.Headers.TryAddWithoutValidation("Cookie", $"{BrowserProofs.CookieName}={browser.Session}");
            using var reply = await (host is null ? browser : stranger).SendAsync(request);
            Assert.Equal(expected, await ShapeAsync(reply));
        }
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session)); // Nothing was used up.
    }

    /// <summary>The other way round: on the private port the address works whatever the <c>Host</c> header says.</summary>
    [Fact]
    public async Task On_the_private_port_the_Host_header_changes_nothing()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(3);
        using var browser = site.Browser();
        using var app = site.AppServer();
        foreach (var host in new[] { "shop.example", "shop.example:443", $"evil.example:{site.PublicPort}" })
        {
            var code = CodeIn(await VisitAsync(browser, wallet));
            using var request = Ask(new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString(), site.Secret);
            request.Headers.Host = host;
            using var reply = await app.SendAsync(request);
            Assert.Equal((HttpStatusCode.OK, Over18), (reply.StatusCode, await reply.Content.ReadAsStringAsync()));
        }
    }

    // Where the visitor is sent.

    /// <summary>A visitor who follows a link to the site must not be sent on to another one with a code.</summary>
    [Theory]
    [InlineData("//evil.example")]
    [InlineData("//evil.example/age-checked")]
    [InlineData("///evil.example")]
    [InlineData("/\\evil.example")]
    [InlineData("\\\\evil.example")]
    [InlineData("https://evil.example/age-checked")]
    [InlineData("https:evil.example")]
    [InlineData("javascript:alert(1)")]
    [InlineData("/\t/evil.example")]
    [InlineData("/\n/evil.example")]
    [InlineData("\t//evil.example")]
    [InlineData(" //evil.example")]
    [InlineData("/age-checked\r\nLocation: https://evil.example")]
    [InlineData("/age-checked?code=known")]
    [InlineData("/age-checked#")]
    [InlineData("@evil.example")]
    [InlineData("evil.example")]
    public async Task A_return_path_that_is_not_local_stops_the_setup(string returnPath)
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(SetupTests.Good());
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyVerifier(Origin, setup => { setup.Trust("Bank", MdocClaim.AgeOver18); setup.Proofs = _ => new PretendProofs(); });
        await using var app = builder.Build();
        Assert.Equal("returnPath", Assert.Throws<ArgumentException>(() => app.MapZeroProoflyHandOver(Check, MdocClaim.AgeOver18, returnPath)).ParamName);
    }

    /// <summary>The return path is in the settings. Nothing that a visitor, or a page that sends one, can put in a request changes it.</summary>
    [Fact]
    public async Task Nothing_in_a_request_says_where_the_visitor_is_sent()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Stranger(); // It keeps cookies as a browser does.
        const string Evil = "https://evil.example/";
        (string, string)[] hostile = [("return", Evil), ("returnPath", "//evil.example"), ("return_path", Evil), ("return_to", Evil), ("redirect_uri", Evil), ("redirect", Evil), ("next", Evil), ("url", Evil)];
        var query = "?" + string.Join("&", hostile.Select(h => $"{h.Item1}={Uri.EscapeDataString(h.Item2)}"));

        void Spoof(HttpRequestMessage request)
        {
            request.Headers.Host = "evil.example";
            foreach (var (name, value) in new[]
            {
                ("X-Forwarded-Host", "evil.example"), ("X-Forwarded-Proto", "http"), ("X-Forwarded-Prefix", "/evil"), ("X-Original-URL", "/evil"), ("X-Rewrite-URL", "/evil"),
                ("Forwarded", "host=evil.example;proto=http"), ("Referer", Evil), ("Origin", "https://evil.example"),
            })
            {
                request.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using var first = new HttpRequestMessage(HttpMethod.Post, Check + query) { Content = new FormUrlEncodedContent(hostile.Select(h => new KeyValuePair<string, string>(h.Item1, h.Item2))) };
        Spoof(first);
        using var start = await browser.SendAsync(first);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var link = start.Headers.Location!.OriginalString;
        Assert.DoesNotContain("evil", Uri.UnescapeDataString(link));
        var responseCode = (await wallet.PresentAsync(link, _ => true))!.Split("#response_code=")[1];

        using var last = new HttpRequestMessage(HttpMethod.Post, $"{Check}/finish{query}")
        {
            Content = new FormUrlEncodedContent(hostile.Select(h => new KeyValuePair<string, string>(h.Item1, h.Item2)).Append(new("code", responseCode))),
        };
        Spoof(last);
        using var finish = await browser.SendAsync(last);
        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        var location = finish.Headers.Location!.OriginalString;
        Assert.Matches("^/age-checked\\?code=[A-Za-z0-9_-]{43}$", location);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(CodeIn(location), browser.Session));

        // And with no session, when there is no code to add.
        using var nobody = site.Stranger();
        using var again = new HttpRequestMessage(HttpMethod.Post, $"{Check}/finish{query}") { Content = new FormUrlEncodedContent(hostile.Select(h => new KeyValuePair<string, string>(h.Item1, h.Item2))) };
        Spoof(again);
        using var none = await nobody.SendAsync(again);
        Assert.Equal((HttpStatusCode.SeeOther, Return), (none.StatusCode, none.Headers.Location!.OriginalString));
    }

    /// <summary>A code is only letters, digits, - and _, so it cannot end the address early or begin another header.</summary>
    [Fact]
    public async Task A_code_holds_nothing_that_an_address_reads_in_another_way()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        for (var i = 0; i < 50; i++) Assert.Matches("^/age-checked\\?code=[A-Za-z0-9_-]{43}$", await VisitAsync(browser, wallet, agree: false));
    }
}
