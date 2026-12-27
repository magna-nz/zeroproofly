using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using static ZeroProofly.AspNetCore.Tests.SetupTests;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Section 13: checks through the browser's Digital Credentials API.</summary>
public class BrowserApiTests
{
    private const string Origin = "https://shop.example";
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";

    private static IResult Show(HttpContext http, ProofResult result) => Results.Text(result.IsValid ? $"Welcome {result.RelayProtected}" : $"No: {result.Failure}");

    private static Task<LiveApp> StartAsync(Action<WebApplication>? use = null) => SetupTests.StartAsync(Good(), use: a =>
    {
        use?.Invoke(a);
        a.MapZeroProoflyCheck("/wine", MdocClaim.AgeOver18, Show, browserApi: true);
    });

    private static async Task<TestWallet> WalletAsync(LiveApp app, int credentials = 1)
    {
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, credentials);
        return wallet;
    }

    private static async Task<(HttpStatusCode Status, string Body)> PostAsync(HttpClient browser, string path, string body = "{}", string? site = "same-origin", string type = "application/json")
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, Encoding.UTF8, type) };
        if (site is not null) request.Headers.Add("Sec-Fetch-Site", site);
        using var reply = await browser.SendAsync(request);
        Assert.Equal("no-store", reply.Headers.CacheControl?.ToString());
        return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
    }

    private static async Task<string> FinishAsync(HttpClient browser, string body, string path = "/wine/finish") =>
        await (await browser.PostAsync(path, Code(JsonElement.Parse(body).GetProperty("response_code").GetString()!))).Content.ReadAsStringAsync();

    // Without the script.

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task A_whole_check(string protocol)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var (status, requests) = await PostAsync(browser, "/wine/browser");
        Assert.Equal(HttpStatusCode.OK, status);
        var answer = (await wallet.AnswerBrowserAsync(requests, Origin, _ => true, protocol))!;
        var reply = await PostAsync(browser, "/wine/browser/answer", answer);
        Assert.Equal(HttpStatusCode.OK, reply.Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(browser, "/wine/browser/answer", answer)).Status); // Only once.
        Assert.Equal("Welcome True", await FinishAsync(browser, reply.Body));
        Assert.Equal("No: NotAnswered", await FinishAsync(browser, reply.Body));
        Assert.DoesNotContain(JsonElement.Parse(reply.Body).GetProperty("response_code").GetString()!, app.Logs.All);
    }

    [Fact]
    public async Task Only_a_page_of_this_origin_can_start_or_answer()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var requests = (await PostAsync(browser, "/wine/browser")).Body;
        var answer = (await wallet.AnswerBrowserAsync(requests, Origin, _ => true))!;
        foreach (var site in new[] { "cross-site", "same-site", "none", null, "", "Same-Origin", "same-origin, same-origin" })
        {
            foreach (var path in new[] { "/wine/browser", "/wine/browser/answer" })
                Assert.Equal((HttpStatusCode.Forbidden, ""), await PostAsync(browser, path, answer, site));
        }
        // None of them started another request or used up the answer.
        var reply = await PostAsync(browser, "/wine/browser/answer", answer);
        Assert.Equal("Welcome True", await FinishAsync(browser, reply.Body));
    }

    [Fact]
    public async Task Another_browser_can_neither_answer_nor_finish()
    {
        await using var app = await StartAsync();
        using HttpClient browser = app.Browser(), stranger = app.Browser(), empty = app.Browser();
        var wallet = await WalletAsync(app);
        var answer = (await wallet.AnswerBrowserAsync((await PostAsync(browser, "/wine/browser")).Body, Origin, _ => true))!;
        await PostAsync(stranger, "/wine/browser");
        foreach (var other in new[] { stranger, empty }) Assert.Equal((HttpStatusCode.BadRequest, """{"error":"invalid_request"}"""), await PostAsync(other, "/wine/browser/answer", answer));
        var reply = await PostAsync(browser, "/wine/browser/answer", answer);
        Assert.Equal("No: NotAnswered", await FinishAsync(stranger, reply.Body));
        Assert.Equal("Welcome True", await FinishAsync(browser, reply.Body));
    }

    /// <summary>The page that was asked for wine must not open the club, although both checks are in one session.</summary>
    [Fact]
    public async Task A_proof_for_one_check_does_not_finish_another()
    {
        var other = MdocClaim.AgeOver18 with { Element = "age_over_21" };
        await using var app = await StartAsync(a => a.MapZeroProoflyCheck("/club", other, Show, browserApi: true));
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var answer = (await wallet.AnswerBrowserAsync((await PostAsync(browser, "/wine/browser")).Body, Origin, _ => true))!;
        // The answer belongs to the session's request, whichever address it is posted to.
        var reply = await PostAsync(browser, "/club/browser/answer", answer);
        Assert.Equal("No: NotAnswered", await FinishAsync(browser, reply.Body, "/club/finish"));
        Assert.Equal("Welcome True", await FinishAsync(browser, reply.Body));
    }

    /// <summary>The origin comes from the settings, so nothing in a request can change it.</summary>
    [Fact]
    public async Task The_origin_never_comes_from_the_request()
    {
        await using var app = await StartAsync();
        var handler = app.Handler();
        handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true; // .NET expects the certificate to match the changed Host header.
        using var browser = new HttpClient(handler) { BaseAddress = new(Origin) };
        var wallet = await WalletAsync(app, 2);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/wine/browser")
        {
            Headers = { { "Sec-Fetch-Site", "same-origin" }, { "Origin", "https://evil.example" }, { "X-Forwarded-Host", "evil.example" }, { "Referer", "https://evil.example/" } }, Content = new StringContent("""{"origin":"https://evil.example"}"""),
        };
        request.Headers.Host = "evil.example";
        using var started = await browser.SendAsync(request);
        var requests = await started.Content.ReadAsStringAsync();
        Assert.DoesNotContain("evil", requests);
        // A wallet refuses the signed request on another page. The other kind is not signed, so there the site has to refuse the answer.
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.AnswerBrowserAsync(requests, "https://evil.example", _ => true, Signed));
        var answer = (await wallet.AnswerBrowserAsync(requests, "https://evil.example", _ => true, Iso))!;
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(browser, "/wine/browser/answer", answer)).Status);
    }

    [Fact]
    public async Task Answers_that_nobody_asked_for_or_that_are_too_large_or_not_json_are_refused()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var large = new string('a', 1536 * 1024 + 1);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(browser, "/wine/browser/answer", large)).Status); // Before the body is read, or it would be a 413.
        await PostAsync(browser, "/wine/browser");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await PostAsync(browser, "/wine/browser/answer", large)).Status);
        foreach (var (body, type) in new[] { ("", "application/json"), ("[]", "application/json"), ("{}", "text/plain"), ("a=b", "application/x-www-form-urlencoded") })
            Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(browser, "/wine/browser/answer", body, type: type)).Status);
    }

    [Fact]
    public async Task It_is_off_unless_asked_for()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        foreach (var path in new[] { "/age-check/browser", "/age-check/browser/answer" })
        {
            using var reply = await browser.PostAsync(path, null);
            Assert.Equal(HttpStatusCode.NotFound, reply.StatusCode);
        }
        // The link still works for a check that has both.
        using var link = await browser.PostAsync("/wine", null);
        Assert.StartsWith("openid4vp://", link.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task What_the_app_adds_applies_to_the_new_addresses_too()
    {
        await using var app = await StartAsync(a => a.MapZeroProoflyCheck("/quiet", MdocClaim.AgeOver18, Show, browserApi: true).AddEndpointFilterFactory((_, _) => _ => ValueTask.FromResult<object?>(Results.StatusCode(418))));
        using var browser = app.Browser();
        foreach (var path in new[] { "/quiet", "/quiet/finish", "/quiet/browser", "/quiet/browser/answer" }) Assert.Equal(418, (int)(await browser.PostAsync(path, null)).StatusCode);
    }

    [Fact]
    public async Task An_app_with_its_own_options_and_page_can_use_it()
    {
        await using var app = await LiveApp.StartAsync(site: LiveApp.Site with { Origin = Origin }, use: a =>
        {
            a.MapPost("/start", async (HttpContext http, BrowserProofs proofs) => (await proofs.StartBrowserAsync(http, LiveApp.Policy)).Json);
            a.MapPost("/answer", (HttpContext http, BrowserProofs proofs) => proofs.ReceiveBrowserAnswerAsync(http));
        });
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        using var started = await browser.PostAsync("/start", null);
        var reply = await PostAsync(browser, "/answer", (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), Origin, _ => true))!);
        Assert.Equal("None", await LiveApp.PostAsync(browser, "/finish?code=" + JsonElement.Parse(reply.Body).GetProperty("response_code").GetString()));
    }

    // The page's script.

    [Fact]
    public async Task The_script_is_a_file_of_its_own()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        using var reply = await browser.GetAsync("/zeroproofly/check.js");
        Assert.Equal("text/javascript; charset=utf-8", reply.Content.Headers.ContentType!.ToString());
        Assert.Equal("nosniff", reply.Headers.GetValues("X-Content-Type-Options").Single());
        var script = await reply.Content.ReadAsStringAsync();
        // A strict Content-Security-Policy stops these.
        foreach (var banned in new[] { "eval", "innerHTML", "Function(", "setAttribute", ".style", "import(" }) Assert.DoesNotContain(banned, script);
    }

    [Theory]
    [InlineData("""{ action: "/wine", "data-zeroproofly": "" }""")]
    [InlineData("""{ action: "https://shop.example/wine/?a=1#b", "data-zeroproofly": "" }""")]
    [InlineData("""{ action: "/qr", "data-zeroproofly": "/wine" }""")]
    public async Task The_script_does_a_whole_check(string attributes)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app, 2);
        var page = await Page.OpenAsync(browser);
        foreach (var protocol in new[] { Iso, Signed })
        {
            page.Wallet = requests => wallet.AnswerBrowserAsync(requests, Origin, _ => true, protocol).Result!;
            page.Fetched.Clear();
            page.Press(page.NewForm(attributes));
            page.Wait(10_000);
            Assert.Equal(["/wine/browser", "/wine/browser/answer"], page.Fetched);
            var sent = page.Forms[^1];
            Assert.Equal((false, "post", Origin + "/wine/finish"), (sent.ByBrowser, sent.Method, sent.Action));
            Assert.Equal("Welcome True", await page.FollowAsync());
        }
        Assert.Equal(2, page.Forms.Count);
    }

    [Fact]
    public async Task The_script_reads_an_answer_that_is_text()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var page = await Page.OpenAsync(browser);
        page.Wallet = requests =>
        {
            var answer = JsonNode.Parse(wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!)!;
            answer["data"] = answer["data"]!.ToJsonString();
            return answer.ToJsonString();
        };
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal("Welcome True", await page.FollowAsync());
    }

    [Theory]
    [InlineData("DigitalCredential = undefined")]
    [InlineData("navigator.credentials = undefined")]
    [InlineData("navigator.credentials.get = undefined")]
    [InlineData("DigitalCredential.userAgentAllowsProtocol = () => false")]
    [InlineData("", """{ action: "/wine" }""")]
    [InlineData("", """{ action: "/wine", "data-zeroproofly": "https://evil.example/wine" }""")]
    public async Task Otherwise_the_form_is_sent_as_usual(string change, string attributes = """{ action: "/wine", "data-zeroproofly": "" }""")
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, change);
        page.Press(page.NewForm(attributes));
        Assert.Equal((true, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
        Assert.Empty(page.Fetched);
    }

    /// <summary>Such as an older browser, whose class has no way to ask.</summary>
    [Fact]
    public async Task The_script_tries_if_the_browser_cannot_say_which_protocols_it_knows()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var page = await Page.OpenAsync(browser, "DigitalCredential.userAgentAllowsProtocol = undefined");
        page.Wallet = requests => wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!;
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal("Welcome True", await page.FollowAsync());
    }

    [Theory]
    [InlineData("org-iso-mdoc")]
    [InlineData("openid4vp-v1-signed")]
    public async Task The_browser_gets_only_the_protocols_it_knows(string protocol)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var page = await Page.OpenAsync(browser);
        page.Protocols = [protocol];
        page.Wallet = requests =>
        {
            Assert.Equal([protocol], JsonDocument.Parse(requests).RootElement.GetProperty("requests").EnumerateArray().Select(r => r.GetProperty("protocol").GetString()!));
            return wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!;
        };
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal("Welcome True", await page.FollowAsync());
    }

    [Fact]
    public async Task After_a_wallet_gives_nothing_the_next_press_uses_the_link()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        Assert.Empty(page.Forms);
        Assert.True(page.ShowsHelp(form));
        page.Press(form);
        Assert.Equal((true, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
        Assert.Equal(["/wine/browser"], page.Fetched);
    }

    [Theory]
    [InlineData(404, "")]
    [InlineData(429, "")]
    [InlineData(500, """{"requests":[{"protocol":"org-iso-mdoc","data":{}}]}""")]
    [InlineData(200, "<html>Sign in</html>")]
    [InlineData(200, "{}")]
    [InlineData(200, """{"requests":[{"protocol":"other","data":{}}]}""")]
    public async Task If_the_check_does_not_start_the_link_is_used_at_once(int status, string body)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        page.Intercept = _ => (status, body);
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        Assert.Equal((false, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
        Assert.False(page.ShowsHelp(form));
    }

    [Theory]
    [InlineData(400, """{"response_code":"x"}""")]
    [InlineData(503, "{}")]
    [InlineData(200, "not json")]
    public async Task If_the_answer_is_refused_the_app_is_told(int status, string body)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var page = await Page.OpenAsync(browser);
        page.Wallet = requests => wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!;
        page.Intercept = path => path.EndsWith("/answer") ? (status, body) : null;
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal("", page.Forms.Single().Fields["code"]);
        Assert.Equal("No: NotAnswered", await page.FollowAsync());
    }

    /// <summary>The browser opens a wallet only for a few seconds after a press.</summary>
    [Fact]
    public async Task If_the_check_starts_too_late_the_link_is_used_at_once()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        page.Stalled = "/browser";
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal((false, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
        Assert.Equal(4000, page.Waited);

        page.Stalled = null;
        page.Wait(10_000);
        page.Run("navigator.userActivation.isActive = false;");
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal((false, "/wine"), (page.Forms[^1].ByBrowser, page.Forms[^1].Action));
        Assert.Equal(2, page.Forms.Count);

        page.Run("navigator.userActivation = undefined;"); // A browser that cannot say.
        Assert.Equal(0, page.Asked);
        page.Wait(10_000);
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal(1, page.Asked);
    }

    [Fact]
    public async Task If_the_answer_gets_no_reply_the_app_is_told()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app);
        var page = await Page.OpenAsync(browser);
        page.Wallet = requests => wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!;
        page.Stalled = "/browser/answer";
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal(("/wine/finish", ""), (new Uri(page.Forms.Single().Action).AbsolutePath, page.Forms.Single().Fields["code"]));
        Assert.Equal(120_000, page.Waited);
    }

    [Fact]
    public async Task The_link_gets_what_the_button_says()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        page.Intercept = _ => (500, "");
        page.Press(page.NewForm("""{ action: "/other", "data-zeroproofly": "/wine" }"""), "'method', 'qr', '/scan'");
        Assert.Equal(["/wine/browser"], page.Fetched);
        Assert.Equal(("/scan", "qr"), (page.Forms.Single().Action, page.Forms.Single().Fields["method"]));

        page.Fetched.Clear();
        page.Return();
        page.Press(page.NewForm("""{ action: "/other", "data-zeroproofly": "" }"""), "'', '', '/wine'"); // The button's own address counts.
        page.Return();
        page.Press(page.NewForm("""{ action: "/other", "data-zeroproofly": "" }"""), "'', '', ''"); // Empty is the page itself.
        Assert.Equal(["/wine/browser", "/wine/browser"], page.Fetched);
    }

    /// <summary>The site keeps only the newest request of each visitor, so a second one would spoil the first.</summary>
    [Fact]
    public async Task Two_forms_do_not_ask_at_the_same_time()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "let answer; navigator.credentials.get = () => new Promise((_, no) => answer = no);");
        var first = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(first);
        var other = page.NewForm("""{ action: "/wine/", "data-zeroproofly": "" }""");
        page.Press(other);
        Assert.Equal(["/wine/browser"], page.Fetched);
        Assert.Empty(page.Forms);
        page.Run("answer(new Error())");
        page.Press(other); // It was not refused itself, so it asks.
        Assert.Equal(["/wine/browser", "/wine/browser"], page.Fetched);
        page.Press(first); // It was, but its link would spoil the other one's proof too.
        Assert.Empty(page.Forms);
    }

    /// <summary>The browser's own window covers the page, so a late press means that it is gone.</summary>
    [Fact]
    public async Task A_wallet_that_never_answers_does_not_block_the_page()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "let answer, signal; navigator.credentials.get = options => new Promise(yes => { answer = yes; signal = options.signal; });");
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        page.Run("now = 1999;");
        page.Press(form); // Perhaps a double press.
        Assert.Empty(page.Forms);
        page.Run("now = 2000;");
        page.Press(form);
        Assert.Equal((true, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
        page.Run("""if (!signal.aborted) throw new Error("The browser still waits."); answer({ protocol: "org-iso-mdoc", data: {} });""");
        Assert.Equal(["/wine/browser"], page.Fetched); // Too late.
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""")); // Another form can ask.
        Assert.Equal(["/wine/browser", "/wine/browser"], page.Fetched);
    }

    /// <summary>An app may stop every press after the first, or count them.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("AbortSignal.timeout = undefined;")] // Fails before the browser is done with the press.
    public async Task The_apps_own_script_sees_a_press_once(string change)
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "let presses = 0; listeners.push(event => { if (++presses > 1) event.preventDefault(); });" + change);
        page.Intercept = _ => (500, "");
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal((false, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
    }

    [Fact]
    public async Task The_script_works_if_it_is_on_the_page_twice()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, twice: true);
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        page.Press(form);
        Assert.Equal(["/wine/browser"], page.Fetched);
        Assert.Equal((true, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
    }

    [Fact]
    public async Task Pressing_twice_asks_once()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "let answer; navigator.credentials.get = () => new Promise((_, no) => answer = no);");
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        page.Press(form);
        Assert.Empty(page.Forms);
        Assert.Equal(["/wine/browser"], page.Fetched);
        page.Run("answer(new Error())");
        page.Press(form);
        Assert.Single(page.Forms);
    }

    /// <summary>The page stays until the site replies, which can take a while.</summary>
    [Fact]
    public async Task Nothing_new_starts_while_a_check_finishes()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var wallet = await WalletAsync(app, 3);
        var page = await Page.OpenAsync(browser);
        page.Wallet = requests => wallet.AnswerBrowserAsync(requests, Origin, _ => true).Result!;
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        page.Wait(9999);
        page.Return(isSamePage: false); // Every page gets this event once, when it opens.
        page.Press(form);
        Assert.Single(page.Forms);
        Assert.Equal(1, page.Asked);
        page.Wait(1); // The site never replied.
        page.Press(form);
        Assert.Equal(2, page.Asked);
        page.Return(); // The site replied, and the visitor came back.

        page.Stalled = "/browser/answer";
        page.IsStillWaiting = true;
        page.Press(form);
        Assert.Equal(3, page.Asked);
        page.Wait(60_000); // The wallet is done, so there is nothing to give up.
        page.Press(form);
        Assert.Equal((3, 2), (page.Asked, page.Forms.Count));
    }

    [Fact]
    public async Task After_a_failed_start_the_next_press_uses_the_link_too()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        page.Intercept = _ => (500, "");
        var form = page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""");
        page.Press(form);
        page.Intercept = null;
        page.Wait(9999);
        page.Press(form); // Asking a wallet now would spoil the link that is on its way.
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }""")); // From another form too.
        Assert.Equal([false, true, true], page.Forms.Select(f => f.ByBrowser));
        Assert.Equal(["/wine/browser"], page.Fetched);
        page.Wait(1);
        page.Press(form); // The site may work again, and some wallets need the browser.
        Assert.Equal(["/wine/browser", "/wine/browser"], page.Fetched);

        page.Intercept = _ => (500, "");
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        page.Return();
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Equal(4, page.Fetched.Count);
    }

    [Fact]
    public async Task The_link_is_used_even_if_the_page_replaced_the_button()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "listeners.push(event => event.submitter.form = null);");
        page.Intercept = _ => (500, "");
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""), "'method', 'qr'");
        Assert.Equal((false, "/wine"), page.Forms.Select(f => (f.ByBrowser, f.Action)).Single());
    }

    [Fact]
    public async Task A_form_with_no_address_goes_to_the_page_itself()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser, "document.baseURI = 'https://shop.example/elsewhere/';");
        page.Press(page.NewForm("""{ "data-zeroproofly": "" }"""));
        Assert.Equal(["/wine/browser"], page.Fetched);
    }

    [Fact]
    public async Task A_form_that_the_app_stopped_is_left_alone()
    {
        await using var app = await StartAsync();
        using var browser = app.Browser();
        var page = await Page.OpenAsync(browser);
        page.Run("listeners.push(event => event.preventDefault());"); // Also if the app's script comes later.
        page.Press(page.NewForm("""{ action: "/wine", "data-zeroproofly": "" }"""));
        Assert.Empty(page.Fetched);
        Assert.Empty(page.Forms);
    }
}
