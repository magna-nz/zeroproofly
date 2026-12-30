using System.Net;
using System.Text;
using System.Text.Json;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static ZeroProofly.AspNetCore.Tests.Support.HandOverSite;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Section 14: a verifier that runs beside an app hands each result to that app, through the visitor's browser and the app's server.</summary>
public class HandOverTests
{
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";
    private const string Refused = """{"error":"invalid_request"}""";

    [Fact]
    public async Task A_whole_check_with_a_link()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();

        var location = await VisitAsync(browser, wallet);
        var code = CodeIn(location);
        Assert.Equal(32, System.Buffers.Text.Base64Url.DecodeFromChars(code).Length);

        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session)); // Only once.
    }

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task A_whole_check_through_the_browser(string protocol)
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();

        var code = CodeIn(await VisitThroughBrowserAsync(browser, wallet, protocol: protocol));

        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    private sealed class FailingProofs(bool throws) : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = new PretendProofs().SystemIds;
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => throws ? throw new InvalidOperationException("private detail") : Task.FromResult(false);
    }

    private sealed class NoTrust : ITrustSource
    {
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => throw new TrustUnavailableException("private detail");
    }

    /// <summary>The app is told of a failure too, so that it can tell the visitor. It never has facts.</summary>
    [Theory]
    [InlineData("link", "Declined", true)]
    [InlineData("link", "NotAnswered", false)]
    [InlineData("link", "UntrustedIssuer", true)]
    [InlineData("link", "InvalidProof", true)]
    [InlineData("link", "CheckUnavailable", true)]
    [InlineData("link", "TrustUnavailable", true)]
    [InlineData("browser", "NotAnswered", false)]
    [InlineData("browser", "UntrustedIssuer", true)]
    [InlineData("browser", "InvalidProof", true)]
    [InlineData("browser", "CheckUnavailable", true)]
    [InlineData("browser", "TrustUnavailable", true)]
    public async Task Each_kind_of_failure_reaches_the_app(string flow, string failure, bool relayProtected)
    {
        await using var site = await StartAsync(
            change: failure == "TrustUnavailable" ? b => b.Services.AddSingleton<ITrustSource>(new NoTrust()) : null,
            verifier: failure is "InvalidProof" or "CheckUnavailable" ? v => v.Proofs = _ => new FailingProofs(throws: failure == "CheckUnavailable") : null,
            trustedFor: failure == "UntrustedIssuer" ? [Over65] : null);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();

        var location = (flow, failure) switch
        {
            ("link", "NotAnswered") => await FinishAsync(browser, "wrong", (await AnswerAsync(browser, wallet))[0]),
            ("link", _) => await VisitAsync(browser, wallet, agree: failure != "Declined"),
            (_, "NotAnswered") => await VisitThroughBrowserAsync(browser, wallet, responseCode: "wrong"),
            _ => await VisitThroughBrowserAsync(browser, wallet),
        };

        var expected = $$"""{"valid":false,"failure":"{{failure}}","relay_protected":{{(relayProtected ? "true" : "false")}},"facts":[]}""";
        Assert.Equal((HttpStatusCode.OK, expected), await site.RedeemAsync(CodeIn(location), browser.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(CodeIn(location), browser.Session));
        Assert.DoesNotContain("private detail", site.Logs.All);
    }

    /// <summary>For example a visitor whose browser keeps no cookies, or who opens the address of the last step by hand.</summary>
    [Fact]
    public async Task A_browser_with_no_session_is_sent_back_with_no_code()
    {
        await using var site = await StartAsync();
        using var browser = site.Browser();
        using var finish = await browser.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", "anything")]));
        Assert.Equal((HttpStatusCode.SeeOther, Return), (finish.StatusCode, finish.Headers.Location!.OriginalString));
        Assert.Null(browser.Session);
    }

    [Fact]
    public async Task The_redirect_is_a_303_that_is_not_kept_and_names_no_referrer()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var back = await AnswerAsync(browser, wallet);
        using var finish = await browser.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", back[1])]));

        Assert.Equal(HttpStatusCode.SeeOther, finish.StatusCode);
        Assert.Equal("no-store", finish.Headers.CacheControl?.ToString());
        Assert.Equal(["no-referrer"], finish.Headers.GetValues("Referrer-Policy"));
        Assert.Equal("", await finish.Content.ReadAsStringAsync());
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(CodeIn(finish.Headers.Location!.OriginalString), browser.Session));
    }

    [Fact]
    public async Task No_reply_to_the_app_is_kept_by_a_cache()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        using var app = site.AppServer();
        var good = new { check = Check, code, session = browser.Session };
        foreach (var (body, secret, status) in new[]
        {
            (JsonSerializer.Serialize(good), "wrong", HttpStatusCode.Unauthorized), ("[]", site.Secret, HttpStatusCode.BadRequest),
            (JsonSerializer.Serialize(good), site.Secret, HttpStatusCode.OK), (JsonSerializer.Serialize(good), site.Secret, HttpStatusCode.OK),
        })
        {
            using var reply = await app.SendAsync(Ask(body, secret));
            Assert.Equal(status, reply.StatusCode);
            Assert.Equal("no-store", reply.Headers.CacheControl?.ToString());
            Assert.Equal("application/json", reply.Content.Headers.ContentType?.ToString());
            Assert.Equal(["nosniff"], reply.Headers.GetValues("X-Content-Type-Options"));
        }
    }

    /// <summary>A session has one result waiting. So a visitor who starts again cannot leave a pile of them.</summary>
    [Fact]
    public async Task A_later_result_of_the_same_browser_drops_the_earlier_one()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(2);
        using var browser = site.Browser();
        var first = CodeIn(await VisitAsync(browser, wallet));
        var second = CodeIn(await VisitAsync(browser, wallet));
        Assert.NotEqual(first, second);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(first, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(second, browser.Session));
    }

    [Fact]
    public async Task While_one_secret_is_replaced_both_work()
    {
        var (old, replacement) = (NewSecret(), NewSecret());
        await using var site = await StartAsync(secrets: [old, replacement]);
        var wallet = await site.WalletAsync(2);
        using var browser = site.Browser();
        foreach (var secret in new[] { replacement, old })
        {
            var code = CodeIn(await VisitAsync(browser, wallet));
            Assert.Equal(HttpStatusCode.Unauthorized, (await site.RedeemAsync(code, browser.Session, secret: NewSecret())).Status);
            Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session, secret: secret));
        }
    }

    // What the app's server sends.

    private static string Deep(int levels) => $$"""{"check":"/age-check","code":"c","session":"s","more":{{string.Concat(Enumerable.Repeat("[", levels))}}{{string.Concat(Enumerable.Repeat("]", levels))}}}""";

    public static TheoryData<string, string, string?> BadBodies() => new()
    {
        { "nothing", "", "application/json" },
        { "not JSON", "check=/age-check&code=c&session=s", "application/json" },
        { "a list", """["/age-check","c","s"]""", "application/json" },
        { "text", "\"/age-check\"", "application/json" },
        { "null", "null", "application/json" },
        { "a name twice", """{"check":"/age-check","code":"c","session":"s","code":"c"}""", "application/json" },
        { "more after the end", """{"check":"/age-check","code":"c","session":"s"} {}""", "application/json" },
        { "cut short", """{"check":"/age-check","code":"c","session":"s" """, "application/json" },
        { "nested deeper than 16", Deep(16), "application/json" },
        { "no check", """{"code":"c","session":"s"}""", "application/json" },
        { "no code", """{"check":"/age-check","session":"s"}""", "application/json" },
        { "no session", """{"check":"/age-check","code":"c"}""", "application/json" },
        { "a number for the code", """{"check":"/age-check","code":1,"session":"s"}""", "application/json" },
        { "null for the session", """{"check":"/age-check","code":"c","session":null}""", "application/json" },
        { "a list for the check", """{"check":["/age-check"],"code":"c","session":"s"}""", "application/json" },
        { "names in other letters", """{"Check":"/age-check","Code":"c","Session":"s"}""", "application/json" },
        { "half a character", """{"check":"/age-check","code":"\ud800","session":"s"}""", "application/json" },
        { "over 1 KiB", $$"""{"check":"/age-check","code":"c","session":"s","more":"{{new string('a', 1024)}}"}""", "application/json" },
        { "a form", """{"check":"/age-check","code":"c","session":"s"}""", "application/x-www-form-urlencoded" },
        { "plain text", """{"check":"/age-check","code":"c","session":"s"}""", "text/plain" },
        { "no type", """{"check":"/age-check","code":"c","session":"s"}""", null },
    };

    [Theory]
    [MemberData(nameof(BadBodies))]
    public async Task A_body_that_breaks_the_rules_is_refused_with_400(string what, string body, string? type)
    {
        await using var site = await StartAsync();
        using var app = site.AppServer();
        using var reply = await app.SendAsync(Ask(body, site.Secret, type));
        Assert.True(reply.StatusCode == HttpStatusCode.BadRequest, $"{what} gave {reply.StatusCode}.");
        Assert.Equal(Refused, await reply.Content.ReadAsStringAsync());
    }

    /// <summary>So that the 400s above are for what is wrong in each body, and not for something that all of them share.</summary>
    [Fact]
    public async Task A_body_within_the_rules_is_read_with_fields_it_does_not_know_and_up_to_1_KiB()
    {
        await using var site = await StartAsync();
        using var app = site.AppServer();
        var padded = $$"""{"check":"/age-check","code":"c","session":"s","more":"{{new string('a', 1024)}}"}""";
        foreach (var body in new[]
        {
            """{"check":"/age-check","code":"c","session":"s"}""", """{"session":"s","unknown":{"a":[1,2]},"code":"c","check":"/age-check"}""", Deep(15),
            padded.Replace(new string('a', 1024), new string('a', 1024 - (padded.Length - 1024))),
        })
        {
            Assert.InRange(Encoding.UTF8.GetByteCount(body), 1, 1024);
            using var reply = await app.SendAsync(Ask(body, site.Secret, "application/json; charset=utf-8"));
            Assert.Equal((HttpStatusCode.OK, NotAnswered), (reply.StatusCode, await reply.Content.ReadAsStringAsync()));
        }
        var exact = padded.Replace(new string('a', 1024), new string('a', 1024 - (padded.Length - 1024)));
        Assert.Equal(1024, Encoding.UTF8.GetByteCount(exact));
        using var over = await app.SendAsync(Ask(exact.Replace("\"more\":\"", "\"more\":\"a"), site.Secret));
        Assert.Equal(HttpStatusCode.BadRequest, over.StatusCode);
    }

    [Fact]
    public async Task A_refused_body_uses_nothing_up()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        using var app = site.AppServer();
        var good = JsonSerializer.Serialize(new { check = Check, code, session = browser.Session });
        foreach (var body in new[] { good + good, good.Replace("{", "{\"code\":\"x\","), "[" + good + "]" })
        {
            using var reply = await app.SendAsync(Ask(body, site.Secret));
            Assert.Equal(HttpStatusCode.BadRequest, reply.StatusCode);
        }
        using var form = await app.SendAsync(Ask(good, site.Secret, "text/plain"));
        Assert.Equal(HttpStatusCode.BadRequest, form.StatusCode);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [InlineData("HEAD")]
    public async Task Only_a_POST_asks_for_a_result(string method)
    {
        await using var site = await StartAsync();
        using var app = site.AppServer();
        using var request = Ask("{}", site.Secret);
        request.Method = new(method);
        if (method is "GET" or "HEAD") request.Content = null;
        using var reply = await app.SendAsync(request);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, reply.StatusCode);
        Assert.Equal(["POST"], reply.Content.Headers.Allow);
    }

    // When the store fails.

    [Fact]
    public async Task A_visitor_whose_result_cannot_be_saved_goes_back_to_the_app_with_no_code()
    {
        var store = new WatchedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync(2);
        using Visitor browser = site.Browser(), other = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        var back = await AnswerAsync(other, wallet);
        store.FailAdding = true;
        Assert.Equal(Return, await FinishAsync(other, back[1], back[0]));
        Assert.Contains("A result could not be saved for the app. TimeoutException.", site.Logs.From(LogLevel.Warning));
        Assert.DoesNotContain("private detail", site.Logs.All);

        store.FailAdding = false;
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session)); // The first visitor's is still there.
    }

    [Fact]
    public async Task While_the_store_is_down_the_app_gets_a_503_and_the_result_stays()
    {
        var store = new BreakableStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        store.IsDown = true;
        Assert.Equal((HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""), await site.RedeemAsync(code, browser.Session));
        Assert.DoesNotContain("private detail", site.Logs.All);
        store.IsDown = false;
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    // Codes, sessions and secrets are kept only as hashes, and never logged.

    [Theory]
    [InlineData("link")]
    [InlineData("browser")]
    public async Task The_code_the_session_and_the_secret_are_never_stored_or_logged(string flow)
    {
        var store = new WatchedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(flow == "link" ? await VisitAsync(browser, wallet) : await VisitThroughBrowserAsync(browser, wallet));
        var session = browser.Session!;
        Assert.Equal(HttpStatusCode.Unauthorized, (await site.RedeemAsync(code, session, secret: "a~wrong~secret")).Status);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync("a~wrong~code", "a~wrong~session"));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, session));

        var stored = store.Everything();
        foreach (var secret in new[] { code, session, site.Secret, "~wrong~" })
        {
            Assert.DoesNotContain(secret, stored);
            Assert.DoesNotContain(secret, site.Logs.All); // Every level, down to Trace.
        }
        Assert.Contains("age_over_18", stored); // The control: it does see what is stored.
    }

    [Fact]
    public async Task Every_code_is_new()
    {
        await using var site = await StartAsync();
        using var browser = site.Browser();
        using var start = await browser.PostAsync(Check, null); // For a session.
        var codes = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            using var finish = await browser.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", "x")]));
            var code = CodeIn(finish.Headers.Location!.OriginalString);
            Assert.Equal(32, System.Buffers.Text.Base64Url.DecodeFromChars(code).Length);
            Assert.True(codes.Add(code));
        }
    }

    // What the setup refuses.

    /// <summary>A verifier that is set up, with nothing mapped yet.</summary>
    private static WebApplication NewApp()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(SetupTests.Good());
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyVerifier(Origin, setup => { setup.Trust("Bank", MdocClaim.AgeOver18); setup.Proofs = _ => new PretendProofs(); });
        return builder.Build();
    }

    [Theory]
    [InlineData("")]
    [InlineData("age-checked")]
    [InlineData("https://evil.example/")]
    [InlineData("//evil.example")]
    [InlineData("//evil.example/age-checked")]
    [InlineData("/\\evil.example")]
    [InlineData("\\/evil.example")]
    [InlineData("/age-checked?next=1")]
    [InlineData("/age-checked?")]
    [InlineData("/age-checked#top")]
    [InlineData("/age\\checked")]
    [InlineData("/age\tchecked")]
    [InlineData("/\t/evil.example")]
    [InlineData("/age-checked\n")]
    [InlineData("/age-checked\r\nSet-Cookie: a=b")]
    [InlineData("/age\0checked")]
    [InlineData("/age\u007fchecked")]
    [InlineData("/age\u0085checked")]
    [InlineData("/age checked")]
    [InlineData("/âge")]
    [InlineData("/zeroproofly")]
    [InlineData("/zeroproofly/return")]
    [InlineData("/ZeroProofly/result")]
    [InlineData("/age-check")]
    [InlineData("/age-check/finish")]
    [InlineData("/AGE-CHECK/done")]
    [InlineData("/other")]
    [InlineData("/other/done")]
    public async Task A_return_path_that_is_not_a_page_of_the_app_is_refused(string returnPath)
    {
        await using var app = NewApp();
        app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked");
        var error = Assert.Throws<ArgumentException>(() => app.MapZeroProoflyHandOver("/other", Over65, returnPath));
        Assert.Equal("returnPath", error.ParamName);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/done")]
    [InlineData("/shop/checked.php")]
    [InlineData("/a%20b/~x_y-z")]
    [InlineData("/age-check-done")] // Beside the check, not under it.
    [InlineData("/zeroproofly-done")]
    public async Task A_return_path_can_be_any_page_of_the_app(string returnPath)
    {
        await using var app = NewApp();
        app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked");
        app.MapZeroProoflyHandOver("/other", Over65, returnPath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/")]
    [InlineData("other")]
    [InlineData("/other/")]
    [InlineData("//other")]
    [InlineData("/other?a=1")]
    [InlineData("/other#a")]
    [InlineData("/ot her")]
    [InlineData("/event/{id}")]
    [InlineData("/event/{**rest}")]
    [InlineData("/zeroproofly")]
    [InlineData("/zeroproofly/check")]
    [InlineData("/Zeroproofly/result")]
    [InlineData("/age-check")] // Taken.
    [InlineData("/AGE-check")]
    [InlineData("/age-check/finish")]
    [InlineData("/age-checked")] // The other check's return path.
    [InlineData("/shop")] // Over it.
    public async Task A_check_needs_a_path_of_its_own(string path)
    {
        await using var app = NewApp();
        app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked");
        app.MapZeroProoflyHandOver("/shop/club", MdocClaim.AgeOver18, "/shop/club-checked");
        var error = Assert.Throws<ArgumentException>(() => app.MapZeroProoflyHandOver(path, Over65, "/done"));
        Assert.Equal("path", error.ParamName);
    }

    /// <summary>The app knows which check a result is for only by the page that the visitor came back to.</summary>
    [Theory]
    [InlineData("/age-checked")]
    [InlineData("/Age-Checked")]
    public async Task Two_checks_cannot_share_a_return_path(string returnPath)
    {
        await using var app = NewApp();
        app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked");
        Assert.Contains("already used by another check", Assert.Throws<ArgumentException>(() => app.MapZeroProoflyHandOver("/discount", Over65, returnPath)).Message);
    }

    public static TheoryData<string, string[]> BadSecrets() => new()
    {
        { "Give 1 or 2", [] },
        { "Give 1 or 2", [NewSecret(), NewSecret(), NewSecret()] },
        { "not base64", [""] },
        { "not base64", ["not base64 at all, but long enough to be a secret"] },
        { "not base64", [NewSecret(), NewSecret()[..^1] + "!"] },
        { "not base64", [NewSecret().TrimEnd('=')] }, // Without its padding.
        { "not base64", [NewSecret() + "\n"] }, // As a file often ends. The app's server would send it without.
        { "not base64", [NewSecret().Insert(8, " ")] },
        { "too short", [Convert.ToBase64String(new byte[31])] },
        { "too short", [NewSecret(), Convert.ToBase64String(new byte[16])] },
        { "the same", [Convert.ToBase64String(new byte[32]), Convert.ToBase64String(new byte[32])] },
    };

    [Theory]
    [MemberData(nameof(BadSecrets))]
    public async Task A_secret_that_is_too_weak_stops_the_setup_and_is_not_shown(string expected, string[] secrets)
    {
        await using var app = NewApp();
        var error = Assert.Throws<ArgumentException>(() => app.MapZeroProoflyResult(new HandOverOptions { PrivatePort = 8081, Secrets = secrets }));
        Assert.Contains(expected, error.Message);
        foreach (var secret in secrets.Where(s => s.Length > 0)) Assert.DoesNotContain(secret, error.ToString());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public async Task The_private_port_must_be_a_port(int port)
    {
        await using var app = NewApp();
        Assert.Contains("PrivatePort", Assert.Throws<ArgumentException>(() => app.MapZeroProoflyResult(new HandOverOptions { PrivatePort = port, Secrets = [NewSecret()] })).Message);
    }

    [Fact]
    public async Task A_hand_over_needs_a_verifier()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        await using var app = builder.Build();
        Assert.Contains("AddZeroProoflyVerifier", Assert.Throws<InvalidOperationException>(() => app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked")).Message);
        Assert.Contains("AddZeroProoflyVerifier", Assert.Throws<InvalidOperationException>(() => app.MapZeroProoflyResult(new HandOverOptions { PrivatePort = 8081, Secrets = [NewSecret()] })).Message);
    }
}
