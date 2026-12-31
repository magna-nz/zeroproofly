using System.IO.Pipelines;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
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
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session)); // As when the first reply was lost.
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
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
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

    /// <summary>The app is told of an answer that failed too, so that it can tell the visitor. It never has facts.</summary>
    [Theory]
    [InlineData("link", "Declined")]
    [InlineData("link", "UntrustedIssuer")]
    [InlineData("link", "InvalidProof")]
    [InlineData("link", "CheckUnavailable")]
    [InlineData("link", "TrustUnavailable")]
    [InlineData("browser", "UntrustedIssuer")]
    [InlineData("browser", "InvalidProof")]
    [InlineData("browser", "CheckUnavailable")]
    [InlineData("browser", "TrustUnavailable")]
    public async Task Each_kind_of_failed_answer_reaches_the_app(string flow, string failure)
    {
        await using var site = await StartAsync(
            change: failure == "TrustUnavailable" ? b => b.Services.AddSingleton<ITrustSource>(new NoTrust()) : null,
            verifier: failure is "InvalidProof" or "CheckUnavailable" ? v => v.Proofs = _ => new FailingProofs(throws: failure == "CheckUnavailable") : null,
            trustedFor: failure == "UntrustedIssuer" ? [Over65] : null);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();

        var location = flow == "link" ? await VisitAsync(browser, wallet, agree: failure != "Declined") : await VisitThroughBrowserAsync(browser, wallet);

        var expected = $$"""{"valid":false,"failure":"{{failure}}","relay_protected":true,"facts":[]}""";
        Assert.Equal((HttpStatusCode.OK, expected), await site.RedeemAsync(CodeIn(location), browser.Session));
        Assert.Equal((HttpStatusCode.OK, expected), await site.RedeemAsync(CodeIn(location), browser.Session)); // The same reply again, and never a better one.
        Assert.DoesNotContain("private detail", site.Logs.All);
    }

    /// <summary>
    /// Not answered is no result: the response code was wrong or used before, or belongs to another check. So there is nothing to hand over, and the
    /// visitor goes back with no code, as one with no session does. The proof is still there for the right response code.
    /// </summary>
    [Theory]
    [InlineData("link")]
    [InlineData("browser")]
    public async Task A_finish_that_read_nothing_sends_the_visitor_back_with_no_code(string flow)
    {
        var store = new WatchedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        string responseCode;
        if (flow == "link") responseCode = (await AnswerAsync(browser, wallet))[1];
        else
        {
            using var started = await browser.SendAsync(FromOwnPage($"{Check}/browser", "{}"));
            using var reply = await browser.SendAsync(FromOwnPage($"{Check}/browser/answer", (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), Origin, _ => true))!));
            responseCode = JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("response_code").GetString()!;
        }
        var saved = store.Added;

        foreach (var wrong in new[] { "wrong", "", responseCode[..^1], responseCode + "A" })
        {
            using var finish = await browser.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", wrong)]));
            Assert.Equal((HttpStatusCode.SeeOther, Return), (finish.StatusCode, finish.Headers.Location!.OriginalString));
        }
        Assert.Equal(saved, store.Added);

        using var right = await browser.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", responseCode)]));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(CodeIn(right.Headers.Location!.OriginalString), browser.Session));
    }

    private static HttpRequestMessage FromOwnPage(string path, string json) =>
        new(HttpMethod.Post, path) { Content = new StringContent(json, Encoding.UTF8, "application/json"), Headers = { { "Sec-Fetch-Site", "same-origin" } } };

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

    // The same call again.

    /// <summary>The reply can be lost on its way to the app. So the same call gets it again for 60 seconds, counted from the first read and not from the last.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    public async Task The_same_call_gets_the_same_reply_for_60_seconds_after_the_first_read(int waited)
    {
        var clock = new StoppedClock();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: new InMemoryTransactionStore(clock));
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        clock.Now = clock.Now.AddSeconds(waited);
        var first = clock.Now;
        foreach (var after in new[] { 0, 0.001, 20, 40, 59, 59.999 })
        {
            clock.Now = first.AddSeconds(after);
            Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        }
        clock.Now = first.AddSeconds(60).AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        foreach (var after in new[] { 60, 61, 119, 120, 179, 180, 600 })
        {
            clock.Now = first.AddSeconds(after);
            Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
        }
    }

    /// <summary>A result that nobody reads ends 2 minutes after it was made. One read just before that still has its 60 seconds, and nothing is kept for longer.</summary>
    [Fact]
    public async Task A_result_ends_after_2_minutes_unless_it_was_read_and_is_kept_for_3_at_most()
    {
        var clock = new StoppedClock();
        var store = new WatchedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(2, clock);
        using Visitor reader = site.Browser(), other = site.Browser();
        var made = clock.Now;
        var read = CodeIn(await VisitAsync(reader, wallet));
        var unread = CodeIn(await VisitAsync(other, wallet));
        Assert.Equal(made.AddMinutes(3), store.KeptUntil);

        clock.Now = made.AddMinutes(2).AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(read, reader.Session));
        Assert.Equal(made.AddMinutes(3), store.KeptUntil); // What was saved at the read ends with the result.
        clock.Now = made.AddMinutes(2);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(unread, other.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(read, reader.Session));
        clock.Now = made.AddMinutes(3).AddTicks(-2);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(unread, other.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(read, reader.Session));
        clock.Now = made.AddMinutes(3).AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(read, reader.Session));
    }

    /// <summary>
    /// Two calls that both find that nobody has read the result yet. The store says yes to one of them, and the other gets the result too, also if the store
    /// answers it only when the first one's 60 seconds are over. If the store fails when the other one asks for that time, it can ask again.
    /// </summary>
    [Theory]
    [InlineData("in time")]
    [InlineData("60 seconds later")]
    [InlineData("the store fails")]
    public async Task A_call_that_another_one_overtakes_gets_the_result_too(string what)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        (HttpStatusCode, string)? other = null;
        store.At(3, before: async () => // The first call is about to save the time of its read.
        {
            store.At(0);
            other = await site.RedeemAsync(code, browser.Session);
            if (what == "60 seconds later") clock.Now = clock.Now.AddSeconds(60);
            if (what == "the store fails") store.FailAt(1, afterItsWork: false); // This call goes on saving, which is no step any more. Then it reads the other's.
        });
        Assert.Equal(what == "the store fails" ? (HttpStatusCode.ServiceUnavailable, Unavailable) : (HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), other);
        Assert.Equal((HttpStatusCode.OK, what == "60 seconds later" ? NotAnswered : Over18), await site.RedeemAsync(code, browser.Session)); // A new call.
    }

    /// <summary>
    /// Two calls at the same moment, just before the 2 minutes are over. One is quick. The other is slow, and its store answers when they are over. Both came
    /// in time, so both get the result.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)] // The slow one alone.
    public async Task A_call_that_came_in_time_gets_the_result_however_slow_the_store_is(bool withAQuickOne)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var came = clock.Now = clock.Now.AddMinutes(2).AddTicks(-1);

        (HttpStatusCode, string)? quick = null;
        store.At(2, after: async () => // The slow one has asked for the time of the first read, and there is none.
        {
            store.At(0);
            if (withAQuickOne) quick = await site.RedeemAsync(code, browser.Session);
            clock.Now = came.AddSeconds(1);
        });
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        if (withAQuickOne) Assert.Equal((HttpStatusCode.OK, Over18), quick);

        // And the 60 seconds are counted from when it came.
        clock.Now = came.AddSeconds(60).AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        clock.Now = came.AddSeconds(60);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>The same, for two repeats just before the 60 seconds are over.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task A_repeat_that_came_in_time_gets_the_result_however_slow_the_store_is(int step)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        var ends = clock.Now.AddSeconds(60);

        clock.Now = ends.AddTicks(-1);
        (HttpStatusCode, string)? quick = null;
        store.At(step, before: async () =>
        {
            store.At(0);
            quick = await site.RedeemAsync(code, browser.Session);
            clock.Now = ends;
        });
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), quick);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>
    /// The store keeps the time of the first read for 3 minutes, as long as the result. A call that it keeps waiting until those are over cannot know any more
    /// whether another call was first. So it gets nothing, although it came in time for a result that nobody had read.
    /// </summary>
    [Theory]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(3, true)]
    [InlineData(4, false)] // After the store said that another call was first, and before it says when.
    public async Task A_call_that_the_store_keeps_waiting_until_it_forgot_the_first_read_gets_nothing(int step, bool andFails)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var made = clock.Now;
        var code = CodeIn(await VisitAsync(browser, wallet));

        (HttpStatusCode, string)? first = null;
        clock.Now = made.AddSeconds(10);
        store.At(Math.Min(step, 3), before: async () =>
        {
            store.At(0);
            first = await site.RedeemAsync(code, browser.Session);
            if (step == 4)
            {
                store.At(1, before: () => // This call goes on saving, which is no step any more.
                {
                    clock.Now = made.AddMinutes(3);
                    return Task.CompletedTask;
                });
                return;
            }
            clock.Now = made.AddMinutes(3);
            if (andFails) throw new TimeoutException("private detail");
        });
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), first);
    }

    /// <summary>A store may say with a cancellation that it waited for too long. That is the store's, as nothing here cancels a call to it.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task A_store_that_cancels_a_call_itself_has_failed_like_any_other(int step)
    {
        var store = new SteppedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        store.At(step, before: () => throw new TaskCanceledException("private detail"));
        Assert.Equal(step < 3 ? (HttpStatusCode.ServiceUnavailable, Unavailable) : (HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.DoesNotContain("private detail", site.Logs.All);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>A newer result ends the earlier one, also when the earlier one was read and could still be asked for again.</summary>
    [Fact]
    public async Task A_later_result_of_the_same_browser_drops_an_earlier_one_that_was_read()
    {
        await using var site = await StartAsync();
        var wallet = await site.WalletAsync(2); // The second is only asked for, and refused.
        using var browser = site.Browser();
        var first = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(first, browser.Session));
        var second = CodeIn(await VisitAsync(browser, wallet, agree: false));
        const string Declined = """{"valid":false,"failure":"Declined","relay_protected":true,"facts":[]}""";

        for (var i = 0; i < 3; i++) // And asking for the earlier one does nothing to the later one.
        {
            Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(first, browser.Session));
            Assert.Equal((HttpStatusCode.OK, Declined), await site.RedeemAsync(second, browser.Session));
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

    /// <summary>
    /// A first read is saved with an owner of its own, and an owner keeps only its latest. If all shared one, the next visitor's read would drop this one's, and
    /// this result would be one that nobody has read again.
    /// </summary>
    [Fact]
    public async Task Another_visitors_read_does_not_give_a_result_more_time()
    {
        var clock = new StoppedClock();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: new InMemoryTransactionStore(clock));
        var wallet = await site.WalletAsync(2, clock);
        using Visitor one = site.Browser(), other = site.Browser();
        var codeOfOne = CodeIn(await VisitAsync(one, wallet));
        var codeOfOther = CodeIn(await VisitAsync(other, wallet));
        var read = clock.Now;
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(codeOfOne, one.Session));
        clock.Now = read.AddSeconds(10);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(codeOfOther, other.Session));

        clock.Now = read.AddSeconds(60); // Before the 2 minutes are over, so a result that nobody had read would still be given.
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(codeOfOne, one.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(codeOfOther, other.Session));
        clock.Now = read.AddSeconds(70);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(codeOfOther, other.Session));
    }

    /// <summary>The app went away before it was given anything, so nothing was read, and the 60 seconds have not begun.</summary>
    [Fact]
    public async Task A_call_whose_caller_went_away_is_no_first_read()
    {
        var clock = new StoppedClock();
        var store = new WatchedStore(clock);
        var leaving = new GoesAway();
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock).AddSingleton<IStartupFilter>(leaving), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var (made, added) = (clock.Now, store.Added);

        leaving.IsOn = true;
        Assert.NotEqual((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        leaving.IsOn = false;
        Assert.Equal(1, leaving.Left);
        Assert.Equal(added, store.Added);

        // The first read is this one, and its 60 seconds begin here.
        clock.Now = made.AddSeconds(100);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        clock.Now = made.AddSeconds(159);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        clock.Now = made.AddSeconds(160);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>While it is on, a caller goes away in the one moment that counts: their whole body has been read, and nothing has been looked up yet.</summary>
    private sealed class GoesAway : IStartupFilter
    {
        public bool IsOn { get; set; }
        public int Left { get; private set; }

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, handle) =>
            {
                using var gone = new CancellationTokenSource();
                if (IsOn)
                {
                    context.RequestAborted = gone.Token;
                    var body = new MemoryStream();
                    await context.Request.Body.CopyToAsync(body);
                    context.Features.Set<IRequestBodyPipeFeature>(new WholeBody(body.ToArray(), () =>
                    {
                        Left++;
                        gone.Cancel();
                    }));
                }
                await handle(context);
            });
            next(app);
        };

        /// <summary>Gives the body in one piece. Whoever reads it says so when they have it, and that is the last call to a reader.</summary>
        private sealed class WholeBody(byte[] body, Action whenRead) : PipeReader, IRequestBodyPipeFeature
        {
            public PipeReader Reader => this;
            public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(new ReadResult(new(body), isCanceled: false, isCompleted: true));
            public override void AdvanceTo(SequencePosition consumed) => whenRead();
            public override void AdvanceTo(SequencePosition consumed, SequencePosition examined) => whenRead();
            public override bool TryRead(out ReadResult result) => throw new NotSupportedException();
            public override void CancelPendingRead() => throw new NotSupportedException();
            public override void Complete(Exception? exception = null) { }
        }
    }

    // An update from 0.4.1, while servers of both versions share a store.

    /// <summary>
    /// A key as 0.4.1 makes it. It is written out here, and not taken from the library, because servers of that version exist: whatever changes in the library,
    /// this must stay as it is.
    /// </summary>
    private static byte[] KeyOf041(params string[] parts)
    {
        var bytes = new List<byte>();
        foreach (var part in (string[])["zeroproofly-handover", "shop.example", .. parts])
        {
            var text = Encoding.UTF8.GetBytes(part);
            bytes.AddRange([(byte)(text.Length >> 24), (byte)(text.Length >> 16), (byte)(text.Length >> 8), (byte)text.Length, .. text]);
        }
        return SHA256.HashData(bytes.ToArray());
    }

    /// <summary>Saves a result as 0.4.1 does at the end of a visit: the JSON alone, for 2 minutes, one for each session.</summary>
    private static async Task<byte[]> SaveAs041Async(ITransactionStore store, string code, string session)
    {
        var key = KeyOf041("result", code, session, Check);
        Assert.True(await store.TryAddAsync(KeyOf041("owner", session), key, Encoding.UTF8.GetBytes(Over18), DateTimeOffset.UtcNow.AddMinutes(2), ownerLimit: 1));
        return key;
    }

    /// <summary>0.4.1 saves a result with no time before it. Read as one of this version it would be nonsense, and the app would get an error.</summary>
    [Fact]
    public async Task A_result_that_0_4_1_saved_is_not_found_and_is_left_for_it()
    {
        var store = new InMemoryTransactionStore();
        await using var site = await StartAsync(store: store);
        const string Code = "a-code-of-0.4.1", Session = "a-session";
        var key = await SaveAs041Async(store, Code, Session);

        for (var i = 0; i < 2; i++) Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(Code, Session));
        // A server of 0.4.1 can still give it.
        Assert.Equal(Over18, Encoding.UTF8.GetString((await store.GetAsync(key))!));
    }

    /// <summary>0.4.1 would send on whatever it finds under its own key, and so the time that this version writes before the result.</summary>
    [Fact]
    public async Task A_result_is_not_saved_where_0_4_1_would_find_it()
    {
        var store = new InMemoryTransactionStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        Assert.Null(await store.GetAsync(KeyOf041("result", code, browser.Session!, Check)));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Null(await store.GetAsync(KeyOf041("result", code, browser.Session!, Check)));
    }

    /// <summary>A session has one result waiting, whichever version saved it. So a newer no is never beside an older yes.</summary>
    [Fact]
    public async Task A_later_result_drops_an_earlier_one_of_the_other_version()
    {
        var store = new InMemoryTransactionStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync(2);
        using var browser = site.Browser();
        var first = CodeIn(await VisitAsync(browser, wallet));

        // The visitor's next check ends on a server of 0.4.1.
        var key = await SaveAs041Async(store, "a-code-of-0.4.1", browser.Session!);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(first, browser.Session));
        Assert.NotNull(await store.GetAsync(key));

        // And the one after that here again.
        var last = CodeIn(await VisitAsync(browser, wallet));
        Assert.Null(await store.GetAsync(key));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(last, browser.Session));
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
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        // All that a POST would need to be given the result.
        using var app = site.AppServer();
        using var request = Ask(new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString(), site.Secret);
        request.Method = new(method);
        using var reply = await app.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, reply.StatusCode);
        Assert.Equal(["POST"], reply.Content.Headers.Allow);
        Assert.Equal("", await reply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        // It used no result up.
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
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

    /// <summary>A store can also say that it saved nothing, without failing. Then there is nothing for a code to fetch.</summary>
    [Fact]
    public async Task A_visitor_whose_result_the_store_did_not_save_goes_back_to_the_app_with_no_code()
    {
        var store = new WatchedStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();

        var back = await AnswerAsync(browser, wallet);
        var before = site.Logs.From(LogLevel.Warning).Count();
        store.RefuseAdding = true;
        Assert.Equal(Return, await FinishAsync(browser, back[1], back[0]));
        Assert.Equal(["A result could not be saved for the app. The store did not save it."], site.Logs.From(LogLevel.Warning).Skip(before)); // One warning, and no other.
        Assert.DoesNotContain(browser.Session!, site.Logs.All);
    }

    [Fact]
    public async Task While_the_store_cannot_be_reached_the_app_gets_a_503_and_the_result_stays()
    {
        var store = new BreakableStore();
        await using var site = await StartAsync(store: store);
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        store.IsDown = true;
        var asked = store.Asked;
        Assert.Equal((HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""), await site.RedeemAsync(code, browser.Session));
        Assert.Equal(asked + 1, store.Asked); // Once, and not again.
        Assert.DoesNotContain("private detail", site.Logs.All);
        store.IsDown = false;
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
    }

    private const string Unavailable = """{"error":"temporarily_unavailable"}""";
    private const string NotNoted = "The time of a result's first read could not be saved. ";

    /// <summary>
    /// A read is three calls to the store: the result, the time of its first read, and saving that time if there is none. Whichever fails, and whether or not
    /// the store did what it was asked, no result is lost. When only the last one fails, the app gets the result all the same.
    /// </summary>
    [Theory]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    [InlineData(3, true)]
    public async Task A_store_that_fails_at_any_step_of_the_first_read_loses_no_result(int step, bool afterItsWork)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var (began, warnings) = (clock.Now, site.Logs.From(LogLevel.Warning).Count());

        store.FailAt(step, afterItsWork);
        Assert.Equal(step < 3 ? (HttpStatusCode.ServiceUnavailable, Unavailable) : (HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal([step < 3 ? "A result could not be read for the app. TimeoutException." : NotNoted + "TimeoutException."], site.Logs.From(LogLevel.Warning).Skip(warnings));
        Assert.DoesNotContain("private detail", site.Logs.All);

        clock.Now = began.AddSeconds(30);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        // From the first read whose time was saved.
        var ends = began.AddSeconds((step, afterItsWork) == (3, true) ? 60 : 90);
        clock.Now = ends.AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        clock.Now = ends;
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>A repeat is two calls to the store. If one fails, the app can ask again, and has no longer for it than before.</summary>
    [Theory]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(2, true)]
    public async Task A_store_that_fails_at_any_step_of_a_repeat_loses_no_result_and_adds_no_time(int step, bool afterItsWork)
    {
        var clock = new StoppedClock();
        var store = new SteppedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));

        var ends = clock.Now.AddSeconds(60);
        clock.Now = ends.AddTicks(-1);
        store.FailAt(step, afterItsWork);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, Unavailable), await site.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        clock.Now = ends;
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
    }

    /// <summary>
    /// When the time of the first read cannot be saved, nobody knows later that there was one. So the result ends as one that nobody read does: 2 minutes
    /// after it was made, however often the app has it by then.
    /// </summary>
    [Fact]
    public async Task While_the_time_of_the_first_read_cannot_be_saved_the_result_still_ends_after_2_minutes()
    {
        var clock = new StoppedClock();
        var store = new WatchedStore(clock);
        await using var site = await StartAsync(change: b => b.Services.AddSingleton<TimeProvider>(clock), store: store);
        var wallet = await site.WalletAsync(1, clock);
        using var browser = site.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var (made, warnings) = (clock.Now, site.Logs.From(LogLevel.Warning).Count());

        store.FailAdding = true; // As when the store is full.
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        (store.FailAdding, store.RefuseAdding) = (false, true); // It says that it saved nothing, and does not fail.
        clock.Now = made.AddMinutes(2).AddTicks(-1);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session));
        Assert.Equal([NotNoted + "TimeoutException.", NotNoted + "The store did not save it."], site.Logs.From(LogLevel.Warning).Skip(warnings));
        store.RefuseAdding = false;
        clock.Now = made.AddMinutes(2);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await site.RedeemAsync(code, browser.Session));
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
        var wallet = await site.WalletAsync();
        using var browser = site.Browser();
        var codes = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            var code = CodeIn(await VisitAsync(browser, wallet, agree: false)); // An answer each time, so a code each time.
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
    // What a browser, a proxy or a server reads as another path than the one that is written.
    [InlineData("/x/../age-check")]
    [InlineData("/./zeroproofly/return")]
    [InlineData("/%61ge-check")]
    [InlineData("/%7aeroproofly/return")]
    [InlineData("/.//evil.example")]
    [InlineData("/a/..//evil.example")]
    [InlineData("/%2Fevil.example")]
    [InlineData("/%2e%2e/age-check")]
    [InlineData("/%5Cevil.example")]
    [InlineData("/a%20b")]
    [InlineData("/done%")]
    [InlineData("/done%zz")]
    [InlineData("/.")]
    [InlineData("/..")]
    [InlineData("/done/.")]
    [InlineData("/done/..")]
    [InlineData("/../done")]
    [InlineData("/shop//done")]
    [InlineData("/done//")]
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
    [InlineData("/a.b/~x_y-z")]
    [InlineData("/done/")]
    [InlineData("/.well-known/checked")] // A dot in a part is not a part that is a dot.
    [InlineData("/a..b/...")]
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
    // What routing would never match, or a browser or a proxy would read as another path.
    [InlineData("/a//b")]
    [InlineData("/a%20b")]
    [InlineData("/x/../age")]
    [InlineData("/x/../age-check")]
    [InlineData("/./other")]
    [InlineData("/other/.")]
    [InlineData("/other/..")]
    [InlineData("/%6fther")]
    [InlineData("/%61ge-check")]
    [InlineData("/other%2Fdeep")]
    [InlineData("/~//other")]
    public async Task A_check_needs_a_path_of_its_own(string path)
    {
        await using var app = NewApp();
        app.MapZeroProoflyHandOver("/age-check", MdocClaim.AgeOver18, "/age-checked");
        app.MapZeroProoflyHandOver("/shop/club", MdocClaim.AgeOver18, "/shop/club-checked");
        var error = Assert.Throws<ArgumentException>(() => app.MapZeroProoflyHandOver(path, Over65, "/done"));
        Assert.Equal("path", error.ParamName);
    }

    /// <summary>
    /// Whatever is written for a path, the setup either takes it or refuses it with an ArgumentException that names which of the two it was. An app that
    /// reads its paths from settings can then tell its operator which setting is wrong.
    /// </summary>
    [Fact]
    public async Task Every_refusal_of_a_path_is_an_ArgumentException()
    {
        var odd = Enumerable.Range(0, 0x100).Select(c => $"{(char)c}").Concat(["//", "..", ".", "~/", "{a}", "{", "}", "{*a}", "{a?}", "{a=b}", "{a:int}", "**", "%", "%2F", "é", "\u2028"]).ToArray();
        await using var app = NewApp();
        var taken = 0;
        foreach (var part in odd)
        {
            foreach (var written in new[] { $"/{part}", $"/a{part}b", $"/a/{part}/b", $"/a/{part}", $"{part}/a", part })
            {
                foreach (var isCheck in new[] { true, false })
                {
                    var (path, returnPath) = isCheck ? (written, $"/back{taken}") : ($"/check{taken}", written);
                    try
                    {
                        app.MapZeroProoflyHandOver(path, MdocClaim.AgeOver18, returnPath);
                        taken++;
                    }
                    catch (ArgumentException e)
                    {
                        Assert.Equal(isCheck ? "path" : "returnPath", e.ParamName);
                    }
                }
            }
        }
        Assert.InRange(taken, 100, int.MaxValue); // The control: plain letters, digits and signs are taken.
    }

    /// <summary>A path that the setup takes is one that a browser can reach, also with the signs that an address may hold.</summary>
    [Theory]
    [InlineData("/Age.Check-2/~x_y")]
    [InlineData("/a;b=c")]
    [InlineData("/a+b")]
    [InlineData("/a:b@c")]
    [InlineData("/a'b(c)!d$e&f,g=h")]
    [InlineData("/a\"b<c>d^e`f|g")]
    [InlineData("/...")]
    [InlineData("/.a/b.")]
    public async Task A_check_whose_path_is_taken_can_be_reached(string path)
    {
        const string Back = "/odd-checked";
        await using var site = await StartAsync(map: app => app.MapZeroProoflyHandOver(path, MdocClaim.AgeOver18, Back, browserApi: true));
        var wallet = await site.WalletAsync(2);
        using var browser = site.Browser();

        var code = CodeIn(await VisitAsync(browser, wallet, check: path), Back);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session, check: path));
        code = CodeIn(await VisitThroughBrowserAsync(browser, wallet, check: path), Back);
        Assert.Equal((HttpStatusCode.OK, Over18), await site.RedeemAsync(code, browser.Session, check: path));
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
