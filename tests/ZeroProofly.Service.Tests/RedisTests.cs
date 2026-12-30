using System.Net;
using ZeroProofly.Service.Tests.Support;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The service with a real Redis as its store, as it runs for real. Needs ZEROPROOFLY_REDIS, such as localhost:6379, for a Redis that holds nothing else.
/// Without it these tests are skipped.
/// </summary>
public class RedisTests
{
    private const string S = "ZeroProofly:Service:";

    private static string Redis()
    {
        var address = Environment.GetEnvironmentVariable("ZEROPROOFLY_REDIS");
        Assert.SkipWhen(string.IsNullOrEmpty(address), "Set ZEROPROOFLY_REDIS to the address of an empty Redis.");
        return address!;
    }

    /// <summary>Two instances of one service: the same settings, and each with its own ports.</summary>
    private static async Task<(World First, World Second)> StartTwoAsync(string redis)
    {
        var secret = NewSecret();
        var first = await StartAsync(s => (s[S + "Redis"], s[S + "Secret"]) = (redis, secret));
        return (first, await StartAsync(s => (s[S + "Redis"], s[S + "Secret"]) = (redis, secret), first.Bank));
    }

    [Fact]
    public async Task A_whole_check_with_Redis_as_the_store()
    {
        await using var world = await StartAsync(s => s[S + "Redis"] = Redis());
        var wallet = await world.WalletAsync(2);
        using var browser = world.Browser();
        using var site = world.SiteServer();
        using var health = await site.GetAsync("/health");
        Assert.Equal("""{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}""", await health.Content.ReadAsStringAsync());

        var code = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await world.RedeemAsync(code, browser.Session));

        code = CodeIn(await VisitThroughBrowserAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await world.RedeemAsync(code, "another-session"));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
    }

    /// <summary>Behind a load balancer, each call of one visit can reach another instance. Nothing of a visit is kept in an instance.</summary>
    [Fact]
    public async Task Two_instances_share_one_store()
    {
        var (first, second) = await StartTwoAsync(Redis());
        await using var _ = first;
        await using var __ = second;
        using var onFirst = first.Browser();
        using var onSecond = second.Browser(onFirst.Cookies); // The same visitor, through the other instance.

        // The check starts on the first instance. The wallet fetches the request from the second and answers there. The browser comes back to the first.
        var wallet = await second.WalletAsync(2);
        var back = await AnswerAsync(onFirst, wallet);
        var code = CodeIn(await FinishAsync(onFirst, back[1], back[0]));
        // The site's server asks the instance that did not make the code.
        Assert.Equal((HttpStatusCode.OK, Over18), await second.RedeemAsync(code, onFirst.Session));
        // Only once across both.
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await first.RedeemAsync(code, onFirst.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await second.RedeemAsync(code, onFirst.Session));

        // The other way round, through the browser's API: started on the second, answered and finished on the first, redeemed on the second.
        using var started = await onSecond.SendAsync(FromOwnPage($"{Check}/browser", "{}"));
        var answer = (await wallet.AnswerBrowserAsync(await started.Content.ReadAsStringAsync(), Origin, _ => true))!;
        using var reply = await onFirst.SendAsync(FromOwnPage($"{Check}/browser/answer", answer));
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        var responseCode = System.Text.Json.JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("response_code").GetString()!;
        using var finish = await onSecond.PostAsync($"{Check}/finish", new FormUrlEncodedContent([new("code", responseCode)]));
        code = CodeIn(finish.Headers.Location!.OriginalString);
        // A wrong session on one instance leaves the result for the right one on the other.
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await first.RedeemAsync(code, "another-session"));
        Assert.Equal((HttpStatusCode.OK, Over18), await second.RedeemAsync(code, onSecond.Session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await first.RedeemAsync(code, onSecond.Session));
    }

    [Fact]
    public async Task A_code_asked_for_on_both_instances_at_once_gives_one_result()
    {
        var (first, second) = await StartTwoAsync(Redis());
        await using var _ = first;
        await using var __ = second;
        var wallet = await first.WalletAsync();
        using var browser = first.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));

        var replies = await Task.WhenAll(Enumerable.Range(0, 24).Select(i => Task.Run(() => (i % 2 == 0 ? first : second).RedeemAsync(code, browser.Session))));

        Assert.All(replies, r => Assert.Equal(HttpStatusCode.OK, r.Status));
        Assert.Single(replies, r => r.Body == Over18);
        Assert.Equal(23, replies.Count(r => r.Body == NotAnswered));
    }

    /// <summary>An instance that is replaced during a visit loses nothing, because it held nothing.</summary>
    [Fact]
    public async Task A_result_outlives_the_instance_that_saved_it()
    {
        var (redis, secret) = (Redis(), NewSecret());
        await using var bank = await Bank.StartAsync();
        string code, session;
        await using (var before = await StartAsync(s => (s[S + "Redis"], s[S + "Secret"]) = (redis, secret), bank))
        {
            var wallet = await before.WalletAsync();
            using var browser = before.Browser();
            code = CodeIn(await VisitAsync(browser, wallet));
            session = browser.Session!;
        }

        await using var after = await StartAsync(s => (s[S + "Redis"], s[S + "Secret"]) = (redis, secret), bank);
        Assert.Equal((HttpStatusCode.OK, Over18), await after.RedeemAsync(code, session));
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await after.RedeemAsync(code, session));
    }
}
