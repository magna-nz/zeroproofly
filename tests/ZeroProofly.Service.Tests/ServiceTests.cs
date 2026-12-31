using System.Net;
using System.Text.Json;
using ZeroProofly.Service.Tests.Support;
using Microsoft.Extensions.Logging;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>The program with all its settings, on its two ports, with a pretend wallet. Nothing here is mapped by the test: only the settings say what exists.</summary>
public class ServiceTests
{
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";

    [Fact]
    public async Task A_whole_check_with_a_link_on_both_ports()
    {
        await using var world = await StartAsync();
        var wallet = await world.WalletAsync();
        using var browser = world.Browser();

        var code = CodeIn(await VisitAsync(browser, wallet));

        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session)); // As when the first reply was lost.
    }

    [Theory]
    [InlineData(Iso)]
    [InlineData(Signed)]
    public async Task A_whole_check_through_the_browser_on_both_ports(string protocol)
    {
        await using var world = await StartAsync();
        var wallet = await world.WalletAsync();
        using var browser = world.Browser();

        var code = CodeIn(await VisitThroughBrowserAsync(browser, wallet, protocol: protocol));

        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
    }

    [Fact]
    public async Task Each_check_in_the_settings_asks_for_its_own_fact_and_comes_back_to_its_own_page()
    {
        await using var world = await StartAsync();
        var (adult, pensioner) = (await world.WalletAsync(), await world.WalletAsync(user: "pensioner"));
        using Visitor young = world.Browser(), old = world.Browser();

        var code = CodeIn(await VisitAsync(old, pensioner, Discount), DiscountReturn);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await world.RedeemAsync(code, old.Session, Check));
        Assert.Equal((HttpStatusCode.OK, Over65), await world.RedeemAsync(code, old.Session, Discount));

        // Someone who can prove only that they are over 18 has nothing to show for the discount. The wallet says so, and the visitor comes back without a
        // proof. Nothing was read, so there is nothing to hand over: the visitor goes to the site's page with no code.
        using var start = await young.PostAsync(Discount, null);
        await Assert.ThrowsAsync<Testing.WalletRefusedException>(() => adult.PresentAsync(start.Headers.Location!.OriginalString, _ => true));
        Assert.Equal(DiscountReturn, await FinishAsync(young, "nothing"));
    }

    /// <summary>The site is told of an answer that failed too, so that it can tell the visitor.</summary>
    [Theory]
    [InlineData("Declined")]
    [InlineData("Declined, by hand")]
    [InlineData("UntrustedIssuer")]
    [InlineData("TrustUnavailable")]
    public async Task Each_kind_of_failed_answer_reaches_the_site(string failure)
    {
        await using var other = await Bank.StartAsync("https://other.example");
        await using var world = await StartAsync();
        // A bank that the settings do not name.
        var wallet = await world.WalletAsync(from: failure == "UntrustedIssuer" ? other : null);
        using var browser = world.Browser();
        if (failure == "TrustUnavailable") world.Service.Configuration["ZeroProofly:Verifier:Issuers:Bank"] = "damaged"; // As when the settings are loaded again.

        string location;
        if (failure == "Declined, by hand")
        {
            // As the test wallet says no, without it: the image's tests need this, where the test wallet cannot answer.
            using var start = await browser.PostAsync(Check, null);
            using var byHand = new HttpClient(world.Handler());
            var back = await DeclineByHandAsync(byHand, start.Headers.Location!.OriginalString);
            location = await FinishAsync(browser, back[1], back[0]);
        }
        else location = await VisitAsync(browser, wallet, agree: failure != "Declined");

        var (status, body) = await world.RedeemAsync(CodeIn(location), browser.Session);
        Assert.Equal(HttpStatusCode.OK, status);
        var reply = JsonElement.Parse(body);
        Assert.False(reply.GetProperty("valid").GetBoolean());
        Assert.Equal(failure.Split(',')[0], reply.GetProperty("failure").GetString());
        Assert.Equal(0, reply.GetProperty("facts").GetArrayLength());
    }

    [Fact]
    public async Task The_public_port_has_the_page_the_wallet_returns_to_and_the_script()
    {
        await using var world = await StartAsync();
        using var proxy = world.Proxy();
        using var script = await proxy.GetAsync("/zeroproofly/check.js");
        Assert.Equal((HttpStatusCode.OK, "text/javascript; charset=utf-8"), (script.StatusCode, script.Content.Headers.ContentType?.ToString()));
        Assert.Contains("data-zeroproofly", await script.Content.ReadAsStringAsync());
        using var back = await proxy.GetAsync("/zeroproofly/return"); // This caller began no check.
        Assert.Equal(HttpStatusCode.BadRequest, back.StatusCode);
        using var unknown = await proxy.GetAsync("/");
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.False(script.Headers.Contains("Server"));
    }

    [Fact]
    public async Task Health_is_on_the_private_port_and_says_only_what_is_healthy()
    {
        await using var world = await StartAsync();
        using var site = world.SiteServer();
        using var reply = await site.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("application/json", reply.Content.Headers.ContentType?.ToString());
        Assert.Equal("""{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}""", await reply.Content.ReadAsStringAsync());

        // An issuer's text that cannot be read means that no proof can be checked.
        world.Service.Configuration["ZeroProofly:Verifier:Issuers:Bank"] = "damaged";
        using var later = await site.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, later.StatusCode);
        Assert.Equal("""{"status":"Unhealthy","checks":{"zeroproofly-verifier":"Unhealthy","zeroproofly-longfellow":"Healthy"}}""", await later.Content.ReadAsStringAsync());
    }

    /// <summary>The service starts before its store does, and says that it is not ready. Needs no Redis: nothing listens where the setting points.</summary>
    [Fact]
    public async Task While_the_store_cannot_be_reached_the_service_runs_and_says_that_it_is_not_healthy()
    {
        const string Password = "hunter2-redis-password";
        var store = $"127.0.0.1:{FreePort()}";
        await using var world = await StartAsync(s => s["ZeroProofly:Service:Redis"] = $"{store},password={Password},connectTimeout=300,asyncTimeout=300,syncTimeout=300");
        using var site = world.SiteServer();
        using var health = await site.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, health.StatusCode);
        Assert.Equal("""{"status":"Unhealthy","checks":{"zeroproofly-verifier":"Unhealthy","zeroproofly-longfellow":"Healthy"}}""", await health.Content.ReadAsStringAsync());

        // The site's server is told to try again, and a visitor is not sent to a wallet for nothing.
        Assert.Equal((HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""), await world.RedeemAsync("a-code", "a-session"));
        using var proxy = world.Proxy();
        using var start = await proxy.PostAsync(Check, null);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "This cannot be done at the moment. Try again shortly."), (start.StatusCode, await start.Content.ReadAsStringAsync()));
        Assert.Equal("no-store", start.Headers.CacheControl?.ToString());
        Assert.False(start.Headers.Contains("Location"));
        Assert.Contains(world.Logs.From(LogLevel.Error), l => l.StartsWith("A call could not be answered. StackExchange.Redis.Redis"));
        // What does not need the store still works.
        using var script = await proxy.GetAsync("/zeroproofly/check.js");
        Assert.Equal(HttpStatusCode.OK, script.StatusCode);
        Assert.DoesNotContain(Password, world.Logs.All);
        // Nor where the store is, which the store's library puts into the message of its failure.
        Assert.DoesNotContain(store, world.Logs.All);
    }

    [Fact]
    public async Task Each_visitor_may_call_only_so_often_and_the_sites_server_as_often_as_it_likes()
    {
        await using var world = await StartAsync(s => s["ZeroProofly:Service:Limits:Visitor"] = "5");
        using var proxy = world.Proxy();
        for (var i = 0; i < 5; i++)
        {
            using var reply = await proxy.GetAsync("/zeroproofly/check.js");
            Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        }
        // Every public address counts: the script, a check, and what the wallet calls.
        foreach (var (method, path) in new[] { ("GET", "/zeroproofly/check.js"), ("POST", Check), ("POST", $"{Check}/finish"), ("POST", $"{Discount}/browser"), ("GET", "/zeroproofly/request/x"), ("POST", "/zeroproofly/response/x"), ("GET", "/zeroproofly/return") })
        {
            using var reply = await proxy.SendAsync(new HttpRequestMessage(new(method), path));
            Assert.Equal(HttpStatusCode.TooManyRequests, reply.StatusCode);
        }

        using var site = world.SiteServer();
        for (var i = 0; i < 20; i++)
        {
            using var result = await site.SendAsync(Ask("""{"check":"/age-check","code":"c","session":"s"}""", world.Secret));
            Assert.Equal(HttpStatusCode.OK, result.StatusCode);
            using var health = await site.GetAsync("/health");
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }
    }

    [Fact]
    public async Task While_one_secret_is_replaced_both_work()
    {
        var (old, replacement) = (NewSecret(), NewSecret());
        await using var world = await StartAsync(s => s["ZeroProofly:Service:Secret"] = $"{old} {replacement}");
        using var site = world.SiteServer();
        foreach (var (secret, status) in new[] { (old, HttpStatusCode.OK), (replacement, HttpStatusCode.OK), (NewSecret(), HttpStatusCode.Unauthorized), ($"{old} {replacement}", HttpStatusCode.Unauthorized) })
        {
            using var request = Ask("""{"check":"/age-check","code":"c","session":"s"}""", secret: null);
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + secret);
            using var reply = await site.SendAsync(request);
            Assert.Equal(status, reply.StatusCode);
        }
    }

    [Fact]
    public async Task The_log_says_how_it_runs_and_never_holds_a_code_a_session_or_a_secret()
    {
        await using var world = await StartAsync();
        var wallet = await world.WalletAsync();
        using var browser = world.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        Assert.Equal(HttpStatusCode.Unauthorized, (await world.RedeemAsync(code, browser.Session, secret: "a~wrong~secret")).Status);
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await world.RedeemAsync("a~wrong~code", "a~wrong~session"));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));

        Assert.Contains($"Checking /age-check, /discount for https://shop.example. Port {world.PublicPort} is for the site's proxy, and port {world.PrivatePort} for the site's server only.", world.Logs.From(LogLevel.Information));
        Assert.Contains(world.Logs.From(LogLevel.Warning), l => l.StartsWith("This is development: the proofs are pretend"));
        foreach (var secret in new[] { code, browser.Session!, world.Secret, ShopKey.Key, "~wrong~" }) Assert.DoesNotContain(secret, world.Logs.All); // Every level, down to Trace.
    }
}
