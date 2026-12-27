using System.Net;
using System.Security.Cryptography;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Something that an app depends on fails in the middle of a real visit, and comes back.</summary>
public class OutageTests
{
    /// <summary>Runs something just before each request that a wallet sends, and keeps the replies.</summary>
    private sealed class Watched(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public Action<HttpRequestMessage>? Before { get; set; }
        public List<string> Errors { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Before?.Invoke(request);
            var reply = await base.SendAsync(request, ct);
            if (!reply.IsSuccessStatusCode) Errors.Add($"{(int)reply.StatusCode} {await reply.Content.ReadAsStringAsync(ct)}");
            return reply;
        }
    }

    private const string Unavailable = """503 {"error":"temporarily_unavailable"}""";

    private static string FinishPath(string? next) => next is null ? "/finish" : "/finish?code=" + next.Split("#response_code=")[1];

    private static async Task<string> VisitAsync(HttpClient browser, TestWallet wallet, string flow = "SameDevice") =>
        await LiveApp.PostAsync(browser, FinishPath(await wallet.PresentAsync(await LiveApp.PostAsync(browser, $"/ask?flow={flow}"), _ => true)));

    [Theory]
    [InlineData("SameDevice")]
    [InlineData("OtherDevice")]
    public async Task A_visit_goes_on_after_the_store_comes_back(string flow)
    {
        var store = new BreakableStore();
        var shared = await Shared.CreateAsync();
        shared.Store = store;
        await using var app = await LiveApp.StartAsync(shared: shared);
        var http = new Watched(app.Handler());
        var wallet = new TestWallet(http, app.Trust);
        using var browser = app.Browser();

        // Tries while the store is down, and then the same thing again.
        async Task<T> TwiceAsync<T>(Func<Task<T>> step)
        {
            http.Errors.Clear();
            store.IsDown = true;
            await Assert.ThrowsAsync<WalletRefusedException>(step);
            Assert.Equal([Unavailable], http.Errors);
            store.IsDown = false;
            return await step();
        }

        var offer = (await app.OfferAsync())!;
        Assert.Equal(2, await TwiceAsync(() => wallet.CollectAsync(offer.Link, offer.TransactionCode, 2)));
        Assert.Equal(2, await TwiceAsync(() => wallet.RefillAsync(MdocClaim.AgeOver18, 2)));

        store.IsDown = true;
        Assert.Equal(HttpStatusCode.InternalServerError, (await browser.PostAsync($"/ask?flow={flow}", null)).StatusCode); // The app's own page.
        store.IsDown = false;
        var link = await LiveApp.PostAsync(browser, $"/ask?flow={flow}");
        await TwiceAsync(() => wallet.PresentAsync(link, _ => false));

        link = await LiveApp.PostAsync(browser, $"/ask?flow={flow}");
        http.Errors.Clear();
        http.Before = request => store.IsDown = request.Method == HttpMethod.Post; // Only the answer is lost.
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.PresentAsync(link, _ => true));
        Assert.Equal([Unavailable], http.Errors);
        http.Before = null;
        Assert.Equal(HttpStatusCode.InternalServerError, (await browser.PostAsync(FinishPath(flow == "SameDevice" ? "#response_code=x" : null), null)).StatusCode);
        store.IsDown = false;
        var finish = FinishPath(await wallet.PresentAsync(link, _ => true));

        store.IsDown = true;
        Assert.Equal(HttpStatusCode.InternalServerError, (await browser.PostAsync(finish, null)).StatusCode);
        store.IsDown = false;
        Assert.Equal("None", await LiveApp.PostAsync(browser, finish)); // The result is still there.
    }

    [Fact]
    public async Task Nothing_is_issued_without_the_issuers_key_and_wallets_do_not_learn_why()
    {
        var shared = await Shared.CreateAsync();
        var key = new BreakableKey(shared.Issuer.Key);
        shared.Issuer = shared.Issuer with { Key = key };
        await using var app = await LiveApp.StartAsync(shared: shared);
        var http = new Watched(app.Handler());
        var wallet = new TestWallet(http, app.Trust);
        using var browser = app.Browser();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);

        key.IsDown = true;
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.RefillAsync(MdocClaim.AgeOver18, 1));
        Assert.Equal([Unavailable], http.Errors);
        Assert.DoesNotContain("private detail", app.Logs.All);
        Assert.Equal("None", await VisitAsync(browser, wallet)); // What a wallet already has still works.

        key.IsDown = false;
        offer = (await app.OfferAsync())!;
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
    }

    [Fact]
    public async Task Without_the_sites_key_a_visit_under_way_can_finish_and_a_new_one_waits()
    {
        var shared = await Shared.CreateAsync();
        var key = new BreakableKey(shared.Site.Key);
        shared.Site = shared.Site with { Key = key };
        await using var app = await LiveApp.StartAsync(shared: shared);
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 2);
        using HttpClient early = app.Browser(), late = app.Browser();
        var link = await LiveApp.PostAsync(early, "/ask?flow=SameDevice");

        key.IsDown = true;
        Assert.Equal(HttpStatusCode.InternalServerError, (await late.PostAsync("/ask?flow=SameDevice", null)).StatusCode);
        Assert.Equal("None", await LiveApp.PostAsync(early, FinishPath(await wallet.PresentAsync(link, _ => true))));

        key.IsDown = false;
        Assert.Equal("None", await VisitAsync(late, wallet));
    }

    /// <summary>A signed trust list from a real web server. It goes away, and comes back with changes.</summary>
    [Fact]
    public async Task A_site_follows_its_trust_list_through_an_outage_a_removal_and_an_old_copy()
    {
        var (builder, listLogs) = LiveApp.CreateBuilder("Production");
        var web = builder.Build();
        string? list = null;
        web.MapGet("/list.jwt", () => list is null ? Results.StatusCode(503) : Results.Text(list, "application/jwt"));
        await using var publisher = await LiveApp.ServeAsync(web, listLogs, null!);

        var clock = new MovedClock();
        var signer = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        var shared = await Shared.CreateAsync();
        var trusting = Shared.Trusting(shared.Issuer);
        var walletTrust = shared.Trust; // The wallet trusts the issuer, whatever the list says.
        using var client = new HttpClient(publisher.Handler());
        shared.Trust = new TrustListSource(client, new Uri("https://list.example/list.jwt"), "https://list.example", signer.PublicKey, clock: clock);
        Task<string> SignAsync(long sequence, TrustSnapshot content, int days) =>
            TrustList.CreateAsync(signer, "https://list.example", sequence, content, clock.GetUtcNow(), clock.GetUtcNow().AddDays(days));

        await using var app = await LiveApp.StartAsync(b => b.Services.AddSingleton<TimeProvider>(clock), shared: shared);
        var wallet = new TestWallet(app.Handler(), walletTrust, clock);
        using var browser = app.Browser();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 10);

        Assert.Equal("TrustUnavailable", await VisitAsync(browser, wallet)); // Not once fetched yet.
        list = await SignAsync(1, trusting, days: 1);
        clock.Ahead += TimeSpan.FromHours(2);
        Assert.Equal("None", await VisitAsync(browser, wallet));

        var old = await SignAsync(1, trusting, days: 30);
        list = null;
        clock.Ahead += TimeSpan.FromHours(2);
        Assert.Equal("None", await VisitAsync(browser, wallet)); // The last list has not ended.
        clock.Ahead += TimeSpan.FromDays(1);
        Assert.Equal("TrustUnavailable", await VisitAsync(browser, wallet));

        list = await SignAsync(2, new TrustSnapshot([], []), days: 5);
        clock.Ahead += TimeSpan.FromHours(2);
        Assert.Equal("UntrustedIssuer", await VisitAsync(browser, wallet)); // Removed.
        list = old;
        clock.Ahead += TimeSpan.FromHours(2);
        Assert.Equal("UntrustedIssuer", await VisitAsync(browser, wallet)); // An old copy does not bring it back.
        list = await SignAsync(3, trusting, days: 5);
        clock.Ahead += TimeSpan.FromHours(2);
        Assert.Equal("None", await VisitAsync(browser, wallet));
    }
}
