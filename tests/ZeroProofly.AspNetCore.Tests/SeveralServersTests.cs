using System.Net;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Real web servers that share only a store, keys and a trust list: several at once, one after another, and with clocks that differ.</summary>
public class SeveralServersTests
{
    /// <summary>Sends each request to the next server, as a load balancer does.</summary>
    private sealed class Farm(LiveApp[] apps) : IAsyncDisposable
    {
        private int _next;
        public LiveApp Next => apps[(int)((uint)Interlocked.Increment(ref _next) % apps.Length)];

        public static async Task<Farm> StartAsync(params (Shared Shared, TimeProvider Clock)[] servers) =>
            new(await Task.WhenAll(servers.Select(s => LiveApp.StartAsync(b => b.Services.AddSingleton(s.Clock), shared: s.Shared))));

        /// <summary>A new connection for each request, or they would all go to one server.</summary>
        public SocketsHttpHandler Handler()
        {
            var handler = LiveApp.Handler(() => Next.Port);
            handler.PooledConnectionLifetime = TimeSpan.Zero;
            return handler;
        }

        public HttpClient Browser() => new(Handler()) { BaseAddress = new("https://shop.example") };

        public async ValueTask DisposeAsync()
        {
            foreach (var app in apps) await app.DisposeAsync();
        }
    }

    private static string FinishPath(string? next) => next is null ? "/finish" : "/finish?code=" + next.Split("#response_code=")[1];

    [Theory]
    [InlineData(true)]
    [InlineData(false)] // The control: each has a store of its own, so the next server knows nothing.
    public async Task A_visit_may_use_another_server_at_every_step(bool isShared)
    {
        var shared = await Shared.CreateAsync();
        // Four, because the steps that belong together are three requests apart.
        Shared Own() => new() { Issuer = shared.Issuer, Site = shared.Site, Trust = shared.Trust };
        await using var farm = await Farm.StartAsync([.. Enumerable.Range(0, 4).Select(_ => (isShared ? shared : Own(), TimeProvider.System))]);
        var wallet = new TestWallet(farm.Handler(), shared.Trust);
        using var browser = farm.Browser();
        async Task<int> CollectAsync()
        {
            var offer = (await farm.Next.OfferAsync())!;
            return await wallet.CollectAsync(offer.Link, offer.TransactionCode, 4);
        }

        if (!isShared)
        {
            await Assert.ThrowsAsync<WalletRefusedException>(CollectAsync);
            return;
        }
        Assert.Equal(4, await CollectAsync());
        Assert.Equal(4, await wallet.RefillAsync(MdocClaim.AgeOver18, 4));
        foreach (var flow in new[] { "SameDevice", "OtherDevice", "SameDevice", "OtherDevice" })
        {
            var finish = FinishPath(await wallet.PresentAsync(await LiveApp.PostAsync(browser, $"/ask?flow={flow}"), _ => true));
            Assert.Equal("None", await LiveApp.PostAsync(browser, finish));
            Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, finish));
        }
    }

    [Fact]
    public async Task What_works_once_works_once_on_all_servers_together()
    {
        var shared = await Shared.CreateAsync();
        await using var farm = await Farm.StartAsync((shared, TimeProvider.System), (shared, TimeProvider.System), (shared, TimeProvider.System));
        var wallets = Enumerable.Range(0, 6).Select(_ => new TestWallet(farm.Handler(), shared.Trust)).ToArray();
        for (var round = 0; round < 5; round++)
        {
            var offer = (await farm.Next.OfferAsync($"user-{round}"))!;
            var got = await Task.WhenAll(wallets.Select(w => Task.Run(async () =>
            {
                try { return await w.CollectAsync(offer.Link, offer.TransactionCode, 1); }
                catch (WalletRefusedException) { return 0; }
            })));
            Assert.Equal(1, got.Sum());

            using var browser = farm.Browser();
            var link = await LiveApp.PostAsync(browser, "/ask?flow=SameDevice");
            var finish = FinishPath(await wallets[Array.IndexOf(got, 1)].PresentAsync(link, _ => true));
            var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(() => LiveApp.PostAsync(browser, finish))));
            Assert.Equal(["None", "NotAnswered", "NotAnswered", "NotAnswered", "NotAnswered", "NotAnswered"], results.Order());
        }
    }

    /// <summary>A new version of the app is put in place between any two steps.</summary>
    [Theory]
    [InlineData("SameDevice")]
    [InlineData("OtherDevice")]
    public async Task A_visit_survives_a_restart_at_every_step(string flow)
    {
        var shared = await Shared.CreateAsync();
        var app = await LiveApp.StartAsync(shared: shared);
        try
        {
            async Task RestartAsync()
            {
                await app.DisposeAsync();
                app = await LiveApp.StartAsync(shared: shared);
            }

            var wallet = new TestWallet(LiveApp.Handler(() => app.Port), shared.Trust);
            using var browser = new HttpClient(LiveApp.Handler(() => app.Port)) { BaseAddress = new("https://shop.example") };
            var offer = (await app.OfferAsync())!;
            await RestartAsync();
            Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
            await RestartAsync();
            Assert.Equal(1, await wallet.RefillAsync(MdocClaim.AgeOver18, 1));
            var link = await LiveApp.PostAsync(browser, $"/ask?flow={flow}");
            await RestartAsync();
            var finish = FinishPath(await wallet.PresentAsync(link, _ => true));
            await RestartAsync();
            Assert.Equal("None", await LiveApp.PostAsync(browser, finish));
            await RestartAsync();
            Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, finish)); // Still only once.
            await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        }
        finally
        {
            await app.DisposeAsync();
        }
    }

    /// <summary>What was under way is lost, and refused like anything else that is unknown. Credentials still work, because the store never had them.</summary>
    [Fact]
    public async Task After_a_restart_without_its_store_everyone_can_start_again()
    {
        var shared = await Shared.CreateAsync();
        var app = await LiveApp.StartAsync(shared: shared);
        try
        {
            var wallet = new TestWallet(LiveApp.Handler(() => app.Port), shared.Trust);
            using var browser = new HttpClient(LiveApp.Handler(() => app.Port)) { BaseAddress = new("https://shop.example") };
            var offer = (await app.OfferAsync())!;
            await wallet.CollectAsync(offer.Link, offer.TransactionCode, 3);
            var unused = (await app.OfferAsync())!;
            var answered = FinishPath(await wallet.PresentAsync(await LiveApp.PostAsync(browser, "/ask?flow=SameDevice"), _ => true));
            using var other = new HttpClient(LiveApp.Handler(() => app.Port)) { BaseAddress = new("https://shop.example") };
            var link = await LiveApp.PostAsync(other, "/ask?flow=SameDevice");

            await app.DisposeAsync();
            shared.Store = new InMemoryTransactionStore();
            app = await LiveApp.StartAsync(shared: shared);

            foreach (var (status, step) in new (string, Func<Task>)[]
            {
                ("400", () => wallet.CollectAsync(unused.Link, unused.TransactionCode, 1)),
                ("400", () => wallet.RefillAsync(MdocClaim.AgeOver18, 1)),
                ("404", () => wallet.PresentAsync(link, _ => true)),
            })
                Assert.Contains($"replied {status} ", (await Assert.ThrowsAsync<WalletRefusedException>(step)).Message);
            Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, answered));

            var finish = FinishPath(await wallet.PresentAsync(await LiveApp.PostAsync(browser, "/ask?flow=SameDevice"), _ => true));
            Assert.Equal("None", await LiveApp.PostAsync(browser, finish));
            offer = (await app.OfferAsync())!;
            Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        }
        finally
        {
            await app.DisposeAsync();
        }
    }

    private static MovedClock Ahead(double minutes) => new() { Ahead = TimeSpan.FromMinutes(minutes) };

    /// <summary>Half a minute inside the 5 minutes that the rules allow, and half a minute outside.</summary>
    [Theory]
    [InlineData(-5.5, false)]
    [InlineData(-4.5, true)]
    [InlineData(4.5, true)]
    [InlineData(5.5, false)]
    public async Task A_phone_with_a_wrong_clock_can_collect_if_it_is_less_than_5_minutes_out(double minutes, bool works)
    {
        await using var app = await LiveApp.StartAsync();
        var wallet = new TestWallet(app.Handler(), app.Trust, Ahead(minutes));
        var offer = (await app.OfferAsync())!;
        if (works) Assert.Equal(2, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 2));
        else Assert.Contains("invalid_dpop_proof", (await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.CollectAsync(offer.Link, offer.TransactionCode, 2))).Message);
    }

    /// <summary>One server makes the request, and another one with a different clock gets the answer. The time in an answer may be 5 minutes out.</summary>
    [Theory]
    [InlineData(-3, "NotAnswered")] // By the store's clock, its results have ended before they are saved.
    [InlineData(-1, "None")]
    [InlineData(1, "None")]
    [InlineData(4.5, "None")]
    [InlineData(5.5, "NotValidNow")]
    public async Task Servers_of_one_site_may_have_clocks_that_differ(double minutes, string expected)
    {
        var shared = await Shared.CreateAsync();
        await using var right = await LiveApp.StartAsync(shared: shared);
        await using var wrong = await LiveApp.StartAsync(b => b.Services.AddSingleton<TimeProvider>(Ahead(minutes)), shared: shared);
        var offer = (await right.OfferAsync())!;
        var app = right;
        // A new connection for each request, so that it goes to the server that the test chose.
        var handler = LiveApp.Handler(() => app.Port);
        handler.PooledConnectionLifetime = TimeSpan.Zero;
        var wallet = new TestWallet(handler, shared.Trust);
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var browser = right.Browser();
        var link = await LiveApp.PostAsync(browser, "/ask?flow=SameDevice");
        app = wrong;
        Assert.Equal(expected, await LiveApp.PostAsync(browser, FinishPath(await wallet.PresentAsync(link, _ => true))));
    }

    [Fact]
    public async Task Servers_of_one_issuer_may_have_clocks_that_differ()
    {
        var shared = await Shared.CreateAsync();
        await using var farm = await Farm.StartAsync((shared, Ahead(-1)), (shared, TimeProvider.System), (shared, Ahead(1)), (shared, Ahead(0.5)));
        var wallet = new TestWallet(farm.Handler(), shared.Trust);
        for (var i = 0; i < 8; i++) // So that every step meets every clock.
        {
            var offer = (await farm.Next.OfferAsync())!;
            Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
            _ = farm.Next;
        }
    }
}
