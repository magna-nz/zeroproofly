using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow.Tests;

/// <summary>A site that uses the package, in a real web server.</summary>
public class SetupTests
{
    private static async Task<WebApplication> StartAsync(string environment, Action<SiteSetup> site)
    {
        var bank = await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType);
        var shop = await NewKey.ForSiteAsync("shop.example");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ZeroProofly:Site:Key"] = shop.Key, ["ZeroProofly:Site:Certificate"] = shop.Certificate,
            ["ZeroProofly:Site:Issuers:Bank"] = new IssuerDescription("https://id.example", 2, [Convert.FromBase64String(bank.Certificate)]).ToText(),
        });
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            setup.Trust("Bank", MdocClaim.AgeOver18);
            site(setup);
        });
        builder.Services.AddHealthChecks().AddZeroProoflyVerifier().AddZeroProoflyLongfellow();
        var app = builder.Build();
        app.MapHealthChecks("/health");
        app.MapZeroProoflyVerifier();
        await app.StartAsync();
        return app;
    }

    private static async Task<(HttpStatusCode Status, string Text)> HealthAsync(WebApplication app)
    {
        using var http = new HttpClient();
        using var reply = await http.GetAsync($"{app.Urls.Single()}/health");
        return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
    }

    private static async Task<HealthReportEntry> EntryAsync(WebApplication app) =>
        (await app.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync()).Entries["zeroproofly-longfellow"];

    /// <summary>On Linux x64 this shows that it works, and anywhere else that it does not start.</summary>
    [Fact]
    public async Task A_site_starts_only_where_it_can_check_proofs()
    {
        if (!Real.IsPossible)
        {
            var error = await Assert.ThrowsAsync<PlatformNotSupportedException>(() => StartAsync("Production", site => site.UseLongfellow()));
            Assert.Contains("PretendProofs", error.Message);
            return;
        }
        var limit = Environment.ProcessorCount + 1; // Never the usual one.
        await using var app = await StartAsync("Production", site => site.UseLongfellow(limit));
        var proofs = Assert.IsType<LongfellowProofs>(app.Services.GetRequiredService<OpenIdVerifierOptions>().Proofs);
        Assert.Equal(limit, proofs.MaxAtOnce);
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await HealthAsync(app));
        Assert.True(await proofs.VerifyAsync(Real.Newest));
    }

    [Fact]
    public async Task With_pretend_proofs_a_site_starts_on_any_system()
    {
        await using var app = await StartAsync("Development", site => site.Proofs = _ => new PretendProofs());
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await HealthAsync(app));
    }

    /// <summary>Someone who adds this health check wants to know that real proofs are checked.</summary>
    [Fact]
    public async Task Pretend_proofs_are_not_healthy_outside_development()
    {
        await using var app = await StartAsync("Production", site => site.Proofs = _ => new PretendProofs());
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "Unhealthy"), await HealthAsync(app));
        Assert.Equal("The site does not use LongfellowProofs.", (await EntryAsync(app)).Description);
    }

    [Fact]
    public void A_bad_limit_is_refused_when_the_site_is_set_up()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>("maxAtOnce", () => services.AddZeroProoflyVerifier("https://shop.example", site => site.UseLongfellow(0)));
    }

    [Theory]
    [InlineData("works", HealthStatus.Healthy, null)]
    [InlineData("busy", HealthStatus.Degraded, "Busy.")]
    [InlineData("refuses", HealthStatus.Unhealthy, "Not ready: InvalidOperationException.")]
    [InlineData("fails", HealthStatus.Unhealthy, "Not ready: OutOfMemoryException.")]
    public async Task The_health_check_says_what_is_wrong_but_no_details(string library, HealthStatus status, string? description)
    {
        WorkingCheck? working = null;
        working = new WorkingCheck(library switch
        {
            "works" => () => Task.FromResult(true),
            "refuses" => () => Task.FromResult(false),
            "fails" => () => throw new OutOfMemoryException("a detail"),
            _ => () =>
            {
                working!.Answered(holds: false);
                return new TaskCompletionSource<bool>().Task;
            }
        }, new FastClock());
        var health = new LongfellowHealth(working, isDevelopment: false, LoggerFactory.Create(_ => { }).CreateLogger("test"));
        var result = await health.CheckHealthAsync(new() { Registration = new("longfellow", health, HealthStatus.Unhealthy, null) });
        Assert.Equal((status, description), (result.Status, result.Description));
    }

    /// <summary>Its timers ring after a hundredth of the time.</summary>
    private sealed class FastClock : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            base.CreateTimer(callback, state, dueTime > TimeSpan.Zero ? dueTime / 100 : dueTime, period);
    }
}
