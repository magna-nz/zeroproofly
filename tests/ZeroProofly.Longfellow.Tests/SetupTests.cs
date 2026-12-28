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

/// <summary>A verifier that uses the package, in a real web server.</summary>
public class SetupTests
{
    private static async Task<WebApplication> StartAsync(string environment, Action<VerifierSetup> verifier)
    {
        var bank = await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType);
        var shop = await NewKey.ForVerifierAsync("shop.example");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ZeroProofly:Verifier:Key"] = shop.Key, ["ZeroProofly:Verifier:Certificate"] = shop.Certificate,
            ["ZeroProofly:Verifier:Issuers:Bank"] = new IssuerDescription("https://id.example", 2, [Convert.FromBase64String(bank.Certificate)]).ToText(),
        });
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            setup.Trust("Bank", MdocClaim.AgeOver18);
            verifier(setup);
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
            var error = await Assert.ThrowsAsync<PlatformNotSupportedException>(() => StartAsync("Production", verifier => verifier.UseLongfellow()));
            Assert.Contains("PretendProofs", error.Message);
            return;
        }
        var limit = Environment.ProcessorCount + 1; // Never the usual one.
        await using var app = await StartAsync("Production", verifier => verifier.UseLongfellow(limit));
        var proofs = Assert.IsType<LongfellowProofs>(app.Services.GetRequiredService<OpenIdVerifierOptions>().Proofs);
        Assert.Equal(limit, proofs.MaxAtOnce);
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await HealthAsync(app));
        Assert.True(await proofs.VerifyAsync(Real.Newest));
    }

    [Fact]
    public async Task With_pretend_proofs_a_site_starts_on_any_system()
    {
        await using var app = await StartAsync("Development", verifier => verifier.Proofs = _ => new PretendProofs());
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await HealthAsync(app));
    }

    /// <summary>Someone who adds this health check wants to know that real proofs are checked.</summary>
    [Fact]
    public async Task Pretend_proofs_are_not_healthy_outside_development()
    {
        await using var app = await StartAsync("Production", verifier => verifier.Proofs = _ => new PretendProofs());
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "Unhealthy"), await HealthAsync(app));
        Assert.Equal("The verifier does not use LongfellowProofs.", (await EntryAsync(app)).Description);
    }

    [Fact]
    public void A_bad_limit_is_refused_when_the_site_is_set_up()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>("maxAtOnce", () => services.AddZeroProoflyVerifier("https://shop.example", verifier => verifier.UseLongfellow(0)));
    }

    [Theory]
    [InlineData("works", HealthStatus.Healthy, null)]
    [InlineData("busy", HealthStatus.Degraded, "Busy.")]
    [InlineData("fails", HealthStatus.Unhealthy, "Not ready: OutOfMemoryException.")]
    public async Task The_health_check_says_what_is_wrong_but_no_details(string library, HealthStatus status, string? description)
    {
        var clock = new Clock();
        var working = new WorkingCheck(library switch
        {
            "works" => () => Task.CompletedTask,
            "fails" => () => throw new OutOfMemoryException("a detail"),
            _ => () => new TaskCompletionSource().Task
        }, clock);
        var health = new LongfellowHealth(working, isDevelopment: false, LoggerFactory.Create(_ => { }).CreateLogger("test"));
        var check = health.CheckHealthAsync(new() { Registration = new("longfellow", health, HealthStatus.Unhealthy, null) });
        if (library == "busy")
        {
            clock.Pass(TimeSpan.FromSeconds(5));
            working.Answered();
            clock.Pass(TimeSpan.FromSeconds(5));
        }
        var result = await check;
        Assert.Equal((status, description), (result.Status, result.Description));
    }
}
