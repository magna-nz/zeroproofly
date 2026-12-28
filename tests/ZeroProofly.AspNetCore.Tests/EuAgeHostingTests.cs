using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>A site that trusts an issuer with an authority, as the EU's are, through the hosting routes and a real web server (SPEC.md sections 7 and 13).</summary>
public class EuAgeHostingTests
{
    private static IResult Show(HttpContext http, ProofResult result) => Results.Text(result.IsValid ? $"Welcome {result.Facts[0].IssuerId}" : $"No: {result.Failure}");

    /// <summary>The authority's issuer, and our own issuer for over 18 too if <paramref name="ownToo"/>.</summary>
    private sealed class Trust(TestAgeAuthority eu, bool ownToo) : ITrustSource
    {
        public WebApplication? App { get; set; }
        /// <summary>How many more reads succeed, and then each fails. Null for all of them.</summary>
        public int? ReadsLeft { get; set; }
        /// <summary>Every call, the failed ones too.</summary>
        public int Reads => _reads;
        private int _reads;
        private readonly AuthorityChecks _checks = new() { Store = new InMemoryTransactionStore(), Warn = _ => { } };

        public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref _reads);
            if (ReadsLeft is { } left)
            {
                if (left <= 0) throw new TrustUnavailableException("down");
                ReadsLeft = left - 1;
            }
            var own = ownToo && App is not null
                ? [new TrustedIssuer(await App.Services.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync(ct), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })]
                : new List<TrustedIssuer>();
            return new TrustSnapshot(own, []) { AuthorityIssuers = [eu.Issuer()], AuthorityChecks = _checks };
        }
    }

    private static async Task<LiveApp> StartAsync(TestAgeAuthority eu, bool ownToo = false, Trust? trust = null)
    {
        var (builder, logs) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(SetupTests.Good().Where(s => !s.Key.StartsWith("ZeroProofly:Verifier:Issuers:", StringComparison.Ordinal)));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        trust ??= new Trust(eu, ownToo);
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", setup => setup.Facts.Add(Fact.AgeAtLeast(18)));
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup => setup.Proofs = _ => new PretendProofs());
        var app = builder.Build();
        trust.App = app;
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, Show, browserApi: true);
        return await LiveApp.ServeAsync(app, logs, trust);
    }

    private static async Task<string> FinishAsync(HttpClient browser, string redirect)
    {
        var back = redirect.Split("#response_code=");
        Assert.Equal("https://shop.example/zeroproofly/return", back[0]);
        var page = await browser.GetStringAsync(back[0]);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), SetupTests.Code(back[1]));
        return await finish.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task The_button_gives_the_eus_link_and_takes_a_credential_from_the_authority()
    {
        using var eu = new TestAgeAuthority();
        await using var app = await StartAsync(eu);
        using var browser = app.Browser();
        var wallet = app.Wallet();
        eu.IssueTo(wallet, MdocClaim.AgeOver18, 1);
        using var start = await browser.PostAsync("/age-check", null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var link = start.Headers.Location!.OriginalString;
        Assert.StartsWith("av://?", link);
        Assert.Null(HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]);
        Assert.Equal($"Welcome {eu.IssuerId}", await FinishAsync(browser, (await wallet.PresentAsync(link, _ => true))!));
        Assert.Equal(0, wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    /// <summary>The trust source is read once for the button, so that it cannot say one thing and then another, or fail half way.</summary>
    [Fact]
    public async Task The_button_decides_from_one_read_of_the_trust_source()
    {
        using var eu = new TestAgeAuthority();
        var trust = new Trust(eu, ownToo: false);
        await using var app = await StartAsync(eu, trust: trust);
        using var browser = app.Browser();
        trust.ReadsLeft = 1;
        var before = trust.Reads;
        using var start = await browser.PostAsync("/age-check", null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        Assert.StartsWith("av://?", start.Headers.Location!.OriginalString);
        Assert.Equal(before + 1, trust.Reads);

        // If it fails, our signed link, which needs no trust to make. The failed read is the only one.
        using var signed = await browser.PostAsync("/age-check", null);
        Assert.Equal(HttpStatusCode.SeeOther, signed.StatusCode);
        Assert.StartsWith("openid4vp://?", signed.Headers.Location!.OriginalString);
        Assert.Equal(before + 2, trust.Reads);
    }

    [Fact]
    public async Task The_button_still_gives_our_signed_link_where_our_own_issuer_is_trusted_too()
    {
        using var eu = new TestAgeAuthority();
        await using var app = await StartAsync(eu, ownToo: true);
        using var browser = app.Browser();
        var wallet = new TestWallet(app.Handler(), app.Trust);
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync("/age-check", null);
        var link = start.Headers.Location!.OriginalString;
        Assert.StartsWith("openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=", link);
        Assert.Equal("Welcome https://id.example", await FinishAsync(browser, (await wallet.PresentAsync(link, _ => true))!));
    }

    [Fact]
    public async Task The_browsers_api_takes_a_credential_from_a_phone_that_cannot_make_proofs_once()
    {
        using var eu = new TestAgeAuthority();
        await using var app = await StartAsync(eu);
        using var browser = app.Browser();
        var wallet = new TestWallet(app.Handler(), app.Trust) { CanMakeProofs = false };
        eu.IssueTo(wallet, MdocClaim.AgeOver18, 1);

        async Task<(HttpStatusCode Status, string Body)> PostAsync(string path, string body)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            using var reply = await browser.SendAsync(request);
            return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
        }

        var requests = (await PostAsync("/age-check/browser", "{}")).Body;
        var answer = (await wallet.AnswerBrowserAsync(requests, "https://shop.example", _ => true))!;
        var (status, body) = await PostAsync("/age-check/browser/answer", answer);
        Assert.Equal(HttpStatusCode.OK, status);
        var code = JsonElement.Parse(body).GetProperty("response_code").GetString()!;
        using var finish = await browser.PostAsync("/age-check/finish", SetupTests.Code(code));
        Assert.Equal($"Welcome {eu.IssuerId}", await finish.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync("/age-check/browser/answer", answer)).Status); // Only once.
    }
}
