using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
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
using Microsoft.Extensions.Logging;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>The short way to set up an issuer and a site.</summary>
public class SetupTests
{
    private static readonly MdocClaim Member = new("example.member.1", "example.member.1", "member");
    private static readonly NewKey Bank = NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType).Result, Other = NewKey.ForIssuerAsync("Other", MdocClaim.AgeOver18.DocType).Result,
        Club = NewKey.ForIssuerAsync("Club", Member.DocType).Result, Shop = NewKey.ForVerifierAsync("shop.example").Result;

    private static string TextOf(NewKey key, string id = "https://id.example") => new IssuerDescription(id, 2, [Convert.FromBase64String(key.Certificate)]).ToText();

    internal static Dictionary<string, string?> Good() => new()
    {
        ["ZeroProofly:Issuer:Key"] = Bank.Key, ["ZeroProofly:Issuer:Certificate"] = Bank.Certificate, ["ZeroProofly:Issuer:NonceKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        ["ZeroProofly:Verifier:Key"] = Shop.Key, ["ZeroProofly:Verifier:Certificate"] = Shop.Certificate, ["ZeroProofly:Verifier:Issuers:Bank"] = TextOf(Bank),
    };

    private static IResult Show(HttpContext http, ProofResult result) => Results.Text(result.IsValid ? "Welcome" : $"No: {result.Failure}");

    internal static async Task<LiveApp> StartAsync(Dictionary<string, string?>? settings, string environment = "Production", bool isDevelopment = false, MdocClaim? trustedFor = null,
        Action<WebApplication>? use = null, Action<WebApplicationBuilder>? change = null, Action<IssuerSetup>? issuer = null, Action<VerifierSetup>? verifier = null)
    {
        var (builder, logs) = LiveApp.CreateBuilder(environment);
        builder.Configuration.AddInMemoryCollection(settings ?? []);
        if (!isDevelopment) builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", setup =>
        {
            setup.Facts.Add(Fact.AgeAtLeast(18));
            if (isDevelopment) setup.UseDevelopmentDefaults();
            issuer?.Invoke(setup);
        });
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            setup.Trust("Bank", trustedFor ?? MdocClaim.AgeOver18);
            setup.Proofs = _ => new PretendProofs();
            if (isDevelopment) setup.UseDevelopmentDefaults();
            verifier?.Invoke(setup);
        });
        change?.Invoke(builder);
        var app = builder.Build();
        use?.Invoke(app);
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, Show);
        return await LiveApp.ServeAsync(app, logs, new Live(app));
    }

    /// <summary>The wallet trusts the issuer, whatever the site does.</summary>
    private sealed class Live(WebApplication app) : ITrustSource
    {
        public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) =>
            new([new TrustedIssuer(await app.Services.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync(ct), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);
    }

    internal static FormUrlEncodedContent Code(string code) => new([new("code", code)]);

    /// <summary>What a browser does, script included. Gives the final page and the code.</summary>
    private static async Task<(string Page, string Code)> VisitAsync(LiveApp app, HttpClient browser, string path = "/age-check")
    {
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync(path, null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var back = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=");
        Assert.Equal("https://shop.example/zeroproofly/return", back[0]);
        var page = await browser.GetStringAsync(back[0]);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), Code(back[1]));
        return (await finish.Content.ReadAsStringAsync(), back[1]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // With no settings at all.
    public async Task Over_18_with_the_short_setup(bool isDevelopment)
    {
        await using var app = await StartAsync(isDevelopment ? null : Good(), isDevelopment ? "Development" : "Production", isDevelopment);
        using var browser = app.Browser();
        var (page, code) = await VisitAsync(app, browser);
        Assert.Equal("Welcome", page);
        Assert.Equal("No: NotAnswered", await (await browser.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync()); // Only once.
        Assert.Equal(isDevelopment ? 2 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("throwaway key")));
        foreach (var secret in new[] { Bank.Key, Shop.Key, code }) Assert.DoesNotContain(secret, app.Logs.All);
    }

    [Fact]
    public async Task Another_browser_cannot_finish_it()
    {
        await using var app = await StartAsync(Good());
        using HttpClient browser = app.Browser(), stranger = app.Browser();
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync("/age-check", null);
        var code = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=")[1];
        using var own = await stranger.PostAsync("/age-check", null); // It has a session of its own.
        foreach (var (client, expected) in new[] { (stranger, "No: NotAnswered"), (browser, "Welcome") })
            Assert.Equal(expected, await (await client.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_issuer_is_trusted_only_for_the_facts_named_and_only_while_its_text_is_there()
    {
        await using (var app = await StartAsync(Good(), trustedFor: MdocClaim.AgeOver18 with { Element = "age_over_21" }))
        {
            using var browser = app.Browser();
            Assert.Equal("No: UntrustedIssuer", (await VisitAsync(app, browser)).Page);
        }
        await using (var app = await StartAsync(Good()))
        {
            using var browser = app.Browser();
            foreach (var (text, expected) in new[] { (TextOf(Other), "No: UntrustedIssuer"), ("damaged", "No: TrustUnavailable"), ("", "No: TrustUnavailable"), (TextOf(Bank), "Welcome") })
            {
                app.App.Configuration["ZeroProofly:Verifier:Issuers:Bank"] = text; // As when the configuration reloads.
                Assert.Equal(expected, (await VisitAsync(app, browser)).Page);
            }
        }
    }

    [Theory]
    [InlineData("Issuer:Key", null, "Issuer:Key is not set")]
    [InlineData("Issuer:Certificate", " ", "Issuer:Certificate is not set")]
    [InlineData("Issuer:NonceKey", null, "Issuer:NonceKey is not set")]
    [InlineData("Issuer:NonceKey", "AAAA", "Issuer:NonceKey is too short")]
    [InlineData("Issuer:NonceKey", "?secret?", "Issuer:NonceKey cannot be used")]
    [InlineData("Issuer:Key", "?secret?", "Issuer:Key and ZeroProofly:Issuer:Certificate cannot be used")]
    [InlineData("Issuer:Key", "other", "missing or disabled")]
    [InlineData("Issuer:NonceKey", "AAAAAAAAAAAAAAAAAAAAAA==", "Issuer:NonceKey is too short")]
    [InlineData("Issuer:NonceKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= AAAA", "Issuer:NonceKey is too short")]
    [InlineData("Issuer:Certificate", "?secret?", "not base64")]
    [InlineData("Issuer:Certificate", "AAAA", "Not a valid certificate")]
    [InlineData("Verifier:Key", null, "Verifier:Key is not set")]
    [InlineData("Verifier:Certificate", null, "Verifier:Certificate is not set")]
    [InlineData("Verifier:Issuers:Bank", null, "Verifier:Issuers:Bank is not set")]
    [InlineData("Verifier:Issuers:Bank", "?secret?", "Verifier:Issuers:Bank cannot be used")]
    public async Task A_missing_or_wrong_setting_stops_the_app_and_is_named(string name, string? value, string expected)
    {
        var settings = Good();
        settings[$"ZeroProofly:{name}"] = value == "other" ? Other.Key : value;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings));
        Assert.Contains(expected, error.Message);
        foreach (var secret in new[] { "?secret?", Bank.Key, Shop.Key, Other.Key }) Assert.DoesNotContain(secret, error.ToString());
    }

    [Fact]
    public async Task Certificates_of_the_wrong_kind_or_host_stop_the_app()
    {
        var elsewhere = await NewKey.ForVerifierAsync("elsewhere.example");
        foreach (var (side, key, expected) in new[] { ("Issuer", Shop, "cannot be used by an issuer"), ("Issuer", Club, "is for example.member.1, not eu.europa.ec.av.1"), ("Verifier", Bank, "for an issuer, not shop.example"), ("Verifier", elsewhere, "for elsewhere.example, not shop.example") })
        {
            var settings = Good();
            (settings[$"ZeroProofly:{side}:Key"], settings[$"ZeroProofly:{side}:Certificate"]) = (key.Key, key.Certificate);
            Assert.Contains(expected, (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings))).Message);
        }
    }

    /// <summary>Even if every setting is there, because the next change could remove one.</summary>
    [Theory]
    [InlineData("Production", true)]
    [InlineData("Staging", false)]
    public async Task Development_defaults_stop_the_app_anywhere_else(string environment, bool isIssuer)
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Good(), environment,
            issuer: s => { if (isIssuer) s.UseDevelopmentDefaults(); }, verifier: s => { if (!isIssuer) s.UseDevelopmentDefaults(); }));
        Assert.Contains("only when the environment is Development", error.Message);
    }

    /// <summary>In development, half a key is a mistake, and an issuer elsewhere still needs its text.</summary>
    [Fact]
    public async Task Development_defaults_do_not_hide_mistakes()
    {
        Assert.Contains("Verifier:Certificate is not set", (await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartAsync(new() { ["ZeroProofly:Verifier:Key"] = Shop.Key }, "Development", isDevelopment: true))).Message);
        Assert.Contains("Verifier:Key is not set", (await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartAsync(new() { ["ZeroProofly:Verifier:Certificate"] = Shop.Certificate }, "Development", isDevelopment: true))).Message);

        var (builder, _) = LiveApp.CreateBuilder("Development");
        builder.Services.AddZeroProoflyVerifier("https://shop.example", s => { s.Trust("Bank", MdocClaim.AgeOver18); s.Proofs = _ => new PretendProofs(); s.UseDevelopmentDefaults(); });
        Assert.Contains("Issuers:Bank is not set", Assert.Throws<InvalidOperationException>(() => builder.Build().MapZeroProoflyVerifier()).Message);
    }

    [Fact]
    public async Task Without_development_defaults_an_issuer_in_the_same_app_still_needs_its_text()
    {
        var settings = Good();
        settings.Remove("ZeroProofly:Verifier:Issuers:Bank");
        await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings, "Development"));
    }

    [Fact]
    public void A_site_may_have_a_longer_address_than_an_issuer()
    {
        var label = new string('a', 63);
        var address = $"https://{label}.{label}.{label}.{new string('b', 42)}.example:65535";
        Assert.Equal(256, address.Length);
        new ServiceCollection().AddZeroProoflyVerifier(address, s => s.UseDevelopmentDefaults());
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddZeroProoflyVerifier("https://@shop.example", s => s.UseDevelopmentDefaults()));
    }

    [Fact]
    public void Missing_storage_or_trust_is_explained()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(Good());
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", s => s.Facts.Add(Fact.AgeAtLeast(18)));
        builder.Services.AddZeroProoflyVerifier("https://shop.example", s => s.Proofs = _ => new PretendProofs());
        var app = builder.Build();
        Assert.Contains("RedisTransactionStore", Assert.Throws<InvalidOperationException>(() => app.MapZeroProoflyIssuer()).Message);
        Assert.Contains("No issuer is trusted", Assert.Throws<InvalidOperationException>(() => app.MapZeroProoflyVerifier()).Message);
    }

    internal static void AssertProtected(HttpResponseMessage reply)
    {
        Assert.Equal("no-store", reply.Headers.CacheControl!.ToString());
        Assert.Equal("nosniff", reply.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", reply.Headers.GetValues("Referrer-Policy").Single());
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    [Fact]
    public async Task Starting_and_finishing_are_not_cached_and_the_cookies_are_locked_down()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        using var start = await browser.PostAsync("/age-check", null);
        AssertProtected(start);
        var cookies = start.Headers.GetValues("Set-Cookie").ToArray();
        Assert.Equal(["__Host-zeroproofly", "__Host-zeroproofly-check"], cookies.Select(c => c.Split('=')[0]).Order());
        foreach (var cookie in cookies)
            Assert.Equal(["httponly", "path=/", "samesite=lax", "secure"], cookie.Split("; ").Skip(1).Order());
        using var finish = await browser.PostAsync("/age-check/finish", Code("wrong"));
        AssertProtected(finish);
    }

    /// <summary>A scammer can get somebody else to scan their QR code. That must not count as a check on this device.</summary>
    [Fact]
    public async Task A_proof_from_another_device_does_not_finish_a_check()
    {
        await using var app = await StartAsync(Good(), use: a =>
        {
            a.MapPost("/qr", async (HttpContext http, BrowserProofs proofs) => (await proofs.StartAsync(http, ProofPolicy.Require(MdocClaim.AgeOver18), ProofFlow.OtherDevice)).Link);
            a.MapPost("/qr/finish", async (HttpContext http, BrowserProofs proofs) => (await proofs.FinishAsync(http, ProofPolicy.Require(MdocClaim.AgeOver18), null)).IsValid);
        });
        using var scammer = app.Browser();
        var victim = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await victim.CollectAsync(offer.Link, offer.TransactionCode, 1);
        await victim.PresentAsync(await LiveApp.PostAsync(scammer, "/qr"), _ => true);
        foreach (var body in new[] { "", "other=1", "code=", "code=wrong" })
            Assert.Equal("No: NotAnswered", await (await scammer.PostAsync("/age-check/finish", new StringContent(body))).Content.ReadAsStringAsync());
        Assert.Equal("true", await LiveApp.PostAsync(scammer, "/qr/finish")); // It was there to take.
    }

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a%3Fb", "a?b")]
    [InlineData("a%23b", "a#b")]
    [InlineData("50%2541", "50%41")]
    [InlineData("a%2Fb", "a%2Fb")] // ASP.NET Core leaves this one as it is.
    [InlineData("a%20%C3%A9%22", "a \u00e9\"")]
    public async Task A_check_keeps_the_ids_in_its_address(string sent, string expected)
    {
        await using var app = await StartAsync(Good(), use: a => a.MapZeroProoflyCheck("/event/{id}/check", MdocClaim.AgeOver18, (http, result) => Results.Text($"{result.IsValid} {http.Request.RouteValues["id"]}")));
        using var browser = app.Browser();
        Assert.Equal($"True {expected}", (await VisitAsync(app, browser, $"/event/{sent}/check")).Page);
    }

    /// <summary>The site's request lasts minutes. An issuer's credentials last up to 3 weeks, so its certificate stops being useful sooner.</summary>
    [Theory]
    [InlineData("2027-12-19", null)]
    [InlineData("2027-12-20", "Issuer:Certificate cannot be used. The current certificate ends on 2028-01-04")]
    [InlineData("2028-01-05", "Issuer:Certificate cannot be used. The current certificate ends on 2028-01-04")]
    public async Task An_issuer_does_not_start_with_a_certificate_that_ends_too_soon(string today, string? expected)
    {
        var made = new FixedClock(new(2027, 1, 4, 0, 0, 0, TimeSpan.Zero));
        await AssertStartsAsync(today, expected, await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType, clock: made), null);
    }

    [Theory]
    [InlineData("2028-01-03", null)]
    [InlineData("2028-01-04", "Verifier:Certificate cannot be used. The current certificate ends on 2028-01-04")]
    [InlineData("2028-01-05", "Verifier:Certificate cannot be used. The current certificate ends on 2028-01-04")]
    public async Task A_site_does_not_start_with_a_certificate_that_ends_too_soon(string today, string? expected)
    {
        var made = new FixedClock(new(2027, 1, 4, 0, 0, 0, TimeSpan.Zero));
        await AssertStartsAsync(today, expected, null, await NewKey.ForVerifierAsync("shop.example", clock: made));
    }

    /// <summary>The other side gets a key that is new on that day.</summary>
    private static async Task AssertStartsAsync(string today, string? expected, NewKey? issuer, NewKey? site)
    {
        var clock = new FixedClock(DateTimeOffset.Parse(today + "T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var (bank, shop) = (issuer ?? await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType, clock: clock), site ?? await NewKey.ForVerifierAsync("shop.example", clock: clock));
        var settings = Good();
        (settings["ZeroProofly:Issuer:Key"], settings["ZeroProofly:Issuer:Certificate"], settings["ZeroProofly:Verifier:Issuers:Bank"]) = (bank.Key, bank.Certificate, TextOf(bank));
        (settings["ZeroProofly:Verifier:Key"], settings["ZeroProofly:Verifier:Certificate"]) = (shop.Key, shop.Certificate);
        var error = await Record.ExceptionAsync(async () => await (await StartAsync(settings, change: b => b.Services.AddSingleton<TimeProvider>(clock))).DisposeAsync());
        if (expected is null) Assert.Null(error);
        else Assert.Contains(expected, Assert.IsType<InvalidOperationException>(error).Message);
    }

    /// <summary>Only a warning, so that one issuer cannot stop a site that trusts others.</summary>
    [Fact]
    public async Task An_issuer_whose_certificates_have_ended_is_logged()
    {
        var old = await NewKey.ForIssuerAsync("Old", Member.DocType, clock: new FixedClock(DateTimeOffset.UtcNow.AddYears(-2)));
        var settings = Good();
        settings["ZeroProofly:Verifier:Issuers:Old"] = TextOf(old, "https://old.example");
        await using var app = await StartAsync(settings, verifier: s => s.Trust("Old", Member));
        Assert.Contains("https://old.example", Assert.Single(app.Logs.From(LogLevel.Warning), l => l.Contains("has ended")));
    }

    /// <summary>Every change of key leaves an old certificate in the text for a while.</summary>
    [Fact]
    public async Task An_issuer_with_an_old_certificate_beside_its_current_one_is_not_logged()
    {
        var old = await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType, clock: new FixedClock(DateTimeOffset.UtcNow.AddYears(-2)));
        var settings = Good();
        settings["ZeroProofly:Verifier:Issuers:Bank"] = new IssuerDescription("https://id.example", 2, [Convert.FromBase64String(old.Certificate), Convert.FromBase64String(Bank.Certificate)]).ToText();
        await using var app = await StartAsync(settings);
        Assert.DoesNotContain("has ended", app.Logs.All);
    }

    [Fact]
    public async Task A_site_starts_until_the_last_second_that_its_certificate_covers_a_request()
    {
        var key = await NewKey.ForVerifierAsync("shop.example");
        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(key.Certificate));
        var last = new DateTimeOffset(certificate.NotAfter.ToUniversalTime()) - new OpenIdVerifierOptions { Host = "a", RequestUriBase = "a", ResponseUriBase = "a", ReturnUri = "a", Proofs = new PretendProofs() }.RequestLifetime;
        foreach (var (now, starts) in new[] { (last, true), (last.AddSeconds(1), false) })
        {
            var (builder, _) = LiveApp.CreateBuilder("Production");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["ZeroProofly:Verifier:Key"] = key.Key, ["ZeroProofly:Verifier:Certificate"] = key.Certificate, ["ZeroProofly:Verifier:Issuers:Bank"] = TextOf(Bank) });
            builder.Services.AddSingleton<TimeProvider>(new FixedClock(now)).AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
            builder.Services.AddZeroProoflyVerifier("https://shop.example", s => { s.Trust("Bank", MdocClaim.AgeOver18); s.Proofs = _ => new PretendProofs(); });
            await using var app = builder.Build();
            var error = Record.Exception(() => app.Services.GetRequiredService<BrowserProofs>());
            if (starts) Assert.Null(error);
            else Assert.Contains("too soon", Assert.IsType<InvalidOperationException>(error).Message);
        }
    }

    [Theory]
    [InlineData(" ")]
    [InlineData(",")]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task Old_and_new_keys_can_be_listed_together(string separator)
    {
        var next = await NewKey.ForVerifierAsync("shop.example", isReplacement: true);
        var settings = Good();
        settings["ZeroProofly:Verifier:Key"] = Shop.Key + separator + next.Key;
        settings["ZeroProofly:Verifier:Certificate"] = Shop.Certificate + separator + next.Certificate;
        settings["ZeroProofly:Issuer:NonceKey"] += separator + Convert.ToBase64String(new byte[32]);
        await using var app = await StartAsync(settings);
        using var browser = app.Browser();
        Assert.Equal("Welcome", (await VisitAsync(app, browser)).Page);
    }

    /// <summary>Otherwise a bank trusted for ages could say who is a member of a club.</summary>
    [Fact]
    public async Task Each_issuer_is_trusted_only_for_its_own_facts()
    {
        var settings = Good();
        settings["ZeroProofly:Verifier:Issuers:Club"] = TextOf(Club, "https://club.example");
        await using var app = await StartAsync(settings, verifier: s => s.Trust("Club", Member));
        var trusted = (await app.App.Services.GetRequiredService<ITrustSource>().GetAsync()).Issuers.ToDictionary(i => i.Issuer.IssuerId, i => i.AllowedClaims.Single());
        Assert.Equal(new() { ["https://id.example"] = MdocClaim.AgeOver18, ["https://club.example"] = Member }, trusted);
    }

    [Fact]
    public async Task Two_trusted_issuers_cannot_share_an_address_or_a_key()
    {
        foreach (var (text, expected) in new[] { (TextOf(Club), "have the same address"), (SharedKeyText(), "share a key") })
        {
            var settings = Good();
            settings["ZeroProofly:Verifier:Issuers:Club"] = text;
            Assert.Contains(expected, (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings, verifier: s => s.Trust("Club", Member)))).Message);
        }

        // The same for one in this app, which is known only once it runs.
        await using var app = await StartAsync(new() { ["ZeroProofly:Verifier:Issuers:Club"] = TextOf(Club) }, "Development", isDevelopment: true, verifier: s => s.Trust("Club", Member));
        Assert.Contains("have the same address", (await Assert.ThrowsAsync<TrustUnavailableException>(async () => await app.App.Services.GetRequiredService<ITrustSource>().GetAsync())).Message);
    }

    /// <summary>The bank's key, certified for the club's facts as well. Sites could not tell which of the two a proof was for.</summary>
    private static string SharedKeyText()
    {
        var start = Core.Mdoc.ValidityPeriod.For(DateTimeOffset.UtcNow, 1).ValidFrom;
        var certificate = Certificates.CreateIssuerAsync(new SoftwareSigningKey(Convert.FromBase64String(Bank.Key)), "Club", Member.DocType, start, start.AddYears(1)).Result;
        return new IssuerDescription("https://club.example", 2, [certificate]).ToText();
    }

    /// <summary>Otherwise the site would refuse every answer from that issuer, and nothing would say why.</summary>
    [Fact]
    public async Task A_site_does_not_start_if_an_issuer_cannot_prove_the_facts_it_is_trusted_for()
    {
        var settings = Good();
        settings["ZeroProofly:Verifier:Issuers:Club"] = TextOf(Other, "https://club.example");
        Assert.Contains("club.example is for another document type", (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings, verifier: s => s.Trust("Club", Member)))).Message);
        settings["ZeroProofly:Verifier:Issuers:Club"] = TextOf(Club, "https://club.example");
        Assert.Contains("facts of two document types", (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings, verifier: s => s.Trust("Club", Member, MdocClaim.AgeOver18)))).Message);
    }

    /// <summary>There is no safe default, in development either.</summary>
    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public async Task A_site_does_not_start_without_something_to_check_proofs(string environment)
    {
        foreach (var proofs in new Func<IServiceProvider, IZeroKnowledgeProofs>?[] { null, _ => null! })
            Assert.Contains("Nothing can check proofs", (await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartAsync(environment == "Production" ? Good() : null, environment, environment == "Development", verifier: s => s.Proofs = proofs))).Message);
    }

    /// <summary>A second setup would replace part of the first, and could leave its development defaults running.</summary>
    [Fact]
    public void A_site_or_issuer_can_be_added_only_once()
    {
        Action<IServiceCollection>[] sites =
        [
            s => s.AddZeroProoflyVerifier("https://shop.example", x => x.UseDevelopmentDefaults()),
            s => s.AddZeroProoflyVerifier(new OpenIdVerifierOptions { Host = "shop.example", RequestUriBase = "https://shop.example/a", ResponseUriBase = "https://shop.example/b", ReturnUri = "https://shop.example/c", Proofs = new PretendProofs() }, _ => null!),
        ];
        Action<IServiceCollection>[] issuers =
        [
            s => s.AddZeroProoflyIssuer<Users>("https://id.example", x => x.UseDevelopmentDefaults()),
            s => s.AddZeroProoflyIssuer<Users>(new OpenIdIssuerOptions { IssuerId = "https://id.example", Facts = [] }, _ => null!),
        ];
        foreach (var kind in new[] { sites, issuers })
        foreach (var first in kind)
        foreach (var second in kind)
        {
            var services = new ServiceCollection();
            first(services);
            var count = services.Count;
            Assert.Contains("already added", Assert.Throws<InvalidOperationException>(() => second(services)).Message);
            Assert.Equal(count, services.Count); // Nothing half added.
        }
    }

    /// <summary>Whichever part is used first.</summary>
    [Fact]
    public void Development_storage_and_trust_do_not_work_anywhere_else()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(Good());
        builder.Services.AddZeroProoflyVerifier("https://shop.example", s => { s.Trust("Bank", MdocClaim.AgeOver18); s.UseDevelopmentDefaults(); });
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", s => s.Facts.Add(Fact.AgeAtLeast(18)));
        var app = builder.Build();
        foreach (var use in new Action[] { () => app.MapZeroProoflyIssuer(), () => app.Services.GetService<ITransactionStore>(), () => app.Services.GetService<ITrustSource>(), () => app.Services.GetService<BrowserProofs>() })
            Assert.Contains("only when the environment is Development", Assert.Throws<InvalidOperationException>(use).Message);
    }

    /// <summary>With storage and trust of the app's own, only the keys are left to refuse.</summary>
    [Fact]
    public void Development_keys_do_not_work_anywhere_else()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore()).AddSingleton<ITrustSource>(new Live(null!));
        builder.Services.AddZeroProoflyVerifier("https://shop.example", s => s.UseDevelopmentDefaults());
        var app = builder.Build();
        Assert.Contains("only when the environment is Development", Assert.Throws<InvalidOperationException>(() => app.MapZeroProoflyVerifier()).Message);
    }

    [Fact]
    public async Task A_key_service_that_is_missing_is_not_replaced_by_the_settings()
    {
        Assert.Contains("returned null in the setup for ZeroProofly:Verifier", (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Good(), verifier: s => s.Keys = _ => null!))).Message);
        Assert.Contains("returned null in the setup for ZeroProofly:Issuer", (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Good(), issuer: s => s.Keys = _ => null!))).Message);
    }

    [Fact]
    public async Task A_key_service_can_replace_the_key_settings()
    {
        var settings = Good();
        foreach (var name in new[] { "Issuer:Key", "Issuer:Certificate", "Verifier:Key", "Verifier:Certificate" }) settings.Remove($"ZeroProofly:{name}");
        static StaticKeyRing Ring(NewKey key) => new(new CertifiedKey(new SoftwareSigningKey(Convert.FromBase64String(key.Key)), Convert.FromBase64String(key.Certificate)));
        await using var app = await StartAsync(settings, issuer: s => s.Keys = _ => Ring(Bank), verifier: s => s.Keys = _ => Ring(Shop));
        using var browser = app.Browser();
        Assert.Equal("Welcome", (await VisitAsync(app, browser)).Page);
    }

    [Fact]
    public void Bad_arguments_are_refused()
    {
        var services = new ServiceCollection();
        foreach (var address in new[] { "http://shop.example", "https://shop.example/", "https://shop.example/a", "https://Shop.example", "https://shop.example.", "shop.example", "" })
            Assert.ThrowsAny<ArgumentException>(() => services.AddZeroProoflyVerifier(address, s => s.Trust("Bank", MdocClaim.AgeOver18)));
        services.AddZeroProoflyVerifier("https://shop.example", s =>
        {
            Assert.Throws<ArgumentException>(() => s.Trust("Bank"));
            Assert.Throws<ArgumentException>(() => s.Trust("", MdocClaim.AgeOver18));
            Assert.Throws<ArgumentException>(() => s.Trust("a:b", MdocClaim.AgeOver18));
            s.Trust("Bank", MdocClaim.AgeOver18);
            Assert.Throws<ArgumentException>(() => s.Trust("bank", Member)); // Settings ignore case.
        });
    }

    [Fact]
    public async Task Each_check_has_its_own_page_and_fact_even_under_a_prefix()
    {
        await using var app = await StartAsync(Good(), use: a =>
        {
            a.MapGroup("/shop").MapZeroProoflyCheck("/wine/", MdocClaim.AgeOver18, async (http, result) => { await Task.Yield(); return Results.Text($"Wine {result.IsValid}"); });
            a.MapZeroProoflyCheck("/club", Member, (_, result) => Results.Text($"Club {result.IsValid}"));
        });
        using var browser = app.Browser();
        var (page, _) = await VisitAsync(app, browser, "/shop/wine/");
        Assert.Equal("Wine True", page);

        // A proof of one fact does not open the page for another.
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync("/age-check", null);
        var code = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=")[1];
        Assert.Equal("Club False", await (await browser.PostAsync("/club/finish", Code(code))).Content.ReadAsStringAsync());
        Assert.Equal("Welcome", await (await browser.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync());
    }

    /// <summary>Multipaz's app opens the way back in the phone's default browser, whichever one the check began in.</summary>
    [Theory, InlineData(false), InlineData(true)]
    public async Task A_visitor_who_comes_back_in_another_browser_is_told_to_start_again_there(bool finishedOneBefore)
    {
        await using var app = await StartAsync(Good());
        using var began = app.Browser();
        using var other = app.Browser();
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 2);
        async Task<string> AnswerAsync(HttpClient browser)
        {
            using var start = await browser.PostAsync("/age-check", null);
            return (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=")[1];
        }
        if (finishedOneBefore)
        {
            var earlier = await AnswerAsync(other);
            Assert.Equal("Welcome", await (await other.PostAsync("/age-check/finish", Code(earlier))).Content.ReadAsStringAsync());
        }

        var code = await AnswerAsync(began);
        using var reply = await other.GetAsync("/zeroproofly/return");
        Assert.Equal(HttpStatusCode.BadRequest, reply.StatusCode);
        AssertProtected(reply);
        var message = await reply.Content.ReadAsStringAsync();
        Assert.Contains("it began in another browser", message);
        Assert.Contains("Open the site in this browser, and start again.", message);

        // (control) The browser that it began in can still finish it.
        Assert.Contains("action=\"/age-check/finish\"", await began.GetStringAsync("/zeroproofly/return"));
        Assert.Equal("Welcome", await (await began.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync());
    }

    /// <summary>Only a result ends a check. A wrong code does not, or a second tab could stop the first one from finishing.</summary>
    [Fact]
    public async Task A_wrong_code_does_not_end_the_check()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        (await browser.PostAsync("/age-check", null)).Dispose();
        (await browser.PostAsync("/age-check/finish", Code("wrong"))).Dispose();
        Assert.Contains("action=\"/age-check/finish\"", await browser.GetStringAsync("/zeroproofly/return"));
    }

    [Fact]
    public async Task A_check_works_in_an_app_with_a_path_base()
    {
        await using var app = await StartAsync(Good(), use: a => a.UsePathBase("/app").UseRouting());
        using var browser = app.Browser();
        (await browser.PostAsync("/app/age-check", null)).Dispose();
        Assert.Contains("action=\"/app/age-check/finish\"", await browser.GetStringAsync("/zeroproofly/return"));
    }

    [Fact]
    public async Task The_return_page_runs_only_its_own_script_and_cannot_be_framed_or_cached()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        using (var early = await browser.GetAsync("/zeroproofly/return")) Assert.Equal(HttpStatusCode.BadRequest, early.StatusCode);
        (await browser.PostAsync("/age-check", null)).Dispose();
        using var reply = await browser.GetAsync("/zeroproofly/return");
        var page = await reply.Content.ReadAsStringAsync();
        var script = Regex.Match(page, "<script>(.*?)</script>", RegexOptions.Singleline).Groups[1].Value;
        var policy = reply.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains($"script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)))}'", policy);
        foreach (var rule in new[] { "default-src 'none'", "form-action 'self' https:;", "frame-ancestors 'none'", "base-uri 'none'" }) Assert.Contains(rule, policy);
        Assert.DoesNotContain(script, char.IsControl); // Browsers change some line endings before they check the hash.
        AssertProtected(reply);
        Assert.Contains("history.replaceState(null, \"\", location.pathname);", script); // The code leaves the address bar.
        Assert.Contains("action=\"/age-check/finish\"", page);
    }

    /// <summary>A subdomain may be able to set these, because a browser may protect only the exact name.</summary>
    [Fact]
    public async Task Cookies_with_a_name_that_only_looks_the_same_are_ignored()
    {
        await using var app = await StartAsync(Good());
        var proofs = app.App.Services.GetRequiredService<BrowserProofs>();
        string good = new('a', 43), bad = new('b', 43);
        async Task<bool> IsKnownAsync(string cookies)
        {
            var http = new DefaultHttpContext();
            http.Request.Headers.Cookie = cookies;
            await proofs.StartAsync(http, ProofPolicy.Require(MdocClaim.AgeOver18), ProofFlow.SameDevice);
            return http.Response.Headers.SetCookie.Count == 0; // Otherwise it gets a new one.
        }
        foreach (var cookies in new[] { "__Host-zeroproofly=" + good, "a=1; __Host-zeroproofly=" + good + ";b=2", "a=1;__Host-zeroproofly=" + good }) Assert.True(await IsKnownAsync(cookies), cookies);
        foreach (var name in new[] { "__host-zeroproofly", "__HOST-zeroproofly", "__Host-ZeroProofly", "\u00a0__Host-zeroproofly", "\u2000__Host-zeroproofly", "\t__Host-zeroproofly", "__Host-zeroproofly ", "x__Host-zeroproofly", "=__Host-zeroproofly" })
            Assert.False(await IsKnownAsync($"{name}={bad}"), name);

        using var browser = new HttpClient(new PlainCookies(app.Handler())) { BaseAddress = new("https://shop.example") };
        foreach (var (cookies, expected) in new[] { ("__Host-zeroproofly-check=/a; __host-zeroproofly-check=/b", "action=\"/a\""), ("__host-zeroproofly-check=/b", "cannot be finished here") })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/zeroproofly/return") { Headers = { { "Cookie", cookies } } };
            using var reply = await browser.SendAsync(request);
            Assert.Contains(expected, await reply.Content.ReadAsStringAsync());
        }
    }

    private sealed class PlainCookies : DelegatingHandler
    {
        public PlainCookies(SocketsHttpHandler inner) : base(inner) => inner.UseCookies = false;
    }

    /// <summary>Starting /event would then finish at /event/finish, which starts a check of the event called "finish".</summary>
    [Theory]
    [InlineData("/event/{id?}")]
    [InlineData("/event/{id:int?}")]
    [InlineData("/event/{id=5}")]
    public async Task A_checks_path_cannot_have_optional_parts(string path)
    {
        var error = await Assert.ThrowsAsync<ArgumentException>(() => StartAsync(Good(), use: a => a.MapZeroProoflyCheck(path, MdocClaim.AgeOver18, Show)));
        Assert.Contains("optional", error.Message);
    }

    [Theory]
    [InlineData("//evil.example", null)]
    [InlineData("/\\evil.example", null)]
    [InlineData("/\t/evil.example", null)] // Browsers skip tabs in addresses.
    [InlineData("https://evil.example", null)]
    [InlineData("/", null)]
    [InlineData("/a\"><script>", "action=\"/a&quot;&gt;&lt;script&gt;\"")]
    public async Task The_return_page_sends_the_code_only_to_this_site(string cookie, string? expected)
    {
        await using var app = await StartAsync(Good());
        using var http = new HttpClient(app.Handler()) { BaseAddress = new("https://shop.example") };
        using var request = new HttpRequestMessage(HttpMethod.Get, "/zeroproofly/return") { Headers = { { "Cookie", "__Host-zeroproofly-check=" + Uri.EscapeDataString(cookie) } } };
        using var reply = await http.SendAsync(request);
        Assert.Equal(expected is null ? HttpStatusCode.BadRequest : HttpStatusCode.OK, reply.StatusCode);
        if (expected is not null) Assert.Contains(expected, await reply.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Requests_from_other_sites_and_bad_forms_are_refused()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        foreach (var (site, path, status) in new[]
        {
            ("cross-site", "/age-check", HttpStatusCode.Forbidden), ("cross-site", "/age-check/finish", HttpStatusCode.Forbidden),
            ("same-site", "/age-check", HttpStatusCode.Forbidden), ("same-site", "/age-check/finish", HttpStatusCode.Forbidden), // A subdomain.
            ("same-origin", "/age-check", HttpStatusCode.SeeOther), ("none", "/age-check/finish", HttpStatusCode.OK),
        })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Headers = { { "Sec-Fetch-Site", site } } };
            using var reply = await browser.SendAsync(request);
            Assert.Equal(status, reply.StatusCode);
            if (status != HttpStatusCode.Forbidden) continue;
            Assert.False(reply.Headers.Contains("Set-Cookie"));
            Assert.Empty(await reply.Content.ReadAsStringAsync()); // The app's own handler did not run.
        }
        using (var large = await browser.PostAsync("/age-check/finish", Code(new string('a', 1100)))) Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
        foreach (var body in new[] { "", "code", "code=a&code=b", "code=%zz", "other=1" })
            Assert.Equal("No: NotAnswered", await (await browser.PostAsync("/age-check/finish", new StringContent(body))).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task What_the_app_adds_applies_to_starting_and_finishing()
    {
        await using var app = await StartAsync(Good(), use: a => a.MapZeroProoflyCheck("/quiet", MdocClaim.AgeOver18, Show).AddEndpointFilterFactory((_, _) => _ => ValueTask.FromResult<object?>(Results.StatusCode(418))));
        using var browser = app.Browser();
        foreach (var path in new[] { "/quiet", "/quiet/finish" }) Assert.Equal(418, (int)(await browser.PostAsync(path, null)).StatusCode);
    }

    [Fact]
    public async Task A_check_needs_the_short_setup()
    {
        await using var app = await LiveApp.StartAsync();
        Assert.Contains("BrowserProofs", Assert.Throws<InvalidOperationException>(() => app.App.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, Show)).Message);
        using var browser = app.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/zeroproofly/return")).StatusCode);
    }
}
