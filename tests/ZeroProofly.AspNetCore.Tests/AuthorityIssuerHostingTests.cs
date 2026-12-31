using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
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

/// <summary>An issuer with a document signing certificate from an authority, set up from settings (SPEC.md section 6), and a verifier that trusts it.</summary>
public class AuthorityIssuerHostingTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly ECDsa CaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly X509Certificate2 Ca = MakeCa();
    private static readonly (byte[] Key, byte[] Certificate) Signer = NewSigner();

    private static X509Certificate2 MakeCa()
    {
        var request = new CertificateRequest("CN=Test CA", CaKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(Now.AddYears(-1), Now.AddYears(5));
    }

    private static (byte[] Key, byte[] Certificate) NewSigner()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test DS", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true));
        using var made = request.Create(Ca.SubjectName, X509SignatureGenerator.CreateForECDsa(CaKey), Now.AddDays(-30), Now.AddYears(2), RandomNumberGenerator.GetBytes(16));
        return (key.ExportParameters(true).D!, made.RawData);
    }

    /// <summary>The site's own settings, and the issuer's with an authority's certificate in place of weekly ones.</summary>
    private static Dictionary<string, string?> Settings()
    {
        var settings = SetupTests.Good();
        foreach (var name in new[] { "ZeroProofly:Issuer:Key", "ZeroProofly:Issuer:Certificate" }) settings.Remove(name);
        settings["ZeroProofly:Issuer:Authority:Key"] = Convert.ToBase64String(Signer.Key);
        settings["ZeroProofly:Issuer:Authority:Certificate"] = Convert.ToBase64String(Signer.Certificate);
        settings["ZeroProofly:Issuer:Authority:CaCertificate"] = Convert.ToBase64String(Ca.RawData);
        return settings;
    }

    /// <summary>Trusts the app's own issuer as an issuer with an authority, as a verifier elsewhere would from the EU's list.</summary>
    private sealed class Trust : ITrustSource
    {
        private readonly AuthorityChecks _checks = new() { Store = new InMemoryTransactionStore(), Warn = _ => { } };
        public WebApplication? App { get; set; }

        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) =>
            ValueTask.FromResult(new TrustSnapshot([], []) { AuthorityIssuers = [App!.Services.GetRequiredService<OpenIdIssuer>().GetAuthorityIssuer()], AuthorityChecks = _checks });
    }

    private static async Task<LiveApp> StartAsync()
    {
        var (builder, logs) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(Settings().Where(s => !s.Key.StartsWith("ZeroProofly:Verifier:Issuers:", StringComparison.Ordinal)));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        var trust = new Trust();
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", setup =>
        {
            setup.Facts.Add(Fact.AgeAtLeast(18));
            setup.UseAuthorityCertificate(authority => authority.BatchSize = 3);
        });
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup => setup.Proofs = _ => new PretendProofs());
        var app = builder.Build();
        trust.App = app;
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (HttpContext _, ProofResult result) =>
            Results.Text(result.IsValid ? $"Welcome {result.Facts[0].IssuerId}" : $"No: {result.Failure}"), browserApi: true);
        return await LiveApp.ServeAsync(app, logs, trust);
    }

    /// <summary>What a wallet does to get a batch, straight from the issuer.</summary>
    private static async Task<List<WalletCredential>> CollectAsync(OpenIdIssuer issuer, int count)
    {
        var offer = (await issuer.CreateOfferAsync("user", EuAgeIssuerOptions.ConfigurationId, requireTransactionCode: false))!;
        var code = JsonElement.Parse(Uri.UnescapeDataString(offer.Link.Split("credential_offer=")[1]))
            .GetProperty("grants").GetProperty("urn:ietf:params:oauth:grant-type:pre-authorized_code").GetProperty("pre-authorized_code").GetString()!;
        var dpopKey = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        var form = new FormUrlEncodedContent([new("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code"), new("pre-authorized_code", code)]);
        var token = await issuer.TokenAsync("application/x-www-form-urlencoded", await form.ReadAsByteArrayAsync(), [await DpopAsync(dpopKey, "/token", null)]);
        var accessToken = JsonElement.Parse(token.Body).GetProperty("access_token").GetString()!;

        var nonce = JsonElement.Parse((await issuer.CreateNonceAsync()).Body).GetProperty("c_nonce").GetString()!;
        var devices = Enumerable.Range(0, count).Select(_ => new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32))).ToArray();
        var proofs = new JsonArray();
        foreach (var device in devices)
            proofs.Add((JsonNode)await SignedJwt.CreateAsync(device, "openid4vci-proof+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(device.PublicKey) },
                new JsonObject { ["aud"] = "https://id.example", ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["nonce"] = nonce }));
        var body = new JsonObject { ["credential_configuration_id"] = EuAgeIssuerOptions.ConfigurationId, ["proofs"] = new JsonObject { ["jwt"] = proofs } };
        var reply = await issuer.CredentialAsync("application/json", Encoding.UTF8.GetBytes(body.ToJsonString()), [$"DPoP {accessToken}"],
            [await DpopAsync(dpopKey, "/credential", accessToken)]);
        Assert.True(reply.Status == 200, reply.Body);

        var credentials = JsonElement.Parse(reply.Body).GetProperty("credentials").EnumerateArray().Select(c => Base64Url.Decode(c.GetProperty("credential").GetString()!)).ToArray();
        Assert.Equal(devices.Length, credentials.Length); // Zip below would hide a short or long reply.
        return [.. credentials.Zip(devices, (bytes, device) =>
        {
            var parsed = IssuerSigned.Parse(bytes);
            return new WalletCredential(bytes, device, MdocClaim.AgeOver18, "https://id.example", parsed.CertificateDer, parsed.Validity, FromAuthority: true);
        })];
    }

    private static Task<string> DpopAsync(SoftwareSigningKey key, string path, string? accessToken)
    {
        var claims = new JsonObject { ["htm"] = "POST", ["htu"] = "https://id.example" + path, ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["jti"] = Guid.NewGuid().ToString() };
        if (accessToken is not null) claims["ath"] = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        return SignedJwt.CreateAsync(key, "dpop+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(key.PublicKey) }, claims);
    }

    [Fact]
    public async Task A_site_takes_its_credentials_through_the_eus_link_once_each()
    {
        await using var app = await StartAsync();
        var issuer = app.App.Services.GetRequiredService<OpenIdIssuer>();
        var batch = await CollectAsync(issuer, 3);
        Assert.All(batch, c => Assert.Equal(Signer.Certificate, c.CertificateDer));

        var wallet = app.Wallet();
        wallet.Add(batch);
        using var browser = app.Browser();
        for (var left = 2; left >= 0; left--)
        {
            using var start = await browser.PostAsync("/age-check", null);
            var link = start.Headers.Location!.OriginalString;
            Assert.StartsWith("av://?", link);
            Assert.Equal("Welcome https://id.example", await FinishAsync(browser, (await wallet.PresentAsync(link, _ => true))!));
            Assert.Equal(left, wallet.CredentialsLeft(MdocClaim.AgeOver18));
        }
    }

    private static async Task<string> FinishAsync(HttpClient browser, string redirect)
    {
        var back = redirect.Split("#response_code=");
        var page = await browser.GetStringAsync(back[0]);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), SetupTests.Code(back[1]));
        return await finish.Content.ReadAsStringAsync();
    }

    public static TheoryData<string, string> WrongSettings() => [.. Wrong.Select(w => new TheoryDataRow<string, string>(w.Key, w.Value.Problem))];

    private static readonly Dictionary<string, (Action<Dictionary<string, string?>> Change, string Problem)> Wrong = new()
    {
        ["the weekly key too"] = (s => s["ZeroProofly:Issuer:Key"] = SetupTests.Good()["ZeroProofly:Issuer:Key"], "Never use one key for both"),
        ["the weekly certificate too"] = (s => s["ZeroProofly:Issuer:Certificate"] = SetupTests.Good()["ZeroProofly:Issuer:Certificate"], "Never use one key for both"),
        ["no key"] = (s => s.Remove("ZeroProofly:Issuer:Authority:Key"), "Authority:Key is not set"),
        ["no certificate"] = (s => s.Remove("ZeroProofly:Issuer:Authority:Certificate"), "Authority:Certificate is not set"),
        ["the authority's certificate to sign with"] = (s => s["ZeroProofly:Issuer:Authority:Certificate"] = Convert.ToBase64String(Ca.RawData), "is a CA"),
        ["another key"] = (s => s["ZeroProofly:Issuer:Authority:Key"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), "for another key"),
        ["another authority"] = (s => s["ZeroProofly:Issuer:Authority:CaCertificate"] = Convert.ToBase64String(OtherCa().RawData), "not signed by the authority's key"),
        ["a certificate that is not base64"] = (s => s["ZeroProofly:Issuer:Authority:Certificate"] = "not base64!", "Authority cannot be used"),
    };

    private static X509Certificate2 OtherCa()
    {
        var request = new CertificateRequest("CN=Test CA", ECDsa.Create(ECCurve.NamedCurves.nistP256), HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        return request.CreateSelfSigned(Now.AddYears(-1), Now.AddYears(5));
    }

    [Theory]
    [MemberData(nameof(WrongSettings))]
    public async Task A_wrong_setting_stops_the_app_from_starting(string name, string problem)
    {
        var settings = Settings();
        Wrong[name].Change(settings);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(settings, issuer: setup => setup.UseAuthorityCertificate()));
        Assert.Contains(problem, error.Message);
    }

    [Theory]
    [InlineData("Authority:Certificate")]
    [InlineData("Authority:Key")]
    [InlineData("Authority:CaCertificate")] // Any of them, so that a leftover one is not ignored.
    [InlineData("Authority:Anything:Else")]
    [InlineData("EuAge:TrustedAttesters")]
    [InlineData("EuAge:Anything")]
    public async Task Authority_or_EU_settings_without_UseAuthorityCertificate_stop_the_app_from_starting(string name)
    {
        var settings = SetupTests.Good();
        settings[$"ZeroProofly:Issuer:{name}"] = Convert.ToBase64String(Signer.Certificate);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(settings));
        Assert.Contains($"ZeroProofly:Issuer:{name} is set", error.Message);
        Assert.Contains(name.StartsWith("EuAge", StringComparison.Ordinal) ? "ForEuAgeApp" : "UseAuthorityCertificate is not called", error.Message);
    }

    [Theory]
    [InlineData("weekly", "Authority:Key")]
    [InlineData("weekly", "EuAge:TrustedAttesters")]
    [InlineData("authority", "Authority:Key")] // A key from the settings as well as the one in code.
    [InlineData("authority", "Authority:CaCertificate")]
    [InlineData("authority", "EuAge:TrustedAttesters")]
    public void With_options_in_code_a_key_or_EU_setting_that_would_be_ignored_stops_the_app(string kind, string name)
    {
        var (builder, _) = LiveApp.CreateBuilder("Development");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { [$"ZeroProofly:Issuer:{name}"] = "x" });
        if (kind == "weekly")
            builder.Services.AddZeroProoflyIssuer<Users>(new OpenIdIssuerOptions { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)] }, _ => throw new InvalidOperationException("Not asked."));
        else
            builder.Services.AddZeroProoflyIssuer<Users>(new EuAgeIssuerOptions { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)], WalletAttestation = null },
                _ => throw new InvalidOperationException("Not asked."));
        using var app = builder.Build();
        var error = Assert.Throws<InvalidOperationException>(() => app.Services.GetRequiredService<OpenIdIssuer>());
        Assert.Contains($"ZeroProofly:Issuer:{name} is set, but this AddZeroProoflyIssuer takes its options in code", error.Message);
    }

    /// <summary>Anyone's wallet can collect from such an issuer, so its operator is told once, when the app starts. In Development it is what a test wants.</summary>
    [Theory]
    [InlineData("Production", 1)]
    [InlineData("Staging", 1)]
    [InlineData("Development", 0)]
    public async Task Without_ForEuAgeApp_the_app_warns_once_that_there_is_no_wallet_attestation(string environment, int warnings)
    {
        await using var app = await SetupTests.StartAsync(Settings(), environment, issuer: setup => setup.UseAuthorityCertificate());
        using var browser = app.Browser();
        var server = JsonElement.Parse(await browser.GetStringAsync("https://id.example/.well-known/oauth-authorization-server"));
        Assert.Equal(["none"], server.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()));

        var warned = app.Logs.From(LogLevel.Warning).Where(l => l.Contains("wallet attestation", StringComparison.OrdinalIgnoreCase)).ToArray();
        Assert.Equal(warnings, warned.Length);
        Assert.All(warned, l => Assert.Contains("ForEuAgeApp", l));
    }

    /// <summary>The control: an issuer with weekly certificates is not for the EU's app, and has no attestation to ask for.</summary>
    [Fact]
    public async Task A_weekly_issuer_does_not_warn_about_wallet_attestation()
    {
        await using var app = await SetupTests.StartAsync(SetupTests.Good());
        Assert.DoesNotContain("wallet attestation", app.Logs.All, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_key_service_and_the_key_setting_together_stop_the_app_from_starting()
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(Settings(), issuer: setup =>
            setup.UseAuthorityCertificate(authority => authority.Key = _ => new SoftwareSigningKey(Signer.Key))));
        Assert.Contains("Authority:Key is set, and a key service is given too", error.Message);
    }

    [Fact]
    public async Task The_weekly_issuers_keys_or_key_service_are_refused_with_an_authoritys_certificate()
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(Settings(), issuer: setup =>
        {
            setup.UseAuthorityCertificate();
            setup.Keys = _ => throw new InvalidOperationException("Not asked.");
        }));
        Assert.Contains("Never use one key for both", error.Message);
    }
}
