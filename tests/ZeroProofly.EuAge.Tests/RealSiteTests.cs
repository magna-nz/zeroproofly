using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;

namespace ZeroProofly.EuAge.Tests;

/// <summary>
/// A whole check through a real site, over real TLS: a wallet collects from an issuer in the same app, and proves over 18. The site trusts that issuer only
/// because a list of our own, read as the EU's list is, names its certificate.
/// </summary>
public class RealSiteTests
{
    private sealed class Users : IAttributeSource
    {
        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
            Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)));
    }

    private static readonly X509Certificate2 Tls = MakeTls();

    private static X509Certificate2 MakeTls()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("id.example");
        names.AddDnsName("shop.example");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null); // Windows needs it loaded this way.
    }

    /// <summary>Connects every host name to the app. Still checks the TLS certificate.</summary>
    private static SocketsHttpHandler Handler(int port) => new()
    {
        AllowAutoRedirect = false,
        ConnectCallback = async (_, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && certificate!.GetCertHashString() == Tls.GetCertHashString(),
        },
    };

    private static async Task<(WebApplication App, int Port, NewKey Bank)> StartAsync(Func<byte[], byte[]> list, EuAgeList eu)
    {
        var bank = await NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType);
        var shop = await NewKey.ForSiteAsync("shop.example");
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(Tls)));
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ZeroProofly:Issuer:Key"] = bank.Key, ["ZeroProofly:Issuer:Certificate"] = bank.Certificate,
            ["ZeroProofly:Issuer:NonceKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            ["ZeroProofly:Site:Key"] = shop.Key, ["ZeroProofly:Site:Certificate"] = shop.Certificate,
        });
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        var web = new FakeWeb();
        web.Serve(eu.Address.AbsoluteUri, list(Convert.FromBase64String(bank.Certificate)));
        builder.Services.AddHttpClient(EuAgeSetup.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => web);
        builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", setup => setup.Facts.Add(Fact.AgeAtLeast(18)));
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            setup.Proofs = _ => new PretendProofs();
            setup.TrustEuAgeList(eu);
        });
        var app = builder.Build();
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (_, result) => Results.Text(result.IsValid ? $"Welcome, from {Assert.Single(result.Facts).IssuerId}" : $"No: {result.Failure}"));
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return (app, new Uri(address).Port, bank);
    }

    /// <summary>The list is read in the background, so the test waits for it.</summary>
    private static async Task WaitForListAsync(WebApplication app)
    {
        var trust = app.Services.GetRequiredService<CombinedTrust>();
        for (var i = 0; i < 200; i++)
        {
            try
            {
                await trust.GetAsync(TestContext.Current.CancellationToken);
                return;
            }
            catch (TrustUnavailableException)
            {
                await Task.Delay(25, TestContext.Current.CancellationToken);
            }
        }
        throw new TimeoutException("The list was not read.");
    }

    private static async Task<string> ProveAsync(WebApplication app, int port, NewKey bank)
    {
        var description = new IssuerDescription("https://id.example", 2, [Convert.FromBase64String(bank.Certificate)]);
        var wallet = new TestWallet(Handler(port), new StaticTrustSource(new([new TrustedIssuer(description, new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], [])));
        var offer = (await app.Services.GetRequiredService<OpenIdIssuer>().CreateOfferAsync("user", "age_over_18"))!;
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1, TestContext.Current.CancellationToken));

        using var browser = new HttpClient(Handler(port)) { BaseAddress = new("https://shop.example") };
        using var start = await browser.PostAsync("/age-check", null, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var back = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true, TestContext.Current.CancellationToken))!.Split("#response_code=");
        var page = await browser.GetStringAsync(back[0], TestContext.Current.CancellationToken);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value),
            new FormUrlEncodedContent([new("code", back[1])]), TestContext.Current.CancellationToken);
        return await finish.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
    }

    private static (EuAgeList List, Func<byte[], byte[]> Signed) OwnList(bool listsTheBank)
    {
        var now = DateTimeOffset.UtcNow;
        var signer = TestList.NewSigner("Live list signer", now.AddDays(-1), now.AddYears(1));
        var list = new EuAgeList(new Uri("https://list.example/av-tl.xml"), EuAgeList.Test.ListType, [signer.RawData]);
        return (list, bank => new TestList
        {
            IssuedAt = now.AddDays(-1),
            NextUpdate = now.AddDays(30),
            Providers = [new("DK", "DK", new TestList.Service("Bank", [listsTheBank ? bank : Certs.SelfSigned().RawData], Since: now.AddDays(-1)))],
        }.Signed(signer));
    }

    [Fact]
    public async Task A_proof_from_an_issuer_on_the_list_is_accepted_through_the_real_site()
    {
        var (list, signed) = OwnList(listsTheBank: true);
        var (app, port, bank) = await StartAsync(signed, list);
        await using var _ = app;
        await WaitForListAsync(app);
        var page = await ProveAsync(app, port, bank);
        var id = $"eu-av:DK:{Convert.ToHexStringLower(SHA256.HashData(Convert.FromBase64String(bank.Certificate)))[..16]}";
        Assert.Equal($"Welcome, from {id}", page);
    }

    /// <summary>(control) The same, with another certificate on the list.</summary>
    [Fact]
    public async Task A_proof_from_an_issuer_not_on_the_list_is_refused_through_the_real_site()
    {
        var (list, signed) = OwnList(listsTheBank: false);
        var (app, port, bank) = await StartAsync(signed, list);
        await using var _ = app;
        await WaitForListAsync(app);
        Assert.Equal("No: UntrustedIssuer", await ProveAsync(app, port, bank));
    }
}
