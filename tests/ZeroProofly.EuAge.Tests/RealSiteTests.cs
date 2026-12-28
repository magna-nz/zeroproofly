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
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;

namespace ZeroProofly.EuAge.Tests;

/// <summary>
/// A whole check through a real site, over real TLS, in the EU's way: the site trusts an authority only because a list of our own, read as the EU's list is,
/// names it, and a phone that cannot make a proof shows its credential over the <c>av://</c> link (SPEC.md section 7).
/// </summary>
public class RealSiteTests
{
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

    private static async Task<(WebApplication App, int Port)> StartAsync(byte[] listed, Func<byte[], byte[]> list, EuAgeList eu)
    {
        var shop = await NewKey.ForVerifierAsync("shop.example");
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(Tls)));
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["ZeroProofly:Verifier:Key"] = shop.Key, ["ZeroProofly:Verifier:Certificate"] = shop.Certificate });
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        var web = new FakeWeb();
        web.Serve(eu.Address.AbsoluteUri, list(listed));
        builder.Services.AddHttpClient(EuAgeSetup.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => web);
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            setup.Proofs = _ => new PretendProofs();
            setup.TrustEuAgeList(eu);
        });
        var app = builder.Build();
        app.MapZeroProoflyVerifier();
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (_, result) => Results.Text(result.IsValid ? $"Welcome, from {Assert.Single(result.Facts).IssuerId}" : $"No: {result.Failure}"));
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return (app, new Uri(address).Port);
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

    /// <summary>A phone that cannot make a proof, with one credential of the authority's, answers the site's link.</summary>
    private static async Task<string> ShowAsync(int port, TestAgeAuthority authority)
    {
        var wallet = new TestWallet(Handler(port), new StaticTrustSource(new([], []))) { CanMakeProofs = false };
        Assert.Equal(1, authority.IssueTo(wallet, MdocClaim.AgeOver18, 1));

        using var browser = new HttpClient(Handler(port)) { BaseAddress = new("https://shop.example") };
        using var start = await browser.PostAsync("/age-check", null, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var link = start.Headers.Location!.OriginalString;
        Assert.StartsWith("av://?", link); // The EU's way, as no issuer of ours is trusted.
        var back = (await wallet.PresentAsync(link, _ => true, TestContext.Current.CancellationToken))!.Split("#response_code=");
        var page = await browser.GetStringAsync(back[0], TestContext.Current.CancellationToken);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value),
            new FormUrlEncodedContent([new("code", back[1])]), TestContext.Current.CancellationToken);
        Assert.Equal(0, wallet.CredentialsLeft(MdocClaim.AgeOver18));
        return await finish.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
    }

    private static (EuAgeList List, Func<byte[], byte[]> Signed) OwnList()
    {
        var now = DateTimeOffset.UtcNow;
        var signer = TestList.NewSigner("Live list signer", now.AddDays(-1), now.AddYears(1));
        var list = new EuAgeList(new Uri("https://list.example/av-tl.xml"), EuAgeList.Test.ListType, [signer.RawData]);
        return (list, listed => new TestList
        {
            IssuedAt = now.AddDays(-1),
            NextUpdate = now.AddDays(30),
            Providers = [new("DK", "DK", new TestList.Service("Age authority", [listed], Since: now.AddDays(-1)))],
        }.Signed(signer));
    }

    [Fact]
    public async Task A_credential_from_an_authority_on_the_list_is_accepted_without_a_proof_through_the_real_site()
    {
        using var authority = new TestAgeAuthority();
        var (list, signed) = OwnList();
        var (app, port) = await StartAsync(authority.AuthorityCertificate, signed, list);
        await using var _ = app;
        await WaitForListAsync(app);
        var id = $"eu-av:DK:{Convert.ToHexStringLower(SHA256.HashData(authority.AuthorityCertificate))[..16]}";
        Assert.Equal($"Welcome, from {id}", await ShowAsync(port, authority));
    }

    /// <summary>(control) The same, with another certificate on the list.</summary>
    [Fact]
    public async Task A_credential_from_an_authority_not_on_the_list_is_refused_through_the_real_site()
    {
        using var authority = new TestAgeAuthority();
        var (list, signed) = OwnList();
        var (app, port) = await StartAsync(Certs.SelfSigned().RawData, signed, list);
        await using var _ = app;
        await WaitForListAsync(app);
        Assert.Equal("No: UntrustedIssuer", await ShowAsync(port, authority));
    }
}
