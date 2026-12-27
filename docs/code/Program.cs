// Runs the examples, with the test wallet and pretend proofs: the bank, the club and the shop, on this computer.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Docs;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;

var tlsFile = Path.Combine(Path.GetTempPath(), $"zeroproofly-docs-{Guid.NewGuid():N}.pfx");
var tls = CreateCertificate("id.example", "club.example", "shop.example");
File.WriteAllBytes(tlsFile, tls.Export(X509ContentType.Pfx));
var ports = new Dictionary<string, int>();
var apps = new List<WebApplication>();
try
{
    var bank = (await StartAsync(Bank.Build, "id.example")).Services.GetRequiredService<OpenIdIssuer>();
    var club = (await StartAsync(Club.Build, "club.example")).Services.GetRequiredService<OpenIdIssuer>();
    var (bankText, clubText) = (await Bank.TextForSitesAsync(bank), await Bank.TextForSitesAsync(club));
    await StartAsync(Shop.Build, "shop.example", "--ZeroProofly:Site:Issuers:ExampleBank", bankText, "--ZeroProofly:Site:Issuers:ExampleClub", clubText);

    // The signed list says the same as the shop's settings, so the wallet uses it.
    var listKey = RandomNumberGenerator.GetBytes(32);
    var list = await TrustLists.PublishAsync(bankText, clubText, Club.Member.Claim, listKey, sequence: 1);
    var trusted = TrustList.Read(list, new SoftwareSigningKey(listKey).PublicKey, "https://trust.example", DateTimeOffset.UtcNow);
    Check("a signed trust list with both issuers", trusted.Snapshot.Issuers.Count == 2);

    Check("no offer for a stranger", await bank.CreateOfferAsync("ben", "age_over_18") is null && await club.CreateOfferAsync("ben", Club.Member.Id) is null);
    Check("the offer page", await Bank.OfferAsync(bank, "alice") is IValueHttpResult { Value: not null } && await Bank.OfferAsync(bank, "ben") is not IValueHttpResult);

    var wallet = new TestWallet(Handler(), new StaticTrustSource(trusted.Snapshot));
    foreach (var (issuer, fact) in new[] { (bank, "age_over_18"), (club, Club.Member.Id) })
    {
        var offer = (await issuer.CreateOfferAsync("alice", fact))!;
        Check($"collects {fact}", await wallet.CollectAsync(offer.Link, offer.TransactionCode, count: 5) == 5);
    }

    using var browser = new HttpClient(Handler()) { BaseAddress = new Uri("https://shop.example") };
    foreach (var path in new[] { "/age-check", "/club-wine", "/tasting" })
    {
        foreach (var agrees in new[] { true, false })
        {
            using var start = await browser.PostAsync(path, null);
            var next = await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => agrees);
            using var finish = await browser.PostAsync($"{path}/finish", new FormUrlEncodedContent([new("code", next!.Split("#response_code=")[1])]));
            Check($"{path}, {(agrees ? "yes" : "no")}", finish.Headers.Location?.OriginalString == (agrees ? "/wine" : "/sorry"));
        }
    }

    using var scan = await browser.PostAsync("/scan/start", null);
    var link = (await scan.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("link").GetString()!;
    Check("a QR code waits for its answer", (await browser.PostAsync("/scan/finish", null)).StatusCode == HttpStatusCode.Accepted);
    await wallet.PresentAsync(link, _ => true);
    using var scanned = await browser.PostAsync("/scan/finish", null);
    Check("a QR code gets its answer", (await scanned.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("isValid").GetBoolean());
    return 0;
}
finally
{
    foreach (var app in apps) await app.DisposeAsync();
    File.Delete(tlsFile);
}

static void Check(string name, bool ok) => Console.WriteLine(ok ? $"ok    {name}" : throw new InvalidOperationException($"This example does not work: {name}"));

async Task<WebApplication> StartAsync(Func<string[], WebApplication> build, string host, params string[] settings)
{
    var app = build(["--environment", "Development", "--urls", "https://127.0.0.1:0", "--Logging:LogLevel:Default", "Error", "--Kestrel:Certificates:Default:Path", tlsFile, .. settings]);
    apps.Add(app);
    await app.StartAsync();
    ports[host] = new Uri(app.Urls.Single()).Port;
    return app;
}

SocketsHttpHandler Handler() => new()
{
    AllowAutoRedirect = false,
    ConnectCallback = async (connection, ct) =>
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, ports[connection.DnsEndPoint.Host], ct);
        return new NetworkStream(socket, ownsSocket: true);
    },
    SslOptions = new SslClientAuthenticationOptions
    {
        RemoteCertificateValidationCallback = (_, shown, _, errors) => (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && shown?.GetCertHashString() == tls.GetCertHashString(),
    },
};

static X509Certificate2 CreateCertificate(params string[] hosts)
{
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=docs", key, HashAlgorithmName.SHA256);
    var names = new SubjectAlternativeNameBuilder();
    foreach (var host in hosts) names.AddDnsName(host);
    request.CertificateExtensions.Add(names.Build());
    return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
}
