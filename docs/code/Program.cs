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
using ZeroProofly.Verifier.OpenId;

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
    var page = JsonSerializer.SerializeToElement((await Bank.OfferAsync(bank, "alice") as IValueHttpResult)?.Value);
    Check("the offer page", page.GetProperty("Link").GetString()!.StartsWith("openid-credential-offer://") && page.GetProperty("TransactionCode").GetString()!.Length == 8);
    Check("the offer page, for a stranger", await Bank.OfferAsync(bank, "ben") is not IValueHttpResult);

    var wallet = new TestWallet(Handler(), new StaticTrustSource(trusted.Snapshot));
    foreach (var (issuer, fact) in new[] { (bank, "age_over_18"), (club, Club.Member.Id) })
    {
        var offer = (await issuer.CreateOfferAsync("alice", fact))!;
        Check($"collects {fact}", await wallet.CollectAsync(offer.Link, offer.TransactionCode, count: 5) == 5);
    }

    using var browser = new HttpClient(Handler()) { BaseAddress = new Uri("https://shop.example") };
    // A wallet that has only one of the facts, for the pages that need both or either.
    async Task<TestWallet> WalletWithAsync(OpenIdIssuer issuer, string fact)
    {
        var one = new TestWallet(Handler(), new StaticTrustSource(trusted.Snapshot));
        var offer = (await issuer.CreateOfferAsync("alice", fact))!;
        await one.CollectAsync(offer.Link, offer.TransactionCode, count: 5);
        return one;
    }

    async Task<bool> CanAsync(TestWallet holder, string path)
    {
        using var start = await browser.PostAsync(path, null);
        try
        {
            await holder.PresentAsync(start.Headers.Location!.OriginalString, _ => true);
            return true;
        }
        catch (WalletRefusedException e) when (e.Message.Contains("not enough unused credentials"))
        {
            return false;
        }
    }

    var (adult, member) = (await WalletWithAsync(bank, "age_over_18"), await WalletWithAsync(club, Club.Member.Id));
    Check("/age-check needs the age", await CanAsync(adult, "/age-check") && !await CanAsync(member, "/age-check"));
    Check("/club-wine needs both", !await CanAsync(adult, "/club-wine") && !await CanAsync(member, "/club-wine"));
    Check("/tasting needs either", await CanAsync(adult, "/tasting") && await CanAsync(member, "/tasting"));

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

    async Task<string> PostAsync(string path, string body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")), Headers = { { "Sec-Fetch-Site", "same-origin" } } };
        using var reply = await browser.SendAsync(request);
        return await reply.EnsureSuccessStatusCode().Content.ReadAsStringAsync();
    }
    Check("the script for the page", (await browser.GetStringAsync("/zeroproofly/check.js")).Contains("data-zeroproofly"));
    var answer = await wallet.AnswerBrowserAsync(await PostAsync("/cellar/browser", "{}"), "https://shop.example", _ => true);
    var given = JsonSerializer.Deserialize<JsonElement>(await PostAsync("/cellar/browser/answer", answer!)).GetProperty("response_code").GetString()!;
    using var cellar = await browser.PostAsync("/cellar/finish", new FormUrlEncodedContent([new("code", given)]));
    Check("/cellar, through the browser", cellar.Headers.Location?.OriginalString == "/wine");

    using var scan = await browser.PostAsync("/scan/start", null);
    var link = (await scan.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("link").GetString()!;
    Check("a QR code waits for its answer", (await browser.PostAsync("/scan/finish", null)).StatusCode == HttpStatusCode.Accepted);
    await wallet.PresentAsync(link, _ => true);
    using var scanned = await browser.PostAsync("/scan/finish", null);
    Check("a QR code gets its answer", (await scanned.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("isValid").GetBoolean());

    foreach (var address in new[] { "id.example/token", "id.example/credential", "club.example/token", "shop.example/age-check", "shop.example/age-check/finish", "shop.example/club-wine", "shop.example/tasting", "shop.example/cellar/browser", "shop.example/cellar/browser/answer", "shop.example/scan/start", "shop.example/scan/finish" })
    {
        Check($"{address} has a rate limit", Limits.Seen.ContainsKey(address));
    }
    Check("the shop's wallet addresses have a rate limit", Limits.Seen.Keys.Any(a => a.StartsWith("shop.example/zeroproofly/response/")));

    var (screen, keys) = (Console.Out, new StringWriter());
    Console.SetOut(keys); // They are secret, even if nobody uses them.
    await Keys.PrintAsync();
    await Keys.PrintReplacementAsync();
    Console.SetOut(screen);
    Check("5 keys", keys.ToString().Split("Key (SECRET):").Length - 1 == 5);

    var services = new ServiceCollection();
    TrustLists.Follow(services, "localhost:1,abortConnect=false,connectTimeout=100", new SoftwareSigningKey(listKey).PublicKey);
    Check("a followed trust list can be set up", services.Single(s => s.ServiceType == typeof(ITrustSource)).ImplementationInstance is TrustListSource { History: not null });

    // Its library runs nowhere else. This shows only that it loads and refuses nonsense: the interop test has real proofs.
    if (OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64)
    {
        using var proofs = new LongfellowProofs();
        Check("the newest circuit is first", proofs.SystemIds[0].StartsWith("longfellow-libzk-v1_7_"));
        var nonsense = new ZeroKnowledgeProof(proofs.SystemIds[0], MdocClaim.AgeOver18, "2026-12-27T00:00:00Z", new SoftwareSigningKey(listKey).PublicKey, [0x80], new byte[1000]);
        Check("nonsense is not a proof", !await proofs.VerifyAsync(nonsense));
    }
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
