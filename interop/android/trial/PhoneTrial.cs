using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Web;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Interop.Android;

/// <summary>The test app on Android collects from our issuers and proves to our sites with zero-knowledge proofs, over TLS.</summary>
internal sealed class PhoneTrial(Phone phone, LinuxProofs proofs, Servers servers, ServiceTrial service, X509Certificate2 authority)
{
    private const string AgeHost = "id.example";
    private const string ClubHost = "club.example";
    private const string Failed = "That did not work";
    private const string RefusedCode = "The issuer refused that code";
    private static readonly Fact Over18 = Fact.AgeAtLeast(18);
    private static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Club member", Rule.IsTrue("member"));
    private static readonly ProofPolicy Age = ProofPolicy.Require(Over18.Claim);
    private static readonly ProofPolicy Club = ProofPolicy.Require(Member.Claim);
    /// <summary>Change it when you add or remove a check, so that none can go missing unnoticed.</summary>
    private const int Checks = 41;

    private readonly List<(string Name, bool Passed)> _results = [];

    public static async Task<int> RunAsync(string adb, string serial, string apk, string authorityFolder, string checker, string image, string? pictures)
    {
        using var authority = X509Certificate2.CreateFromPemFile(Path.Combine(authorityFolder, "ca.pem"), Path.Combine(authorityFolder, "key.pem"));
        using var tls = Issue(authority, AgeHost, ClubHost, "shop.example", "plain.example", "games.example", "wary.example", "greedy.example", "nameless.example", "modest.example", "late.example");
        using var wrongName = Issue(authority, "other.example");
        using var stranger = WebServers.MakeTls("fake.example");
        await using var proofs = await LinuxProofs.StartAsync(checker);
        await using var servers = new Servers(proofs, tls, portsInAddresses: true);
        await using var misnamed = new Servers(proofs, wrongName, portsInAddresses: true);
        await using var strangers = new Servers(proofs, stranger, portsInAddresses: true);
        if (pictures is not null) Directory.CreateDirectory(pictures);
        var phone = new Phone(adb, serial, pictures);
        await using var service = new ServiceTrial(image, authority);
        var trial = new PhoneTrial(phone, proofs, servers, service, authority);
        void Stop(PosixSignalContext signal)
        {
            signal.Cancel = true;
            if (!phone.RemoveAsync().Wait(TimeSpan.FromSeconds(30))) Console.Error.WriteLine("The app and its port connections may still be on the phone.");
            if (!service.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(60))) Console.Error.WriteLine("The verifier service's containers may still be running.");
            Environment.Exit(1);
        }
        using var interrupted = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        using var ended = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        try
        {
            var code = await trial.RunAsync(apk, misnamed, strangers);
            return await phone.RemoveAsync() ? code : 1;
        }
        catch (OperationCanceledException) when (phone.IsRemoving)
        {
            return 1;
        }
        finally
        {
            await phone.RemoveAsync();
        }
    }

    private static X509Certificate2 Issue(X509Certificate2 authority, params string[] hosts)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=ZeroProofly phone test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in hosts) names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // For servers.
        using var certificate = request.Create(authority, authority.NotBefore, DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
        using var withKey = certificate.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private async Task<int> RunAsync(string apk, Servers misnamed, Servers strangers)
    {
        var (ageKey, clubKey, strangerKey) = (await Servers.NewIssuerKeyAsync(Over18.Claim.DocType), await Servers.NewIssuerKeyAsync(Member.Claim.DocType), await Servers.NewIssuerKeyAsync(Over18.Claim.DocType));
        var ageIssuer = await servers.StartIssuerAsync(AgeHost, ageKey, Over18);
        var clubIssuer = await servers.StartIssuerAsync(ClubHost, clubKey, Member);
        static TrustedIssuer Trusted(string text, MdocClaim claim) => new(IssuerDescription.Parse(text), new HashSet<MdocClaim> { claim });
        var ageText = (await ageIssuer.GetDescriptionAsync()).ToText();
        var (ageId, clubId) = ((await ageIssuer.GetDescriptionAsync()).IssuerId, (await clubIssuer.GetDescriptionAsync()).IssuerId);
        var trust = new TrustSnapshot([Trusted(ageText, Over18.Claim), Trusted((await clubIssuer.GetDescriptionAsync()).ToText(), Member.Claim)], []);
        var clock = new Servers.Clock();
        var shop = await servers.StartSiteAsync("shop.example", trust);
        var plain = await servers.StartSiteAsync("plain.example", trust, encrypt: false);
        var games = await servers.StartSiteAsync("games.example", trust, encrypt: false);
        var strangerText = new IssuerDescription(ageId, 2, [strangerKey.CertificateDer]).ToText(); // The same name, and another key.
        var wary = await servers.StartSiteAsync("wary.example", new([Trusted(strangerText, Over18.Claim)], []));
        var greedy = await servers.StartSiteAsync("greedy.example", trust, encrypt: false, change: (claims, _) => AskForAll(claims));
        var nameless = await servers.StartSiteAsync("nameless.example", trust, encrypt: false, change: (claims, certificate) => claims["client_id"] = HashName(certificate));
        var modest = await servers.StartSiteAsync("modest.example", trust, encrypt: false, change: (claims, _) => AskIfPossible(claims));
        var late = await servers.StartSiteAsync("late.example", trust, clock: clock);
        var wrongName = await misnamed.StartSiteAsync("wrong.example", trust);
        var fake = await strangers.StartSiteAsync("fake.example", trust);
        await phone.InstallAsync(apk, [.. servers.Ports.Values, .. misnamed.Ports.Values, .. strangers.Ports.Values, service.Port]);

        Console.WriteLine("Collecting");
        await phone.StartAsync();
        var home = await phone.SeeAsync("Your facts", "empty");
        Check("the app says that it is only for tests, and starts empty", home.Contains("For tests only") && home.Contains("None yet"), home);
        await StepAsync("collecting over 18", () => CollectWithCodeAsync(ageIssuer));
        await StepAsync("collecting a fact of our own", () => CollectWithoutCodeAsync(clubIssuer));
        await StepAsync("three wrong codes", () => WrongCodesAsync(ageIssuer));

        Console.WriteLine("Proving");
        await StepAsync("closing the app", async () =>
        {
            var before = await phone.ProcessAsync();
            await phone.CloseAsync();
            var (result, said) = await PresentAsync(shop, Age, picture: "over-18");
            var after = await phone.ProcessAsync();
            Check("over 18, after the app was closed and opened again", before != "" && after != "" && before != after && Proved(result, Over18, ageId) && result.RelayProtected, result, before, after);
            Check("the app showed who asked, for what, and who vouches for it", said.Contains("shop.example asks you") && said.Contains($"{Over18.Name} ({Over18.Id}), from {AgeHost}") && !said.Contains(ClubHost), said);
        });
        var second = servers.Answers.LastOrDefault();
        await StepAsync("a fact of our own", async () =>
        {
            var (result, said) = await PresentAsync(shop, Club, picture: "own-fact");
            Check("a fact of our own", Proved(result, Member, clubId) && said.Contains($"{Member.Name} ({Member.Id}), from {ClubHost}"), result, said);
        });
        await StepAsync("two facts", async () =>
        {
            var (result, said) = await PresentAsync(shop, ProofPolicy.AllOf(Over18.Claim, Member.Claim), picture: "two-facts");
            Check("two facts from two issuers in one answer", result.IsValid && result.Facts.ToHashSet().SetEquals([new ProvedFact(Over18.Claim, ageId), new ProvedFact(Member.Claim, clubId)]), result);
            Check("the app showed both", said.Contains($"{Over18.Name} ({Over18.Id}), from {AgeHost}") && said.Contains($"{Member.Name} ({Member.Id}), from {ClubHost}"), said);
        });
        await StepAsync("another device", async () =>
        {
            var (result, _) = await PresentAsync(shop, Age, ProofFlow.OtherDevice);
            Check("for a site that is open on another device", Proved(result, Over18, ageId) && !result.RelayProtected, result);
        });

        Console.WriteLine("Recognising a person");
        await StepAsync("two sites", () => UnlinkableAsync(plain, games));

        Console.WriteLine("Refusing");
        await StepAsync("the owner refuses", () => DeclineAsync(plain));
        await StepAsync("the whole credential", () => RefusedAsync(greedy, "the app refuses a site that wants the credential itself, and sends only an error", "does not ask for a zero-knowledge proof"));
        await StepAsync("no name", () => RefusedAsync(nameless, "the app refuses a request that does not name its site, and sends only an error", "does not name its site"));
        await StepAsync("nothing that fits", () => RefusedAsync(modest, "the app has nothing that fits an optional request, and sends only an error", "Nothing here fits what the site asks"));
        await StepAsync("an untrusted issuer", async () => Check("the site refuses a proof from an issuer that it does not trust", (await PresentAsync(wary, Age)).Result.Failure == ProofFailure.UntrustedIssuer));
        await StepAsync("a second use", () => SecondUseAsync(second, plain));
        await StepAsync("expired requests", () => ExpiredAsync(late, clock));
        await StepAsync("a wrong certificate", async () =>
        {
            Check("the app does not connect to a site whose certificate another authority signed", (await FailAsync(fake, "other-authority")).Contains("CertPathValidatorException"));
            Check("... or whose certificate is for another name", (await FailAsync(wrongName)).Contains("SSLPeerUnverifiedException"));
            Check("... and sends them nothing", strangers.Requests.IsEmpty && misnamed.Requests.IsEmpty);
        });
        await StepAsync("(control) a last proof", async () => Check("(control) over 18 still works", Proved((await PresentAsync(shop, Age)).Result, Over18, ageId)));

        await MeasureAsync(apk); // Before the service, so that these numbers stay those of the app and our own checker.

        Console.WriteLine("The verifier service");
        await ServiceAsync(ageText, ageId, strangerText);
        var failed = _results.Count(r => !r.Passed);
        var names = _results.DistinctBy(r => r.Name).Count();
        Console.WriteLine($"{_results.Count - failed} passed, {failed} failed");
        if (_results.Count != Checks || names != Checks) Console.WriteLine($"There should be {Checks} checks, each with its own name.");
        return failed == 0 && _results.Count == Checks && names == Checks ? 0 : 1;
    }

    private async Task CollectWithCodeAsync(OpenIdIssuer issuer)
    {
        var offer = (await issuer.CreateOfferAsync("ann", Over18.Id))!;
        var wrong = Wrong(offer.TransactionCode!);
        var requests = servers.Requests.Count;
        await phone.OpenAsync(offer.Link);
        var asked = await phone.SeeAsync($"Collect from {AgeHost}?", "offer");
        await phone.TypeAsync(wrong);
        Check("the app sends the issuer nothing before its owner agrees", asked.Contains("Cancel") && servers.Requests.Count == requests, asked, string.Join(' ', servers.Requests));
        await phone.TapAsync("Collect");
        Check("a wrong transaction code gives nothing, and the app says so", (await phone.SeeAsync($"Collect from {AgeHost}?", "wrong-code")).Contains(RefusedCode) && !(await phone.LogAsync()).Any(IsCollected), phone.Text);
        await phone.TypeAsync(offer.TransactionCode!);
        await phone.TapAsync("Collect");
        var got = await phone.NextAsync("collected");
        Check("the right code gives an over 18 credential", got.GetProperty("docType").GetString() == Over18.Claim.DocType && (await phone.SeeAsync("Collected", "collected")).Contains($"{Over18.Name}, from {AgeHost}"), got, phone.Text);
        Check("its P-256 key is in Android Keystore, and cannot leave it", got.GetProperty("algorithm").GetString() is "ESP256" or "ES256" && !got.GetProperty("keyCanLeave").GetBoolean(), got);
        Console.WriteLine($"  note  Android says that the key is in {got.GetProperty("keyIn").GetString()}");
        await phone.OpenAsync(offer.Link);
        await phone.SeeAsync($"Collect from {AgeHost}?");
        await phone.TypeAsync(offer.TransactionCode!);
        await phone.TapAsync("Collect");
        Check("the same offer does not work twice", (await phone.SeeAsync($"Collect from {AgeHost}?")).Contains(RefusedCode) && (await phone.LogAsync()).Count(IsCollected) == 1, phone.Text);
    }

    private async Task CollectWithoutCodeAsync(OpenIdIssuer issuer)
    {
        var requests = servers.Requests.Count;
        await phone.OpenAsync((await issuer.CreateOfferAsync("ann", Member.Id, requireTransactionCode: false))!.Link);
        await phone.SeeAsync($"Collect from {ClubHost}?");
        if (servers.Requests.Count != requests) throw new InvalidOperationException("The app asked the issuer something before its owner agreed.");
        await phone.TapAsync("Collect");
        var got = await phone.NextAsync("collected");
        Check("a fact of our own, from another issuer and without a code", got.GetProperty("docType").GetString() == Member.Claim.DocType && (await phone.SeeAsync("Collected")).Contains($"{Member.Name}, from {ClubHost}"), got, phone.Text);
    }

    private async Task WrongCodesAsync(OpenIdIssuer issuer)
    {
        var offer = (await issuer.CreateOfferAsync("ben", Over18.Id))!;
        await phone.OpenAsync(offer.Link);
        for (var tries = 0; tries < 3; tries++)
        {
            await phone.SeeAsync($"Collect from {AgeHost}?");
            await phone.TypeAsync(Wrong(offer.TransactionCode!));
            await phone.TapAsync("Collect");
        }
        await phone.SeeAsync($"Collect from {AgeHost}?");
        await phone.TypeAsync(offer.TransactionCode!);
        await phone.TapAsync("Collect");
        await phone.SeeAsync($"Collect from {AgeHost}?");
        Check("after three wrong codes the right one does not work either", phone.Text.Contains(RefusedCode) && (await phone.LogAsync()).Count(IsCollected) == 2, phone.Text);
        await phone.TapAsync("Cancel");
        await phone.NextAsync("declined");
    }

    private async Task UnlinkableAsync(OpenIdVerifier plain, OpenIdVerifier games)
    {
        var first = await PresentPlainAsync(plain);
        var second = await PresentPlainAsync(games);
        var issuerSigned = (await phone.LogAsync()).First(e => IsCollected(e) && e.GetProperty("docType").GetString() == Over18.Claim.DocType).GetProperty("issuerSigned").GetBytesFromBase64();
        // Device key, signature, random value and digest: whatever is the same each time a credential is shown, except the issuer's certificate.
        var secrets = Trial.ByteStrings(issuerSigned).Where(b => b.AsSpan().IndexOf(first.Asked.IssuerKey.AsSpan(0, 32)) < 0).ToArray();
        Check($"none of the credential's {secrets.Length} identifying values is in either site's answer", secrets.Length == 6 && secrets.All(s => new[] { first, second }.All(a => a.Response.AsSpan().IndexOf(s) < 0)), secrets.Length);
        Check("the two sites' proofs share no 16 bytes in a row", !Trial.ShareRun(first.Asked.Proof, second.Asked.Proof));
        Check("(control) the comparison finds a shared run", Trial.ShareRun(first.Asked.Proof, [1, .. first.Asked.Proof.AsSpan(1000, 16), 2]));
        Check("outside the proof, its size and its time, the answers are the same bytes", Trial.Rest(first) == Trial.Rest(second), Trial.Rest(first), Trial.Rest(second));
        static string WithoutHost(string headers) => string.Join('\n', headers.Split('\n').Where(h => !h.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)));
        Check("the HTTP headers are the same too, except for the site's own name", first.Headers.Contains("Host: plain.example") && WithoutHost(first.Headers) == WithoutHost(second.Headers), first.Headers, second.Headers);
    }

    private async Task DeclineAsync(OpenIdVerifier site)
    {
        var answers = servers.Answers.Count;
        var (asked, made) = (proofs.Asked.Count, (await phone.LogAsync()).Count(IsProof));
        var session = Guid.NewGuid().ToString();
        await phone.OpenAsync((await site.CreateRequestAsync(session, Age, ProofFlow.SameDevice)).Link);
        await phone.SeeAsync("plain.example asks you");
        await phone.TapAsync("Refuse");
        var next = (await phone.NextAsync("declined")).GetProperty("next").GetString();
        var said = await phone.SeeAsync("You said no", "refused");
        var result = await site.CompleteAsync(session, Age, Code(next));
        var sent = servers.Answers.Skip(answers).Select(a => Encoding.ASCII.GetString(a.Body)).ToArray();
        Check("the owner refuses: no proof is made, and the site learns only that", said.Contains("plain.example learns only that you refused.") && sent.Length == 1 && IsOnlyError(sent[0], "access_denied") && result.Failure == ProofFailure.Declined && proofs.Asked.Count == asked && (await phone.LogAsync()).Count(IsProof) == made, result, said, string.Join('\n', sent));
    }

    private static void AskForAll(JsonObject claims)
    {
        foreach (var entry in claims["dcql_query"]!["credentials"]!.AsArray())
        {
            entry!["format"] = "mso_mdoc";
            entry["meta"]!.AsObject().Remove("zk_system_type");
        }
        claims["client_metadata"]!["vp_formats_supported"] = new JsonObject { ["mso_mdoc"] = new JsonObject() };
    }

    /// <summary>For a fact that the app does not have, and that the site can do without.</summary>
    private static void AskIfPossible(JsonObject claims)
    {
        var entry = claims["dcql_query"]!["credentials"]![0]!;
        entry["meta"]!["doctype_value"] = "example.other.1";
        claims["dcql_query"]!["credential_sets"] = new JsonArray(new JsonObject { ["options"] = new JsonArray(new JsonArray((string)entry["id"]!)), ["required"] = false });
    }

    /// <summary>Another way to say who asks, that Multipaz also takes. It has no name to show.</summary>
    private static string HashName(byte[] certificate) => $"x509_hash:{Base64Url.Encode(SHA256.HashData(certificate))}";

    /// <summary>For a request that the app must refuse by itself.</summary>
    private async Task RefusedAsync(OpenIdVerifier site, string name, string reason)
    {
        var answers = servers.Answers.Count;
        var link = (await site.CreateRequestAsync(Guid.NewGuid().ToString(), Age, ProofFlow.OtherDevice)).Link;
        await phone.OpenAsync(Regex.Replace(link, "client_id=[^&]*&?", "")); // Only the signed request says who asks.
        await phone.NextAsync("failed");
        var said = await phone.SeeAsync(Failed);
        var sent = servers.Answers.Skip(answers).Select(a => Encoding.ASCII.GetString(a.Body)).ToArray();
        Check(name, said.Contains(reason) && sent.Length == 1 && IsOnlyError(sent[0], "invalid_request"), said, string.Join('\n', sent));
    }

    private static bool IsOnlyError(string form, string error)
    {
        var fields = HttpUtility.ParseQueryString(form);
        return fields.AllKeys.ToHashSet().SetEquals(["error", "state"]) && fields["error"] == error;
    }

    /// <param name="used">An answer that a site has already accepted.</param>
    private async Task SecondUseAsync((string Address, byte[] Body, string Headers) used, OpenIdVerifier plain)
    {
        Check("the same answer, sent again", await PostAsync(used.Address, used.Body) is HttpStatusCode.BadRequest or HttpStatusCode.NotFound);

        // The answers to this site are not encrypted, so a thief who has one can put it in an answer to another request.
        var seen = await PresentPlainAsync(plain);
        var session = Guid.NewGuid().ToString();
        var link = (await plain.CreateRequestAsync(session, Age, ProofFlow.OtherDevice)).Link;
        using var http = Http();
        var claims = JsonElement.Parse(Base64Url.Decode((await http.GetStringAsync(HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"])).Split('.')[1]));
        var entry = claims.GetProperty("dcql_query").GetProperty("credentials")[0].GetProperty("id").GetString()!;
        var token = new JsonObject { [entry] = new JsonArray(Base64Url.Encode(seen.Response)) };
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["state"] = claims.GetProperty("state").GetString()!, ["vp_token"] = token.ToJsonString() });
        var status = await PostAsync(claims.GetProperty("response_uri").GetString()!, await form.ReadAsByteArrayAsync());
        var result = await plain.CompleteAsync(session, Age, null);
        Check("a proof from one request, in the answer to another", status == HttpStatusCode.OK && result.Failure == ProofFailure.InvalidProof, status, result);
    }

    private async Task ExpiredAsync(OpenIdVerifier late, Servers.Clock clock)
    {
        clock.Ahead = TimeSpan.FromMinutes(-16); // Requests last 15 minutes here, so the phone sees one that ended a minute ago.
        Check("the app refuses a request that has expired", (await FailAsync(late, "expired")).Contains("Request Object has expired"), phone.Text);

        clock.Ahead = TimeSpan.Zero;
        var session = Guid.NewGuid().ToString();
        var link = (await late.CreateRequestAsync(session, Age, ProofFlow.OtherDevice)).Link;
        clock.Ahead = TimeSpan.FromMinutes(16);
        await phone.OpenAsync(link);
        await phone.NextAsync("failed");
        Check("the site no longer gives out an expired request", (await phone.SeeAsync(Failed)).Contains("Unexpected HTTP response") && (await late.CompleteAsync(session, Age, null)).Failure == ProofFailure.NotAnswered, phone.Text);

        clock.Ahead = TimeSpan.Zero;
        await phone.OpenAsync((await late.CreateRequestAsync(session, Age, ProofFlow.OtherDevice)).Link);
        await phone.SeeAsync("late.example asks you");
        clock.Ahead = TimeSpan.FromMinutes(16);
        var answers = servers.Answers.Count;
        await phone.TapAsync("Share");
        await phone.NextAsync("failed");
        var sent = servers.Answers.Skip(answers).ToArray();
        Check("the site refuses an answer to a request that expired while the owner decided", sent is [{ Body.Length: > 100_000 }] && sent[0].Address.StartsWith("https://late.example:") && sent[0].Address.Contains("/zeroproofly/response/") && (await phone.SeeAsync(Failed)).Contains("Unexpected HTTP response") && (await late.CompleteAsync(session, Age, null)).Failure == ProofFailure.NotAnswered, sent.Length, phone.Text);
    }

    private async Task<(ProofResult Result, string Said)> PresentAsync(OpenIdVerifier site, ProofPolicy policy, ProofFlow flow = ProofFlow.SameDevice, string? picture = null)
    {
        var (session, checks) = (Guid.NewGuid().ToString(), proofs.Asked.Count);
        var link = (await site.CreateRequestAsync(session, policy, flow)).Link;
        await phone.OpenAsync(link);
        var said = await phone.SeeAsync($"{Host(link)} asks you", picture);
        await phone.TapAsync("Share");
        var next = (await phone.NextAsync("sent")).GetProperty("next").GetString();
        if (picture is not null) await phone.SeeAsync("Proof sent", $"{picture}-sent");
        var result = await site.CompleteAsync(session, policy, Code(next));
        if (result.IsValid && proofs.Asked.Count - checks != result.Facts.Count) throw new InvalidOperationException("Longfellow did not check every fact.");
        return (result, said);
    }

    /// <summary>To a site that does not encrypt, so that the answer can be read.</summary>
    private async Task<Trial.Seen> PresentPlainAsync(OpenIdVerifier site)
    {
        var (result, _) = await PresentAsync(site, Age);
        if (!result.IsValid) throw new InvalidOperationException($"The site said {result.Failure}.");
        var (_, body, headers) = servers.Answers.Last();
        var token = JsonElement.Parse(HttpUtility.ParseQueryString(Encoding.ASCII.GetString(body))["vp_token"]!);
        return new(Base64Url.Decode(token.EnumerateObject().Single().Value[0].GetString()!), headers, proofs.Asked.Last());
    }

    /// <summary>For a request that the app must not answer. Returns the reason that it shows. On another device, where the site needs no code to see an answer.</summary>
    private async Task<string> FailAsync(OpenIdVerifier site, string? picture = null)
    {
        var session = Guid.NewGuid().ToString();
        await phone.OpenAsync((await site.CreateRequestAsync(session, Age, ProofFlow.OtherDevice)).Link);
        await phone.NextAsync("failed");
        var said = await phone.SeeAsync(Failed, picture);
        var result = await site.CompleteAsync(session, Age, null);
        return result.Failure == ProofFailure.NotAnswered ? said : throw new InvalidOperationException($"The site said {result.Failure}.");
    }

    /// <summary>
    /// The app answers the verifier service, which runs beside a shop in PHP as it would for real visitors. This test is the visitor's browser: it posts the
    /// shop's form, opens the link on the phone, and goes back to the shop with what the app would give the browser.
    /// </summary>
    /// <param name="strangerText">The text of an issuer that the app has nothing from.</param>
    private async Task ServiceAsync(string issuerText, string issuerId, string strangerText)
    {
        try
        {
            var (asked, began) = (proofs.Asked.Count, (await phone.LogAsync()).Count);
            await service.StartAsync(issuerText);
            var started = await service.LogsAsync();
            Check("the verifier service starts as for real visitors, with a key that its own command made, and says that it is healthy",
                started.Contains("Hosting environment: Production") && started.Contains($"Checking /age-check for {service.Origin}.") && !started.Contains("pretend") && !started.Contains("throwaway"), started);

            using var visitor = service.NewBrowser();
            await phone.OpenAsync(await service.PressAsync(visitor));
            var said = await phone.SeeAsync($"{ServiceTrial.Host} asks you", "service");
            await phone.TapAsync("Share");
            var next = (await phone.NextAsync("sent")).GetProperty("next").GetString()!;
            var address = await service.ReturnAsync(visitor, next);
            var session = visitor.Session!;
            var page = await ServiceTrial.ShopAsync(visitor, address);
            Check("over 18 through the verifier service: the shop in PHP says yes", page.Contains(ServiceTrial.Yes) && !page.Contains(ServiceTrial.No), page);
            Check("the app showed that the shop asked, for what, and who vouches for it", said.Contains($"{ServiceTrial.Host} asks you") && said.Contains($"{Over18.Name} ({Over18.Id}), from {AgeHost}") && !said.Contains(ClubHost), said);

            // Once more, and here this test asks for the result in the shop's place, to see all of it.
            using var second = service.NewBrowser();
            await phone.OpenAsync(await service.PressAsync(second));
            await phone.SeeAsync($"{ServiceTrial.Host} asks you");
            await phone.TapAsync("Share");
            var secondAddress = await service.ReturnAsync(second, (await phone.NextAsync("sent")).GetProperty("next").GetString()!);
            var others = await service.AskAsync(secondAddress, session);
            var (first, again) = (await service.AskAsync(secondAddress, second.Session!), await service.AskAsync(secondAddress, second.Session!));
            var proved = $$"""{"valid":true,"failure":null,"relay_protected":true,"facts":[{"doctype":"{{Over18.Claim.DocType}}","namespace":"{{Over18.Claim.Namespace}}","element":"{{Over18.Claim.Element}}","issuer_id":"{{issuerId}}"}]}""";
            Check("the shop's server reads what was proved and who vouches for it, also when it asks again at once, and not with another browser's session",
                others == ServiceTrial.NotAnswered && first == proved && again == proved, others, first, again);

            using var unwilling = service.NewBrowser();
            var made = (await phone.LogAsync()).Count(IsProof);
            await phone.OpenAsync(await service.PressAsync(unwilling));
            await phone.SeeAsync($"{ServiceTrial.Host} asks you");
            await phone.TapAsync("Refuse");
            var refused = await service.ReturnAsync(unwilling, (await phone.NextAsync("declined")).GetProperty("next").GetString()!);
            await phone.SeeAsync("You said no");
            page = await ServiceTrial.ShopAsync(unwilling, refused);
            Check("the owner refuses: no proof is made, and the shop says no", page.Contains(ServiceTrial.No) && !page.Contains(ServiceTrial.Yes) && (await phone.LogAsync()).Count(IsProof) == made, page);

            var log = (await phone.LogAsync()).Skip(began).ToArray();
            Check("the service checked both proofs inside its image, and our own checker was not asked", log.Count(IsProof) == 2 && proofs.Asked.Count == asked, log.Count(IsProof), proofs.Asked.Count - asked);
            var written = await service.LogsAsync();
            string[] secrets = [service.Secret, session, second.Session!, unwilling.Session!, .. new[] { address, secondAddress, refused }.Select(a => a.Split("?code=")[1])];
            Check("the service's log holds no secret, session or code, and no failure", secrets.All(s => s.Length >= 20 && !written.Contains(s)) && !written.Contains("fail:") && !written.Contains("crit:"), written);
            var waits = log.Index().Where(e => Phone.Kind(e.Item) == "sent").Select(e => e.Item.GetProperty("at").GetInt64() - log.Take(e.Index).Last(b => Phone.Kind(b) == "answered").GetProperty("at").GetInt64());
            Console.WriteLine($"  note  from the owner's yes to the service's reply: {string.Join(" and ", waits)} ms. The service checks the proof inside its image");

            // Last, because the service starts anew for it, and its log with it.
            await service.TrustAsync(strangerText);
            using var stranger = service.NewBrowser();
            await phone.OpenAsync(await service.PressAsync(stranger));
            await phone.SeeAsync($"{ServiceTrial.Host} asks you");
            await phone.TapAsync("Share");
            var untrusted = JsonElement.Parse(await service.AskAsync(await service.ReturnAsync(stranger, (await phone.NextAsync("sent")).GetProperty("next").GetString()!), stranger.Session!));
            Check("the service refuses a proof from an issuer that it does not trust", !untrusted.GetProperty("valid").GetBoolean() && untrusted.GetProperty("failure").GetString() == "UntrustedIssuer" && untrusted.GetProperty("facts").GetArrayLength() == 0, untrusted);
        }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException or HttpRequestException)
        {
            Check("the verifier service", false, e.Message, await service.LogsAsync());
        }
    }

    private async Task MeasureAsync(string apk)
    {
        var isEmulator = await phone.PropertyAsync("ro.boot.qemu") == "1";
        var log = await phone.LogAsync();
        var made = log.Where(IsProof).ToArray();
        var times = made.Select(e => e.GetProperty("ms").GetInt64()).Order().ToArray();
        long Most(string name) => made.Max(e => e.GetProperty(name).GetInt64()) / 1024;
        var extra = made.Max(e => e.GetProperty("memoryMostKb").GetInt64() - e.GetProperty("memoryBeforeKb").GetInt64()) / 1024;
        using var zip = ZipFile.OpenRead(apk);
        long Libraries(string kind) => zip.Entries.Where(e => e.FullName.StartsWith($"lib/{kind}/", StringComparison.Ordinal)).Sum(e => e.CompressedLength);
        static string Mb(long bytes) => $"{bytes / 1e6:0.0} MB";
        var where = isEmulator ? "an emulator, not a phone. A phone will differ" : $"{await phone.PropertyAsync("ro.product.manufacturer")} {await phone.PropertyAsync("ro.product.model")}";
        Console.WriteLine($"Measured on {where}. Android {await phone.PropertyAsync("ro.build.version.release")}, {await phone.PropertyAsync("ro.product.cpu.abi")}");
        Console.WriteLine($"  note  making a proof: {Middle(times):0} ms in the middle, {times[0]} to {times[^1]} ms, of {times.Length}");
        // Only one proof between the owner's answer and the site's, so not the one with two facts.
        var waits = log.Index().Where(e => Phone.Kind(e.Item) == "sent").Select(e => (Sent: e.Item, Before: log.Take(e.Index).Reverse().TakeWhile(b => Phone.Kind(b) != "sent").ToArray()))
            .Where(e => e.Before.TakeWhile(b => Phone.Kind(b) != "answered").Count(IsProof) == 1)
            .Select(e => e.Sent.GetProperty("at").GetInt64() - e.Before.First(b => Phone.Kind(b) == "answered").GetProperty("at").GetInt64()).Order().ToArray();
        Console.WriteLine($"  note  from the owner's yes to the site's reply, for one fact: {Middle(waits):0} ms in the middle, {waits[0]} to {waits[^1]} ms, of {waits.Length}. The site's check takes part of it: {Middle([.. proofs.Times.Select(t => (long)t.TotalMilliseconds).Order()]):0} ms in the middle, through the container");
        Console.WriteLine($"  note  reading the circuits, once each time the app starts: {string.Join(" and ", log.Where(e => Phone.Kind(e) == "circuits").Select(e => e.GetProperty("ms").GetInt64()))} ms");
        Console.WriteLine($"  note  memory while making a proof: up to {extra} MB more than before, and {Most("memoryMostKb")} MB for the whole app");
        Console.WriteLine($"  note  the app: {Mb(new FileInfo(apk).Length)}, of which {Mb(Libraries("arm64-v8a"))} is only for arm64 and {Mb(Libraries("x86_64"))} only for x86_64");
    }

    private static double Middle(long[] ordered) => (ordered[(ordered.Length - 1) / 2] + ordered[ordered.Length / 2]) / 2.0;

    /// <summary>Goes on with the next step if one fails.</summary>
    private async Task StepAsync(string name, Func<Task> step)
    {
        try
        {
            await step();
        }
        catch (Exception e) when (e is InvalidOperationException or TimeoutException)
        {
            Check(name, false, e.Message);
        }
    }

    private HttpClient Http() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectCallback = async (context, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new() { CertificateChainPolicy = new() { TrustMode = X509ChainTrustMode.CustomRootTrust, CustomTrustStore = { authority }, RevocationMode = X509RevocationMode.NoCheck } },
    });

    private async Task<HttpStatusCode> PostAsync(string address, byte[] form)
    {
        using var http = Http();
        using var content = new ByteArrayContent(form) { Headers = { ContentType = new("application/x-www-form-urlencoded") } };
        using var reply = await http.PostAsync(address, content);
        return reply.StatusCode;
    }

    /// <summary>What a real browser takes back to the site.</summary>
    private static string? Code(string? next) => next?.Split("#response_code=")[^1];
    private static string Host(string link) => HttpUtility.ParseQueryString(new Uri(link).Query)["client_id"]!["x509_san_dns:".Length..];
    private static string Wrong(string code) => $"{(code[0] - '0' + 1) % 10}{code[1..]}";
    private static bool Proved(ProofResult result, Fact fact, string issuer) => result.IsValid && result.Facts.Single() == new ProvedFact(fact.Claim, issuer);
    private static bool IsCollected(JsonElement line) => Phone.Kind(line) == "collected";
    private static bool IsProof(JsonElement line) => Phone.Kind(line) == "proof";

    private void Check(string name, bool passed, params object[] details)
    {
        _results.Add((name, passed));
        Console.WriteLine($"  {(passed ? "pass" : "FAIL")}  {name}");
        if (!passed) foreach (var detail in details) Console.WriteLine($"        {(detail.ToString() is { Length: > 2000 } text ? text[..2000] : detail)}");
    }
}
