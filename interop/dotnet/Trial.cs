using System.Diagnostics;
using System.Formats.Cbor;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Interop;

/// <summary>The published Multipaz wallet collects from our issuers and proves to our sites with zero-knowledge proofs, over TLS.</summary>
internal sealed partial class Trial(string program, string folder, LinuxProofs proofs, Servers servers, X509Certificate2 tls)
{
    private const string AgeHost = "id.example";
    private const string ClubHost = "club.example";
    private static readonly Fact Over18 = Fact.AgeAtLeast(18);
    private static readonly Fact Over21 = Fact.AgeAtLeast(21);
    private static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Club member", Rule.IsTrue("member"));
    private static readonly ProofPolicy Age = ProofPolicy.Require(Over18.Claim);
    private static readonly ProofPolicy Club = ProofPolicy.Require(Member.Claim);
    /// <summary>Change it when you add or remove a check, so that none can go missing unnoticed.</summary>
    private const int Checks = 58;

    private readonly List<bool> _results = [];

    public static async Task<int> RunAsync(string program, string checker)
    {
        var folder = Directory.CreateTempSubdirectory("zeroproofly-zk-").FullName;
        try
        {
            using var tls = WebServers.MakeTls(AgeHost, ClubHost, "shop.example", "plain.example", "wary.example", "late.example", "old.example");
            await File.WriteAllTextAsync(Path.Combine(folder, "tls.pem"), tls.ExportCertificatePem());
            await using var proofs = await LinuxProofs.StartAsync(checker);
            await using var servers = new Servers(proofs, tls);
            return await new Trial(program, folder, proofs, servers, tls).RunAsync();
        }
        finally
        {
            Directory.Delete(folder, recursive: true); // The wallets hold private keys.
        }
    }

    private async Task<int> RunAsync()
    {
        var (ageKey, clubKey, strangerKey) = (await Servers.NewIssuerKeyAsync(Over18.Claim.DocType), await Servers.NewIssuerKeyAsync(Member.Claim.DocType), await Servers.NewIssuerKeyAsync(Over18.Claim.DocType));
        var ageIssuer = await servers.StartIssuerAsync(AgeHost, ageKey, Over18, Over21);
        var clubIssuer = await servers.StartIssuerAsync(ClubHost, clubKey, Member);
        static TrustedIssuer Trusted(string text, params MdocClaim[] claims) => new(IssuerDescription.Parse(text), claims.ToHashSet());
        var ageText = (await ageIssuer.GetDescriptionAsync()).ToText();
        var trust = new TrustSnapshot([Trusted(ageText, Over18.Claim, Over21.Claim), Trusted((await clubIssuer.GetDescriptionAsync()).ToText(), Member.Claim)], []);
        var clock = new Servers.Clock();
        var shop = await servers.StartSiteAsync("shop.example", trust);
        var plain = await servers.StartSiteAsync("plain.example", trust, encrypt: false);
        var wary = await servers.StartSiteAsync("wary.example", new([Trusted(new IssuerDescription($"https://{AgeHost}", 2, [strangerKey.CertificateDer]).ToText(), Over18.Claim)], []));
        var late = await servers.StartSiteAsync("late.example", trust, clock: clock);

        Console.WriteLine("Collecting");
        try
        {
            await servers.StartIssuerAsync("two.example", ageKey, Over18, Member);
            Check("an issuer with two document types does not start", false);
        }
        catch (ArgumentException e)
        {
            Check("an issuer with two document types does not start", e.Message.Contains("one document type"));
        }
        try
        {
            await (await servers.StartIssuerAsync("reuse.example", ageKey, Member)).CheckReadyAsync();
            Check("an issuer that uses its key again for another document type is not ready", false);
        }
        catch (SigningKeyException e)
        {
            Check("an issuer that uses its key again for another document type is not ready", e.Message.Contains("needs a new key"));
        }
        try
        {
            await servers.StartSiteAsync("staff.example", new([Trusted(ageText, Over18.Claim, Over18.Claim with { Namespace = Over18.Claim.Namespace + ".staff" })], []));
            Check("a site that trusts one issuer for two namespaces does not start", false);
        }
        catch (FormatException e)
        {
            Check("a site that trusts one issuer for two namespaces does not start", e.Message.Contains("Trust it for only one"));
        }
        async Task<JsonElement> CollectAsync(string wallet)
        {
            var offer = (await ageIssuer.CreateOfferAsync(wallet, Over18.Id))!;
            await WalletAsync("collect", offer.Link, wallet, "--tx-code", offer.TransactionCode!);
            return await WalletAsync("collect", (await clubIssuer.CreateOfferAsync(wallet, Member.Id, requireTransactionCode: false))!.Link, wallet);
        }
        var collected = await Task.WhenAll(CollectAsync("ann"), CollectAsync("ben"));
        foreach (var (name, reply) in new[] { "Ann", "Ben" }.Zip(collected))
            Check($"{name}'s wallet collects one P-256 credential for each fact", IsOk(reply) && Credentials(reply).Count() == 2 && Credentials(reply).All(c => c.GetProperty("algorithm").GetString() is "ESP256" or "ES256"), reply);

        Console.WriteLine("Proving");
        foreach (var (name, policy, fact, host) in new[] { ("over 18", Age, Over18, AgeHost), ("club member", Club, Member, ClubHost) })
        {
            foreach (var flow in Enum.GetValues<ProofFlow>())
            {
                var (reply, result) = await PresentAsync(shop, "ann", policy, flow);
                Check($"{name}, {flow}", result.IsValid && result.Facts.Single() == new ProvedFact(fact.Claim, $"https://{host}") && result.RelayProtected == (flow == ProofFlow.SameDevice), reply, result);
            }
        }
        var bodies = servers.Answers.Count;
        var both = await PresentAsync(shop, "ann", ProofPolicy.AllOf(Over18.Claim, Member.Claim));
        Check("two facts from two issuers in one answer", both.Result.IsValid && both.Result.Facts.Count == 2, both.Reply, both.Result);
        var (oneSize, twoSize) = (servers.Answers.First().Body.Length, servers.Answers.Skip(bodies).First().Body.Length);

        var old = await servers.StartSiteAsync("old.example", trust, onlySystem: proofs.SystemIds[1]);
        var older = await PresentAsync(old, "ann", Age);
        Check("a site that knows only the older circuit", older.Result.IsValid && proofs.Asked.Last().SystemId == proofs.SystemIds[1], older.Reply, older.Result);

        Console.WriteLine("Through the browser's API");
        await BrowserAsync(shop, plain);

        Console.WriteLine("Recognising a wallet");
        await UnlinkableAsync(plain, collected[0]);

        Console.WriteLine("Refusing");
        await RefusalsAsync(plain, ageKey, clubKey.Key.PublicKey, clubKey.CertificateDer);
        Check("a site that trusts another issuer for the same fact", (await PresentAsync(wary, "ann", Age)).Result.Failure == ProofFailure.UntrustedIssuer);
        var on = await PresentAsync(late, "ann", Age);
        Check("(control) a site whose clock is right accepts", on.Result.IsValid, on.Reply, on.Result);
        var tooLate = await PresentAsync(late, "ann", Age, beforeAnswer: () => clock.Ahead = TimeSpan.FromMinutes(6));
        Check("a proof that is six minutes old", tooLate.Result.Failure == ProofFailure.NotValidNow, tooLate.Reply, tooLate.Result);

        // To replace the real proofs that ZeroProofly.Longfellow and its tests hold.
        if (Environment.GetEnvironmentVariable("KEEP_PROOFS") is { Length: > 0 } keep)
            foreach (var proof in proofs.Asked.Where(p => p.Claim == Over18.Claim).DistinctBy(p => p.SystemId))
                await File.WriteAllTextAsync(Path.Combine(keep, $"{proof.SystemId}.json"), JsonSerializer.Serialize(proof));

        var times = proofs.Times.Select(t => t.TotalMilliseconds).Order().ToArray();
        Console.WriteLine($"  note  answers: {oneSize / 1024} KB for one fact, {twoSize / 1024} KB for two, encrypted");
        Console.WriteLine($"  note  each check, through the container: {times[times.Length / 2]:0} ms in the middle, {times[^1]:0} ms at most, of {times.Length}");
        var failed = _results.Count(r => !r);
        Console.WriteLine($"{_results.Count - failed} passed, {failed} failed");
        if (_results.Count != Checks) Console.WriteLine($"There should be {Checks} checks.");
        return failed == 0 && _results.Count == Checks ? 0 : 1;
    }

    private async Task UnlinkableAsync(OpenIdVerifier site, JsonElement collected)
    {
        var (first, _) = await PresentPlainAsync(site, "ann");
        var (second, reply) = await PresentPlainAsync(site, "ann");
        var (other, _) = await PresentPlainAsync(site, "ben");
        var credential = Credentials(reply).Single(c => c.GetProperty("docType").GetString() == Over18.Claim.DocType);
        Check("Ann's answers came from one credential, used again", credential.GetProperty("uses").GetInt32() >= 2
            && credential.GetProperty("issuerSigned").GetString() == Credentials(collected).Single(c => c.GetProperty("docType").GetString() == Over18.Claim.DocType).GetProperty("issuerSigned").GetString(), credential);

        // Device key, signature, random value and digest: whatever is the same each time a credential is shown, except the issuer's certificate.
        var issuerSigned = credential.GetProperty("issuerSigned").GetBytesFromBase64();
        var secrets = ByteStrings(issuerSigned).Where(b => b.AsSpan().IndexOf(first.Asked.IssuerKey.AsSpan(0, 32)) < 0).ToArray();
        Check($"none of the credential's {secrets.Length} identifying values is in an answer", secrets.Length >= 5 && secrets.All(s => new[] { first, second }.All(a => a.Response.AsSpan().IndexOf(s) < 0)), secrets.Length);

        Check("two proofs from one credential share no 16 bytes in a row", !ShareRun(first.Asked.Proof, second.Asked.Proof));
        Check("(control) the comparison finds a shared run", ShareRun(first.Asked.Proof, [1, .. first.Asked.Proof.AsSpan(1000, 16), 2]));
        Check("outside the proof, its size and its time, Ann's two answers and Ben's are the same bytes", Rest(first) == Rest(second) && Rest(first) == Rest(other), Rest(first), Rest(second), Rest(other));
        Check("the HTTP headers are the same too", first.Headers == second.Headers && first.Headers == other.Headers, first.Headers, other.Headers);
    }

    private async Task RefusalsAsync(OpenIdVerifier site, CertifiedKey issuer, byte[] otherKey, byte[] otherCertificate)
    {
        var (answer, _) = await PresentPlainAsync(site, "ann");
        var good = answer.Asked;

        // The proof itself, with one part changed at a time. The site takes each of these from its own records or the clock.
        Check("(control) the proof holds", await proofs.HoldsAsync(good));
        Check("the proof does not hold for over 21, from the same issuer", !await proofs.HoldsAsync(good with { Claim = Over21.Claim }));
        Check("... for one second later", !await proofs.HoldsAsync(good with { Timestamp = DateTimeOffset.Parse(good.Timestamp).AddSeconds(1).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }));
        Check("... for another issuer's key", !await proofs.HoldsAsync(good with { IssuerKey = otherKey }));
        Check("... for another request", !await proofs.HoldsAsync(good with { SessionTranscript = [.. good.SessionTranscript[..^1], (byte)(good.SessionTranscript[^1] ^ 1)] }));

        var step = good.Proof.Length / 8;
        var damaged = await Task.WhenAll(Enumerable.Range(0, 8).Select(i =>
        {
            var proof = good.Proof.ToArray();
            proof[(i * step) + (step / 2)] ^= 1;
            return proofs.HoldsAsync(good with { Proof = proof });
        }));
        Check("... with one bit changed, in 8 places", damaged.All(holds => !holds));
        Check("... for another document type", !await proofs.HoldsAsync(good with { Claim = good.Claim with { DocType = "any.type" } }));
        // One reason why an issuer's key has only one kind of fact. The other is that the document type is only what the holder says it is.
        Check("(known limit) the proof holds for any namespace", await proofs.HoldsAsync(good with { Claim = good.Claim with { Namespace = "any.namespace" } }));

        async Task<ProofFailure> SendAsync(ProofPolicy policy, Func<Request, Task<byte[]>> respond, bool twice = false)
        {
            var session = Guid.NewGuid().ToString();
            var request = await ReadAsync((await site.CreateRequestAsync(session, policy, ProofFlow.SameDevice)).Link);
            var response = await respond(request);
            var (status, code) = await PostAsync(request, response);
            if (twice) Check("a second answer to one request", (await PostAsync(request, response)).Status is HttpStatusCode.BadRequest or HttpStatusCode.NotFound);
            return status == HttpStatusCode.OK ? (await site.CompleteAsync(session, policy, code)).Failure : throw new InvalidOperationException($"HTTP {status}");
        }
        void Refused(string name, ProofFailure expected, ProofFailure actual) => Check($"{name}: {expected}", expected == actual, actual);

        Refused("an answer to another request", ProofFailure.InvalidProof, await SendAsync(Age, _ => Task.FromResult(answer.Response), twice: true));
        Refused("the age proof, where membership was asked for", ProofFailure.WrongClaim, await SendAsync(Club, _ => Task.FromResult(answer.Response)));
        Refused("the age proof, relabelled as membership", ProofFailure.UntrustedIssuer, await SendAsync(Club, _ => Task.FromResult(Write(good with { Claim = Member.Claim }, issuer.CertificateDer))));
        Refused("the age proof, relabelled and with the club's certificate", ProofFailure.InvalidProof, await SendAsync(Club, _ => Task.FromResult(Write(good with { Claim = Member.Claim }, otherCertificate))));
        Refused("an ordinary answer, signed by the trusted issuer", ProofFailure.Malformed, await SendAsync(Age, request => WriteOrdinaryAsync(issuer, request)));
    }

    private sealed record Request(string ClientId, string Nonce, string ResponseUri, string State, string EntryId);
    /// <param name="Asked">What the site then asked the proof library.</param>
    internal sealed record Seen(byte[] Response, string Headers, ZeroKnowledgeProof Asked);

    private async Task<(JsonElement Reply, ProofResult Result)> PresentAsync(OpenIdVerifier site, string wallet, ProofPolicy policy, ProofFlow flow = ProofFlow.SameDevice, Action? beforeAnswer = null)
    {
        var session = Guid.NewGuid().ToString();
        var link = (await site.CreateRequestAsync(session, policy, flow)).Link;
        beforeAnswer?.Invoke();
        var reply = await WalletAsync("present", link, wallet);
        var redirect = reply.TryGetProperty("redirect_uri", out var uri) ? uri.GetString() : null;
        return (reply, await site.CompleteAsync(session, policy, redirect?.Split("#response_code=")[^1]));
    }

    /// <summary>To the site that does not encrypt, so that the answer can be read.</summary>
    private async Task<(Seen Seen, JsonElement Reply)> PresentPlainAsync(OpenIdVerifier site, string wallet)
    {
        var (reply, result) = await PresentAsync(site, wallet, Age);
        if (!result.IsValid) throw new InvalidOperationException($"{result.Failure}: {reply}");
        var (_, body, headers) = servers.Answers.Last();
        var token = JsonElement.Parse(HttpUtility.ParseQueryString(Encoding.ASCII.GetString(body))["vp_token"]!);
        return (new(Base64Url.Decode(token.EnumerateObject().Single().Value[0].GetString()!), headers, proofs.Asked.Last()), reply);
    }

    internal static string Rest(Seen seen)
    {
        var at = seen.Response.AsSpan().IndexOf(seen.Asked.Proof);
        // The size, 5 bytes, varies at random: a proof is up to a few hundred bytes longer or shorter.
        var rest = Convert.ToHexString([.. seen.Response[..(at - 5)], .. seen.Response[(at + seen.Asked.Proof.Length)..]]);
        return rest.Replace(Convert.ToHexString(Encoding.ASCII.GetBytes(seen.Asked.Timestamp)), "TIME");
    }

    internal static bool ShareRun(byte[] a, byte[] b)
    {
        static IEnumerable<UInt128> Runs(byte[] data) => Enumerable.Range(0, data.Length - 15).Select(i => MemoryMarshal.Read<UInt128>(data.AsSpan(i)));
        return Runs(a).ToHashSet().Overlaps(Runs(b));
    }

    /// <summary>Every byte string of 16 bytes or more, at any depth.</summary>
    internal static IEnumerable<byte[]> ByteStrings(byte[] cbor)
    {
        var reader = new CborReader(cbor);
        var found = new List<byte[]>();
        while (reader.PeekState() != CborReaderState.Finished)
        {
            var isEmbedded = false;
            if (reader.PeekState() == CborReaderState.Tag) isEmbedded = reader.ReadTag() == CborTag.EncodedCborDataItem;
            switch (reader.PeekState())
            {
                case CborReaderState.StartMap: reader.ReadStartMap(); break;
                case CborReaderState.EndMap: reader.ReadEndMap(); break;
                case CborReaderState.StartArray: reader.ReadStartArray(); break;
                case CborReaderState.EndArray: reader.ReadEndArray(); break;
                case CborReaderState.ByteString:
                    var bytes = reader.ReadByteString();
                    if (isEmbedded) found.AddRange(ByteStrings(bytes));
                    // The signed part is not tagged on the outside: it is a byte string that holds a tagged one.
                    else if (bytes is [0xd8, 0x18, ..]) found.AddRange(ByteStrings(bytes));
                    else if (bytes.Length == 64) found.AddRange([bytes[..32], bytes[32..]]); // A signature's r and s.
                    else if (bytes.Length >= 16) found.Add(bytes);
                    break;
                default: reader.SkipValue(); break;
            }
        }
        return found;
    }

    /// <summary>What a dishonest wallet could send.</summary>
    private static byte[] Write(ZeroKnowledgeProof proof, byte[] certificate)
    {
        var item = Map(("elementIdentifier", Cbor.Text(proof.Claim.Element)), ("elementValue", Cbor.True));
        var data = Map(("zkSystemId", Cbor.Text(proof.SystemId)), ("docType", Cbor.Text(proof.Claim.DocType)), ("timestamp", Cbor.Date(proof.Timestamp)),
            ("issuerSigned", Map((proof.Claim.Namespace, Cbor.List(item)))), ("msoX5chain", Cbor.Bytes(certificate)));
        return Response("zkDocuments", Map(("proof", Cbor.Bytes(proof.Proof)), ("documentData", Cbor.Embedded(data))));
    }

    /// <summary>What a wallet without zero-knowledge sends: the credential itself, signed for this request.</summary>
    private static async Task<byte[]> WriteOrdinaryAsync(CertifiedKey issuer, Request request)
    {
        var device = new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32));
        var credential = await IssuerSigned.CreateAsync(issuer, Over18.Claim, device.PublicKey, ValidityPeriod.For(DateTimeOffset.UtcNow, 2));
        var transcript = SessionTranscript.ForRedirect(request.ClientId, request.Nonce, null, request.ResponseUri);
        var (docType, empty, algorithm) = (Cbor.Text(Over18.Claim.DocType), Cbor.Embedded(Cbor.Map()), Cbor.Bytes(Cbor.Map((Cbor.Int(1), Cbor.Int(-7)))));
        var toSign = Cbor.Embedded(Cbor.List(Cbor.Text("DeviceAuthentication"), transcript, docType, empty));
        var signature = await device.SignAsync(Cbor.List(Cbor.Text("Signature1"), algorithm, Cbor.Bytes([]), Cbor.Bytes(toSign)));
        var signed = Map(("nameSpaces", empty), ("deviceAuth", Map(("deviceSignature", Cbor.List(algorithm, Cbor.Map(), Cbor.Null, Cbor.Bytes(signature))))));
        return Response("documents", Map(("docType", docType), ("issuerSigned", credential), ("deviceSigned", signed)));
    }

    private static byte[] Response(string kind, byte[] document) => Map(("version", Cbor.Text("1.0")), (kind, Cbor.List(document)), ("status", Cbor.Int(0)));
    private static byte[] Map(params (string Key, byte[] Value)[] fields) => Cbor.Map([.. fields.Select(f => (Cbor.Text(f.Key), f.Value))]);

    private HttpClient Http() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectCallback = async (context, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, servers.Ports[context.DnsEndPoint.Host], ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new() { RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate!.GetCertHashString() == tls.GetCertHashString() },
    });

    private async Task<Request> ReadAsync(string link)
    {
        using var http = Http();
        var jwt = await http.GetStringAsync(HttpUtility.ParseQueryString(new Uri(link).Query)["request_uri"]);
        var claims = JsonElement.Parse(Base64Url.Decode(jwt.Split('.')[1]));
        string Text(string name) => claims.GetProperty(name).GetString()!;
        return new(Text("client_id"), Text("nonce"), Text("response_uri"), Text("state"), claims.GetProperty("dcql_query").GetProperty("credentials")[0].GetProperty("id").GetString()!);
    }

    private async Task<(HttpStatusCode Status, string? Code)> PostAsync(Request request, byte[] response)
    {
        using var http = Http();
        var token = new JsonObject { [request.EntryId] = new JsonArray(Base64Url.Encode(response)) };
        using var reply = await http.PostAsync(request.ResponseUri, new FormUrlEncodedContent(new Dictionary<string, string> { ["state"] = request.State, ["vp_token"] = token.ToJsonString() }));
        return (reply.StatusCode, reply.IsSuccessStatusCode ? JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("redirect_uri").GetString()!.Split("#response_code=")[^1] : null);
    }

    private void Check(string name, bool passed, params object[] details)
    {
        _results.Add(passed);
        Console.WriteLine($"  {(passed ? "pass" : "FAIL")}  {name}");
        if (!passed) foreach (var detail in details) Console.WriteLine($"        {(detail.ToString() is { Length: > 2000 } text ? text[..2000] : detail)}");
    }

    private static bool IsOk(JsonElement reply) => reply.GetProperty("ok").GetBoolean();
    private static IEnumerable<JsonElement> Credentials(JsonElement reply) => reply.GetProperty("credentials").EnumerateArray();

    private async Task<JsonElement> WalletAsync(string command, string link, string wallet, params string[] more)
    {
        var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true };
        string[] arguments = [command, link, Path.Combine(folder, $"{wallet}.cbor"), "--ca", Path.Combine(folder, "tls.pem"), .. more, .. servers.Ports.SelectMany(p => new[] { "--connect", $"{p.Key}={p.Value}" })];
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start)!;
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"The wallet's '{command}' did not finish.");
        }
        return (await output).Trim() is { Length: > 0 } line ? JsonElement.Parse(line) : throw new InvalidOperationException($"No reply from the wallet. {await errors}");
    }
}
