using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;

namespace ZeroProofly.Verifier.Tests;

/// <summary>Everything around the proof. The mathematics is a stand-in here; interop/multipaz-trial checks real ones.</summary>
public class ZeroKnowledgeTests
{
    private const string System7 = "longfellow-libzk-v1_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121";
    private const string System6 = "longfellow-libzk-v1_6_1_4096_2945_137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6";
    private const string ClubId = TestVerifier.ClubId;
    private static readonly SoftwareSigningKey AgeKey = NewKey();
    private static readonly byte[] AgeIssuer = NewIssuer(AgeKey);
    private static readonly byte[] ClubIssuer = NewIssuer(docType: TestVerifier.Member.DocType);
    private static readonly ProofPolicy Both = ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member);

    private static SoftwareSigningKey NewKey() => new(RandomNumberGenerator.GetBytes(32));
    private static byte[] NewIssuer(ISigningKey? key = null, string docType = "eu.europa.ec.av.1", int startWeek = 0, DateTimeOffset? end = null) =>
        Certificates.CreateIssuerAsync(key ?? NewKey(), "Test", docType, Week(startWeek), end ?? TestKeys.NotAfter).Result;
    private static DateTimeOffset Week(int number) => TestKeys.NotBefore.AddDays(7 * number);

    /// <summary>Its proof is a hash of all that a real one covers, so any wrong value makes it fail.</summary>
    private sealed class StandIn : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; init; } = [System7, System6];
        public Exception? Failure { get; init; }
        public int Calls { get; private set; }

        public static byte[] Prove(string systemId, MdocClaim claim, string time, byte[] issuerKey, byte[] transcript) =>
            SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('|', systemId, claim, time, Convert.ToHexString(issuerKey), Convert.ToHexString(transcript))));

        public Task<bool> VerifyAsync(ZeroKnowledgeProof p, CancellationToken ct = default)
        {
            Calls++;
            if (Failure is not null) throw Failure;
            return Task.FromResult(p.Proof.AsSpan().SequenceEqual(Prove(p.SystemId, p.Claim, p.Timestamp, p.IssuerKey, p.SessionTranscript)));
        }
    }

    private static Core.TrustedIssuer Trusted(string id, byte[] certificate, params MdocClaim[] claims) => TestVerifier.Issuer(id, [certificate], claims);
    private static Core.TrustedIssuer Trusted(string id, byte[][] certificates, params MdocClaim[] claims) => TestVerifier.Issuer(id, certificates, claims);

    private static TestVerifier NewTestVerifier(IZeroKnowledgeProofs? proofs = null, bool encrypts = true)
    {
        var site = new TestVerifier { Trust = new([Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18), Trusted(ClubId, ClubIssuer, TestVerifier.Member)], []) };
        site.Options = site.Options with { Proofs = proofs ?? new StandIn(), EncryptAnswers = encrypts };
        return site;
    }

    private static Task<Asked> AskAsync(TestVerifier site, ProofPolicy? policy = null) => site.AskAsync(policy);

    /// <summary>What a wallet sends. Tests change one part.</summary>
    private sealed class Answer
    {
        public MdocClaim Claim { get; init; } = MdocClaim.AgeOver18;
        public MdocClaim? ProvedClaim { get; init; }
        public string SystemId { get; init; } = System7;
        public string Time { get; init; } = "2026-12-22T10:30:00Z";
        public string? ProvedTime { get; init; }
        public byte[] Certificate { get; init; } = AgeIssuer;
        public byte[]? ProvedKey { get; init; }
        public byte[] Value { get; init; } = Cbor.True;
        public int Padding { get; init; }
        public Action<Fields, Fields, Fields, Fields>? Change { get; init; }
        public byte[] AfterData { get; init; } = [];
        public byte[] AfterAll { get; init; } = [];
        /// <summary>How many documents, namespaces and items to send. The extra ones are copies, or for a namespace another name.</summary>
        public (int Documents, int Namespaces, int Items) Count { get; init; } = (1, 1, 1);

        public byte[] For(Asked asked) => For(asked.Transcript);

        public byte[] For(byte[] transcript)
        {
            var key = ProvedKey ?? Certificates.Read(Certificate).PublicKey;
            byte[] proof = [.. StandIn.Prove(SystemId, ProvedClaim ?? Claim, ProvedTime ?? Time, key, transcript), .. new byte[Padding]];
            var item = new Fields().Set("elementIdentifier", Cbor.Text(Claim.Element)).Set("elementValue", Value);
            var data = new Fields().Set("zkSystemId", Cbor.Text(SystemId)).Set("docType", Cbor.Text(Claim.DocType)).Set("timestamp", Cbor.Date(Time)).Set("msoX5chain", Cbor.Bytes(Certificate));
            var document = new Fields().Set("proof", Cbor.Bytes(proof));
            var response = new Fields().Set("version", Cbor.Text("1.0")).Set("status", Cbor.Int(0));
            Change?.Invoke(response, document, data, item);
            var items = Cbor.List([.. Enumerable.Repeat(item.Encode(), Count.Items)]);
            data.Set("issuerSigned", Cbor.Map([.. Enumerable.Range(0, Count.Namespaces).Select(n => (Cbor.Text(Claim.Namespace + (n == 0 ? "" : $".{n}")), items))]));
            document.Set("documentData", Cbor.Embedded([.. data.Encode(), .. AfterData]));
            return [.. response.Set("zkDocuments", Cbor.List([.. Enumerable.Repeat(document.Encode(), Count.Documents)])).Encode(), .. AfterAll];
        }
    }

    private static async Task<ProofResult> ResultAsync(TestVerifier site, Answer answer)
    {
        var asked = await AskAsync(site);
        return await site.CompleteAsync(Asked.Code(await asked.SendAsync(answer.For(asked))));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Accepts_a_proof_once(bool encrypts)
    {
        var site = NewTestVerifier(encrypts: encrypts);
        var asked = await AskAsync(site);
        var code = Asked.Code(await asked.SendAsync(new Answer().For(asked)));
        var result = await site.CompleteAsync(code);
        Assert.Equal((ProofFailure.None, new ProvedFact(MdocClaim.AgeOver18, TestVerifier.IssuerId)), (result.Failure, result.Facts.Single()));
        Assert.Equal(ProofFailure.NotAnswered, (await site.CompleteAsync(code)).Failure);
        Assert.Equal(400, (await asked.SendAsync(new Answer().For(asked))).Status);
    }

    [Fact]
    public async Task Accepts_two_facts_from_two_issuers()
    {
        var site = NewTestVerifier();
        var asked = await AskAsync(site, Both);
        var ids = asked.Jwt.Claims.GetProperty("dcql_query").GetProperty("credentials").EnumerateArray().Select(c => c.GetProperty("id").GetString()!).ToArray();
        var reply = await asked.SendAsync(Asked.Token(
            (ids[0], new Answer().For(asked)),
            (ids[1], new Answer { Claim = TestVerifier.Member, Certificate = ClubIssuer }.For(asked))));
        var result = await site.CompleteAsync(Asked.Code(reply), Both);
        Assert.Equal(ProofFailure.None, result.Failure);
        Assert.Equal([TestVerifier.IssuerId, ClubId], result.Facts.Select(f => f.IssuerId));
    }

    [Fact]
    public async Task Answers_as_big_as_real_ones_reach_the_check_and_bigger_ones_do_not()
    {
        var proofs = new StandIn();
        var site = NewTestVerifier(proofs);
        // The padding breaks the stand-in's proof, so InvalidProof shows that every size limit let it through.
        Assert.Equal(ProofFailure.InvalidProof, (await ResultAsync(site, new Answer { Padding = 400_000 })).Failure);
        Assert.Equal(1, proofs.Calls);
        // More than any real proof, but within the limit for the whole body.
        Assert.Equal(ProofFailure.Malformed, (await ResultAsync(NewTestVerifier(proofs, encrypts: false), new Answer { Padding = 525_000 })).Failure);
        Assert.Equal(1, proofs.Calls);
        var asked = await AskAsync(site);
        Assert.Equal(400, (await asked.SendAsync(new Answer { Padding = 700_000 }.For(asked))).Status);
        Assert.Equal(1, proofs.Calls);
    }

    [Fact]
    public async Task Asks_for_the_proof_systems_in_the_form_that_Multipaz_reads()
    {
        var claims = (await AskAsync(NewTestVerifier())).Jwt.Claims;
        var entry = claims.GetProperty("dcql_query").GetProperty("credentials")[0];
        Assert.Equal("mso_mdoc_zk", entry.GetProperty("format").GetString());
        var expected = JsonNode.Parse($$"""
            {"doctype_value":"eu.europa.ec.av.1","zk_system_type":[
              {"id":"{{System7}}","system":"longfellow-libzk-v1","version":7,"num_attributes":1,"block_enc_hash":4151,"block_enc_sig":4096,"circuit_hash":"{{System7[^64..]}}"},
              {"id":"{{System6}}","system":"longfellow-libzk-v1","version":6,"num_attributes":1,"block_enc_hash":4096,"block_enc_sig":2945,"circuit_hash":"{{System6[^64..]}}"}]}
            """);
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(entry.GetProperty("meta").GetRawText())));
        Assert.Equal("""{"mso_mdoc_zk":{"issuerauth_alg_values":[-7]}}""", claims.GetProperty("client_metadata").GetProperty("vp_formats_supported").GetRawText());
    }

    public static TheoryData<string, ProofFailure> BadAnswers => new()
    {
        { "false", ProofFailure.ProfileViolation },
        { "one", ProofFailure.ProfileViolation },
        { "another system", ProofFailure.ProfileViolation },
        { "another claim", ProofFailure.WrongClaim },
        { "relabelled claim", ProofFailure.InvalidProof },
        { "unknown issuer", ProofFailure.UntrustedIssuer },
        { "issuer of another fact", ProofFailure.UntrustedIssuer },
        { "another issuer's key", ProofFailure.InvalidProof },
        { "too old", ProofFailure.NotValidNow },
        { "too new", ProofFailure.NotValidNow },
        { "relabelled time", ProofFailure.InvalidProof },
        { "local time", ProofFailure.Malformed },
        { "error status", ProofFailure.Malformed },
        { "version", ProofFailure.Malformed },
        { "extra in response", ProofFailure.Malformed },
        { "extra in document", ProofFailure.Malformed },
        { "extra in data", ProofFailure.Malformed },
        { "extra in item", ProofFailure.Malformed },
        { "two documents", ProofFailure.Malformed },
        { "two namespaces", ProofFailure.Malformed },
        { "two items", ProofFailure.Malformed },
        { "time without a tag", ProofFailure.Malformed },
        { "time with another tag", ProofFailure.Malformed },
        { "the same field twice", ProofFailure.Malformed },
        { "the same field twice in data", ProofFailure.Malformed },
        { "bytes after the data", ProofFailure.Malformed },
        { "bytes after the response", ProofFailure.Malformed },
    };

    [Theory]
    [MemberData(nameof(BadAnswers))]
    public async Task Refuses(string problem, ProofFailure expected)
    {
        Assert.Equal(ProofFailure.None, (await ResultAsync(NewTestVerifier(), new Answer())).Failure); // The control.
        var extra = Cbor.Text("serial-1");
        var answer = problem switch
        {
            "false" => new Answer { Value = Cbor.False },
            "one" => new Answer { Value = Cbor.Int(1) },
            "another system" => new Answer { SystemId = System7.Replace("_7_", "_8_") },
            "another claim" => new Answer { Claim = TestVerifier.Member, Certificate = ClubIssuer },
            "relabelled claim" => new Answer { ProvedClaim = MdocClaim.AgeOver18 with { Element = "age_over_16" } },
            "unknown issuer" => new Answer { Certificate = NewIssuer() },
            "issuer of another fact" => new Answer { Certificate = ClubIssuer },
            "another issuer's key" => new Answer { ProvedKey = Certificates.Read(ClubIssuer).PublicKey },
            "too old" => new Answer { Time = "2026-12-22T10:24:59Z" },
            "too new" => new Answer { Time = "2026-12-22T10:35:01Z" },
            "relabelled time" => new Answer { ProvedTime = "2026-12-01T10:30:00Z" },
            "local time" => new Answer { Time = "2026-12-22T23:30:00+13:00" },
            "error status" => new Answer { Change = (r, _, _, _) => r.Set("status", Cbor.Int(10)) },
            "version" => new Answer { Change = (r, _, _, _) => r.Set("version", Cbor.Text("1.1")) },
            "extra in response" => new Answer { Change = (r, _, _, _) => r.Set("id", extra) },
            "extra in document" => new Answer { Change = (_, d, _, _) => d.Set("id", extra) },
            "extra in data" => new Answer { Change = (_, _, d, _) => d.Set("id", extra) },
            "extra in item" => new Answer { Change = (_, _, _, i) => i.Set("id", extra) },
            "two documents" => new Answer { Count = (2, 1, 1) },
            "two namespaces" => new Answer { Count = (1, 2, 1) },
            "two items" => new Answer { Count = (1, 1, 2) },
            "time without a tag" => new Answer { Change = (_, _, d, _) => d.Set("timestamp", Cbor.Text("2026-12-22T10:30:00Z")) },
            "time with another tag" => new Answer { Change = (_, _, d, _) => d.Set("timestamp", Cbor.Tag(1, Cbor.Text("2026-12-22T10:30:00Z"))) },
            "the same field twice" => new Answer { Change = (r, _, _, _) => r.AddAgain("status", Cbor.Int(0)) },
            "the same field twice in data" => new Answer { Change = (_, _, d, _) => d.AddAgain("docType", Cbor.Text(MdocClaim.AgeOver18.DocType)) },
            "bytes after the data" => new Answer { AfterData = [0] },
            "bytes after the response" => new Answer { AfterAll = [0] },
            _ => throw new ArgumentException(problem),
        };
        Assert.Equal(expected, (await ResultAsync(NewTestVerifier(), answer)).Failure);
    }

    [Fact]
    public async Task Refuses_a_proof_made_for_another_request()
    {
        var site = NewTestVerifier();
        var first = await AskAsync(site);
        var second = await AskAsync(site);
        var result = await site.CompleteAsync(Asked.Code(await second.SendAsync(new Answer().For(first))));
        Assert.Equal(ProofFailure.InvalidProof, result.Failure);
    }

    [Fact]
    public async Task Refuses_an_ordinary_credential()
    {
        var site = NewTestVerifier();
        var asked = await AskAsync(site);
        var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, TestKeys.Device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        var shown = await DeviceResponse.CreateAsync(credential, TestKeys.Device, asked.Transcript);
        Assert.Equal(ProofFailure.Malformed, (await site.CompleteAsync(Asked.Code(await asked.SendAsync(shown)))).Failure);
    }

    [Fact]
    public async Task Tells_two_issuers_of_the_same_fact_apart()
    {
        var site = NewTestVerifier();
        var other = NewIssuer();
        site.Trust = new([Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18), Trusted(ClubId, other, MdocClaim.AgeOver18)], []);
        Assert.Equal(TestVerifier.IssuerId, (await ResultAsync(site, new Answer())).Facts.Single().IssuerId);
        Assert.Equal(ClubId, (await ResultAsync(site, new Answer { Certificate = other })).Facts.Single().IssuerId);
    }

    private static readonly MdocClaim Staff = MdocClaim.AgeOver18 with { Namespace = "eu.europa.ec.av.1.staff" };
    private static readonly byte[] SiteAsIssuer = Certificates.CreateVerifierAsync(AgeKey, "shop.example", TestKeys.NotBefore, TestKeys.NotAfter).Result;

    /// <summary>
    /// What an app's own trust source could hold. A proof does not say which document type or namespace it came from, so two would let a holder pass one
    /// fact off as another. Two certificates that start together would let an issuer mark people.
    /// </summary>
    public static TheoryData<string> BadTrust => ["two document types", "two namespaces", "a shared key", "an issuer twice", "a certificate for another type",
        "a verifier's certificate", "two certificates that start together", "a lifetime of 0 weeks", "a lifetime of -1 weeks"];

    [Theory]
    [MemberData(nameof(BadTrust))]
    public async Task Refuses_every_proof_when_its_trust_list_has(string problem)
    {
        var good = Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18);
        var proofs = new StandIn();
        var site = NewTestVerifier(proofs);
        site.Trust = new([.. problem switch
        {
            "two document types" => new[] { Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18, TestVerifier.Member) },
            "two namespaces" => [Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18, Staff)],
            "a shared key" => [good, Trusted(ClubId, NewIssuer(AgeKey, TestVerifier.Member.DocType), TestVerifier.Member)],
            "an issuer twice" => [good, Trusted(TestVerifier.IssuerId, ClubIssuer, TestVerifier.Member)],
            "a certificate for another type" => [Trusted(TestVerifier.IssuerId, [AgeIssuer, NewIssuer(docType: TestVerifier.Member.DocType, startWeek: 1)], MdocClaim.AgeOver18)],
            "a verifier's certificate" => [Trusted(TestVerifier.IssuerId, SiteAsIssuer, MdocClaim.AgeOver18)],
            "two certificates that start together" => [Trusted(TestVerifier.IssuerId, [AgeIssuer, NewIssuer(AgeKey)], MdocClaim.AgeOver18)],
            "a lifetime of 0 weeks" => [good with { Issuer = good.Issuer with { LifetimeWeeks = 0 } }],
            "a lifetime of -1 weeks" => [good with { Issuer = good.Issuer with { LifetimeWeeks = -1 } }],
            _ => throw new ArgumentException(problem),
        }], []);
        var certificate = site.Trust.Issuers[0].Issuer.Certificates[0];
        Assert.Equal(ProofFailure.TrustUnavailable, (await ResultAsync(site, new Answer { Certificate = certificate })).Failure);
        Assert.Equal(0, proofs.Calls);
        site.Trust = new([good], []);
        Assert.Equal(ProofFailure.None, (await ResultAsync(site, new Answer())).Failure); // The control.
    }

    [Fact]
    public async Task Another_issuers_broken_certificate_changes_nothing()
    {
        var site = NewTestVerifier();
        // The second holds the bytes of the good issuer's key, but is not a certificate for it.
        site.Trust = new([.. site.Trust.Issuers, Trusted("https://a.example", [1, 2, 3], TestVerifier.Resident), Trusted("https://b.example", [1, .. AgeKey.PublicKey, 3], TestVerifier.Resident)], []);
        Assert.Equal(ProofFailure.None, (await ResultAsync(site, new Answer())).Failure);
    }

    /// <summary>From an app's own trust source. It is never the wallet's fault.</summary>
    [Fact]
    public async Task Says_when_the_trust_source_left_something_out()
    {
        var good = Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18);
        foreach (var bad in new TrustSnapshot?[] { null, new(null!, []), new([null!], []), new([good with { Issuer = null! }], []), new([good with { AllowedClaims = null! }], []),
            new([good with { Issuer = good.Issuer with { Certificates = null! } }], []), new([good with { Issuer = good.Issuer with { IssuerId = null! } }], []),
            new([good with { Issuer = good.Issuer with { Certificates = [null!, AgeIssuer] } }], []) })
        {
            var site = NewTestVerifier();
            site.Trust = bad!;
            Assert.Equal(ProofFailure.TrustUnavailable, (await ResultAsync(site, new Answer())).Failure);
        }
    }

    /// <summary>One bad entry in an app's own trust source must not stop the others, nor be reported as the wallet's fault.</summary>
    [Fact]
    public async Task An_issuer_with_something_missing_does_not_stop_the_others()
    {
        var good = Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18);
        var other = Trusted(ClubId, ClubIssuer, TestVerifier.Member);
        foreach (var bad in new Core.TrustedIssuer?[]
        {
            null, other with { Issuer = null! }, other with { AllowedClaims = null! }, other with { Issuer = other.Issuer with { Certificates = null! } },
            other with { Issuer = other.Issuer with { Certificates = [null!] } }, other with { Issuer = other.Issuer with { IssuerId = null! } }, other with { AllowedClaims = new HashSet<MdocClaim> { null! } },
        })
        {
            foreach (var issuers in new Core.TrustedIssuer[][] { [bad!, good], [good, bad!] })
            {
                var site = NewTestVerifier();
                site.Trust = new(issuers, []);
                Assert.Equal(ProofFailure.None, (await ResultAsync(site, new Answer())).Failure);
            }
        }
    }

    [Fact]
    public async Task A_fact_that_is_missing_from_the_list_is_the_trust_sources_fault()
    {
        var site = NewTestVerifier();
        site.Trust = new([Trusted(TestVerifier.IssuerId, AgeIssuer, MdocClaim.AgeOver18, null!)], []);
        Assert.Equal(ProofFailure.TrustUnavailable, (await ResultAsync(site, new Answer())).Failure);
    }

    /// <summary>The credential's dates are hidden, so the certificate is judged by whether a credential made with it could still be valid: 3 weeks here.</summary>
    [Theory]
    [InlineData(0, true)]
    [InlineData(4, true)] // Replaced this week.
    [InlineData(5, true)]
    [InlineData(6, false)] // The last credential made with it has ended.
    [InlineData(20, false)]
    public async Task Accepts_a_replaced_certificate_only_while_its_credentials_last(int weeksLater, bool isAccepted)
    {
        var next = NewIssuer(startWeek: 4);
        var site = NewTestVerifier();
        site.Trust = new([Trusted(TestVerifier.IssuerId, [next, AgeIssuer], MdocClaim.AgeOver18)], []);
        site.Clock.Now = TestKeys.Now.AddDays(7 * weeksLater);
        var time = site.Clock.Now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
        Assert.Equal(isAccepted ? ProofFailure.None : ProofFailure.UntrustedIssuer, (await ResultAsync(site, new Answer { Time = time })).Failure);
        // The next one is refused until it starts.
        Assert.Equal(weeksLater < 4 ? ProofFailure.UntrustedIssuer : ProofFailure.None, (await ResultAsync(site, new Answer { Time = time, Certificate = next })).Failure);
    }

    /// <summary>One that waits for its token, one that ignores it, and one that never yields its thread.</summary>
    private sealed class Hanging(string kind) : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds => [System7];
        public SemaphoreSlim Started { get; } = new(0);
        public ManualResetEventSlim End { get; } = new();
        public CancellationToken Token { get; private set; }

        public async Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            Token = ct;
            // As a check that stops a process might do. Its error must not reach the app.
            ct.Register(() => throw new IOException("late-failure"));
            Started.Release();
            if (kind == "blocks") End.Wait(TimeSpan.FromMinutes(1), CancellationToken.None);
            else await Task.Delay(TimeSpan.FromMinutes(1), kind == "stops" ? ct : CancellationToken.None);
            return true;
        }
    }

    [Theory]
    [InlineData("stops")]
    [InlineData("ignores")]
    [InlineData("blocks")]
    public async Task Gives_up_on_a_check_that_hangs(string kind)
    {
        var proofs = new Hanging(kind);
        var site = NewTestVerifier(proofs);
        var asked = await AskAsync(site);
        var reply = asked.SendAsync(new Answer().For(asked));
        await proofs.Started.WaitAsync(TimeSpan.FromSeconds(20));
        await Task.Delay(100); // The time limit starts right after the check does.
        site.Clock.Now += TimeSpan.FromSeconds(9);
        await Task.Delay(100);
        Assert.False(reply.IsCompleted);
        Assert.False(proofs.Token.IsCancellationRequested);
        site.Clock.Now += TimeSpan.FromSeconds(2);
        var code = Asked.Code(await reply.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.True(proofs.Token.IsCancellationRequested);
        proofs.End.Set();
        Assert.Equal(ProofFailure.CheckUnavailable, (await site.CompleteAsync(code)).Failure);
    }

    /// <summary>Its timers go off as soon as something has happened.</summary>
    private sealed class NoTime(TimeProvider clock, ManualResetEventSlim after) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            after.Wait(TimeSpan.FromSeconds(20));
            callback(state);
            return clock.CreateTimer(_ => { }, null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>As on a computer so busy that the check's own thread gets no turn for 10 seconds.</summary>
    [Fact]
    public Task A_check_may_be_given_up_before_it_starts() => Task.Run(async () => // So that only the check has a thread that is not shared.
    {
        // Not disposed, and used only once, because .NET ends the whole process if the callback below throws.
        ManualResetEventSlim isHeld = new(), mayGoOn = new();
        var holds = 0;
        // .NET calls this on the check's thread, just before the check.
        var hold = new AsyncLocal<bool>(change =>
        {
            if (!change.ThreadContextChanged || !change.CurrentValue || Thread.CurrentThread.IsThreadPoolThread || Interlocked.Exchange(ref holds, 1) == 1) return;
            isHeld.Set();
            mayGoOn.Wait(TimeSpan.FromMinutes(1));
        });
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var site = NewTestVerifier(new Custom(ct =>
        {
            started.TrySetResult(ct.IsCancellationRequested);
            throw new IOException("Too late.");
        }));
        var busy = new OpenIdVerifier(site.Options, site, site, site.Store, new NoTime(site.Clock, isHeld));
        var asked = await AskAsync(site);
        var form = asked.Form(Asked.Token(("proof", new Answer().For(asked))));

        hold.Value = true;
        var reply = await asked.PostAsync(form, busy).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(isHeld.Wait(TimeSpan.FromSeconds(20)));
        Assert.False(started.Task.IsCompleted);
        Assert.Equal(ProofFailure.CheckUnavailable, (await site.CompleteAsync(Asked.Code(reply))).Failure);

        mayGoOn.Set();
        Assert.True(await started.Task.WaitAsync(TimeSpan.FromSeconds(20)), "It was not told that nobody waits for it.");
    });

    /// <summary>A wallet must not make a site wait once for each fact.</summary>
    [Fact]
    public async Task Two_checks_that_hang_are_given_up_together()
    {
        var proofs = new Hanging("ignores");
        var site = NewTestVerifier(proofs);
        var asked = await AskAsync(site, Both);
        var reply = asked.SendAsync(Asked.Token(("f0", new Answer().For(asked)), ("f1", new Answer { Claim = TestVerifier.Member, Certificate = ClubIssuer }.For(asked))));
        for (var i = 0; i < 2; i++) Assert.True(await proofs.Started.WaitAsync(TimeSpan.FromSeconds(20)), "The second check waited for the first.");
        await Task.Delay(100);
        site.Clock.Now += TimeSpan.FromSeconds(11);
        var code = Asked.Code(await reply.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal(ProofFailure.CheckUnavailable, (await site.CompleteAsync(code, Both)).Failure);
    }

    [Fact]
    public async Task One_bad_proof_of_two_spoils_the_other()
    {
        foreach (var bad in new[] { 0, 1 })
        {
            var site = NewTestVerifier();
            var asked = await AskAsync(site, Both);
            var result = await site.CompleteAsync(Asked.Code(await asked.SendAsync(Asked.Token(
                ("f0", new Answer { ProvedTime = bad == 0 ? "2026-12-01T10:30:00Z" : null }.For(asked)),
                ("f1", new Answer { Claim = TestVerifier.Member, Certificate = ClubIssuer, ProvedTime = bad == 1 ? "2026-12-01T10:30:00Z" : null }.For(asked))))), Both);
            Assert.Equal(ProofFailure.InvalidProof, result.Failure);
            Assert.Empty(result.Facts);
        }
    }

    private sealed class Custom(Func<CancellationToken, Task<bool>> verify) : IZeroKnowledgeProofs
    {
        public Func<IReadOnlyList<string>> Ids { get; set; } = () => [System7];
        public IReadOnlyList<string> SystemIds => Ids();
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => verify(ct);
    }

    /// <summary>A callback that ran 10 seconds after a good proof, and failed, would stop the whole app.</summary>
    [Fact]
    public async Task Does_not_stop_a_check_that_has_ended()
    {
        var calls = 0;
        var site = NewTestVerifier(new Custom(ct =>
        {
            ct.Register(() => Interlocked.Increment(ref calls));
            return Task.FromResult(true);
        }));
        Assert.Equal(ProofFailure.None, (await ResultAsync(site, new Answer())).Failure);
        site.Clock.Now += TimeSpan.FromMinutes(1);
        await Task.Delay(100);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task Hides_the_errors_of_a_check_that_was_given_up()
    {
        var seen = 0;
        void See(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.ToString().Contains("late-failure")) Interlocked.Increment(ref seen);
        }
        TaskScheduler.UnobservedTaskException += See;
        await GiveUpAsync();
        for (var i = 0; i < 5; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20);
        }
        TaskScheduler.UnobservedTaskException -= See;
        Assert.Equal(0, seen);

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static async Task GiveUpAsync()
        {
            var (started, end) = (new SemaphoreSlim(0), new SemaphoreSlim(0));
            var site = NewTestVerifier(new Custom(async ct =>
            {
                ct.Register(() => throw new IOException("late-failure"));
                started.Release();
                await end.WaitAsync(CancellationToken.None);
                throw new IOException("late-failure");
            }));
            var asked = await AskAsync(site);
            var reply = asked.SendAsync(new Answer().For(asked));
            await started.WaitAsync();
            await Task.Delay(100);
            site.Clock.Now += TimeSpan.FromSeconds(11);
            Assert.Equal(200, (await reply.WaitAsync(TimeSpan.FromSeconds(20))).Status);
            end.Release();
            await Task.Delay(100);
        }
    }

    [Fact]
    public async Task Reads_the_list_of_proof_systems_only_once()
    {
        var proofs = new Custom(_ => Task.FromResult(true));
        var site = NewTestVerifier(proofs);
        _ = site.Verifier;
        proofs.Ids = () => throw new IOException("Gone.");
        Assert.Equal(ProofFailure.None, (await ResultAsync(site, new Answer())).Failure);
    }

    /// <summary>The standards require this. The answer is still judged by the fields we know.</summary>
    [Fact]
    public async Task Ignores_unknown_fields_around_the_answer()
    {
        var site = NewTestVerifier(encrypts: false);
        var asked = await AskAsync(site);
        var form = asked.Form(Asked.Token(("proof", new Answer().For(asked))));
        form["extra"] = "1";
        Assert.Equal(ProofFailure.None, (await site.CompleteAsync(Asked.Code(await asked.PostAsync(form)))).Failure);
    }

    [Fact]
    public async Task Refuses_an_issuer_whose_certificate_ended()
    {
        var site = NewTestVerifier();
        var ended = NewIssuer(end: TestKeys.Now);
        site.Trust = new([Trusted(TestVerifier.IssuerId, ended, MdocClaim.AgeOver18)], []);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await ResultAsync(site, new Answer { Certificate = ended })).Failure);
    }

    [Fact]
    public async Task Says_when_the_check_itself_failed() =>
        Assert.Equal(ProofFailure.CheckUnavailable, (await ResultAsync(NewTestVerifier(new StandIn { Failure = new IOException("Gone.") }), new Answer())).Failure);

    /// <summary>Many checks that never yield would otherwise take the threads that the app answers its visitors with.</summary>
    [Fact]
    public async Task A_check_has_its_own_thread()
    {
        var proofs = new Watching();
        Assert.Equal(ProofFailure.None, (await ResultAsync(NewTestVerifier(proofs), new Answer())).Failure);
        Assert.False(proofs.WasOnSharedThread);
    }

    private sealed class Watching : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds => [System7];
        public bool? WasOnSharedThread { get; private set; }
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            WasOnSharedThread = Thread.CurrentThread.IsThreadPoolThread;
            return Task.FromResult(true);
        }
    }

    /// <summary>The visitor has two minutes from the answer, also when the check took a while.</summary>
    [Fact]
    public async Task A_result_lasts_two_minutes_after_a_late_answer_and_a_slow_check()
    {
        var proofs = new Hanging("blocks");
        var site = NewTestVerifier(proofs);
        var asked = await AskAsync(site);
        site.Clock.Now += TimeSpan.FromSeconds(119);
        var reply = asked.SendAsync(new Answer { Time = "2026-12-22T10:31:59Z" }.For(asked));
        await proofs.Started.WaitAsync(TimeSpan.FromSeconds(20));
        site.Clock.Now += TimeSpan.FromSeconds(8);
        proofs.End.Set();
        var code = Asked.Code(await reply.WaitAsync(TimeSpan.FromSeconds(20)));
        site.Clock.Now += TimeSpan.FromSeconds(119);
        Assert.Equal(ProofFailure.None, (await site.CompleteAsync(code)).Failure);
    }

    [Fact]
    public void Does_not_start_without_something_to_check_proofs()
    {
        var site = new TestVerifier();
        site.Options = site.Options with { Proofs = null! };
        Assert.ThrowsAny<ArgumentException>(() => site.Verifier);
        Assert.Throws<ArgumentException>(() => NewTestVerifier(new StandIn { SystemIds = null! }).Verifier);
    }

    [Theory]
    [InlineData()]
    [InlineData("")]
    [InlineData("other-zk_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")]
    [InlineData("longfellow-libzk-v1_7_2_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")]
    [InlineData("longfellow-libzk-v1_7_1_4151_4096_8d07")]
    [InlineData("longfellow-libzk-v1_x_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121")]
    public void Refuses_proof_systems_it_cannot_describe(params string[] ids) =>
        Assert.Throws<ArgumentException>(() => NewTestVerifier(new StandIn { SystemIds = ids }).Verifier);
}
