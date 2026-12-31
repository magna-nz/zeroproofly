using System.Security.Cryptography;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;
using Item = ZeroProofly.Testing.AuthorityCredentials.Item;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// A credential shown without a proof, from an issuer with an authority, as the EU's profile allows when a phone cannot make a proof (SPEC.md section 13).
/// Each check has a test that fails without it.
/// </summary>
public class PlainCredentialTests
{
    private const string Ns = "eu.europa.ec.av.1";
    private static readonly MdocClaim Over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };
    private static readonly TestAgeAuthority Eu = new("eu-av:XX:test", new TestClock(TestKeys.Now));
    private static readonly TestAgeAuthority Other = new("eu-av:YY:other", new TestClock(TestKeys.Now));
    private static readonly byte[] Transcript = SessionTranscript.ForIsoBrowserApi("https://shop.example", "info");
    private static readonly ValidityPeriod Dates = AuthorityCredentials.Dates(TestKeys.Now);

    /// <summary>Records the marks, so that a test can see what is kept and for how long.</summary>
    private sealed class MarkStore(ITransactionStore inner, bool fails = false) : ITransactionStore
    {
        public List<(byte[] Key, DateTimeOffset ExpiresAt)> Marks { get; } = [];
        /// <summary>Each runs once, just before a mark, in this order. For what another server does at the same moment.</summary>
        public Queue<Func<Task>> BeforeMarks { get; } = [];
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => inner.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => inner.GetAsync(key, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => inner.TakeAsync(key, ct);

        public async Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
        {
            if (fails) throw new StoreFullException();
            if (BeforeMarks.TryDequeue(out var before)) await before();
            Marks.Add((key, expiresAt));
            return await inner.TryMarkUsedAsync(key, expiresAt, ct);
        }
    }

    /// <summary>An app's own trust source, which nothing checks before an answer.</summary>
    private sealed class OwnSource(TrustSnapshot snapshot) : ITrustSource
    {
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
    }

    private sealed class Revocation(RevocationStatus status) : IRevocationCheck
    {
        public Task<RevocationStatus> CheckAsync(byte[] certificate, byte[]? issuer, CancellationToken ct = default) => Task.FromResult(status);
    }

    private sealed class Setup
    {
        public TestClock Clock { get; } = new(TestKeys.Now);
        public MarkStore Used { get; }
        public List<string> Warnings { get; } = [];
        public TrustSnapshot Trust { get; set; }
        public bool WithStore { get; init; } = true;
        /// <summary>Gives <see cref="Trust"/> as an app's own source would, without the checks of <see cref="StaticTrustSource"/>.</summary>
        public bool Unchecked { get; set; }
        public IZeroKnowledgeProofs Proofs { get; init; } = new PretendProofs();

        public Setup(bool storeFails = false, RevocationStatus revocation = RevocationStatus.NotRevoked)
        {
            Used = new MarkStore(new InMemoryTransactionStore(Clock), storeFails);
            Trust = new TrustSnapshot([], [])
            {
                AuthorityIssuers = [Eu.Issuer(MdocClaim.AgeOver18, Over21)],
                AuthorityChecks = new AuthorityChecks { Store = new InMemoryTransactionStore(Clock), Revocation = new Revocation(revocation), Warn = Warnings.Add },
            };
        }

        public Task<ProofResult> CheckAsync(byte[] response, ProofPolicy? policy = null, byte[]? transcript = null, bool allowPlain = true) =>
            new AnswerChecker(Unchecked ? new OwnSource(Trust) : new StaticTrustSource(Trust), Clock, Proofs, WithStore ? new UsedCredentials(Used, "shop.example") : null)
                .CheckIsoAsync(policy ?? TestVerifier.Over18, transcript ?? Transcript, response, relayProtected: true, TestContext.Current.CancellationToken, allowPlain);
    }

    private static SoftwareSigningKey NewDevice() => new(P256.GeneratePrivateKey());

    private static async Task<byte[]> ShowAsync(byte[] credential, ISigningKey device, byte[]? transcript = null, string? docType = null, bool mac = false, byte[]? deviceNamespaces = null) =>
        AuthorityCredentials.WriteResponse([await AuthorityCredentials.CreateDocumentAsync(credential, device, transcript ?? Transcript, docType, mac, deviceNamespaces)]);

    /// <summary>A credential of <see cref="Eu"/>, shown for our transcript.</summary>
    private static async Task<byte[]> ValidAsync(MdocClaim? claim = null, ValidityPeriod? dates = null)
    {
        var device = NewDevice();
        return await ShowAsync(Eu.CreateCredential(claim ?? MdocClaim.AgeOver18, device.PublicKey, dates ?? Dates), device);
    }

    private static void Accepted(ProofResult result, params MdocClaim[] claims)
    {
        Assert.Equal(ProofFailure.None, result.Failure);
        Assert.Equal(claims.Length > 0 ? claims : [MdocClaim.AgeOver18], result.Facts.Select(f => f.Claim));
        Assert.All(result.Facts, f => Assert.Equal(Eu.IssuerId, f.IssuerId));
    }

    [Fact]
    public async Task Accepts_a_credential_from_a_trusted_authority()
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(await ValidAsync()));
        Assert.Empty(setup.Warnings);
    }

    [Fact]
    public async Task Accepts_one_with_digests_of_other_ages_that_it_does_not_show()
    {
        var device = NewDevice();
        var credential = Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates, hidden: [new Item(Ns, "age_over_21", DigestId: 1), new Item(Ns, "age_over_65", Value: false, DigestId: 2)]);
        Accepted(await new Setup().CheckAsync(await ShowAsync(credential, device)));
    }

    [Fact]
    public async Task Accepts_two_facts_in_two_credentials()
    {
        var both = ProofPolicy.AllOf(MdocClaim.AgeOver18, Over21);
        var (a, b) = (NewDevice(), NewDevice());
        var documents = new[]
        {
            await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(Over21, b.PublicKey, Dates), b, Transcript),
            await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, a.PublicKey, Dates), a, Transcript),
        };
        Accepted(await new Setup().CheckAsync(AuthorityCredentials.WriteResponse(documents), both), MdocClaim.AgeOver18, Over21);
    }

    public static TheoryData<string, ProofFailure> Problems => new()
    {
        { "a wrong digest", ProofFailure.InvalidProof },
        { "another device's signature", ProofFailure.InvalidProof },
        { "another transcript", ProofFailure.InvalidProof },
        { "a damaged issuer signature", ProofFailure.InvalidProof },
        { "expired", ProofFailure.NotValidNow },
        { "not yet valid", ProofFailure.NotValidNow },
        { "an extra element", ProofFailure.ProfileViolation },
        { "a false value", ProofFailure.ProfileViolation },
        { "another element", ProofFailure.WrongClaim },
        { "an untrusted authority", ProofFailure.UntrustedIssuer },
        { "a fact that the authority is not trusted for", ProofFailure.UntrustedIssuer },
        { "a MAC", ProofFailure.ProfileViolation },
        { "elements of the device's own", ProofFailure.ProfileViolation },
        { "another document type inside", ProofFailure.ProfileViolation },
        { "another stated document type", ProofFailure.WrongClaim },
        { "a short random", ProofFailure.ProfileViolation },
        { "an MSO of another version", ProofFailure.ProfileViolation },
        { "another digest algorithm", ProofFailure.ProfileViolation },
        { "dates in the wrong order", ProofFailure.ProfileViolation },
    };

    [Theory, MemberData(nameof(Problems))]
    public async Task Refuses_a_credential_with(string problem, ProofFailure failure)
    {
        var setup = new Setup();
        var device = NewDevice();
        var asked = TestVerifier.Over18;
        byte[] Credential(IReadOnlyList<Item>? disclosed = null, Func<byte[], byte[]>? changeDigest = null, ValidityPeriod? dates = null, MdocClaim? claim = null) =>
            Eu.CreateCredential(claim ?? MdocClaim.AgeOver18, device.PublicKey, dates ?? Dates, disclosed, changeDigest: changeDigest);
        var response = problem switch
        {
            "a wrong digest" => await ShowAsync(Credential(changeDigest: d => TestKeys.Flip(d, 0)), device),
            "another device's signature" => await ShowAsync(Credential(), NewDevice()),
            "another transcript" => await ShowAsync(Credential(), device, SessionTranscript.ForIsoBrowserApi("https://evil.example", "info")),
            "a damaged issuer signature" => await ShowAsync(Damage(Credential()), device),
            "expired" => await ShowAsync(Credential(dates: new(TestKeys.Now.AddDays(-91), TestKeys.Now.AddDays(-91), TestKeys.Now.AddMinutes(-6))), device),
            "not yet valid" => await ShowAsync(Credential(dates: new(TestKeys.Now.AddMinutes(6), TestKeys.Now.AddMinutes(6), TestKeys.Now.AddDays(90))), device),
            "an extra element" => await ShowAsync(Credential([new(Ns, "age_over_18"), new(Ns, "age_over_21", DigestId: 1)]), device),
            "a false value" => await ShowAsync(Credential([new(Ns, "age_over_18", Value: false)]), device),
            "another element" => await ShowAsync(Credential([new(Ns, "age_over_21")]), device),
            "an untrusted authority" => await ShowAsync(Other.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates), device),
            "a fact that the authority is not trusted for" => await AskOver65Async(),
            "a MAC" => await ShowAsync(Credential(), device, mac: true),
            "elements of the device's own" => await ShowAsync(Credential(), device, deviceNamespaces: DeviceElements()),
            "another document type inside" => await ShowAsync(Credential(claim: MdocClaim.AgeOver18 with { DocType = "org.iso.18013.5.1.mDL" }), device, docType: Ns),
            "another stated document type" => await ShowAsync(Credential(), device, docType: "org.iso.18013.5.1.mDL"),
            "a short random" => await ShowAsync(Credential([new(Ns, "age_over_18", Random: new byte[15])]), device),
            "an MSO of another version" => await ShowAsync(AuthorityCredentials.CreateIssuerSigned(Key(), Eu.SignerCertificate, Ns, [new(Ns, "age_over_18")], device.PublicKey, Dates, version: "1.1"), device),
            "another digest algorithm" => await ShowAsync(AuthorityCredentials.CreateIssuerSigned(Key(), Eu.SignerCertificate, Ns, [new(Ns, "age_over_18")], device.PublicKey, Dates, digestAlgorithm: "SHA-384"), device),
            "dates in the wrong order" => await ShowAsync(Credential(dates: new(TestKeys.Now.AddMinutes(4), TestKeys.Now.AddMinutes(4), TestKeys.Now.AddMinutes(-4))), device),
            _ => throw new ArgumentException(problem),
        };
        var result = await setup.CheckAsync(response, asked);
        Assert.Equal((failure, 0), (result.Failure, result.Facts.Count));
        Assert.Empty(setup.Used.Marks); // Nothing that was refused is remembered.

        async Task<byte[]> AskOver65Async()
        {
            asked = ProofPolicy.Require(MdocClaim.AgeOver18 with { Element = "age_over_65" });
            return await ShowAsync(Credential([new(Ns, "age_over_65")]), device);
        }
    }

    /// <summary>The issuer's key, for the cases whose MSO <see cref="TestAgeAuthority"/> would not write. Read through reflection, because only tests need it.</summary>
    private static ECDsa Key() => (ECDsa)typeof(TestAgeAuthority).GetField("_signerKey", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(Eu)!;

    /// <summary>The last byte of the issuer's signature changed.</summary>
    private static byte[] Damage(byte[] credential)
    {
        var signature = IssuerSignature(credential);
        var index = credential.AsSpan().IndexOf(signature);
        return TestKeys.Flip(credential, index + signature.Length - 1);
    }

    private static byte[] IssuerSignature(byte[] credential)
    {
        var reader = new System.Formats.Cbor.CborReader(credential);
        reader.ReadStartMap();
        while (reader.ReadTextString() != "issuerAuth") reader.SkipValue();
        reader.ReadStartArray();
        reader.SkipValue();
        reader.SkipValue();
        reader.SkipValue();
        return reader.ReadByteString();
    }

    private static byte[] DeviceElements()
    {
        var writer = new System.Formats.Cbor.CborWriter();
        writer.WriteStartMap(1);
        writer.WriteTextString(Ns);
        writer.WriteStartMap(1);
        writer.WriteTextString("age_over_18");
        writer.WriteBoolean(true);
        writer.WriteEndMap();
        writer.WriteEndMap();
        return [0xd8, 0x18, .. Cbor.Bytes(writer.Encode())];
    }

    [Fact]
    public async Task Refuses_a_second_use_of_the_same_credential_even_with_a_new_signature()
    {
        var setup = new Setup();
        var device = NewDevice();
        var credential = Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates);
        Accepted(await setup.CheckAsync(await ShowAsync(credential, device)));
        var other = SessionTranscript.ForIsoBrowserApi("https://shop.example", "another request");
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(await ShowAsync(credential, device, other), transcript: other)).Failure);
        Accepted(await setup.CheckAsync(await ValidAsync())); // (control) Another credential of the same batch.
    }

    /// <summary>Anyone can write an ECDSA signature again as (r, n - s). It still holds, so the credential's bytes differ, but it is the same credential.</summary>
    [Fact]
    public async Task Refuses_a_second_use_with_the_issuers_signature_written_again()
    {
        var device = NewDevice();
        var credential = Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates);
        var signature = IssuerSignature(credential);
        var n = System.Numerics.BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", System.Globalization.NumberStyles.HexNumber);
        var s = (n - new System.Numerics.BigInteger(signature.AsSpan(32), isUnsigned: true, isBigEndian: true)).ToByteArray(isUnsigned: true, isBigEndian: true);
        var again = credential.ToArray();
        var at = credential.AsSpan().IndexOf(signature) + 32;
        again.AsSpan(at, 32).Clear();
        s.CopyTo(again, at + 32 - s.Length);
        Assert.NotEqual(credential, again);

        Accepted(await new Setup().CheckAsync(await ShowAsync(again, device))); // (control) It holds.
        var setup = new Setup();
        Accepted(await setup.CheckAsync(await ShowAsync(credential, device)));
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(await ShowAsync(again, device))).Failure);
    }

    [Fact]
    public async Task Remembers_a_credential_only_as_a_hash_until_it_ends()
    {
        var setup = new Setup();
        var response = await ValidAsync();
        Accepted(await setup.CheckAsync(response));
        var (key, expiresAt) = Assert.Single(setup.Used.Marks);
        Assert.Equal((32, Dates.ValidUntil.AddMinutes(5).AddDays(1)), (key.Length, expiresAt));
        Assert.True(response.AsSpan().IndexOf(key) < 0);
    }

    /// <summary>The list can go out of date between the request, which allowed a credential, and the answer.</summary>
    [Fact]
    public async Task Without_the_authorities_list_nobody_can_say_that_its_issuer_is_not_trusted()
    {
        var ours = TestVerifier.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18);
        var setup = new Setup { Unchecked = true, Trust = ours with { AuthoritiesUnavailableFor = new HashSet<MdocClaim> { MdocClaim.AgeOver18 } } };
        Assert.Equal(ProofFailure.TrustUnavailable, (await setup.CheckAsync(await ValidAsync())).Failure);
        // Never one of ours, listed or a stranger's.
        var device = NewDevice();
        var weekly = await ShowAsync(await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2)), device);
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(weekly)).Failure);
        setup.Trust = setup.Trust with { Issuers = [] };
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(weekly)).Failure);
        setup.Trust = ours with { AuthoritiesUnavailableFor = new HashSet<MdocClaim> { MdocClaim.AgeOver18 with { Element = "age_over_21" } } }; // Only for another age.
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(await ValidAsync())).Failure);
        setup.Trust = ours; // (control) Where no such list is missing.
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(await ValidAsync())).Failure);
        Assert.Empty(setup.Used.Marks);
    }

    [Fact]
    public async Task Never_takes_a_credential_from_our_own_issuers()
    {
        var device = NewDevice();
        var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        var setup = new Setup();
        setup.Trust = setup.Trust with { Issuers = [TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18)] };
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(await ShowAsync(credential, device))).Failure);
        // Nor where nobody with an authority is trusted.
        setup.Trust = TestVerifier.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18);
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(await ShowAsync(credential, device))).Failure);
        Assert.Empty(setup.Used.Marks);
    }

    /// <summary>
    /// Also where our own issuer's entry is broken, so that it cannot say that it lists the certificate, and an authority's issuer lists the same one. The key
    /// is still ours.
    /// </summary>
    [Fact]
    public async Task Never_takes_a_credential_from_a_broken_entry_of_our_own_issuers()
    {
        var device = NewDevice();
        var response = await ShowAsync(await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2)), device);
        var own = TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18);
        var authority = new AuthorityIssuer(Eu.IssuerId, new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, [TestKeys.IssuerCertificate]);
        foreach (var broken in new[] { own with { AllowedClaims = null! }, own with { Issuer = own.Issuer with { IssuerId = null! } } })
        {
            var setup = new Setup { Unchecked = true };
            setup.Trust = setup.Trust with { Issuers = [broken], AuthorityIssuers = [authority] };
            Assert.Equal(ProofFailure.TrustUnavailable, (await setup.CheckAsync(response)).Failure);
            Assert.Empty(setup.Used.Marks);
            setup.Trust = setup.Trust with { Issuers = [] }; // (control) Nothing else refuses it.
            Accepted(await setup.CheckAsync(response));
        }
    }

    /// <summary>A certificate that an app's own trust source left empty is not the wallet's fault, and stops nobody else.</summary>
    [Fact]
    public async Task A_missing_certificate_of_our_own_issuers_changes_nothing()
    {
        var setup = new Setup { Unchecked = true };
        setup.Trust = setup.Trust with { Issuers = [TestVerifier.Issuer(TestVerifier.IssuerId, [null!], MdocClaim.AgeOver18)] };
        Accepted(await setup.CheckAsync(await ValidAsync()));
    }

    /// <summary>Both answers look before either marks. The mark itself is atomic, so exactly one is accepted.</summary>
    [Fact]
    public async Task Accepts_a_credential_once_when_two_answers_show_it_at_the_same_moment()
    {
        var setup = new Setup();
        var response = await ValidAsync();
        ProofResult? other = null;
        setup.Used.BeforeMarks.Enqueue(async () => other = await setup.CheckAsync(response));
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(response)).Failure);
        Accepted(other!);
    }

    /// <summary>What SPEC.md section 7 says of the store, which is atomic for one key only: each uses one up, so both are refused, and neither is accepted twice.</summary>
    [Fact]
    public async Task Refuses_both_of_two_answers_that_mark_the_same_two_credentials_in_another_order_at_the_same_moment()
    {
        var setup = new Setup();
        var used = new UsedCredentials(setup.Used, "shop.example");
        var (a, b) = (new UsedMark("AB", TestKeys.Now.AddDays(1)), new UsedMark("CD", TestKeys.Now.AddDays(1)));
        var (halfWay, goOn) = (new TaskCompletionSource(), new TaskCompletionSource());
        Task? second = null;
        setup.Used.BeforeMarks.Enqueue(() => // The first answer has looked for both, and marks neither yet.
        {
            second = PlainChecker.MarkUsedAsync(used, [b, a], default);
            return halfWay.Task;
        });
        setup.Used.BeforeMarks.Enqueue(() => Task.CompletedTask); // The second marks its first,
        setup.Used.BeforeMarks.Enqueue(() => // and waits before its other.
        {
            halfWay.SetResult();
            return goOn.Task;
        });
        var first = await Assert.ThrowsAsync<FailedException>(() => PlainChecker.MarkUsedAsync(used, [a, b], default));
        goOn.SetResult();
        Assert.Equal((ProofFailure.AlreadyUsed, ProofFailure.AlreadyUsed), (first.Failure, (await Assert.ThrowsAsync<FailedException>(() => second!)).Failure));
    }

    [Fact]
    public async Task Is_refused_where_the_request_asked_for_a_proof_or_nobody_with_an_authority_is_trusted()
    {
        var setup = new Setup();
        Assert.Equal(ProofFailure.Malformed, (await setup.CheckAsync(await ValidAsync(), allowPlain: false)).Failure);
        setup.Trust = new TrustSnapshot([], []);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(await ValidAsync())).Failure);
    }

    [Fact]
    public async Task Is_refused_if_it_cannot_be_remembered()
    {
        Assert.Equal(ProofFailure.CheckUnavailable, (await new Setup(storeFails: true).CheckAsync(await ValidAsync())).Failure);
        Assert.Equal(ProofFailure.CheckUnavailable, (await new Setup { WithStore = false }.CheckAsync(await ValidAsync())).Failure);
    }

    [Fact]
    public async Task Follows_the_authority_rules_for_revocation()
    {
        Assert.Equal(ProofFailure.UntrustedIssuer, (await new Setup(revocation: RevocationStatus.Revoked).CheckAsync(await ValidAsync())).Failure);
        var unknown = new Setup(revocation: RevocationStatus.Unknown);
        Accepted(await unknown.CheckAsync(await ValidAsync()));
        Assert.Contains("is unknown", Assert.Single(unknown.Warnings));
    }

    /// <summary>No signature covers the namespaces, so a wallet could add an empty one, which would tell the site something.</summary>
    [Fact]
    public async Task Refuses_an_extra_empty_namespace()
    {
        var device = NewDevice();
        var credential = CborNode.Decode(Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates));
        Accepted(await new Setup().CheckAsync(await ShowAsync(credential.Encode(), device))); // (control) Read and written again, it is the same.
        var namespaces = credential.Children[credential.Keys.FindIndex(k => k.AsSpan().SequenceEqual(Cbor.Text("nameSpaces")))];
        namespaces.Keys.Add(Cbor.Text("org.example.1"));
        namespaces.Children.Add(CborNode.Decode(Cbor.List()));
        Assert.Equal(ProofFailure.ProfileViolation, (await new Setup().CheckAsync(await ShowAsync(credential.Encode(), device))).Failure);
    }

    /// <summary>For a count that cannot be made, which is refused with <see cref="AuthorityChecks.BlockAboveLimit"/>.</summary>
    private sealed class BrokenStore : ITransactionStore
    {
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => throw new StoreFullException();
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => throw new StoreFullException();
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => throw new StoreFullException();
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => throw new StoreFullException();
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => throw new StoreFullException();
    }

    /// <summary>The mark is the last step, so a credential that the count refused can be used once it no longer does.</summary>
    [Fact]
    public async Task Is_not_used_up_when_the_count_refuses_it()
    {
        var setup = new Setup();
        var working = setup.Trust.AuthorityChecks!;
        setup.Trust = setup.Trust with { AuthorityChecks = new AuthorityChecks { Store = new BrokenStore(), BlockAboveLimit = true, Warn = setup.Warnings.Add } };
        var response = await ValidAsync();
        Assert.Equal(ProofFailure.TrustUnavailable, (await setup.CheckAsync(response)).Failure);
        Assert.Empty(setup.Used.Marks);
        setup.Trust = setup.Trust with { AuthorityChecks = working };
        Accepted(await setup.CheckAsync(response));
    }

    /// <summary>Every fact first, then the marks, so that a refused answer uses up none of its credentials.</summary>
    [Fact]
    public async Task Uses_up_no_credential_of_an_answer_with_another_fact_refused()
    {
        var setup = new Setup();
        var both = ProofPolicy.AllOf(MdocClaim.AgeOver18, Over21);
        var (a, b) = (NewDevice(), NewDevice());
        var good = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, a.PublicKey, Dates), a, Transcript);
        var bad = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(Over21, b.PublicKey, Dates), b, SessionTranscript.ForIsoBrowserApi("https://evil.example", "info"));
        Assert.Equal(ProofFailure.InvalidProof, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([good, bad]), both)).Failure);
        Assert.Empty(setup.Used.Marks);
        Accepted(await setup.CheckAsync(AuthorityCredentials.WriteResponse([good])));
    }

    /// <summary>Also where the other fact is a proof: one that fails uses up nothing either.</summary>
    [Fact]
    public async Task Fails_the_whole_answer_if_any_mark_fails()
    {
        var setup = new Setup();
        var both = ProofPolicy.AllOf(MdocClaim.AgeOver18, Over21);
        var (a, b) = (NewDevice(), NewDevice());
        var used = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(Over21, b.PublicKey, Dates), b, Transcript);
        Accepted(await setup.CheckAsync(AuthorityCredentials.WriteResponse([used]), ProofPolicy.Require(Over21)), Over21);
        var fresh = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, a.PublicKey, Dates), a, Transcript);
        var result = await setup.CheckAsync(AuthorityCredentials.WriteResponse([fresh, used]), both);
        Assert.Equal((ProofFailure.AlreadyUsed, 0), (result.Failure, result.Facts.Count));
        // Looked for before any was marked, so the fresh one is still unused.
        Accepted(await setup.CheckAsync(AuthorityCredentials.WriteResponse([fresh])));
    }

    /// <summary>A zero-knowledge proof of our own issuer's, for another fact in the same answer.</summary>
    private static async Task<byte[]> ProveMemberAsync(DateTimeOffset now, byte[]? transcript = null)
    {
        var device = NewDevice();
        var credential = await IssuerSigned.CreateAsync(TestVerifier.Club, TestVerifier.Member, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        var proof = await DeviceResponse.CreateAsync(credential, device, PretendProofs.Bind(transcript ?? Transcript, PretendProofs.Format(now), TestVerifier.Member.DocType));
        return PretendProofs.WriteDocument(proof, TestVerifier.Member, TestVerifier.Club.CertificateDer, now, requestId: 1);
    }

    private static readonly ProofPolicy AgeAndMember = ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member);

    private static Setup WithMembers(IZeroKnowledgeProofs? proofs = null)
    {
        var setup = proofs is null ? new Setup() : new Setup { Proofs = proofs };
        setup.Trust = setup.Trust with { Issuers = [TestVerifier.Issuer(TestVerifier.ClubId, [TestVerifier.Club.CertificateDer], TestVerifier.Member)] };
        return setup;
    }

    [Fact]
    public async Task Uses_up_no_credential_of_an_answer_whose_proof_fails()
    {
        var setup = WithMembers();
        var device = NewDevice();
        var plain = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates), device, Transcript);
        var badProof = await ProveMemberAsync(setup.Clock.Now, SessionTranscript.ForIsoBrowserApi("https://evil.example", "info"));
        Assert.NotEqual(ProofFailure.None, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([plain], [badProof]), AgeAndMember)).Failure);
        Assert.Empty(setup.Used.Marks);
        var result = await setup.CheckAsync(AuthorityCredentials.WriteResponse([plain], [await ProveMemberAsync(setup.Clock.Now)]), AgeAndMember);
        Assert.Equal(ProofFailure.None, result.Failure);
        Assert.Equal([MdocClaim.AgeOver18, TestVerifier.Member], result.Facts.Select(f => f.Claim));
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([plain]))).Failure);
    }

    /// <summary>At the last moment that it is accepted, a credential is still marked, so that a second use at that moment is refused.</summary>
    [Fact]
    public async Task Refuses_a_second_use_at_the_last_moment_it_is_accepted()
    {
        var setup = new Setup();
        var device = NewDevice();
        var credential = Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, new(TestKeys.Now.AddDays(-1), TestKeys.Now.AddDays(-1), TestKeys.Now.AddMinutes(-5)));
        Accepted(await setup.CheckAsync(await ShowAsync(credential, device)));
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(await ShowAsync(credential, device))).Failure);
    }

    /// <summary>Takes a while, as a real proof can, so that the credential beside it is marked later than it was checked.</summary>
    private sealed class SlowProofs(TimeSpan delay) : IZeroKnowledgeProofs
    {
        private readonly PretendProofs _inner = new();
        public TestClock? Clock { get; set; }
        public IReadOnlyList<string> SystemIds => _inner.SystemIds;

        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            Clock!.Now += delay;
            return _inner.VerifyAsync(proof, ct);
        }
    }

    [Fact]
    public async Task A_late_mark_still_outlasts_every_time_the_credential_is_accepted()
    {
        var slow = new SlowProofs(TimeSpan.FromSeconds(9)); // Within the time that a proof is given.
        var setup = WithMembers(slow);
        slow.Clock = setup.Clock;
        var device = NewDevice();
        // Accepted for 5 more seconds, and checked in time, but marked after that.
        var validUntil = TestKeys.Now.AddMinutes(-5).AddSeconds(5);
        var credential = Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, new(TestKeys.Now.AddDays(-1), TestKeys.Now.AddDays(-1), validUntil));
        var plain = await AuthorityCredentials.CreateDocumentAsync(credential, device, Transcript);
        var start = setup.Clock.Now;
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([plain], [await ProveMemberAsync(start)]), AgeAndMember)).Failure);
        Assert.Equal(start.AddSeconds(9), setup.Clock.Now); // (control) Marked late.
        Assert.Equal(validUntil.AddMinutes(5).AddDays(1), Assert.Single(setup.Used.Marks).ExpiresAt);
        setup.Clock.Now = start; // Another server, whose clock is behind.
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([plain]))).Failure);
    }

    /// <summary>One credential, known by the bytes that its issuer signed, is marked once, for the longest of its times.</summary>
    [Fact]
    public async Task Marks_one_credential_once_for_the_longest_time()
    {
        var setup = new Setup();
        var used = new UsedCredentials(setup.Used, "shop.example");
        await PlainChecker.MarkUsedAsync(used, [new UsedMark("AB", TestKeys.Now.AddDays(1)), new UsedMark("AB", TestKeys.Now.AddDays(3)), new UsedMark("CD", TestKeys.Now.AddDays(2))], default);
        Assert.Equal([TestKeys.Now.AddDays(3), TestKeys.Now.AddDays(2)], setup.Used.Marks.Select(m => m.ExpiresAt));
    }

    /// <summary>One credential shown for two of its elements, in one answer, is one use.</summary>
    [Fact]
    public async Task Counts_one_credential_for_two_facts_of_one_answer_as_one_use()
    {
        var setup = new Setup();
        var device = NewDevice();
        var (over18, over21) = (new Item(Ns, "age_over_18", Random: new byte[16]), new Item(Ns, "age_over_21", DigestId: 1, Random: Enumerable.Repeat((byte)1, 16).ToArray()));
        var first = AuthorityCredentials.CreateIssuerSigned(Key(), Eu.SignerCertificate, Ns, [over18], device.PublicKey, Dates, hidden: [over21]);
        var second = AuthorityCredentials.CreateIssuerSigned(Key(), Eu.SignerCertificate, Ns, [over21], device.PublicKey, Dates, hidden: [over18]);
        Assert.Equal(IssuerSigned.Parse(first).SignedPayload.ToArray(), IssuerSigned.Parse(second).SignedPayload.ToArray()); // (control) The same credential.
        var documents = new[] { await AuthorityCredentials.CreateDocumentAsync(first, device, Transcript), await AuthorityCredentials.CreateDocumentAsync(second, device, Transcript) };
        Accepted(await setup.CheckAsync(AuthorityCredentials.WriteResponse(documents), ProofPolicy.AllOf(MdocClaim.AgeOver18, Over21)), MdocClaim.AgeOver18, Over21);
        Assert.Single(setup.Used.Marks);
        Assert.Equal(ProofFailure.AlreadyUsed, (await setup.CheckAsync(await ShowAsync(first, device))).Failure);
    }

    public static TheoryData<string> DeviceSignatures => ["an attached payload", "ES384"];

    /// <summary>ISO 18013-5 says that the payload is left out, and the EU's profile allows ES256 only.</summary>
    [Theory, MemberData(nameof(DeviceSignatures))]
    public async Task Refuses_a_device_signature_that_breaks_the_profile(string problem)
    {
        var device = NewDevice();
        var node = CborNode.Decode(await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates), device, Transcript));
        var signature = node.All().Single(n => n.Path == "/deviceSigned/deviceAuth/deviceSignature");
        if (problem == "ES384") signature.Children[0].Become([0x44, 0xa1, 0x01, 0x38, 0x22]);
        else signature.Children[2].Become([0x41, 0x00]);
        var setup = new Setup();
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(AuthorityCredentials.WriteResponse([node.Encode()]))).Failure);
        Assert.Empty(setup.Used.Marks);
    }

    [Fact]
    public async Task Refuses_a_document_with_a_field_of_its_own()
    {
        var device = NewDevice();
        var document = await AuthorityCredentials.CreateDocumentAsync(Eu.CreateCredential(MdocClaim.AgeOver18, device.PublicKey, Dates), device, Transcript);
        var node = CborNode.Decode(document);
        node.Keys.Add(Cbor.Text("errors"));
        node.Children.Add(CborNode.Decode(Cbor.Map()));
        Assert.Equal(ProofFailure.ProfileViolation, (await new Setup().CheckAsync(AuthorityCredentials.WriteResponse([node.Encode()]))).Failure);
    }
}
