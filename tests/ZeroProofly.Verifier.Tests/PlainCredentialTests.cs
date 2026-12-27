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
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => inner.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => inner.GetAsync(key, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => inner.TakeAsync(key, ct);

        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
        {
            if (fails) throw new StoreFullException();
            Marks.Add((key, expiresAt));
            return inner.TryMarkUsedAsync(key, expiresAt, ct);
        }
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
            new AnswerChecker(new StaticTrustSource(Trust), Clock, new PretendProofs(), WithStore ? new UsedCredentials(Used, "shop.example") : null)
                .CheckIsoAsync(policy ?? Site.Over18, transcript ?? Transcript, response, relayProtected: true, TestContext.Current.CancellationToken, allowPlain);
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
        var asked = Site.Over18;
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

    [Fact]
    public async Task Remembers_a_credential_only_as_a_hash_until_it_ends()
    {
        var setup = new Setup();
        var response = await ValidAsync();
        Accepted(await setup.CheckAsync(response));
        var (key, expiresAt) = Assert.Single(setup.Used.Marks);
        Assert.Equal((32, Dates.ValidUntil.AddMinutes(5)), (key.Length, expiresAt));
        Assert.True(response.AsSpan().IndexOf(key) < 0);
    }

    [Fact]
    public async Task Never_takes_a_credential_from_our_own_issuers()
    {
        var device = NewDevice();
        var credential = await IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2));
        var setup = new Setup();
        setup.Trust = setup.Trust with { Issuers = [Site.Issuer(Site.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18)] };
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(await ShowAsync(credential, device))).Failure);
        // Nor where nobody with an authority is trusted.
        setup.Trust = Site.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18);
        Assert.Equal(ProofFailure.ProfileViolation, (await setup.CheckAsync(await ShowAsync(credential, device))).Failure);
        Assert.Empty(setup.Used.Marks);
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
