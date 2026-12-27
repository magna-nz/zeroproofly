using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;

namespace ZeroProofly.Verifier.Tests;

/// <summary>Issuers whose document signing certificates come from an authority, as on the EU's age verification list (SPEC.md section 4).</summary>
public class AuthorityIssuerTests
{
    private const string System7 = "longfellow-libzk-v1_7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121";
    private const string EuId = "eu-av:EU:test";
    private static readonly byte[] Transcript = [.. Enumerable.Range(0, 44).Select(i => (byte)i)];
    private static readonly X509Certificate2 Ca = TestAuthority.Authority();
    private static readonly X509Certificate2 Ds = TestAuthority.Signer(Ca);
    private static readonly MdocClaim Over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };

    /// <summary>Says whether the mathematics holds, and remembers which keys it was asked about.</summary>
    private sealed class Proofs : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = [System7];
        public bool Holds { get; init; } = true;
        public List<byte[]> Keys { get; } = [];

        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            Keys.Add(proof.IssuerKey);
            return Task.FromResult(Holds);
        }
    }

    private sealed class Revocation(RevocationStatus status, Exception? failure = null) : IRevocationCheck
    {
        public List<(byte[] Certificate, byte[]? Issuer)> Asked { get; } = [];

        public Task<RevocationStatus> CheckAsync(byte[] certificate, byte[]? issuer, CancellationToken ct = default)
        {
            Asked.Add((certificate, issuer));
            return failure is null ? Task.FromResult(status) : Task.FromException<RevocationStatus>(failure);
        }
    }

    /// <summary>An app's own trust source, which nothing checks before a proof.</summary>
    private sealed class OwnSource(TrustSnapshot snapshot) : ITrustSource
    {
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
    }

    /// <summary>Keeps every call, so that a test can see what is kept about visitors.</summary>
    private sealed class RecordingStore(ITransactionStore inner, bool fails = false) : ITransactionStore
    {
        public List<(byte[] Owner, byte[] Key, byte[] Value, DateTimeOffset ExpiresAt, int OwnerLimit)> Added { get; } = [];

        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
        {
            if (fails) throw new StoreFullException();
            Added.Add((owner, key, value, expiresAt, ownerLimit));
            return inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
        }

        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => inner.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => fails ? throw new StoreFullException() : inner.GetAsync(key, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => inner.TakeAsync(key, ct);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => inner.TryMarkUsedAsync(key, expiresAt, ct);
    }

    private sealed class Setup
    {
        public TestClock Clock { get; } = new(TestKeys.Now);
        public RecordingStore Store { get; }
        public List<string> Warnings { get; } = [];
        public Proofs Proofs { get; init; } = new();
        public AuthorityChecks Checks { get; set; }

        public Setup(bool storeFails = false)
        {
            Store = new RecordingStore(new InMemoryTransactionStore(Clock), storeFails);
            Checks = new AuthorityChecks { Store = Store, Revocation = new Revocation(RevocationStatus.NotRevoked), Warn = Warnings.Add };
        }

        public TrustSnapshot Trust(params AuthorityIssuer[] issuers) => new TrustSnapshot([], []) { AuthorityIssuers = issuers, AuthorityChecks = Checks };

        public Task<ProofResult> CheckAsync(byte[] certificate, params AuthorityIssuer[] issuers) => CheckAsync(new StaticTrustSource(Trust(issuers)), certificate);

        public Task<ProofResult> CheckAsync(ITrustSource source, byte[] certificate, MdocClaim? claim = null, string? time = null)
        {
            var asked = claim ?? MdocClaim.AgeOver18;
            var at = time ?? Clock.Now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
            return new AnswerChecker(source, Clock, Proofs).CheckIsoAsync(ProofPolicy.Require(asked), Transcript, Response(certificate, asked, at), relayProtected: true, TestContext.Current.CancellationToken);
        }
    }

    private static AuthorityIssuer Issuer(string id, params byte[][] anchors) => new(id, new HashSet<MdocClaim> { MdocClaim.AgeOver18, Over21 }, anchors);
    private static AuthorityIssuer Eu(params X509Certificate2[] anchors) => Issuer(EuId, [.. anchors.Select(a => a.Der())]);

    private static byte[] Response(byte[] certificate, MdocClaim claim, string time)
    {
        var item = new Fields().Set("elementIdentifier", Cbor.Text(claim.Element)).Set("elementValue", Cbor.True);
        var data = new Fields().Set("zkSystemId", Cbor.Text(System7)).Set("docType", Cbor.Text(claim.DocType)).Set("timestamp", Cbor.Date(time))
            .Set("msoX5chain", Cbor.Bytes(certificate)).Set("issuerSigned", Cbor.Map((Cbor.Text(claim.Namespace), Cbor.List(item.Encode()))));
        var document = new Fields().Set("proof", Cbor.Bytes([1, 2, 3])).Set("documentData", Cbor.Embedded(data.Encode()));
        return new Fields().Set("version", Cbor.Text("1.0")).Set("status", Cbor.Int(0)).Set("zkDocuments", Cbor.List(document.Encode())).Encode();
    }

    private static void Accepted(ProofResult result, Setup setup, X509Certificate2 signer, string id = EuId)
    {
        Assert.Equal((ProofFailure.None, id), (result.Failure, Assert.Single(result.Facts).IssuerId));
        Assert.Equal(signer.PublicKey(), setup.Proofs.Keys[^1]);
    }

    private static void Refused(ProofResult result, Setup setup, ProofFailure failure = ProofFailure.UntrustedIssuer)
    {
        Assert.Equal((failure, 0), (result.Failure, result.Facts.Count));
        Assert.Empty(setup.Proofs.Keys); // Refused before the mathematics.
    }

    [Fact]
    public async Task Accepts_a_certificate_that_a_listed_authority_signed()
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
    }

    [Fact]
    public async Task Accepts_a_listed_certificate_that_is_not_an_authority_as_exactly_itself()
    {
        var setup = new Setup();
        var selfSigned = TestAuthority.SelfSigned();
        Accepted(await setup.CheckAsync(selfSigned.Der(), Eu(selfSigned)), setup, selfSigned);
        // As Denmark's: signed by a commercial authority that is not listed.
        var commercial = TestAuthority.Authority("Commercial CA");
        var listed = TestAuthority.Signer(commercial, "Listed DS");
        Accepted(await setup.CheckAsync(listed.Der(), Eu(listed)), setup, listed);
    }

    [Fact]
    public async Task Never_trusts_the_issuer_of_a_listed_certificate()
    {
        var setup = new Setup();
        var commercial = TestAuthority.Authority("Commercial CA");
        var listed = TestAuthority.Signer(commercial, "Listed DS");
        var other = TestAuthority.Signer(commercial, "Someone else's DS");
        Refused(await setup.CheckAsync(other.Der(), Eu(listed)), setup);
        Refused(await setup.CheckAsync(TestAuthority.Signer(listed, "Signed by the listed DS").Der(), Eu(listed)), setup);
    }

    [Fact]
    public async Task Refuses_a_certificate_with_another_certificate_between()
    {
        var setup = new Setup();
        var intermediate = TestAuthority.Authority("Intermediate CA", signedBy: Ca);
        Refused(await setup.CheckAsync(TestAuthority.Signer(intermediate).Der(), Eu(Ca)), setup);
        Refused(await setup.CheckAsync(intermediate.Der(), Eu(Ca)), setup); // An authority cannot sign proofs itself.
        Refused(await setup.CheckAsync(Ca.Der(), Eu(Ca)), setup);
    }

    [Fact]
    public async Task Refuses_a_certificate_from_another_authority_with_the_same_name()
    {
        var setup = new Setup();
        var impostor = TestAuthority.Authority(); // Also "Test CA".
        Assert.Equal(Ca.SubjectName.RawData, impostor.SubjectName.RawData);
        Refused(await setup.CheckAsync(TestAuthority.Signer(impostor).Der(), Eu(Ca)), setup);
    }

    public static TheoryData<string> BadSigners => ["expired", "not yet valid", "RSA", "P-384", "signed with SHA-384", "no digitalSignature", "unknown critical extension",
        "critical purpose of another kind", "listed RSA", "damaged signature", "not DER", "trailing bytes"];

    [Theory, MemberData(nameof(BadSigners))]
    public async Task Refuses_a_document_signing_certificate_that(string problem)
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds); // The control.
        setup.Proofs.Keys.Clear();
        using var rsa = RSA.Create(2048);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var listedRsa = TestAuthority.SelfSigned(key: rsa);
        var certificate = problem switch
        {
            "expired" => TestAuthority.Signer(Ca, notAfter: TestKeys.Now.AddSeconds(-1)).Der(),
            "not yet valid" => TestAuthority.Signer(Ca, notBefore: TestKeys.Now.AddSeconds(1)).Der(),
            "RSA" => TestAuthority.Signer(Ca, key: rsa).Der(),
            "P-384" => TestAuthority.Signer(Ca, key: p384).Der(),
            "signed with SHA-384" => TestAuthority.Signer(Ca, hash: HashAlgorithmName.SHA384).Der(),
            "no digitalSignature" => TestAuthority.Signer(Ca, usage: X509KeyUsageFlags.KeyAgreement).Der(),
            "unknown critical extension" => TestAuthority.Signer(Ca, extra: [new X509Extension("1.2.3.4.5", [0x05, 0x00], critical: true)]).Der(),
            "critical purpose of another kind" => TestAuthority.Signer(Ca, extra: [new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: true)]).Der(),
            "listed RSA" => listedRsa.Der(),
            "damaged signature" => TestKeys.Flip(Ds.Der(), Ds.Der().Length - 2),
            "not DER" => Lengthened(Ds.Der()),
            "trailing bytes" => [.. Ds.Der(), 0],
            _ => throw new ArgumentException(problem),
        };
        Refused(await setup.CheckAsync(certificate, Eu(Ca), Issuer("eu-av:EU:rsa", listedRsa.Der())), setup);
    }

    /// <summary>The outer length written with one more byte than it needs.</summary>
    private static byte[] Lengthened(byte[] der)
    {
        Assert.Equal(0x82, der[1]);
        return [0x30, 0x83, 0x00, der[2], der[3], .. der[4..]];
    }

    [Fact]
    public async Task Accepts_a_certificate_without_key_usage_or_with_the_mdoc_purpose()
    {
        var setup = new Setup();
        var plain = TestAuthority.Signer(Ca, usage: null);
        Accepted(await setup.CheckAsync(plain.Der(), Eu(Ca)), setup, plain);
        var mdoc = TestAuthority.Signer(Ca, extra: [new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], critical: true)]);
        Accepted(await setup.CheckAsync(mdoc.Der(), Eu(Ca)), setup, mdoc);
    }

    public static TheoryData<string> BadAuthorities => ["expired", "not yet valid", "without keyCertSign"];

    [Theory, MemberData(nameof(BadAuthorities))]
    public async Task Refuses_a_certificate_from_an_authority_that_is(string problem)
    {
        var setup = new Setup();
        var authority = problem switch
        {
            "expired" => TestAuthority.Authority(notBefore: TestKeys.Now.AddYears(-3), notAfter: TestKeys.Now.AddSeconds(-1)),
            "not yet valid" => TestAuthority.Authority(notBefore: TestKeys.Now.AddSeconds(1)),
            "without keyCertSign" => TestAuthority.Authority(usage: X509KeyUsageFlags.CrlSign),
            _ => throw new ArgumentException(problem),
        };
        // The signer itself is valid now.
        var signer = TestAuthority.Signer(authority, notBefore: TestKeys.Now.AddDays(-1), notAfter: TestKeys.Now.AddDays(1));
        Refused(await setup.CheckAsync(signer.Der(), Eu(authority)), setup);
    }

    [Fact]
    public async Task Accepts_only_the_facts_of_the_issuer_and_only_eu_age_facts()
    {
        var setup = new Setup();
        var over18Only = new AuthorityIssuer(EuId, new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, [Ca.Der()]);
        Refused(await setup.CheckAsync(new StaticTrustSource(setup.Trust(over18Only)), Ds.Der(), Over21), setup);
        // An app's own source that breaks the rule.
        foreach (var fact in new[] { new MdocClaim("org.iso.18013.5.1.mDL", "org.iso.18013.5.1", "age_over_18"), MdocClaim.AgeOver18 with { Element = "age_over_00" }, MdocClaim.AgeOver18 with { Element = "member" } })
        {
            var broken = new AuthorityIssuer(EuId, new HashSet<MdocClaim> { fact }, [Ca.Der()]);
            Refused(await setup.CheckAsync(new OwnSource(setup.Trust(broken)), Ds.Der(), fact), setup, ProofFailure.TrustUnavailable);
        }
    }

    [Fact]
    public async Task Refuses_a_certificate_that_two_issuers_vouch_for()
    {
        var setup = new Setup();
        var own = new OwnSource(setup.Trust(Eu(Ca), Issuer("eu-av:XX:copy", Ca.Der())));
        Refused(await setup.CheckAsync(own, Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Eu(Ca), Issuer("eu-av:XX:ds", Ds.Der()))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Eu(Ca), Eu(Ca))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        // Another issuer that does not vouch for it does not matter.
        Accepted(await setup.CheckAsync(new OwnSource(setup.Trust(Eu(Ca), Issuer("eu-av:XX:other", TestAuthority.Authority("Other CA").Der()))), Ds.Der()), setup, Ds);
    }

    [Fact]
    public async Task Never_tries_an_authority_for_a_certificate_of_our_own_issuers()
    {
        var setup = new Setup();
        // Our own issuer lists it for another fact. The same certificate could pass as an anchor that is not an authority.
        var own = Site.Issuer(Site.ClubId, [Site.Club.CertificateDer], Site.Member);
        var snapshot = new TrustSnapshot([own], []) { AuthorityIssuers = [Issuer(EuId, Site.Club.CertificateDer)], AuthorityChecks = setup.Checks };
        Refused(await setup.CheckAsync(new OwnSource(snapshot), Site.Club.CertificateDer), setup);
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(snapshot));
    }

    [Fact]
    public async Task Refuses_when_the_checks_or_an_issuer_are_missing()
    {
        var setup = new Setup();
        Refused(await setup.CheckAsync(new OwnSource(new TrustSnapshot([], []) { AuthorityIssuers = [Eu(Ca)] }), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Eu(Ca), null!)), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(new AuthorityIssuer(EuId, null!, [Ca.Der()]))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Issuer(EuId, [1, 2, 3]))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        // A source written before authorities, which leaves them null.
        Refused(await setup.CheckAsync(new OwnSource(new TrustSnapshot([], []) { AuthorityIssuers = null! }), Ds.Der()), setup);
    }

    [Fact]
    public async Task Still_checks_the_time()
    {
        var setup = new Setup();
        var result = await setup.CheckAsync(new StaticTrustSource(setup.Trust(Eu(Ca))), Ds.Der(), time: "2026-12-22T10:36:00Z");
        Refused(result, setup, ProofFailure.NotValidNow);
    }

    [Fact]
    public async Task Refuses_a_proof_whose_mathematics_fails_and_does_not_count_it()
    {
        var setup = new Setup { Proofs = new Proofs { Holds = false } };
        Assert.Equal(ProofFailure.InvalidProof, (await setup.CheckAsync(Ds.Der(), Eu(Ca))).Failure);
        Assert.Empty(setup.Store.Added);
    }

    [Fact]
    public async Task Refuses_a_revoked_certificate_and_asks_with_its_authority()
    {
        var setup = new Setup();
        var revocation = new Revocation(RevocationStatus.Revoked);
        setup.Checks = setup.Checks with { Revocation = revocation };
        Refused(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup);
        var (certificate, issuer) = Assert.Single(revocation.Asked);
        Assert.Equal(Ds.Der(), certificate);
        Assert.Equal(Ca.Der(), issuer);

        var selfSigned = TestAuthority.SelfSigned();
        Refused(await setup.CheckAsync(selfSigned.Der(), Eu(selfSigned)), setup);
        Assert.Equal(selfSigned.Der(), revocation.Asked[1].Certificate);
        Assert.Null(revocation.Asked[1].Issuer);
    }

    public static TheoryData<string> Unknowns => ["unknown", "no check", "check fails", "not a status"];

    [Theory, MemberData(nameof(Unknowns))]
    public async Task Accepts_an_unknown_revocation_with_a_warning_unless_told_to_refuse_it(string how)
    {
        IRevocationCheck? check = how switch
        {
            "unknown" => new Revocation(RevocationStatus.Unknown),
            "no check" => null,
            "check fails" => new Revocation(RevocationStatus.NotRevoked, new HttpRequestException()),
            _ => new Revocation((RevocationStatus)7),
        };
        var setup = new Setup();
        setup.Checks = setup.Checks with { Revocation = check };
        if (how == "not a status")
        {
            Refused(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, ProofFailure.TrustUnavailable); // Never taken for unknown.
            return;
        }
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Assert.Contains("revoked is unknown", Assert.Single(setup.Warnings), StringComparison.Ordinal);

        var strict = new Setup();
        strict.Checks = strict.Checks with { Revocation = check, RefuseUnknownRevocation = true };
        Refused(await strict.CheckAsync(Ds.Der(), Eu(Ca)), strict, ProofFailure.TrustUnavailable);
        Assert.Contains("refused", Assert.Single(strict.Warnings), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Warns_about_more_than_3_new_certificates_in_30_days_once_each()
    {
        var setup = new Setup();
        var signers = Enumerable.Range(0, 5).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        foreach (var signer in signers[..3]) Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        Assert.Empty(setup.Warnings);
        Accepted(await setup.CheckAsync(signers[0].Der(), Eu(Ca)), setup, signers[0]); // Not new.
        Assert.Empty(setup.Warnings);

        Accepted(await setup.CheckAsync(signers[3].Der(), Eu(Ca)), setup, signers[3]);
        Assert.Contains($"{EuId} used more than 3 new certificates in 30 days", Assert.Single(setup.Warnings), StringComparison.Ordinal);
        Assert.Contains(Convert.ToHexStringLower(SHA256.HashData(signers[3].Der())), setup.Warnings[0], StringComparison.Ordinal);
        Accepted(await setup.CheckAsync(signers[3].Der(), Eu(Ca)), setup, signers[3]);
        Assert.Single(setup.Warnings);

        // Another issuer has its own count.
        var other = TestAuthority.Authority("Other CA");
        var otherSigner = TestAuthority.Signer(other);
        Accepted(await setup.CheckAsync(otherSigner.Der(), Eu(Ca), Issuer("eu-av:XX:other", other.Der())), setup, otherSigner, "eu-av:XX:other");
        Assert.Single(setup.Warnings);
    }

    [Fact]
    public async Task Can_refuse_more_than_the_limit_until_the_window_moves_on()
    {
        var setup = new Setup();
        setup.Checks = setup.Checks with { BlockAboveLimit = true };
        var signers = Enumerable.Range(0, 4).Select(i => TestAuthority.Signer(Ca, $"DS {i}", notAfter: TestKeys.Now.AddDays(90))).ToArray();
        foreach (var signer in signers[..3]) Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        // After the mathematics, which a stand-in says holds.
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(signers[3].Der(), Eu(Ca))).Failure);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await setup.CheckAsync(signers[3].Der(), Eu(Ca))).Failure); // Not remembered as known.
        Assert.Equal(2, setup.Warnings.Count);
        Assert.All(setup.Warnings, w => Assert.Contains("refused", w, StringComparison.Ordinal));
        Accepted(await setup.CheckAsync(signers[1].Der(), Eu(Ca)), setup, signers[1]); // Known ones still work.

        setup.Clock.Now = setup.Clock.Now.AddDays(31);
        Accepted(await setup.CheckAsync(signers[3].Der(), Eu(Ca)), setup, signers[3]);
        Accepted(await setup.CheckAsync(signers[0].Der(), Eu(Ca)), setup, signers[0]); // Still known after its slot is free.
    }

    [Fact]
    public async Task Keeps_nothing_about_visitors_when_it_counts()
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        var hash = SHA256.HashData(Ds.Der());
        // A slot and the certificate, once. Only its hash and a 1 are kept, until a whole day or the certificate's end.
        Assert.Equal(2, setup.Store.Added.Count);
        var (slot, known) = (setup.Store.Added[0], setup.Store.Added[1]);
        Assert.Equal(hash, slot.Value);
        Assert.Equal((new DateTimeOffset(TestKeys.Now.Date.AddDays(31), TimeSpan.Zero), 3), (slot.ExpiresAt, slot.OwnerLimit));
        Assert.Equal([1], known.Value);
        Assert.Equal((new DateTimeOffset(Ds.NotAfter.ToUniversalTime()), 1), (known.ExpiresAt, known.OwnerLimit));
        Assert.DoesNotContain(setup.Store.Added, a => a.Key.AsSpan().IndexOf(Transcript) >= 0 || a.Value.AsSpan().IndexOf(Transcript) >= 0);
    }

    [Fact]
    public async Task A_store_that_fails_warns_and_refuses_only_when_told_to()
    {
        var setup = new Setup(storeFails: true);
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Assert.Contains("could not be counted", Assert.Single(setup.Warnings), StringComparison.Ordinal);

        var strict = new Setup(storeFails: true);
        strict.Checks = strict.Checks with { BlockAboveLimit = true };
        Assert.Equal(ProofFailure.TrustUnavailable, (await strict.CheckAsync(Ds.Der(), Eu(Ca))).Failure);
    }

    [Fact]
    public async Task A_warning_that_fails_does_not_decide_a_proof()
    {
        var setup = new Setup();
        setup.Checks = setup.Checks with { Revocation = null, Warn = _ => throw new InvalidOperationException() };
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
    }

    [Fact]
    public async Task Our_own_issuers_work_beside_authorities()
    {
        var setup = new Setup();
        var snapshot = new TrustSnapshot([Site.Issuer(Site.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18)], [])
        {
            AuthorityIssuers = [Eu(Ca)],
            AuthorityChecks = setup.Checks,
        };
        Accepted(await setup.CheckAsync(new StaticTrustSource(snapshot), Ds.Der()), setup, Ds);
        var ours = await setup.CheckAsync(new StaticTrustSource(snapshot), TestKeys.IssuerCertificate);
        Assert.Equal((ProofFailure.None, Site.IssuerId), (ours.Failure, Assert.Single(ours.Facts).IssuerId));
        Assert.Equal(Certificates.Read(TestKeys.IssuerCertificate).PublicKey, setup.Proofs.Keys[^1]);
        Assert.Single(setup.Store.Added, a => a.OwnerLimit == 1); // Only the authority's certificate was counted.
    }
}
