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

        /// <summary>How many of the next writes that remember a known certificate fail, after a slot was taken.</summary>
        public int FailingKnownWrites { get; set; }
        /// <summary>The next slot is taken by "another server" with the same certificate, just before this one tries.</summary>
        public bool LoseNextSlot { get; set; }
        /// <summary>Runs once, after the slots were read and just before the next one is taken, such as another server's whole check.</summary>
        public Func<Task>? BeforeNextSlot { get; set; }

        /// <summary>Slots that hold a certificate now, read from the store itself.</summary>
        public List<byte[]> SlotKeys { get; } = [];

        public async Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
        {
            if (fails) throw new StoreFullException();
            if (ownerLimit == 1 && FailingKnownWrites > 0)
            {
                FailingKnownWrites--;
                throw new StoreFullException();
            }
            if (ownerLimit > 1 && BeforeNextSlot is { } before)
            {
                BeforeNextSlot = null;
                await before();
            }
            if (ownerLimit > 1 && LoseNextSlot)
            {
                LoseNextSlot = false;
                Assert.True(await inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct));
                SlotKeys.Add(key);
                return false;
            }
            Added.Add((owner, key, value, expiresAt, ownerLimit));
            var added = await inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
            if (added && ownerLimit > 1) SlotKeys.Add(key);
            return added;
        }

        public async Task<int> CountSlotsAsync(byte[] value) =>
            (await Task.WhenAll(SlotKeys.Distinct(new BytesComparer()).Select(k => inner.GetAsync(k)))).Count(v => v is not null && v.AsSpan().SequenceEqual(value));

        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => inner.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => fails ? throw new StoreFullException() : inner.GetAsync(key, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => inner.TakeAsync(key, ct);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => inner.TryMarkUsedAsync(key, expiresAt, ct);
    }

    private sealed class BytesComparer : IEqualityComparer<byte[]>
    {
        public bool Equals(byte[]? a, byte[]? b) => a.AsSpan().SequenceEqual(b);
        public int GetHashCode(byte[] bytes) => bytes.Length == 0 ? 0 : bytes[0];
    }

    /// <summary>Says that every fact is the same, as an app's own set might.</summary>
    private sealed class LooseComparer : IEqualityComparer<MdocClaim>
    {
        public bool Equals(MdocClaim? a, MdocClaim? b) => true;
        public int GetHashCode(MdocClaim claim) => 0;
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

    /// <summary>What the store keeps for a certificate: the SHA-256 of its signed part.</summary>
    private static byte[] Counted(byte[] der) => SHA256.HashData(new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence().ReadEncodedValue().Span);

    /// <summary>The same certificate with its signature written as (r, n - s), which verifies too.</summary>
    private static byte[] HighS(byte[] der)
    {
        var outer = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var (signedPart, algorithm) = (outer.ReadEncodedValue().ToArray(), outer.ReadEncodedValue().ToArray());
        var signature = new System.Formats.Asn1.AsnReader(outer.ReadBitString(out _), System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var (r, sValue) = (signature.ReadInteger(), signature.ReadInteger());
        var n = System.Numerics.BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", System.Globalization.NumberStyles.HexNumber);
        var inner = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (inner.PushSequence())
        {
            inner.WriteInteger(r);
            inner.WriteInteger(n - sValue);
        }
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signedPart);
            writer.WriteEncodedValue(algorithm);
            writer.WriteBitString(inner.Encode());
        }
        return writer.Encode();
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
        Refused(await setup.CheckAsync(BadSigner(problem), Eu(Ca), Issuer("eu-av:EU:rsa", ListedRsa.Der())), setup);
    }

    private static readonly RSA Rsa = RSA.Create(2048);
    private static readonly X509Certificate2 ListedRsa = TestAuthority.SelfSigned(key: Rsa);

    private static byte[] BadSigner(string problem)
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        return problem switch
        {
            "expired" => TestAuthority.Signer(Ca, notAfter: TestKeys.Now.AddSeconds(-1)).Der(),
            "not yet valid" => TestAuthority.Signer(Ca, notBefore: TestKeys.Now.AddSeconds(1)).Der(),
            "RSA" => TestAuthority.Signer(Ca, key: Rsa).Der(),
            "P-384" => TestAuthority.Signer(Ca, key: p384).Der(),
            "signed with SHA-384" => TestAuthority.Signer(Ca, hash: HashAlgorithmName.SHA384).Der(),
            "no digitalSignature" => TestAuthority.Signer(Ca, usage: X509KeyUsageFlags.KeyAgreement).Der(),
            "unknown critical extension" => TestAuthority.Signer(Ca, extra: [new X509Extension("1.2.3.4.5", [0x05, 0x00], critical: true)]).Der(),
            "critical purpose of another kind" => TestAuthority.Signer(Ca, extra: [new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: true)]).Der(),
            "listed RSA" => ListedRsa.Der(),
            "damaged signature" => TestKeys.Flip(Ds.Der(), Ds.Der().Length - 2),
            "not DER" => Lengthened(Ds.Der()),
            "trailing bytes" => [.. Ds.Der(), 0],
            _ => throw new ArgumentException(problem),
        };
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
        var own = TestVerifier.Issuer(TestVerifier.ClubId, [TestVerifier.Club.CertificateDer], TestVerifier.Member);
        var snapshot = new TrustSnapshot([own], []) { AuthorityIssuers = [Issuer(EuId, TestVerifier.Club.CertificateDer)], AuthorityChecks = setup.Checks };
        Refused(await setup.CheckAsync(new OwnSource(snapshot), TestVerifier.Club.CertificateDer), setup);
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(snapshot));
    }

    [Fact]
    public async Task Refuses_when_the_checks_or_an_issuer_are_missing()
    {
        var setup = new Setup();
        Refused(await setup.CheckAsync(new OwnSource(new TrustSnapshot([], []) { AuthorityIssuers = [Eu(Ca)] }), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust([null!])), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(new AuthorityIssuer(EuId, null!, [Ca.Der()]))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Issuer(EuId, [1, 2, 3]))), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        // With no broken entry, a certificate that nobody vouches for is simply not trusted.
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Issuer("eu-av:XX:other", TestAuthority.Authority("Other CA").Der()))), Ds.Der()), setup);
        // A source written before authorities, which leaves them null.
        Refused(await setup.CheckAsync(new OwnSource(new TrustSnapshot([], []) { AuthorityIssuers = null! }), Ds.Der()), setup);
    }

    /// <summary>Our own issuer, and the authorities' list that cannot be used now, as <c>TrustEuAgeList</c> gives it beside a verifier's own issuers.</summary>
    private static TrustSnapshot WithoutTheList(bool unavailable = true) =>
        TestVerifier.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18) with { AuthoritiesUnavailableFor = unavailable ? new HashSet<MdocClaim> { MdocClaim.AgeOver18, Over21 } : null };

    [Fact]
    public async Task Without_the_authorities_list_nobody_can_say_that_their_issuer_is_not_trusted()
    {
        var setup = new Setup();
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        // Spain's on the EU's test list signs itself, and is listed as itself.
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), TestAuthority.SelfSigned().Der()), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), Ds.Der(), Over21), setup, ProofFailure.TrustUnavailable);
        // For an age that the site would not trust such an issuer for, the list says nothing.
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), Ds.Der(), MdocClaim.AgeOver18 with { Element = "age_over_65" }), setup);
        // (control) Where no such list is missing, it is simply not trusted.
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList(unavailable: false)), Ds.Der()), setup);
        // Our own issuer works all the same.
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(new OwnSource(WithoutTheList()), TestKeys.IssuerCertificate)).Failure);
    }

    /// <summary>Such as the old certificate of an issuer whose new text the site does not have yet. The list says nothing about it, whether it can be read or not.</summary>
    [Fact]
    public async Task Without_the_authorities_list_a_weekly_certificate_that_nobody_lists_is_still_not_trusted()
    {
        var setup = new Setup();
        var stranger = await Certificates.CreateIssuerAsync(new SoftwareSigningKey(TestKeys.Seed(77)), "Stranger", MdocClaim.AgeOver18.DocType, TestKeys.NotBefore, TestKeys.NotAfter);
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), stranger), setup);
        // Nor one of our own issuers' for a fact that it is not trusted for.
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), TestKeys.IssuerCertificate, Over21), setup);
    }

    [Theory, MemberData(nameof(BadSigners))]
    public async Task Without_the_authorities_list_a_certificate_that_it_could_never_vouch_for_is_still_not_trusted(string problem)
    {
        // It could have listed these: only their issuer's signature is wrong or of another kind, and a listed certificate is trusted as exactly itself.
        var couldBeListed = problem is "signed with SHA-384" or "damaged signature";
        var setup = new Setup();
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), BadSigner(problem)), setup, couldBeListed ? ProofFailure.TrustUnavailable : ProofFailure.UntrustedIssuer);
    }

    [Fact]
    public async Task Without_the_authorities_list_an_authority_itself_and_a_fact_that_is_not_an_age_are_still_not_trusted()
    {
        var setup = new Setup();
        Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), Ca.Der()), setup);
        foreach (var fact in new[] { TestVerifier.Member, MdocClaim.AgeOver18 with { Element = "age_over_00" }, MdocClaim.AgeOver18 with { Element = "member" } })
            Refused(await setup.CheckAsync(new OwnSource(WithoutTheList()), Ds.Der(), fact), setup);
    }

    /// <summary>As section 4 says for our own issuers: a broken entry does not stop the others.</summary>
    [Fact]
    public async Task A_broken_entry_does_not_stop_an_issuer_that_vouches()
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(new OwnSource(setup.Trust(null!, Eu(Ca))), Ds.Der()), setup, Ds);
        Accepted(await setup.CheckAsync(new OwnSource(setup.Trust(Eu(Ca), new AuthorityIssuer("eu-av:XX:broken", null!, [Ca.Der()]))), Ds.Der()), setup, Ds);
        Accepted(await setup.CheckAsync(new OwnSource(setup.Trust(Issuer("eu-av:XX:broken", [1, 2, 3]), Eu(Ca))), Ds.Der()), setup, Ds);
        var brokenOwn = new TrustSnapshot([null!], []) { AuthorityIssuers = [Eu(Ca)], AuthorityChecks = setup.Checks };
        Accepted(await setup.CheckAsync(new OwnSource(brokenOwn), Ds.Der()), setup, Ds);
        setup.Proofs.Keys.Clear();
        // But then a certificate that nobody vouches for may have been the broken one's.
        Refused(await setup.CheckAsync(new OwnSource(brokenOwn), TestAuthority.Signer(TestAuthority.Authority("Other CA")).Der()), setup, ProofFailure.TrustUnavailable);
    }

    [Fact]
    public async Task Asks_about_revocation_with_the_authority_whatever_the_order_of_the_anchors()
    {
        foreach (var anchors in new[] { new[] { Ca, Ds }, [Ds, Ca] })
        {
            var setup = new Setup();
            var revocation = new Revocation(RevocationStatus.NotRevoked);
            setup.Checks = setup.Checks with { Revocation = revocation };
            Accepted(await setup.CheckAsync(Ds.Der(), Eu(anchors)), setup, Ds);
            Assert.Equal(Ca.Der(), Assert.Single(revocation.Asked).Issuer);
        }
    }

    /// <summary>A renewed authority, with the same key and name and another serial number: both vouch, and the one chosen does not depend on the order.</summary>
    [Fact]
    public async Task Chooses_between_two_authorities_that_vouch_by_their_bytes_whatever_their_order()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (old, renewed) = (TestAuthority.Authority("Renewed CA", key: key), TestAuthority.Authority("Renewed CA", key: key));
        var signer = TestAuthority.Signer(old);
        var expected = new[] { old.Der(), renewed.Der() }.Order(Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b))).First();
        foreach (var anchors in new[] { new[] { old, renewed }, [renewed, old] })
        {
            var setup = new Setup();
            var revocation = new Revocation(RevocationStatus.NotRevoked);
            setup.Checks = setup.Checks with { Revocation = revocation };
            Accepted(await setup.CheckAsync(signer.Der(), Eu(anchors)), setup, signer);
            Assert.Equal(expected, Assert.Single(revocation.Asked).Issuer);
        }
    }

    [Fact]
    public async Task Remembers_a_certificate_that_ends_at_the_last_second_there_is()
    {
        var setup = new Setup();
        var forever = TestAuthority.Signer(TestAuthority.Authority(notAfter: DateTimeOffset.MaxValue.AddTicks(-9_999_999)), notAfter: new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero));
        Accepted(await setup.CheckAsync(forever.Der(), Eu(forever)), setup, forever);
        Assert.Empty(setup.Warnings); // Nothing failed while counting it.
        Assert.Equal(new DateTimeOffset(9999, 12, 31, 0, 0, 0, TimeSpan.Zero), Assert.Single(setup.Store.Added, a => a.OwnerLimit == 1).ExpiresAt);
        Accepted(await setup.CheckAsync(forever.Der(), Eu(forever)), setup, forever);
        Assert.Single(setup.Store.SlotKeys);
    }

    [Fact]
    public async Task Counts_16_certificates_above_the_limit_in_slots_and_no_more()
    {
        var setup = new Setup();
        var signers = Enumerable.Range(0, 20).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        foreach (var signer in signers) Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        Assert.Equal(17, setup.Warnings.Count); // The 4th to the 20th.
        Assert.Equal(19, setup.Store.SlotKeys.Distinct(new BytesComparer()).Count());
        Assert.Equal(1, await setup.Store.CountSlotsAsync(Counted(signers[18].Der())));
        Assert.Equal(0, await setup.Store.CountSlotsAsync(Counted(signers[19].Der())));
    }

    [Fact]
    public async Task Counts_a_certificate_once_when_its_signature_is_written_again_as_high_s()
    {
        var setup = new Setup();
        var highS = HighS(Ds.Der());
        Assert.False(highS.AsSpan().SequenceEqual(Ds.Der()));
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Accepted(await setup.CheckAsync(highS, Eu(Ca)), setup, Ds); // It verifies, so it is otherwise the same certificate.
        Assert.Single(setup.Store.SlotKeys);
        Assert.Single(setup.Store.Added, a => a.OwnerLimit == 1);

        // So it cannot push an issuer over the limit.
        var blocking = new Setup();
        blocking.Checks = blocking.Checks with { BlockAboveLimit = true };
        var signers = Enumerable.Range(0, 3).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        foreach (var signer in signers) Accepted(await blocking.CheckAsync(HighS(signer.Der()), Eu(Ca)), blocking, signer);
        foreach (var signer in signers) Accepted(await blocking.CheckAsync(signer.Der(), Eu(Ca)), blocking, signer);
        Assert.Empty(blocking.Warnings);
        // And the high-s copy is still refused like any other when nobody vouches for it.
        blocking.Proofs.Keys.Clear();
        Refused(await blocking.CheckAsync(HighS(Ds.Der()), Eu(TestAuthority.Authority("Other CA"))), blocking);
    }

    [Fact]
    public async Task Refuses_a_key_that_is_not_a_point_on_p256_before_the_mathematics()
    {
        var setup = new Setup();
        Accepted(await setup.CheckAsync(TestAuthority.Resign(Ds.Der(), Ca, tbs => tbs), Eu(Ca)), setup, Ds); // The control.
        setup.Proofs.Keys.Clear();
        var key = Ds.PublicKey();
        var offCurve = TestAuthority.Resign(Ds.Der(), Ca, tbs => TestAuthority.Replace(tbs, key, [.. key[..32], .. TestKeys.Flip(key[32..], 31)]));
        Refused(await setup.CheckAsync(offCurve, Eu(Ca)), setup);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(Issuer("eu-av:XX:listed", offCurve))), offCurve), setup);
    }

    [Fact]
    public async Task Refuses_a_valid_signature_over_another_issuer_name()
    {
        var setup = new Setup();
        var renamed = TestAuthority.Resign(Ds.Der(), Ca, tbs => TestAuthority.Replace(tbs, "Test CA"u8.ToArray(), "Test CB"u8.ToArray()));
        Refused(await setup.CheckAsync(renamed, Eu(Ca)), setup);
    }

    [Fact]
    public async Task Refuses_an_authority_as_a_signer_even_if_it_allows_digital_signatures()
    {
        var setup = new Setup();
        var both = TestAuthority.Authority("Signing CA", usage: X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, signedBy: Ca);
        Refused(await setup.CheckAsync(both.Der(), Eu(Ca)), setup);
        var selfSigned = TestAuthority.Authority("Self-signing CA", usage: X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature);
        Refused(await setup.CheckAsync(selfSigned.Der(), Eu(selfSigned)), setup);
    }

    [Fact]
    public async Task Refuses_another_certificate_with_the_key_of_one_of_our_own_issuers()
    {
        var setup = new Setup();
        using var ours = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = TestKeys.IssuerSeed, Q = new ECPoint { X = TestKeys.Issuer.PublicKey[..32], Y = TestKeys.Issuer.PublicKey[32..] } });
        var sameKey = TestAuthority.Signer(Ca, "Same key", key: ours);
        var snapshot = new TrustSnapshot([TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18)], []) { AuthorityIssuers = [Eu(Ca)], AuthorityChecks = setup.Checks };
        Refused(await setup.CheckAsync(new StaticTrustSource(snapshot), sameKey.Der()), setup, ProofFailure.TrustUnavailable);
    }

    [Fact]
    public async Task Compares_facts_exactly_whatever_comparer_an_apps_own_set_has()
    {
        var setup = new Setup();
        var loose = new AuthorityIssuer(EuId, new HashSet<MdocClaim>(new LooseComparer()) { MdocClaim.AgeOver18 }, [Ca.Der()]);
        Refused(await setup.CheckAsync(new OwnSource(setup.Trust(loose)), Ds.Der(), Over21), setup);
        Accepted(await setup.CheckAsync(new OwnSource(setup.Trust(loose)), Ds.Der()), setup, Ds); // The control.

        var ours = new TrustedIssuer(new IssuerDescription(TestVerifier.IssuerId, 2, [TestKeys.IssuerCertificate]), new HashSet<MdocClaim>(new LooseComparer()) { MdocClaim.AgeOver18 });
        var weekly = new Setup();
        Refused(await weekly.CheckAsync(new OwnSource(new TrustSnapshot([ours], [])), TestKeys.IssuerCertificate, Over21), weekly);
    }

    [Fact]
    public async Task Refuses_an_issuer_id_in_both_lists_both_ways()
    {
        var setup = new Setup();
        var ours = TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18);
        var snapshot = new TrustSnapshot([ours], []) { AuthorityIssuers = [Issuer(TestVerifier.IssuerId, Ca.Der())], AuthorityChecks = setup.Checks };
        Refused(await setup.CheckAsync(new OwnSource(snapshot), TestKeys.IssuerCertificate), setup, ProofFailure.TrustUnavailable);
        Refused(await setup.CheckAsync(new OwnSource(snapshot), Ds.Der()), setup, ProofFailure.TrustUnavailable);
        // (control) Under other names, both work.
        var apart = snapshot with { AuthorityIssuers = [Eu(Ca)] };
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(new OwnSource(apart), TestKeys.IssuerCertificate)).Failure);
        Accepted(await setup.CheckAsync(new OwnSource(apart), Ds.Der()), setup, Ds);
    }

    [Fact]
    public async Task Counts_certificates_above_the_limit_as_their_slots_end_at_different_times()
    {
        var setup = new Setup();
        var signers = Enumerable.Range(0, 6).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        async Task UseAsync(int day, int signer)
        {
            setup.Clock.Now = TestKeys.Now.AddDays(day);
            Accepted(await setup.CheckAsync(signers[signer].Der(), Eu(Ca)), setup, signers[signer]);
        }
        await UseAsync(0, 0);
        await UseAsync(9, 1);
        await UseAsync(10, 2);
        Assert.Empty(setup.Warnings);
        await UseAsync(11, 3); // The 4th in 30 days.
        Assert.Single(setup.Warnings);
        await UseAsync(31, 4); // The first has left the window, but the 2nd, 3rd and 4th have not.
        Assert.Equal(2, setup.Warnings.Count);
        await UseAsync(45, 5); // Only the 5th is still in it.
        Assert.Equal(2, setup.Warnings.Count);
    }

    [Fact]
    public async Task Counts_a_certificate_once_after_a_failure_and_a_retry_when_an_earlier_slot_has_ended()
    {
        var setup = new Setup();
        var first = TestAuthority.Signer(Ca, "First");
        Accepted(await setup.CheckAsync(first.Der(), Eu(Ca)), setup, first); // Takes the first slot.
        setup.Clock.Now = TestKeys.Now.AddDays(10);
        setup.Store.FailingKnownWrites = 1;
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds); // Takes the second, and is not remembered as known.
        Assert.Contains("could not be counted", Assert.Single(setup.Warnings), StringComparison.Ordinal);

        setup.Clock.Now = TestKeys.Now.AddDays(32); // The first slot is free again.
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Assert.Equal(1, await setup.Store.CountSlotsAsync(Counted(Ds.Der())));
        Assert.Equal(2, setup.Store.SlotKeys.Count);
    }

    [Fact]
    public async Task Counts_a_certificate_once_when_another_server_counts_it_at_the_same_moment()
    {
        var setup = new Setup();
        setup.Store.LoseNextSlot = true;
        Accepted(await setup.CheckAsync(Ds.Der(), Eu(Ca)), setup, Ds);
        Assert.Single(setup.Store.SlotKeys);
        Assert.Equal(1, await setup.Store.CountSlotsAsync(Counted(Ds.Der())));
        Assert.Empty(setup.Warnings);
        // Two more are within the limit, so the first was counted once.
        foreach (var signer in Enumerable.Range(0, 2).Select(i => TestAuthority.Signer(Ca, $"DS {i}")))
            Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        Assert.Empty(setup.Warnings);
    }

    /// <summary>Two servers read the slots at the same moment, and each sees room for one more. Only one of the two certificates fits.</summary>
    [Theory, InlineData(false), InlineData(true)]
    public async Task Notices_a_certificate_above_the_limit_when_another_server_takes_the_last_slot_at_the_same_moment(bool block)
    {
        var setup = new Setup();
        setup.Checks = setup.Checks with { BlockAboveLimit = block };
        var signers = Enumerable.Range(0, 4).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        foreach (var signer in signers[..2]) Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);

        setup.Store.BeforeNextSlot = async () =>
        {
            Accepted(await setup.CheckAsync(signers[2].Der(), Eu(Ca)), setup, signers[2]);
            Assert.Empty(setup.Warnings); // (control) The third fits.
        };
        var fourth = await setup.CheckAsync(signers[3].Der(), Eu(Ca));

        Assert.Equal(block ? ProofFailure.UntrustedIssuer : ProofFailure.None, fourth.Failure);
        Assert.Contains($"{EuId} used more than 3 new certificates in 30 days", Assert.Single(setup.Warnings), StringComparison.Ordinal);
        Assert.Contains(Convert.ToHexStringLower(Counted(signers[3].Der())), setup.Warnings[0], StringComparison.Ordinal);
        // Counted above the limit, unless it was refused. Then it is not known either, so it is refused again.
        Assert.Equal(block ? 0 : 1, await setup.Store.CountSlotsAsync(Counted(signers[3].Der())));
        Assert.Equal(fourth.Failure, (await setup.CheckAsync(signers[3].Der(), Eu(Ca))).Failure);
        Assert.Equal(block ? 2 : 1, setup.Warnings.Count);
    }

    [Theory, InlineData(false), InlineData(true)]
    public async Task Two_servers_that_take_slots_at_the_same_moment_are_not_reported_within_the_limit(bool block)
    {
        var setup = new Setup();
        setup.Checks = setup.Checks with { BlockAboveLimit = block };
        var signers = Enumerable.Range(0, 3).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        Accepted(await setup.CheckAsync(signers[0].Der(), Eu(Ca)), setup, signers[0]);
        setup.Store.BeforeNextSlot = async () => Accepted(await setup.CheckAsync(signers[1].Der(), Eu(Ca)), setup, signers[1]);
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(signers[2].Der(), Eu(Ca))).Failure);
        Assert.Empty(setup.Warnings);
        Assert.Equal(3, setup.Store.SlotKeys.Count);
    }

    /// <summary>Its warning was given before it took a slot, so losing one to another server gives no second warning.</summary>
    [Fact]
    public async Task Warns_once_about_a_certificate_above_the_limit_that_also_loses_a_slot()
    {
        var setup = new Setup();
        var signers = Enumerable.Range(0, 5).Select(i => TestAuthority.Signer(Ca, $"DS {i}")).ToArray();
        foreach (var signer in signers[..3]) Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        setup.Store.BeforeNextSlot = async () => Accepted(await setup.CheckAsync(signers[3].Der(), Eu(Ca)), setup, signers[3]);
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(signers[4].Der(), Eu(Ca))).Failure);
        Assert.Equal(2, setup.Warnings.Count);
        foreach (var signer in signers[3..]) Assert.Single(setup.Warnings, w => w.Contains(Convert.ToHexStringLower(Counted(signer.Der())), StringComparison.Ordinal));
    }

    /// <summary>
    /// A broken entry of our own issuers cannot say that it lists a certificate, but its key is still never taken for an authority's. A proof's path; for a
    /// credential without a proof, see <see cref="PlainCredentialTests"/>.
    /// </summary>
    [Fact]
    public async Task Refuses_the_certificate_of_a_broken_entry_of_our_own_issuers_even_if_an_authority_lists_it()
    {
        var setup = new Setup();
        var authority = Issuer(EuId, TestKeys.IssuerCertificate);
        // (control) The certificate itself could pass as an anchor.
        Assert.Equal(ProofFailure.None, (await setup.CheckAsync(new OwnSource(setup.Trust(authority)), TestKeys.IssuerCertificate)).Failure);
        setup.Proofs.Keys.Clear();
        var own = TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18);
        foreach (var broken in new[] { own with { AllowedClaims = null! }, own with { Issuer = own.Issuer with { IssuerId = null! } } })
            Refused(await setup.CheckAsync(new OwnSource(setup.Trust(authority) with { Issuers = [broken] }), TestKeys.IssuerCertificate), setup, ProofFailure.TrustUnavailable);
    }

    [Fact]
    public async Task Remembers_a_certificate_until_after_its_last_second()
    {
        var setup = new Setup();
        var end = TestKeys.Now.AddDays(40);
        var signer = TestAuthority.Signer(Ca, notAfter: end);
        Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        foreach (var other in Enumerable.Range(0, 3).Select(i => TestAuthority.Signer(Ca, $"DS {i}", notAfter: end.AddDays(30))))
        {
            setup.Clock.Now = end.AddDays(-5);
            Accepted(await setup.CheckAsync(other.Der(), Eu(Ca)), setup, other);
        }
        Assert.Empty(setup.Warnings);
        setup.Clock.Now = end; // Still valid, and still known, so not a 4th new one.
        Accepted(await setup.CheckAsync(signer.Der(), Eu(Ca)), setup, signer);
        Assert.Empty(setup.Warnings);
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
        Assert.Contains(Convert.ToHexStringLower(Counted(signers[3].Der())), setup.Warnings[0], StringComparison.Ordinal);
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
        var hash = Counted(Ds.Der());
        // A slot and the certificate, once. Only its hash and a 1 are kept, until a whole day or the certificate's end.
        Assert.Equal(2, setup.Store.Added.Count);
        var (slot, known) = (setup.Store.Added[0], setup.Store.Added[1]);
        Assert.Equal(hash, slot.Value);
        Assert.Equal((new DateTimeOffset(TestKeys.Now.Date.AddDays(31), TimeSpan.Zero), 19), (slot.ExpiresAt, slot.OwnerLimit));
        Assert.Equal([1], known.Value);
        // A day after the day that it ends, because it is still valid at its last second.
        Assert.Equal((new DateTimeOffset(Ds.NotAfter.ToUniversalTime().Date.AddDays(2), TimeSpan.Zero), 1), (known.ExpiresAt, known.OwnerLimit));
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
        var snapshot = new TrustSnapshot([TestVerifier.Issuer(TestVerifier.IssuerId, [TestKeys.IssuerCertificate], MdocClaim.AgeOver18)], [])
        {
            AuthorityIssuers = [Eu(Ca)],
            AuthorityChecks = setup.Checks,
        };
        Accepted(await setup.CheckAsync(new StaticTrustSource(snapshot), Ds.Der()), setup, Ds);
        var ours = await setup.CheckAsync(new StaticTrustSource(snapshot), TestKeys.IssuerCertificate);
        Assert.Equal((ProofFailure.None, TestVerifier.IssuerId), (ours.Failure, Assert.Single(ours.Facts).IssuerId));
        Assert.Equal(Certificates.Read(TestKeys.IssuerCertificate).PublicKey, setup.Proofs.Keys[^1]);
        Assert.Single(setup.Store.Added, a => a.OwnerLimit == 1); // Only the authority's certificate was counted.
    }
}
