using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Core.Tests;

/// <summary>Issuers with an authority in a list given in code (SPEC.md section 4). The checks of each proof are in ZeroProofly.Verifier.Tests.</summary>
public class AuthorityTrustTests
{
    private static readonly X509Certificate2 Ca = TestAuthority.Authority();
    private static readonly X509Certificate2 Ds = TestAuthority.Signer(Ca);
    private static readonly AuthorityChecks Checks = new() { Store = new InMemoryTransactionStore(), Warn = _ => { } };

    private static AuthorityIssuer Issuer(string id = "eu-av:EU:test", MdocClaim? fact = null, params byte[][] anchors) =>
        new(id, new HashSet<MdocClaim> { fact ?? MdocClaim.AgeOver18 }, anchors.Length == 0 ? [Ca.Der()] : anchors);

    private static TrustSnapshot Trust(params AuthorityIssuer[] issuers) => new([], []) { AuthorityIssuers = issuers, AuthorityChecks = Checks };

    [Fact]
    public async Task Keeps_a_copy_that_later_changes_by_the_caller_cannot_reach()
    {
        var anchor = Ca.Der().ToArray();
        var anchors = new List<byte[]> { anchor };
        var claims = new HashSet<MdocClaim> { MdocClaim.AgeOver18 };
        var issuers = new List<AuthorityIssuer> { new("eu-av:EU:test", claims, anchors) };
        var source = new StaticTrustSource(new TrustSnapshot([], []) { AuthorityIssuers = issuers, AuthorityChecks = Checks });

        anchor[10] ^= 1;
        anchors.Add([1, 2, 3]);
        claims.Add(MdocClaim.AgeOver18 with { DocType = "other" });
        issuers.Add(Issuer("eu-av:XX:later"));

        var kept = await source.GetAsync(TestContext.Current.CancellationToken);
        var issuer = Assert.Single(kept.AuthorityIssuers);
        Assert.Equal(Ca.Der(), Assert.Single(issuer.Anchors));
        Assert.Equal([MdocClaim.AgeOver18], issuer.AllowedClaims);
        Assert.Same(Checks, kept.AuthorityChecks);
    }

    public static TheoryData<string> NotEuAge => ["org.iso.18013.5.1.mDL/age_over_18", "eu.europa.ec.av.1/age_over_00", "eu.europa.ec.av.1/age_over_1", "eu.europa.ec.av.1/age_over_180", "eu.europa.ec.av.1/member"];

    [Theory, MemberData(nameof(NotEuAge))]
    public void Refuses_an_issuer_trusted_for_a_fact_that_is_not_an_eu_age(string fact)
    {
        var (docType, element) = (fact.Split('/')[0], fact.Split('/')[1]);
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(fact: new MdocClaim(docType, docType, element)))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(fact: new MdocClaim(MdocClaim.AgeOver18.DocType, "other", "age_over_18")))));
    }

    [Fact]
    public void Accepts_age_over_any_two_digits()
    {
        foreach (var element in new[] { "age_over_01", "age_over_16", "age_over_99" })
            _ = new StaticTrustSource(Trust(Issuer(fact: MdocClaim.AgeOver18 with { Element = element })));
    }

    [Fact]
    public void Refuses_an_issuer_without_facts_or_certificates_or_with_a_bad_certificate_or_id()
    {
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(new AuthorityIssuer("eu-av:EU:test", new HashSet<MdocClaim>(), [Ca.Der()]))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(new AuthorityIssuer("eu-av:EU:test", new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, []))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(anchors: [1, 2, 3]))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(anchors: [.. Ca.Der(), 0]))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(id: "two words"))));
        Assert.Throws<FormatException>(() => new StaticTrustSource(Trust(Issuer(id: ""))));
    }

    [Fact]
    public void Refuses_an_issuer_listed_twice_or_with_the_id_of_one_of_our_own()
    {
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(Trust(Issuer(), Issuer(anchors: TestAuthority.Authority("Other").Der()))));
        var own = new TrustedIssuer(new IssuerDescription("https://id.example", 2, [TestKeys.IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 });
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(new TrustSnapshot([own], []) { AuthorityIssuers = [Issuer(id: "https://id.example")], AuthorityChecks = Checks }));
        _ = new StaticTrustSource(new TrustSnapshot([own], []) { AuthorityIssuers = [Issuer()], AuthorityChecks = Checks });
    }

    [Fact]
    public void Refuses_two_issuers_with_one_key()
    {
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(Trust(Issuer(), Issuer("eu-av:XX:copy"))));
        var own = new TrustedIssuer(new IssuerDescription("https://id.example", 2, [TestKeys.IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 });
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(new TrustSnapshot([own], []) { AuthorityIssuers = [Issuer(anchors: TestKeys.IssuerCertificate)], AuthorityChecks = Checks }));
    }

    [Fact]
    public void Needs_checks_for_issuers_with_an_authority()
    {
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(new TrustSnapshot([], []) { AuthorityIssuers = [Issuer()] }));
        _ = new StaticTrustSource(new TrustSnapshot([], [])); // None needed without them.
    }

    [Fact]
    public void The_checks_follow_the_eu_and_refuse_limits_out_of_range()
    {
        Assert.Equal((3, TimeSpan.FromDays(30), false, false, (IRevocationCheck?)null), (Checks.NewCertificateLimit, Checks.NewCertificateWindow, Checks.BlockAboveLimit, Checks.RefuseUnknownRevocation, Checks.Revocation));
        Assert.Throws<ArgumentOutOfRangeException>(() => Checks with { NewCertificateLimit = 0 });
        Assert.Throws<ArgumentOutOfRangeException>(() => Checks with { NewCertificateLimit = 101 });
        Assert.Throws<ArgumentOutOfRangeException>(() => Checks with { NewCertificateWindow = TimeSpan.FromHours(23) });
        Assert.Throws<ArgumentOutOfRangeException>(() => Checks with { NewCertificateWindow = TimeSpan.FromDays(367) });
        Assert.Throws<ArgumentNullException>(() => Checks with { Warn = null! }); // So that no warning is lost.
    }

    [Fact]
    public void Reads_an_authority_and_a_document_signing_certificate()
    {
        var authority = AuthorityCertificates.Read(Ca.Der());
        var signer = AuthorityCertificates.Read(Ds.Der());
        Assert.Equal((true, false), (authority.IsAuthority, signer.IsAuthority));
        Assert.True(AuthorityCertificates.Vouches(authority, signer, TestKeys.Now));
        Assert.False(AuthorityCertificates.Vouches(signer, signer, TestKeys.Now.AddYears(3))); // Ended.
        Assert.False(AuthorityCertificates.Vouches(authority, authority, TestKeys.Now));
    }

    [Fact]
    public void Refuses_a_certificate_that_is_not_strict_der()
    {
        var der = Ds.Der();
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read([.. der, 0]));
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read([0x30, 0x83, 0x00, der[2], der[3], .. der[4..]]));
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(der[..^1]));
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read([]));
    }

    [Fact]
    public void Refuses_a_key_that_is_not_a_point_on_p256()
    {
        Assert.NotNull(AuthorityCertificates.Read(TestAuthority.Resign(Ds.Der(), Ca, tbs => tbs)).PublicKey); // The control.
        var key = Ds.PublicKey();
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Resign(Ds.Der(), Ca, tbs => TestAuthority.Replace(tbs, key, [.. key[..32], .. TestKeys.Flip(key[32..], 31)]))));
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Resign(Ds.Der(), Ca, tbs => TestAuthority.Replace(tbs, key, new byte[64]))));
        // An anchor too: it could never vouch, so a list with one is wrong.
        var anchorKey = Ca.PublicKey();
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Resign(Ca.Der(), Ca, tbs => TestAuthority.Replace(tbs, anchorKey, [.. anchorKey[..32], .. TestKeys.Flip(anchorKey[32..], 31)]))));
    }

    public static TheoryData<string> LooseExtensions => ["CA=false written out", "long length in SAN", "long length in an unknown extension"];

    [Theory, MemberData(nameof(LooseExtensions))]
    public void Refuses_an_extension_that_is_not_strict_der(string problem)
    {
        X509Extension extension = problem switch
        {
            "CA=false written out" => new X509Extension("2.5.29.19", [0x30, 0x03, 0x01, 0x01, 0x00], critical: true),
            "long length in SAN" => new X509Extension("2.5.29.17", [0x30, 0x81, 0x0b, 0x82, 0x09, .. "a.example"u8], critical: false),
            _ => new X509Extension("1.2.3.4.5", [0x04, 0x81, 0x01, 0x00], critical: false),
        };
        X509Extension strict = problem switch
        {
            "CA=false written out" => new X509Extension("2.5.29.19", [0x30, 0x00], critical: true),
            "long length in SAN" => new X509Extension("2.5.29.17", [0x30, 0x0b, 0x82, 0x09, .. "a.example"u8], critical: false),
            _ => new X509Extension("1.2.3.4.5", [0x04, 0x01, 0x00], critical: false),
        };
        Assert.False(AuthorityCertificates.Read(TestAuthority.Signer(Ca, extra: [strict]).Der()).IsAuthority); // The control.
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Signer(Ca, extra: [extension]).Der()));
    }

    [Fact]
    public void Refuses_key_usage_that_is_not_written_the_one_way()
    {
        Assert.Equal(0x80, AuthorityCertificates.Read(TestAuthority.Signer(Ca, usage: null, extra: [new X509Extension("2.5.29.15", [0x03, 0x02, 0x07, 0x80], critical: true)]).Der()).KeyUsage); // The control.
        // digitalSignature with no unused bits counted, which BouncyCastle would write again the same way.
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Signer(Ca, usage: null, extra: [new X509Extension("2.5.29.15", [0x03, 0x02, 0x00, 0x80], critical: true)]).Der()));
        Assert.Throws<FormatException>(() => AuthorityCertificates.Read(TestAuthority.Signer(Ca, usage: null, extra: [new X509Extension("2.5.29.15", [0x03, 0x03, 0x07, 0x80, 0x00], critical: true)]).Der()));
    }

    [Fact]
    public async Task A_signed_list_refuses_issuers_with_an_authority_instead_of_leaving_them_out()
    {
        var snapshot = new TrustSnapshot([], []) { AuthorityIssuers = [Issuer()], AuthorityChecks = Checks };
        await Assert.ThrowsAsync<ArgumentException>(() => TrustList.CreateAsync(TestKeys.Issuer, "https://list.example", 1, snapshot, TestKeys.Now, TestKeys.Now.AddDays(1), TestContext.Current.CancellationToken));
        _ = await TrustList.CreateAsync(TestKeys.Issuer, "https://list.example", 1, snapshot with { AuthorityIssuers = [] }, TestKeys.Now, TestKeys.Now.AddDays(1), TestContext.Current.CancellationToken);
    }
}
