using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;

namespace ZeroProofly.Core.Tests;

/// <summary>What an issuer of ours signs with when an authority made its document signing certificate (SPEC.md section 6). Each check fails without it.</summary>
public class IssuerAuthorityTests
{
    private static readonly X509Certificate2 Ca = TestAuthority.Authority();
    private static readonly X509Extension MdocSigning = new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true);

    private static byte[] Good(params X509Extension[] extra) => TestAuthority.Signer(Ca, extra: extra.Length > 0 ? extra : [MdocSigning]).Der();

    [Fact]
    public void A_document_signing_certificate_from_an_authority_is_accepted()
    {
        var ds = TestAuthority.Signer(Ca, extra: MdocSigning);
        var read = AuthorityCertificates.RequireIssuerSigner(ds.Der(), Ca.Der(), TestKeys.Now);
        Assert.Equal(ds.PublicKey(), read.PublicKey);
        AuthorityCertificates.RequireIssuerSigner(ds.Der(), null, TestKeys.Now); // Without the authority's certificate.

    }

    public static TheoryData<string, string> Refused() => [.. Cases.Keys.Select(name => new TheoryDataRow<string, string>(name, Cases[name].Problem))];

    private static readonly X509Certificate2 OtherCa = TestAuthority.Authority("Other CA");
    private static readonly X509Certificate2 SameNameCa = TestAuthority.Authority();
    private static readonly X509Certificate2 NotCa = TestAuthority.SelfSigned("Not a CA");
    private static readonly X509Certificate2 NoCertSign = TestAuthority.Authority("No cert sign", usage: X509KeyUsageFlags.CrlSign);
    private static readonly X509Certificate2 OldCa = TestAuthority.Authority("Old CA", TestKeys.Now.AddYears(-2), TestKeys.Now.AddDays(-1));
    private static readonly X509Certificate2 RsaCa = RsaAuthority();
    private static readonly X509Certificate2 OddCa = AuthorityWith(new X509Extension(new Oid("1.2.3.4"), [0x05, 0x00], critical: true));

    private static readonly Dictionary<string, (Func<(byte[] Ds, byte[]? Ca)> Make, string Problem)> Cases = new()
    {
        ["not DER"] = (() => (Good()[..^1], Ca.Der()), "Not a valid certificate"),
        ["an RSA key"] = (() => (TestAuthority.Signer(Ca, key: RSA.Create(2048), extra: MdocSigning).Der(), Ca.Der()), "key is not P-256"),
        ["SHA-384"] = (() => (TestAuthority.Signer(Ca, hash: HashAlgorithmName.SHA384, extra: MdocSigning).Der(), Ca.Der()), "not signed with ES256"),
        ["a CA"] = (() => (Good(new X509BasicConstraintsExtension(true, false, 0, true)), Ca.Der()), "is a CA"),
        ["no Key Usage"] = (() => (TestAuthority.Signer(Ca, usage: null, extra: MdocSigning).Der(), Ca.Der()), "Key Usage must allow digitalSignature"),
        ["Key Usage without digitalSignature"] = (() => (TestAuthority.Signer(Ca, usage: X509KeyUsageFlags.NonRepudiation, extra: MdocSigning).Der(), Ca.Der()), "Key Usage must allow digitalSignature"),
        ["Extended Key Usage for TLS"] = (() => (Good(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)), Ca.Der()), "Extended Key Usage must allow mdoc signing"),
        ["no Extended Key Usage"] = (() => (TestAuthority.Signer(Ca).Der(), Ca.Der()), "Extended Key Usage must allow mdoc signing"),
        ["self-issued"] = (() => (SelfMade(selfSigned: false), null), "is self-issued"),
        ["self-signed with another name"] = (() => (SelfMade(selfSigned: true), null), "signed with its own key"),
        ["one of our weekly certificates"] = (() => (TestKeys.IssuerCertificate, null), "must come from an authority"),
        ["the EU reference issuer's spelling"] = (() => (Good(new X509EnhancedKeyUsageExtension([new Oid("1.3.130.2.0.0.1.2")], false)), Ca.Der()), "Extended Key Usage must allow mdoc signing"),
        ["an unknown critical extension"] = (() => (Good(MdocSigning, new X509Extension(new Oid("1.2.3.4"), [0x05, 0x00], critical: true)), Ca.Der()), "critical extension that is not known"),
        ["not yet valid"] = (() => (TestAuthority.Signer(Ca, notBefore: TestKeys.Now.AddDays(1), extra: MdocSigning).Der(), Ca.Der()), "not now"),
        ["ended"] = (() => (TestAuthority.Signer(Ca, notBefore: TestKeys.Now.AddDays(-9), notAfter: TestKeys.Now.AddDays(-1), extra: MdocSigning).Der(), Ca.Der()), "not now"),
        ["another authority's"] = (() => (TestAuthority.Signer(OtherCa, extra: MdocSigning).Der(), Ca.Der()), "issuer is not the authority's subject"),
        ["another key with the same name"] = (() => (TestAuthority.Signer(SameNameCa, extra: MdocSigning).Der(), Ca.Der()), "not signed by the authority's key"),
        ["an authority that is not a CA"] = (() => (TestAuthority.Signer(NotCa, extra: MdocSigning).Der(), NotCa.Der()), "authority's certificate is not a CA"),
        ["an authority without keyCertSign"] = (() => (TestAuthority.Signer(NoCertSign, extra: MdocSigning).Der(), NoCertSign.Der()), "does not allow keyCertSign"),
        ["an authority that has ended"] = (() => (TestAuthority.Signer(OldCa, extra: MdocSigning).Der(), OldCa.Der()), "authority's certificate is valid from"),
        ["an authority with an unknown critical extension"] = (() => (TestAuthority.Signer(OddCa, extra: MdocSigning).Der(), OddCa.Der()), "authority's certificate has a critical extension"),
        ["an authority with an RSA key"] = (() => (Good(), RsaCa.Der()), "authority's key is not P-256"),
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void A_wrong_certificate_is_refused_with_its_reason(string name, string problem)
    {
        var (ds, ca) = Cases[name].Make();
        Assert.Contains(problem, Assert.Throws<FormatException>(() => AuthorityCertificates.RequireIssuerSigner(ds, ca, TestKeys.Now)).Message);
    }

    [Fact]
    public void The_dates_start_at_midnight_and_last_whole_months()
    {
        var dates = ValidityPeriod.ForDay(TestKeys.Now, 3);
        var midnight = new DateTimeOffset(2026, 12, 22, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(new ValidityPeriod(midnight, midnight, new DateTimeOffset(2027, 3, 22, 0, 0, 0, TimeSpan.Zero)), dates);
        Assert.Equal(dates, ValidityPeriod.ForDay(midnight.AddDays(1).AddTicks(-1), 3)); // The whole day.
        Assert.Equal(midnight.AddMonths(1), ValidityPeriod.ForDay(TestKeys.Now, 1).ValidUntil);
        Assert.True(dates.IsDaily());
        foreach (var months in new[] { 0, 4 }) Assert.Throws<ArgumentOutOfRangeException>(() => ValidityPeriod.ForDay(TestKeys.Now, months));
        foreach (var other in new[] { dates with { Signed = TestKeys.Now }, dates with { ValidFrom = midnight.AddSeconds(1), Signed = midnight.AddSeconds(1) },
                     dates with { ValidUntil = midnight.AddMonths(4) }, dates with { ValidUntil = midnight.AddDays(89) }, ValidityPeriod.For(TestKeys.Now, 2) })
            Assert.False(other.IsDaily());
    }

    private static readonly MdocClaim Over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };
    private static readonly MdocClaim Over65 = MdocClaim.AgeOver18 with { Element = "age_over_65" };
    private static readonly (MdocClaim, bool)[] Only18 = [(MdocClaim.AgeOver18, true)];

    [Fact]
    public async Task A_credential_has_the_document_signing_certificate_alone_and_the_days_dates()
    {
        var (key, ds) = Signer();
        var dates = ValidityPeriod.ForDay(TestKeys.Now, 3);
        var credential = IssuerSigned.Parse(await IssuerSigned.CreateWithAuthorityAsync(new CertifiedKey(key, ds), Only18, TestKeys.Device.PublicKey, dates));

        Assert.Equal(ds, credential.CertificateDer);
        Assert.True(credential.VerifyIssuer(key.PublicKey));
        Assert.Equal(dates, credential.Validity);
        Assert.Equal(("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18", (object?)true, 32),
            (credential.DocType, credential.Items.Single().Namespace, credential.Items.Single().Element, credential.Items.Single().Value, credential.Items.Single().Random.Length));
        Assert.Empty(credential.UnknownFields);
        Assert.Equal(TestKeys.Device.PublicKey, credential.DevicePublicKey);
    }

    [Fact]
    public async Task A_credential_holds_every_age_in_order_true_or_false_each_with_its_own_random_value()
    {
        var (key, ds) = Signer();
        var bytes = await IssuerSigned.CreateWithAuthorityAsync(new CertifiedKey(key, ds), [(MdocClaim.AgeOver18, true), (Over21, true), (Over65, false)],
            TestKeys.Device.PublicKey, ValidityPeriod.ForDay(TestKeys.Now, 3));
        var credential = IssuerSigned.Parse(bytes);
        Assert.True(credential.VerifyIssuer(key.PublicKey));
        // The public check too, with the key of the certificate in x5chain, which is not one of our self-signed ones.
        Assert.True(credential.VerifyIssuer());
        bytes[^1] ^= 1;
        Assert.False(IssuerSigned.Parse(bytes).VerifyIssuer());
        Assert.Equal([("age_over_18", 0L, (object?)true), ("age_over_21", 1L, true), ("age_over_65", 2L, false)], credential.Items.Select(i => (i.Element, i.DigestId, i.Value)));
        Assert.Equal(3, credential.Items.Select(i => Convert.ToHexString(i.Random)).Distinct().Count());
        Assert.Empty(credential.UnknownFields);
        // Not our weekly profile, which has one element.
        Assert.Equal(ProfileViolation.NotOneClaim, Assert.Throws<ProfileViolationException>(credential.RequireProfile).Reason);
    }

    [Fact]
    public async Task Only_an_eu_age_fact_with_the_days_dates_is_signed_with_an_authoritys_certificate()
    {
        var (key, ds) = Signer();
        var certified = new CertifiedKey(key, ds);
        var dates = ValidityPeriod.ForDay(TestKeys.Now, 3);
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateWithAuthorityAsync(certified, [(MdocClaim.AgeOver18, true), (new MdocClaim("example.club.facts.1", "example.club.facts.1", "member_v1"), true)], TestKeys.Device.PublicKey, dates));
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateWithAuthorityAsync(certified, Only18, TestKeys.Device.PublicKey, ValidityPeriod.For(TestKeys.Now, 2)));
        // Always age_over_18 (Annex A.4.2), and each element once.
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateWithAuthorityAsync(certified, [(Over21, true)], TestKeys.Device.PublicKey, dates));
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateWithAuthorityAsync(certified, [(MdocClaim.AgeOver18, true), (Over21, true), (Over21, false)], TestKeys.Device.PublicKey, dates));
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateWithAuthorityAsync(certified, [], TestKeys.Device.PublicKey, dates));
        // Nor do our weekly issuers take these dates.
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateAsync(TestKeys.CertifiedIssuer, MdocClaim.AgeOver18, TestKeys.Device.PublicKey, dates));
        // A key that is not the certificate's.
        await Assert.ThrowsAsync<SigningKeyException>(() => IssuerSigned.CreateWithAuthorityAsync(new CertifiedKey(Signer().Key, ds), Only18, TestKeys.Device.PublicKey, dates));
    }

    [Fact]
    public async Task The_certificate_is_one_byte_string_in_the_unprotected_header()
    {
        var (key, ds) = Signer();
        var encoded = await IssuerSigned.CreateWithAuthorityAsync(new CertifiedKey(key, ds), Only18, TestKeys.Device.PublicKey, ValidityPeriod.ForDay(TestKeys.Now, 3));
        var reader = new CborReader(encoded);
        reader.ReadStartMap();
        while (reader.ReadTextString() != "issuerAuth") reader.SkipValue();
        reader.ReadStartArray();
        reader.SkipValue();
        Assert.Equal(1, reader.ReadStartMap());
        Assert.Equal(33, reader.ReadInt32());
        Assert.Equal(ds, reader.ReadByteString()); // Not an array: no authority's certificate with it.
    }

    [Theory]
    [InlineData("1.0.18013.5.1.2", true)]
    [InlineData("2.5.29.37.0", true)]
    [InlineData("1.3.130.2.0.0.1.2", true)] // The EU reference issuer's spelling, which verifiers take too.
    [InlineData(null, false)] // Otherwise one of our weekly certificates that was changed could pass for an authority's.
    [InlineData("1.3.6.1.5.5.7.3.1", false)]
    public async Task The_public_check_takes_an_authoritys_certificate_only_if_it_says_it_signs_mdocs(string? purpose, bool verified)
    {
        var (key, ds) = Signer(purpose is null ? [] : [new X509EnhancedKeyUsageExtension([new Oid(purpose)], false)]);
        var credential = IssuerSigned.Parse(await IssuerSigned.CreateWithAuthorityAsync(new CertifiedKey(key, ds), [(MdocClaim.AgeOver18, true)],
            TestKeys.Device.PublicKey, ValidityPeriod.ForDay(TestKeys.Now, 3)));
        Assert.True(credential.VerifyIssuer(key.PublicKey));
        Assert.Equal(verified, credential.VerifyIssuer());
    }

    /// <summary>A document signing certificate that names itself as its issuer, or that its own key signed, so no authority vouches for it.</summary>
    private static byte[] SelfMade(bool selfSigned)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test DS", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(MdocSigning);
        var issuer = new X500DistinguishedName(selfSigned ? "CN=Some CA" : "CN=Test DS");
        using var made = request.Create(issuer, X509SignatureGenerator.CreateForECDsa(selfSigned ? key : other), TestAuthority.NotBefore, TestAuthority.NotAfter, [1, 2, 3, 4]);
        return made.RawData;
    }

    private static (SoftwareSigningKey Key, byte[] Certificate) Signer() => Signer([MdocSigning]);

    private static (SoftwareSigningKey Key, byte[] Certificate) Signer(X509Extension[] extra)
    {
        var ds = TestAuthority.Signer(Ca, extra: extra);
        using var ecdsa = ds.GetECDsaPrivateKey()!;
        return (new SoftwareSigningKey(ecdsa.ExportParameters(true).D!), ds.Der());
    }

    private static X509Certificate2 AuthorityWith(X509Extension extra)
    {
        var request = new CertificateRequest("CN=Odd CA", ECDsa.Create(ECCurve.NamedCurves.nistP256), HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(extra);
        return request.CreateSelfSigned(TestAuthority.NotBefore, TestAuthority.NotAfter);
    }

    /// <summary>An authority with an RSA key, with the name of <see cref="Ca"/>, so that only its key is wrong.</summary>
    private static X509Certificate2 RsaAuthority()
    {
        var request = new CertificateRequest("CN=Test CA", RSA.Create(2048), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(TestAuthority.NotBefore, TestAuthority.NotAfter);
    }
}
