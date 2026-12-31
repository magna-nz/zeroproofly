using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Issuer.Tests.Support;

namespace ZeroProofly.Issuer.Tests;

/// <summary>An issuer of the EU's age credentials with a document signing certificate from an authority (SPEC.md section 6). Each check fails without it.</summary>
public class EuAgeIssuerTests
{
    private static readonly DateTimeOffset Midnight = new(2026, 12, 22, 0, 0, 0, TimeSpan.Zero); // Of World.Start.
    private static readonly ECDsa CaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly X509Certificate2 Ca = MakeCa();

    private static EuAgeIssuerOptions Options => new() { IssuerId = World.IssuerId, Facts = [World.Over18, World.Over21], WalletAttestation = World.Attesters };

    /// <summary>A document signing certificate from <see cref="Ca"/>, as an authority makes them, and its key.</summary>
    internal static (SoftwareSigningKey Key, byte[] Certificate) NewSigner(DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, SoftwareSigningKey? key = null)
    {
        key ??= Wallet.NewKey();
        using var ecdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = key.PublicKey[..32], Y = key.PublicKey[32..] },
        });
        var request = new CertificateRequest("CN=Test DS", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true));
        using var made = request.Create(Ca.SubjectName, X509SignatureGenerator.CreateForECDsa(CaKey), notBefore ?? World.Start.AddDays(-30), notAfter ?? World.Start.AddYears(2), RandomNumberGenerator.GetBytes(16));
        return (key, made.RawData);
    }

    private static X509Certificate2 MakeCa()
    {
        var request = new CertificateRequest("CN=Test CA", CaKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        return request.CreateSelfSigned(World.Start.AddYears(-1), World.Start.AddYears(5));
    }

    internal static (World World, DocumentSigner Signer) EuWorld(EuAgeIssuerOptions? options = null, ITransactionStore? store = null, SoftwareSigningKey? key = null, bool withCa = true)
    {
        var world = new World(store);
        var (signingKey, certificate) = NewSigner(key: key);
        var signer = new DocumentSigner(signingKey, certificate, withCa ? Ca.RawData : null, world.Clock);
        world.EuAge = (options ?? Options, signer);
        return (world, signer);
    }

    private static byte[][] Raw(JsonElement reply) =>
        [.. reply.GetProperty("credentials").EnumerateArray().Select(c => Base64Url.Decode(c.GetProperty("credential").GetString()!))];

    /// <summary>Checks the issuer's signature with the certificate's key, with .NET, not our own code.</summary>
    private static bool IsSignedBy(byte[] credential, byte[] certificate)
    {
        var reader = new CborReader(credential);
        reader.ReadStartMap();
        while (reader.ReadTextString() != "issuerAuth") reader.SkipValue();
        reader.ReadStartArray();
        var headers = reader.ReadByteString();
        reader.SkipValue();
        var payload = reader.ReadByteString();
        var signature = reader.ReadByteString();
        var signed = new CborWriter();
        signed.WriteStartArray(4);
        signed.WriteTextString("Signature1");
        signed.WriteByteString(headers);
        signed.WriteByteString([]);
        signed.WriteByteString(payload);
        signed.WriteEndArray();
        using var loaded = X509CertificateLoader.LoadCertificate(certificate);
        using var key = loaded.GetECDsaPublicKey()!;
        return key.VerifyData(signed.Encode(), signature, HashAlgorithmName.SHA256);
    }

    [Fact]
    public async Task A_batch_has_30_credentials_each_with_its_own_key_and_salt_and_the_days_dates()
    {
        var (world, signer) = EuWorld();
        Assert.Equal(30, JsonElement.Parse(world.Issuer.GetIssuerMetadata().Body).GetProperty("batch_credential_issuance").GetProperty("batch_size").GetInt32());
        var wallet = await Wallet.ReadyAsync(world);
        var keys = Enumerable.Range(0, 30).Select(_ => Wallet.NewKey()).ToArray();
        var raw = Raw((await wallet.SendCredentialAsync(await CredentialTests.BodyAsync(wallet, keys))).AssertOk());

        Assert.Equal(keys.Select(k => k.PublicKey), raw.Select(c => IssuerSigned.Parse(c).DevicePublicKey));
        foreach (var bytes in raw)
        {
            var credential = IssuerSigned.Parse(bytes);
            Assert.True(IsSignedBy(bytes, signer.Certificate));
            Assert.Equal(signer.Certificate, credential.CertificateDer);
            Assert.Equal(new ValidityPeriod(Midnight, Midnight, Midnight.AddMonths(3)), credential.Validity);
            Assert.Equal("eu.europa.ec.av.1", credential.DocType);
            Assert.Equal([("eu.europa.ec.av.1", "age_over_18", (object?)true), ("eu.europa.ec.av.1", "age_over_21", true)], credential.Items.Select(i => (i.Namespace, i.Element, i.Value)));
            Assert.Empty(credential.UnknownFields);
        }
        Assert.Equal(60, raw.SelectMany(c => IssuerSigned.Parse(c).Items).Select(i => Convert.ToHexString(i.Random)).Distinct().Count());

        var more = await Wallet.ReadyAsync(world);
        (await more.SendCredentialAsync(await more.BodyAsync(31))).AssertError("invalid_proof");
    }

    [Fact]
    public async Task The_batch_size_and_lifetime_can_be_set()
    {
        var (world, _) = EuWorld(Options with { BatchSize = 5, LifetimeMonths = 1 });
        var wallet = await Wallet.ReadyAsync(world);
        var credential = CredentialTests.Read((await wallet.SendCredentialAsync(await wallet.BodyAsync(5))).AssertOk())[0];
        Assert.Equal(Midnight.AddMonths(1), credential.Validity.ValidUntil);
        (await (await Wallet.ReadyAsync(world)).SendCredentialAsync(await wallet.BodyAsync(6))).AssertError("invalid_proof");
    }

    [Theory]
    [InlineData(0, 0, 1)]
    [InlineData(23, 59, 59)]
    public async Task Every_credential_of_one_day_has_the_same_dates(int hour, int minute, int second)
    {
        var (world, _) = EuWorld();
        world.Clock.Now = Midnight.Add(new TimeSpan(hour, minute, second));
        var wallet = await Wallet.ReadyAsync(world);
        Assert.All(CredentialTests.Read((await wallet.SendCredentialAsync()).AssertOk()), c => Assert.Equal(new ValidityPeriod(Midnight, Midnight, Midnight.AddMonths(3)), c.Validity));
    }

    private static EuAgeIssuerOptions WithAttestationsOf(TimeSpan max) => Options with { WalletAttestation = Options.WalletAttestation! with { MaxLifetime = max } };

    public static TheoryData<string> WrongOptions() => [.. Wrong.Keys];

    private static readonly Dictionary<string, EuAgeIssuerOptions> Wrong = new()
    {
        ["a fact of our own"] = Options with { Facts = [World.Member] },
        ["a batch of 0"] = Options with { BatchSize = 0 },
        ["a batch of 101"] = Options with { BatchSize = 101 },
        ["no months"] = Options with { LifetimeMonths = 0 },
        ["4 months"] = Options with { LifetimeMonths = 4 },
        ["refills for 91 days"] = Options with { RefillLifetime = TimeSpan.FromDays(91) },
        ["refills for a minute"] = Options with { RefillLifetime = TimeSpan.FromMinutes(1) },
        ["no facts"] = Options with { Facts = [] },
        ["no age_over_18"] = Options with { Facts = [World.Over21] },
        ["11 ages"] = Options with { Facts = [.. Enumerable.Range(18, 11).Select(Fact.AgeAtLeast)] },
        ["no trusted attesters"] = Options with { WalletAttestation = new() { TrustedKeys = [] } },
        ["an attester key off the curve"] = Options with { WalletAttestation = new() { TrustedKeys = [new byte[64]] } },
        ["attestations of under 5 minutes, less than the EU's app sends"] = WithAttestationsOf(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1)),
        ["attestations of no time"] = WithAttestationsOf(TimeSpan.Zero),
        ["attestations of less than no time"] = WithAttestationsOf(TimeSpan.FromDays(-1)),
        ["attestations of over 366 days"] = WithAttestationsOf(TimeSpan.FromDays(366) + TimeSpan.FromTicks(1)),
        ["attestations without an end"] = WithAttestationsOf(TimeSpan.MaxValue),
    };

    [Theory]
    [MemberData(nameof(WrongOptions))]
    public void Options_that_the_eu_does_not_allow_are_refused(string name)
    {
        var (world, _) = EuWorld(Wrong[name]);
        Assert.Throws<ArgumentException>(world.NewIssuer);
    }

    [Fact]
    public void A_certificate_for_another_key_or_one_that_is_not_allowed_is_refused()
    {
        var (_, certificate) = NewSigner();
        Assert.Contains("another key", Assert.Throws<ArgumentException>(() => new DocumentSigner(Wallet.NewKey(), certificate, Ca.RawData)).Message);
        // The authority's certificate is not one to sign with.
        Assert.Contains("is a CA", Assert.Throws<ArgumentException>(() => new DocumentSigner(Wallet.NewKey(), Ca.RawData)).Message);
        // Signed by another authority.
        var other = EuWorldWithOtherCa();
        Assert.Contains("not signed by the authority's key", Assert.Throws<ArgumentException>(() => new DocumentSigner(other.Key, other.Certificate, Ca.RawData)).Message);
        // Not valid yet.
        var (key, later) = NewSigner(notBefore: World.Start.AddDays(1));
        Assert.Contains("not now", Assert.Throws<ArgumentException>(() => new DocumentSigner(key, later, Ca.RawData, new TestClock(World.Start))).Message);
        // A weekly issuer's self-signed certificate, with no authority's to check it against: otherwise it would be used as an authority's.
        Assert.Contains("must come from an authority",
            Assert.Throws<ArgumentException>(() => new DocumentSigner(World.IssuerKey, World.Certificate, null, new TestClock(World.Start))).Message);
    }

    [Fact]
    public async Task Changing_the_certificates_that_a_signer_hands_out_changes_nothing_it_signs()
    {
        var (world, signer) = EuWorld();
        var (certificate, authority) = (signer.Certificate, signer.AuthorityCertificate!);
        signer.Certificate[10] ^= 1;
        signer.AuthorityCertificate![10] ^= 1;
        Assert.Equal(certificate, signer.Certificate);
        Assert.Equal(authority, signer.AuthorityCertificate);
        Assert.All(CredentialTests.Read((await (await Wallet.ReadyAsync(world)).SendCredentialAsync()).AssertOk()), c => Assert.Equal(certificate, c.CertificateDer));
    }

    private static (SoftwareSigningKey Key, byte[] Certificate) EuWorldWithOtherCa()
    {
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = Wallet.NewKey();
        using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = key.PublicKey[..32], Y = key.PublicKey[32..] } });
        var request = new CertificateRequest("CN=Test DS", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true));
        using var made = request.Create(Ca.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), World.Start.AddDays(-30), World.Start.AddYears(2), RandomNumberGenerator.GetBytes(16));
        return (key, made.RawData);
    }

    [Theory]
    [InlineData(3, false)]
    [InlineData(2, true)]
    public void A_certificate_that_ends_before_the_credentials_of_today_stops_the_issuer_from_starting(int months, bool starts)
    {
        var world = new World();
        var (key, certificate) = NewSigner(notAfter: Midnight.AddMonths(3).AddSeconds(-1));
        world.EuAge = (Options with { LifetimeMonths = months }, new DocumentSigner(key, certificate, Ca.RawData, world.Clock));
        if (starts) world.NewIssuer();
        else Assert.Contains("ends", Assert.Throws<ArgumentException>(world.NewIssuer).Message);
    }

    [Fact]
    public void A_certificate_that_starts_after_midnight_signs_from_the_next_day()
    {
        var world = new World();
        var (key, certificate) = NewSigner(notBefore: Midnight.AddHours(8));
        world.EuAge = (Options, new DocumentSigner(key, certificate, Ca.RawData, world.Clock));
        Assert.Contains("next day", Assert.Throws<ArgumentException>(world.NewIssuer).Message);
        world.Clock.Now = Midnight.AddDays(1);
        world.NewIssuer();
    }

    [Fact]
    public async Task Once_the_certificate_ends_too_soon_nothing_is_signed_and_the_health_check_says_so()
    {
        var world = new World();
        var (key, certificate) = NewSigner(notAfter: Midnight.AddMonths(4));
        world.EuAge = (Options, new DocumentSigner(key, certificate, Ca.RawData, world.Clock));
        var wallet = await Wallet.ReadyAsync(world);
        await world.Issuer.CheckReadyAsync();
        world.Clock.Now = World.Start.AddMonths(1).AddDays(1);
        Assert.Contains("ends", (await Assert.ThrowsAsync<SigningKeyException>(() => world.Issuer.CheckReadyAsync())).Message);
        wallet = await Wallet.ReadyAsync(world);
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
    }

    [Fact]
    public async Task A_key_that_signed_with_weekly_certificates_never_signs_with_an_authoritys()
    {
        var store = new InMemoryTransactionStore(new TestClock(World.Start));
        var key = Wallet.NewKey();
        var weekly = World.For(key, [World.Over18], store);
        (await (await Wallet.ReadyAsync(weekly)).SendCredentialAsync()).AssertOk();

        var (eu, _) = EuWorld(store: store, key: key);
        Assert.Contains("one kind of certificate", (await Assert.ThrowsAsync<SigningKeyException>(() => eu.Issuer.CheckReadyAsync())).Message);
        (await (await Wallet.ReadyAsync(eu)).SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
    }

    [Fact]
    public async Task A_key_that_signed_with_an_authoritys_certificate_never_signs_with_weekly_ones()
    {
        var store = new InMemoryTransactionStore(new TestClock(World.Start));
        var key = Wallet.NewKey();
        var (eu, _) = EuWorld(store: store, key: key);
        (await (await Wallet.ReadyAsync(eu)).SendCredentialAsync()).AssertOk();

        var weekly = World.For(key, [World.Over18], store);
        Assert.Contains("one kind of certificate", (await Assert.ThrowsAsync<SigningKeyException>(() => weekly.Issuer.CheckReadyAsync())).Message);
        (await (await Wallet.ReadyAsync(weekly)).SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Verifiers_trust_the_authority_or_else_the_certificate_itself(bool withCa)
    {
        var (world, signer) = EuWorld(withCa: withCa);
        var trusted = world.Issuer.GetAuthorityIssuer();
        Assert.Equal(World.IssuerId, trusted.IssuerId);
        Assert.Equal([withCa ? Ca.RawData : signer.Certificate], trusted.Anchors);
        Assert.Equal(new HashSet<MdocClaim> { World.Over18.Claim, World.Over21.Claim }, trusted.AllowedClaims);
        await Assert.ThrowsAsync<InvalidOperationException>(() => world.Issuer.GetDescriptionAsync());
        Assert.Throws<InvalidOperationException>(() => new World().Issuer.GetAuthorityIssuer());
    }

    [Fact]
    public async Task A_refill_gives_a_batch_with_the_dates_of_its_own_day()
    {
        var (world, _) = EuWorld();
        var wallet = await Wallet.ReadyAsync(world);
        (await wallet.SendCredentialAsync()).AssertOk();
        world.Clock.Now = World.Start.AddDays(5);
        Assert.Equal(200, (await wallet.RefillAsync()).Status);
        Assert.All(CredentialTests.Read((await wallet.SendCredentialAsync()).AssertOk()), c => Assert.Equal(new ValidityPeriod(Midnight.AddDays(5), Midnight.AddDays(5), Midnight.AddDays(5).AddMonths(3)), c.Validity));
    }

    private static UserAttributes BornOn(int year, int month, int day) => new UserAttributes().Set("birth_date", new DateOnly(year, month, day));

    [Theory]
    [InlineData(1990, 5, 17, true, true)]
    [InlineData(2007, 5, 17, true, false)] // 19.
    [InlineData(2006, 1, 15, true, false)] // 21 next month, before the credentials end.
    public async Task Every_credential_holds_age_over_18_and_every_other_age_true_only_if_it_is_true_until_it_ends(int year, int month, int day, bool over18, bool over21)
    {
        var (world, signer) = EuWorld(Options with { Facts = [World.Over21, World.Over18] });
        world.Users[World.User] = BornOn(year, month, day);
        var wallet = await Wallet.ReadyAsync(world);
        foreach (var bytes in Raw((await wallet.SendCredentialAsync(await wallet.BodyAsync(3))).AssertOk()))
        {
            // The same names in the same order for everyone, so that the credential tells nothing by its shape.
            Assert.Equal([("age_over_18", 0L, (object?)over18), ("age_over_21", 1L, over21)], IssuerSigned.Parse(bytes).Items.Select(i => (i.Element, i.DigestId, i.Value)));
            Assert.True(IsSignedBy(bytes, signer.Certificate));
            Assert.True(IssuerSigned.Parse(bytes).VerifyIssuer()); // With the certificate's key, although it is not self-signed.
            bytes[^1] ^= 1; // The last byte of the signature.
            Assert.False(IssuerSigned.Parse(bytes).VerifyIssuer());
        }
    }

    [Fact]
    public async Task Someone_under_18_gets_no_offer_and_no_credentials()
    {
        var (world, _) = EuWorld();
        world.Users[World.User] = BornOn(2010, 1, 1);
        Assert.Null(await world.Issuer.CreateOfferAsync(World.User, EuAgeIssuerOptions.ConfigurationId));

        world.Users[World.User] = World.Adult();
        var wallet = await Wallet.ReadyAsync(world);
        world.Users[World.User] = BornOn(2010, 1, 1);
        (await wallet.SendCredentialAsync()).AssertError("credential_request_denied");
    }

    [Fact]
    public async Task Offers_name_the_one_configuration_with_a_six_digit_code()
    {
        var (world, _) = EuWorld();
        Assert.Throws<ArgumentException>(() => world.Issuer.CreateOfferAsync(World.User, World.Over18.Id).GetAwaiter().GetResult());
        var offer = (await world.Issuer.CreateOfferAsync(World.User, EuAgeIssuerOptions.ConfigurationId))!;
        Assert.StartsWith("openid-credential-offer://?credential_offer=", offer.Link);
        Assert.Matches("^[0-9]{6}$", offer.TransactionCode);
        var (_, json) = Wallet.ReadOffer(offer);
        Assert.Equal(EuAgeIssuerOptions.ConfigurationId, json.GetProperty("credential_configuration_ids").EnumerateArray().Single().GetString());
        var code = json.GetProperty("grants").GetProperty(Wallet.CodeGrant).GetProperty("tx_code");
        Assert.Equal((6, "numeric"), (code.GetProperty("length").GetInt32(), code.GetProperty("input_mode").GetString()));

        Assert.Equal("https://wallet.example/offer" + offer.Link["openid-credential-offer://".Length..], offer.LinkFor("https://wallet.example/offer"));
        foreach (var wrong in new[] { "http://wallet.example/offer", "https://wallet.example/offer?x=1", "https://wallet.example/#a", "wallet.example" })
            Assert.Throws<ArgumentException>(() => offer.LinkFor(wrong));
        // The weekly issuer's code stays at 8 digits.
        Assert.Matches("^[0-9]{8}$", (await new World().Issuer.CreateOfferAsync(World.User, World.Over18.Id))!.TransactionCode);
    }

    [Fact]
    public void The_metadata_has_one_configuration_with_every_age_batches_and_wallet_attestation()
    {
        var (world, _) = EuWorld(Options with { Facts = [World.Over21, World.Over18] });
        var issuer = JsonElement.Parse(world.Issuer.GetIssuerMetadata().Body);
        Assert.Equal(30, issuer.GetProperty("batch_credential_issuance").GetProperty("batch_size").GetInt32());
        var configuration = Assert.Single(issuer.GetProperty("credential_configurations_supported").EnumerateObject());
        Assert.Equal((EuAgeIssuerOptions.ConfigurationId, "mso_mdoc", "eu.europa.ec.av.1"),
            (configuration.Name, configuration.Value.GetProperty("format").GetString(), configuration.Value.GetProperty("doctype").GetString()));
        Assert.Equal(["eu.europa.ec.av.1/age_over_18", "eu.europa.ec.av.1/age_over_21"], configuration.Value.GetProperty("credential_metadata").GetProperty("claims").EnumerateArray()
            .Select(c => string.Join('/', c.GetProperty("path").EnumerateArray().Select(p => p.GetString()))));
        Assert.Equal(["jwt"], configuration.Value.GetProperty("proof_types_supported").EnumerateObject().Select(p => p.Name));

        var server = JsonElement.Parse(world.Issuer.GetServerMetadata().Body);
        Assert.Equal(["attest_jwt_client_auth"], server.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal(["ES256"], server.GetProperty("client_attestation_signing_alg_values_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal(["ES256"], server.GetProperty("client_attestation_pop_signing_alg_values_supported").EnumerateArray().Select(m => m.GetString()));

        // Without wallet attestation, as for our weekly issuers.
        var (off, _) = EuWorld(Options with { WalletAttestation = null });
        var plain = JsonElement.Parse(off.Issuer.GetServerMetadata().Body);
        Assert.Equal(["none"], plain.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.False(plain.TryGetProperty("client_attestation_pop_signing_alg_values_supported", out _));
    }

    [Fact]
    public async Task With_wallet_attestation_off_a_wallet_collects_without_one()
    {
        var (world, _) = EuWorld(Options with { WalletAttestation = null });
        var wallet = await Wallet.ReadyAsync(world);
        Assert.Equal(2, CredentialTests.Read((await wallet.SendCredentialAsync()).AssertOk()).Length);
    }

    [Fact]
    public async Task A_key_brought_back_years_later_still_never_signs_with_the_other_kind_of_certificate()
    {
        var storeClock = new TestClock(World.Start);
        var store = new InMemoryTransactionStore(storeClock);
        var key = Wallet.NewKey();
        var weekly = new World(store) { Options = new() { IssuerId = World.IssuerId, Facts = [World.Over18] }, Keys = new([World.Certify(key, World.Over18.Claim.DocType, years: 6)], []) };
        (await (await Wallet.ReadyAsync(weekly)).SendCredentialAsync()).AssertOk();

        // Long after the key's document type records have expired.
        var later = World.Start.AddYears(3);
        storeClock.Now = later;
        var eu = new World(store);
        eu.Clock.Now = later;
        var (signingKey, certificate) = NewSigner(notBefore: later.AddDays(-30), notAfter: later.AddYears(1), key: key);
        eu.EuAge = (Options, new DocumentSigner(signingKey, certificate, Ca.RawData, eu.Clock));
        Assert.Contains("one kind of certificate", (await Assert.ThrowsAsync<SigningKeyException>(() => eu.Issuer.CheckReadyAsync())).Message);
        (await (await Wallet.ReadyAsync(eu)).SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
        Assert.Contains("one kind of certificate", eu.LastRefusal.Detail);
    }

    /// <summary>An authority whose own certificate ends at <paramref name="notAfter"/>, and a document signing certificate from it that lasts longer.</summary>
    private static (DocumentSigner Signer, World World) ShortAuthority(DateTimeOffset notAfter, int months, DateTimeOffset? notBefore = null)
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Short CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(notBefore ?? World.Start.AddYears(-1), notAfter);
        var key = Wallet.NewKey();
        using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = key.PublicKey[..32], Y = key.PublicKey[32..] } });
        var request = new CertificateRequest("CN=Test DS", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true));
        using var ds = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), World.Start.AddDays(-30), World.Start.AddYears(2), RandomNumberGenerator.GetBytes(16));
        var world = new World();
        var signer = new DocumentSigner(key, ds.RawData, ca.RawData, world.Clock);
        world.EuAge = (Options with { LifetimeMonths = months }, signer);
        return (signer, world);
    }

    [Fact]
    public async Task Credentials_never_outlast_the_authoritys_certificate()
    {
        var ends = Midnight.AddMonths(2).AddDays(10);
        var (signer, tooLong) = ShortAuthority(ends, 3);
        Assert.Equal(ends, signer.AuthorityNotAfter);
        Assert.Contains("authority's certificate ends", Assert.Throws<ArgumentException>(tooLong.NewIssuer).Message);

        var (_, world) = ShortAuthority(ends, 1);
        var wallet = await Wallet.ReadyAsync(world);
        (await wallet.SendCredentialAsync()).AssertOk();
        await world.Issuer.CheckReadyAsync();
        // Once a credential of today would outlast it, nothing is signed and the health check says why.
        world.Clock.Now = ends.AddMonths(-1).AddDays(1);
        Assert.Contains("authority's certificate ends", (await Assert.ThrowsAsync<SigningKeyException>(() => world.Issuer.CheckReadyAsync())).Message);
        (await (await Wallet.ReadyAsync(world)).SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
    }

    [Fact]
    public async Task A_request_that_runs_over_midnight_has_the_dates_and_the_count_of_the_day_it_began()
    {
        var (world, _) = EuWorld(Options with { MaxBatchesPerDay = 1 });
        world.Clock.Now = Midnight.AddDays(1).AddMinutes(-1);
        var wallet = await Wallet.ReadyAsync(world);
        var body = await wallet.BodyAsync();
        world.OnAttributes = () =>
        {
            world.Clock.Now = Midnight.AddDays(1).AddSeconds(30);
            return Task.CompletedTask;
        };
        var credentials = CredentialTests.Read((await wallet.SendCredentialAsync(body)).AssertOk());
        Assert.All(credentials, c => Assert.Equal(Midnight, c.Validity.Signed));

        // It counted for the day before, so the new day still has its batch.
        world.OnAttributes = null;
        var next = await Wallet.ReadyAsync(world);
        Assert.All(CredentialTests.Read((await next.SendCredentialAsync()).AssertOk()), c => Assert.Equal(Midnight.AddDays(1), c.Validity.Signed));
    }

    [Fact]
    public async Task A_request_that_runs_into_a_birthday_has_the_ages_of_the_time_it_began()
    {
        var (world, _) = EuWorld();
        // 21 on 23 December, which counts once that day has begun everywhere: at 12:00 UTC.
        var birthday = Midnight.AddDays(1);
        world.Users[World.User] = new UserAttributes().Set("birth_date", DateOnly.FromDateTime(birthday.AddYears(-21).UtcDateTime));
        world.Clock.Now = birthday.AddHours(12).AddSeconds(-30);
        var wallet = await Wallet.ReadyAsync(world);
        var body = await wallet.BodyAsync();
        world.OnAttributes = () =>
        {
            world.Clock.Now = birthday.AddHours(12).AddSeconds(30);
            return Task.CompletedTask;
        };
        // Every element as of one time: age_over_21 is false, as when the request began.
        var credentials = CredentialTests.Read((await wallet.SendCredentialAsync(body)).AssertOk());
        Assert.All(credentials, c => Assert.Equal([true, false], c.Items.Select(i => (bool)i.Value!)));

        world.OnAttributes = null;
        var next = await Wallet.ReadyAsync(world);
        Assert.All(CredentialTests.Read((await next.SendCredentialAsync()).AssertOk()), c => Assert.Equal([true, true], c.Items.Select(i => (bool)i.Value!)));
    }

    [Fact]
    public async Task An_authoritys_certificate_that_starts_after_midnight_signs_from_the_next_day()
    {
        // Valid now, at World.Start, but not at midnight, when today's credentials start.
        var (signer, world) = ShortAuthority(Midnight.AddYears(1), 1, notBefore: Midnight.AddHours(2));
        Assert.Equal(Midnight.AddHours(2), signer.AuthorityNotBefore);
        Assert.Contains("The authority's certificate starts at", Assert.Throws<ArgumentException>(world.NewIssuer).Message);

        world.Clock.Now = Midnight.AddDays(1).AddMinutes(1);
        (await (await Wallet.ReadyAsync(world)).SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task A_key_that_a_weekly_issuer_used_before_kinds_were_kept_is_refused_and_keeps_no_kind()
    {
        var store = new InMemoryTransactionStore(new TestClock(World.Start));
        var key = Wallet.NewKey();
        var weekly = new World(store) { Options = new() { IssuerId = World.IssuerId, Facts = [World.Over18] }, Keys = new([World.Certify(key, World.Over18.Claim.DocType)], []) };
        (await (await Wallet.ReadyAsync(weekly)).SendCredentialAsync()).AssertOk();
        Assert.NotNull(await store.TakeAsync(KindRecord(key))); // As before kinds were kept: only the document type's records.

        var eu = new World(store);
        var (signingKey, certificate) = NewSigner(key: key);
        eu.EuAge = (Options, new DocumentSigner(signingKey, certificate, Ca.RawData, eu.Clock));
        (await (await Wallet.ReadyAsync(eu)).SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
        Assert.Contains("one kind of certificate", eu.LastRefusal.Detail);
        Assert.Null(await store.TakeAsync(KindRecord(key)));
        (await (await Wallet.ReadyAsync(weekly)).SendCredentialAsync()).AssertOk(); // So the weekly issuer still can.
    }

    private static byte[] KindRecord(ISigningKey key) => Grants.KeyKind(key.PublicKey);

    /// <summary>Holds the first two reads of one key until both have come, so that both issuers find nothing before either claims it.</summary>
    private sealed class MeetingStore(ITransactionStore inner, byte[] meetAt) : ITransactionStore
    {
        private readonly TaskCompletionSource _both = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _reads;
        private volatile bool _armed;

        /// <summary>From now on, so that reads while the wallets get ready do not count.</summary>
        public void Arm() => _armed = true;

        public int Reads => _reads;

        public async Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default)
        {
            var found = await inner.GetAsync(key, ct);
            if (_armed && key.AsSpan().SequenceEqual(meetAt))
            {
                var read = Interlocked.Increment(ref _reads);
                if (read == 2) _both.SetResult();
                if (read <= 2) await _both.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            }
            return found;
        }

        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) =>
            inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => inner.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => inner.TakeAsync(key, ct);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => inner.TryMarkUsedAsync(key, expiresAt, ct);
    }

    [Fact]
    public async Task When_a_weekly_and_an_authority_issuer_claim_one_key_at_once_exactly_one_signs()
    {
        for (var round = 0; round < 5; round++)
        {
            var key = Wallet.NewKey();
            var store = new MeetingStore(new InMemoryTransactionStore(new TestClock(World.Start)), Grants.KeyKind(key.PublicKey));
            var weekly = new World(store) { Options = new() { IssuerId = World.IssuerId, Facts = [World.Over18] }, Keys = new([World.Certify(key, World.Over18.Claim.DocType)], []) };
            var eu = new World(store);
            var (signingKey, certificate) = NewSigner(key: key);
            eu.EuAge = (Options, new DocumentSigner(signingKey, certificate, Ca.RawData, eu.Clock));
            var (weeklyWallet, euWallet) = (await Wallet.ReadyAsync(weekly), await Wallet.ReadyAsync(eu));
            var (weeklyBody, euBody) = (await weeklyWallet.BodyAsync(), await euWallet.BodyAsync());
            store.Arm();
            var replies = await Task.WhenAll(Task.Run(() => weeklyWallet.SendCredentialAsync(weeklyBody)), Task.Run(() => euWallet.SendCredentialAsync(euBody)));
            Assert.Single(replies, r => r.Status == 200);
            Assert.Single(replies, r => r.Status == 503);
            Assert.Equal(3, store.Reads); // Both found nothing, and the one that lost its claim looked again.
        }
    }
}
