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

    private static EuAgeIssuerOptions Options => new() { IssuerId = World.IssuerId, Facts = [World.Over18, World.Over21] };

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

    private static (World World, DocumentSigner Signer) EuWorld(EuAgeIssuerOptions? options = null, ITransactionStore? store = null, SoftwareSigningKey? key = null, bool withCa = true)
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
            var item = Assert.Single(credential.Items);
            Assert.Equal(("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18", (object?)true), (credential.DocType, item.Namespace, item.Element, item.Value));
            Assert.Empty(credential.UnknownFields);
        }
        Assert.Equal(30, raw.Select(c => Convert.ToHexString(IssuerSigned.Parse(c).Items[0].Random)).Distinct().Count());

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
    }

    private static (SoftwareSigningKey Key, byte[] Certificate) EuWorldWithOtherCa()
    {
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = Wallet.NewKey();
        using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = key.PublicKey[..32], Y = key.PublicKey[32..] } });
        var request = new CertificateRequest("CN=Test DS", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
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
}
