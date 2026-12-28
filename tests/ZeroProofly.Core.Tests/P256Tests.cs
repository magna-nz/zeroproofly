using System.Security.Cryptography;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using static ZeroProofly.Core.Tests.Support.TestKeys;

namespace ZeroProofly.Core.Tests;

/// <summary>A key service that is set up wrongly, for example one that answers in DER.</summary>
public class WrongSignatureTests
{
    private sealed class WrongKey(Func<byte[], byte[]?> change) : ISigningKey
    {
        public byte[] PublicKey => Issuer.PublicKey;
        public async Task<byte[]> SignAsync(byte[] data, CancellationToken ct = default) => change(await Issuer.SignAsync(data, ct))!;
    }

    public static TheoryData<string> Kinds => ["another", "der", "empty", "null"];

    [Theory, MemberData(nameof(Kinds))]
    public async Task Is_never_handed_out(string kind)
    {
        var key = new WrongKey(signature => kind switch
        {
            "another" => Flip(signature, 40),
            "der" => [0x30, 0x44, 0x02, 0x20, .. signature[..32], 0x02, 0x20, .. signature[32..]],
            "empty" => [],
            _ => null,
        });
        var credential = await Assert.ThrowsAsync<SigningKeyException>(() =>
            Mdoc.IssuerSigned.CreateAsync(new CertifiedKey(key, IssuerCertificate), MdocClaim.AgeOver18, Device.PublicKey, Mdoc.ValidityPeriod.For(Now, 2)));
        Assert.Contains("does not match its public key", credential.Message);
        await Assert.ThrowsAsync<SigningKeyException>(() => Jose.SignedJwt.CreateAsync(key, "test+jwt", [], []));
    }

    /// <summary>A client library may use one array for every answer. Another call can then change this one while it is checked.</summary>
    [Fact]
    public async Task Is_never_handed_out_when_the_key_reuses_its_array()
    {
        var shared = new byte[64];
        var key = new WrongKey(signature => { signature.CopyTo(shared, 0); return shared; });
        var isDone = false;
        var others = Task.Run(() =>
        {
            while (!Volatile.Read(ref isDone))
            {
                shared[40] ^= 1;
                Thread.SpinWait(1000); // Without a pause, nearly every signature is already wrong when it is checked.
            }
        });
        try
        {
            for (var i = 0; i < 300; i++)
            {
                try
                {
                    var jwt = await Jose.SignedJwt.CreateAsync(key, "test+jwt", [], []);
                    Assert.True(Jose.SignedJwt.Parse(jwt, "test+jwt", 1000).Verify(Issuer.PublicKey));
                }
                catch (SigningKeyException) { } // Noticed.
            }
        }
        finally
        {
            Volatile.Write(ref isDone, true);
        }
        await others;
    }

    /// <summary>A key service may move to its next key at any moment. The certificate was chosen a little earlier.</summary>
    [Fact]
    public async Task Of_another_key_than_the_certificates_is_never_handed_out() =>
        await Assert.ThrowsAsync<SigningKeyException>(() =>
            Mdoc.CoseSign1.CreateAsync(Site, [1], detached: false, IssuerCertificate, default));

    /// <summary>Clears what it was given, or becomes another key, before it signs.</summary>
    private sealed class ShiftyKey(bool clears) : ISigningKey
    {
        private ISigningKey _key = Issuer;
        public byte[] PublicKey => _key.PublicKey;
        public Task<byte[]> SignAsync(byte[] data, CancellationToken ct = default)
        {
            if (clears) Array.Clear(data);
            else _key = Site;
            return _key.SignAsync(data, ct);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Is_noticed_when_the_key_changes_while_it_signs(bool clears) =>
        await Assert.ThrowsAsync<SigningKeyException>(() => Jose.SignedJwt.CreateAsync(new ShiftyKey(clears), "test+jwt", [], []));
}

public class P256Tests
{
    private static readonly byte[] OpenSslPrivateKey = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
    private static readonly byte[] Message = Vector("openssl/message.bin");
    private static readonly byte[] PublicKey = Vector("openssl/public.bin");
    private static readonly byte[] OpenSslSignature = Raw(Vector("openssl/signature.der"));

    /// <summary>From the form that OpenSSL writes to two numbers of 32 bytes.</summary>
    private static byte[] Raw(byte[] der)
    {
        var numbers = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        byte[] Next() { var bytes = numbers.ReadInteger().ToByteArray(isUnsigned: true, isBigEndian: true); return [.. new byte[32 - bytes.Length], .. bytes]; }
        return [.. Next(), .. Next()];
    }

    private static readonly byte[] Order = Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

    [Fact]
    public void Derives_the_same_public_key_as_openssl() => Assert.Equal(PublicKey, P256.GetPublicKey(OpenSslPrivateKey));

    [Fact]
    public void Derives_the_same_public_key_as_dotnet()
    {
        for (var i = 0; i < 200; i++)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var parts = key.ExportParameters(includePrivateParameters: true);
            Assert.Equal([.. parts.Q.X!, .. parts.Q.Y!], P256.GetPublicKey(parts.D!));
        }
    }

    /// <summary>1 gives the curve's base point, and the order minus 1 the same point upside down.</summary>
    [Fact]
    public void Accepts_exactly_the_numbers_from_1_to_the_order()
    {
        byte[] one = [.. new byte[31], 1], largest = [.. Order];
        largest[^1]--;
        var x = Convert.FromHexString("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
        Assert.Equal(x, P256.GetPublicKey(one)[..32]);
        Assert.Equal(x, P256.GetPublicKey(largest)[..32]);
        Assert.NotEqual(P256.GetPublicKey(one), P256.GetPublicKey(largest));
        Assert.True(P256.Verify(P256.GetPublicKey(largest), Message, Sign(largest, Message)));
        foreach (var bad in new[] { new byte[32], Order, [.. Enumerable.Repeat((byte)255, 32)], [], new byte[31], [1, .. new byte[32]], one[1..] })
        {
            Assert.Throws<ArgumentException>(() => P256.GetPublicKey(bad));
            Assert.Throws<ArgumentException>(() => new SoftwareSigningKey(bad));
        }
    }

    [Fact]
    public void Accepts_an_openssl_signature() => Assert.True(P256.Verify(PublicKey, Message, OpenSslSignature));

    // check-ours.sh has OpenSSL verify this same file.
    [Fact]
    public void Accepts_our_signature_that_openssl_accepted() => Assert.True(P256.Verify(PublicKey, Message, Raw(Vector("openssl/ours-signature.der"))));

    /// <summary>Also makes the files that check-ours.sh gives to OpenSSL, if asked to.</summary>
    [Fact]
    public async Task Signs_so_that_the_openssl_key_verifies()
    {
        var signature = Sign(OpenSslPrivateKey, Message);
        Assert.True(P256.Verify(PublicKey, Message, signature));

        if (Environment.GetEnvironmentVariable("ZEROPROOFLY_VECTORS_OUT") is not { } folder) return;
        var key = new SoftwareSigningKey(OpenSslPrivateKey);
        File.WriteAllBytes(Path.Combine(folder, "ours-signature.der"), P256.ToCertificateSignature(signature));
        File.WriteAllBytes(Path.Combine(folder, "ours-issuer.der"), await Certificates.CreateIssuerAsync(key, "Our issuer", MdocClaim.AgeOver18.DocType, NotBefore, NotAfter));
        File.WriteAllBytes(Path.Combine(folder, "ours-site.der"), await Certificates.CreateVerifierAsync(key, "shop.example", NotBefore, NotAfter));
    }

    [Fact]
    public void Refuses_a_changed_bit_anywhere()
    {
        var signature = OpenSslSignature;
        for (var bit = 0; bit < 8 * signature.Length; bit++) Assert.False(P256.Verify(PublicKey, Message, Flip(signature, bit / 8, bit % 8)), $"signature bit {bit}");
        for (var bit = 0; bit < 8 * PublicKey.Length; bit++) Assert.False(P256.Verify(Flip(PublicKey, bit / 8, bit % 8), Message, signature), $"key bit {bit}");
        for (var i = 0; i < Message.Length; i++) Assert.False(P256.Verify(PublicKey, Flip(Message, i), signature));
    }

    [Fact]
    public void Bad_sizes_and_values_are_false_and_never_throw()
    {
        var signature = OpenSslSignature;
        Assert.True(P256.Verify(PublicKey, Message, signature));

        Assert.False(P256.Verify(null!, Message, signature));
        foreach (var size in new[] { 0, 1, 32, 63, 64, 65, 96 }) Assert.False(P256.Verify(new byte[size], Message, signature));
        foreach (var size in new[] { 0, 1, 32, 63, 64, 65, 96 }) Assert.False(P256.Verify(PublicKey, Message, new byte[size]));
        Assert.False(P256.Verify([4, .. PublicKey], Message, signature));
        Assert.False(P256.Verify(PublicKey, Message, [.. signature, 0]));
        Assert.False(P256.Verify(PublicKey, [], signature));
        // Numbers that no signature may have.
        foreach (var part in new[] { new byte[32], Order, [.. Enumerable.Repeat((byte)255, 32)] })
        {
            Assert.False(P256.Verify(PublicKey, Message, [.. part, .. signature[32..]]));
            Assert.False(P256.Verify(PublicKey, Message, [.. signature[..32], .. part]));
        }
    }

    /// <summary>Otherwise one key could be written in two ways.</summary>
    [Fact]
    public void Refuses_a_coordinate_that_is_not_below_the_field_size()
    {
        var curve = Org.BouncyCastle.Asn1.Sec.SecNamedCurves.GetByName("secp256r1").Curve;
        var y = curve.B.Sqrt().GetEncoded(); // The point where x is 0.
        P256.RequirePublicKey([.. new byte[32], .. y]);
        Assert.Throws<ArgumentException>(() => P256.RequirePublicKey([.. curve.Field.Characteristic.ToByteArrayUnsigned(), .. y])); // The same x, plus the field size.
    }

    [Fact]
    public void Random_keys_and_signatures_are_false_and_never_throw()
    {
        var random = new Random(1);
        for (var i = 0; i < 2_000; i++)
        {
            var (key, signature) = (new byte[64], new byte[64]);
            random.NextBytes(key);
            random.NextBytes(signature);
            Assert.False(P256.Verify(key, Message, signature));
            Assert.False(P256.Verify(PublicKey, Message, signature));
            Assert.Throws<ArgumentException>(() => P256.RequirePublicKey(key)); // Not on the curve.
        }
    }

    [Fact]
    public void Signs_an_empty_message() => Assert.True(P256.Verify(Issuer.PublicKey, [], Sign(IssuerSeed, [])));

    [Fact]
    public void Generates_different_keys_of_32_bytes()
    {
        var keys = Enumerable.Range(0, 100).Select(_ => P256.GeneratePrivateKey()).ToList();
        Assert.All(keys, s => Assert.Equal(32, s.Length));
        Assert.Equal(100, keys.Select(Convert.ToHexString).Distinct().Count());
    }

    [Fact]
    public async Task A_software_key_keeps_its_own_copy_of_the_secret()
    {
        var secret = Seed(9);
        var key = new SoftwareSigningKey(secret);
        Assert.Equal(P256.GetPublicKey(Seed(9)), key.PublicKey);
        Array.Clear(secret);
        var signature = await key.SignAsync(Message);
        Assert.True(P256.Verify(key.PublicKey, Message, signature));
    }

    /// <summary>In certificates a signature is two numbers of any length, so small ones must lose their leading zeros.</summary>
    [Fact]
    public void Every_signature_survives_the_form_that_certificates_use()
    {
        for (var i = 0; i < 600; i++)
        {
            byte[] message = [(byte)i, (byte)(i >> 8)];
            var signature = Sign(IssuerSeed, message);
            Assert.True(P256.VerifyCertificate(Issuer.PublicKey, message, P256.ToCertificateSignature(signature)));
        }
        foreach (var size in new[] { 0, 63, 65 }) Assert.Throws<ArgumentException>(() => P256.ToCertificateSignature(new byte[size]));
    }

    [Fact]
    public async Task A_health_check_notices_a_key_that_signs_badly()
    {
        await new TrialSigner(TimeProvider.System).CheckAsync(Issuer, default);
        await Assert.ThrowsAsync<SigningKeyException>(() => new TrialSigner(TimeProvider.System).CheckAsync(new WrongSigner(), default));
    }

    private sealed class WrongSigner : ISigningKey
    {
        public byte[] PublicKey => Issuer.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Device.SignAsync(message, ct);
    }

    [Fact]
    public async Task A_credential_has_the_only_shape_the_circuits_accept()
    {
        var hex = Convert.ToHexString(await IssuerSigned.CreateAsync(CertifiedIssuer, MdocClaim.AgeOver18, Device.PublicKey, ValidityPeriod.For(Now, 2)));
        // The protected header is exactly {1: -7}, and the device key exactly {1: 2, -1: 1, -2: x, -3: y}.
        Assert.Contains(Convert.ToHexString(Cbor.Bytes(Cbor.Map((Cbor.Int(1), Cbor.Int(-7))))), hex);
        var key = Cbor.Map((Cbor.Int(1), Cbor.Int(2)), (Cbor.Int(-1), Cbor.Int(1)), (Cbor.Int(-2), Cbor.Bytes(Device.PublicKey[..32])), (Cbor.Int(-3), Cbor.Bytes(Device.PublicKey[32..])));
        Assert.Contains(Convert.ToHexString(Cbor.Concat(Cbor.Text("deviceKeyInfo"), Cbor.Map((Cbor.Text("deviceKey"), key)))), hex);
    }
}

/// <summary>A proof hides its document type and namespace, so with two a holder could pass one fact off as the other.</summary>
public class ProvableTests
{
    private static readonly MdocClaim Member = TestTrust.Member;
    private static readonly byte[] SiteCertificate = Certificates.CreateVerifierAsync(Site, "shop.example", NotBefore, NotAfter).Result;

    private static byte[] Certificate(ISigningKey key, string docType, int startWeek = 0) => Certificates.CreateIssuerAsync(key, "Test", docType, NotBefore.AddDays(7 * startWeek), NotAfter).Result;
    private static TrustedIssuer Trusted(byte[][] certificates, params MdocClaim[] claims) => new(new("https://id.example", 2, certificates), claims.ToHashSet());

    [Fact]
    public void A_trust_source_refuses_what_a_proof_could_be_passed_off_as()
    {
        static void Refused(string reason, params TrustedIssuer[] issuers) =>
            Assert.Contains(reason, Assert.Throws<FormatException>(() => new StaticTrustSource(new TrustSnapshot(issuers, []))).Message);
        _ = new StaticTrustSource(new TrustSnapshot([Trusted([IssuerCertificate], MdocClaim.AgeOver18, TestTrust.Over21)], []));
        Refused("two document types", Trusted([IssuerCertificate], MdocClaim.AgeOver18, Member));
        Refused("two document types", Trusted([IssuerCertificate], MdocClaim.AgeOver18, MdocClaim.AgeOver18 with { Namespace = "eu.europa.ec.av.1.staff" }));
        Refused("another document type", Trusted([IssuerCertificate], Member));
        Refused("another document type", Trusted([IssuerCertificate, Certificate(Device, Member.DocType, 1)], MdocClaim.AgeOver18));
        Refused("verifier's certificate", Trusted([SiteCertificate], MdocClaim.AgeOver18));
        Refused("same time", Trusted([IssuerCertificate, Certificate(Device, MdocClaim.AgeOver18.DocType)], MdocClaim.AgeOver18));
        Assert.Throws<FormatException>(() => new IssuerDescription("https://id.example", 2, [SiteCertificate]).ToText());
    }

    [Fact]
    public async Task A_signed_trust_list_refuses_it_too()
    {
        foreach (var claims in new MdocClaim[][] { [MdocClaim.AgeOver18, Member], [Member] })
            Assert.Contains("document type", (await Assert.ThrowsAsync<ArgumentException>(() => TestTrust.Create(content: new([Trusted([IssuerCertificate], claims)], [])))).Message);
    }

    private static TrustedIssuer At(string id, params byte[][] certificates) => new(new(id, 2, certificates), new HashSet<MdocClaim> { MdocClaim.AgeOver18 });

    /// <summary>Compared with the same question asked the slow way, over every certificate of every issuer.</summary>
    [Fact]
    public void Finds_a_shared_key_in_any_certificate_of_any_other_issuer()
    {
        var keys = Enumerable.Range(30, 6).Select(n => new SoftwareSigningKey(Seed((byte)n))).ToArray();
        var certificates = keys.Select(k => Enumerable.Range(0, 3).Select(week => Certificate(k, MdocClaim.AgeOver18.DocType, week)).ToArray()).ToArray();
        var random = new Random(1);
        var shared = 0;
        for (var round = 0; round < 1_500; round++)
        {
            var used = Enumerable.Range(0, random.Next(2, 5)).Select(_ => Enumerable.Range(0, 3).Take(random.Next(1, 4)).Select(week => (Key: random.Next(keys.Length), Week: week)).ToArray()).ToArray();
            var issuers = used.Select((list, i) => At($"https://{i}.example", [.. list.Select(c => certificates[c.Key][c.Week])])).ToArray();
            var expected = used.Skip(1).SelectMany(list => list).Any(c => used[0].Any(own => own.Key == c.Key));
            Assert.Equal(expected, TrustList.SharesKey(issuers[0], issuers));
            shared += expected ? 1 : 0;
        }
        Assert.InRange(shared, 200, 1_300); // Both answers came up often.
    }

    [Fact]
    public void Another_issuer_with_something_missing_shares_no_key()
    {
        var good = At("https://id.example", IssuerCertificate);
        foreach (var other in new TrustedIssuer?[] { null, good with { Issuer = null! }, At("https://b.example") with { Issuer = new("https://b.example", 2, null!) }, At("https://b.example", null!, [1], [1, .. Issuer.PublicKey, 2]) })
            Assert.False(TrustList.SharesKey(good, [good, other]));
        Assert.True(TrustList.SharesKey(good, [good, null, At("https://b.example", IssuerCertificate)])); // The control.
    }

    /// <summary>A replaced certificate stops counting at the very moment when the last credential made with it ends.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(12)]
    public void A_certificate_is_in_use_until_exactly_when_its_last_credential_ends(int lifetimeWeeks)
    {
        var next = Certificate(Issuer, MdocClaim.AgeOver18.DocType, 4);
        var issuer = new IssuerDescription("https://id.example", lifetimeWeeks, [next, IssuerCertificate]);
        var lastSigned = ValidityPeriod.For(NotBefore.AddDays(28).AddSeconds(-1), lifetimeWeeks);
        Assert.False(issuer.CouldBeInUse(IssuerCertificate, NotBefore.AddSeconds(-1)));
        Assert.True(issuer.CouldBeInUse(IssuerCertificate, NotBefore));
        Assert.True(issuer.CouldBeInUse(IssuerCertificate, lastSigned.ValidUntil.AddTicks(-1)));
        Assert.False(issuer.CouldBeInUse(IssuerCertificate, lastSigned.ValidUntil));
        Assert.False(issuer.CouldBeInUse(next, NotBefore.AddDays(28).AddTicks(-1)));
        Assert.True(issuer.CouldBeInUse(next, NotBefore.AddDays(28)));
        Assert.False(issuer.CouldBeInUse(TestTrust.OtherCertificate, NotBefore));
    }
}
