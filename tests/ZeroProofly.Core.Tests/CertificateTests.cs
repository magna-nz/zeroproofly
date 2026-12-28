using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Tests.Support;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using static ZeroProofly.Core.Tests.Support.TestKeys;

namespace ZeroProofly.Core.Tests;

public class CertificateTests
{
    private static readonly AlgorithmIdentifier Es256 = new(X9ObjectIdentifiers.ECDsaWithSha256), P256Key = new(X9ObjectIdentifiers.IdECPublicKey, X9ObjectIdentifiers.Prime256v1);

    /// <summary>In the form that certificates use.</summary>
    private static byte[] Signature(byte[] privateKey, byte[] message)
    {
        using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = privateKey, Q = new() { X = P256.GetPublicKey(privateKey)[..32], Y = P256.GetPublicKey(privateKey)[32..] } });
        return key.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>A certificate with changeable parts, signed properly unless told otherwise.</summary>
    private sealed class Builder
    {
        public string Issuer = "CN=Test", Subject = "CN=Test";
        public AlgorithmIdentifier Outer = Es256, Inner = Es256, Key = P256Key;
        public byte[] PublicKey = [4, .. TestKeys.Site.PublicKey], SignWith = SiteSeed;
        public DateTimeOffset Start = NotBefore, End = NotAfter;
        public bool Version1;
        public readonly List<(DerObjectIdentifier Oid, bool Critical, Asn1Encodable Value)> Extensions =
        [
            (X509Extensions.BasicConstraints, true, new BasicConstraints(false)),
            (X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature)),
            (X509Extensions.SubjectAlternativeName, false, new DerSequence(DocTypeName("eu.europa.ec.av.1"))),
        ];

        public static GeneralName DocTypeName(string docType) => new(GeneralName.UniformResourceIdentifier, "zeroproofly-doctype:" + docType);

        public void Replace(DerObjectIdentifier oid, Asn1Encodable? value)
        {
            Assert.Equal(1, Extensions.RemoveAll(e => e.Oid.Equals(oid)));
            if (value is not null) Extensions.Add((oid, true, value));
        }

        public void SetNames(params GeneralName[] names) => SetNames(new DerSequence(names));
        public void SetNames(Asn1Encodable? value)
        {
            Replace(X509Extensions.SubjectAlternativeName, null);
            if (value is not null) Extensions.Add((X509Extensions.SubjectAlternativeName, false, value));
        }

        private static DerOctetString Octets(Asn1Encodable value) => value is Loose loose ? new(loose.Bytes) : new(value);

        public byte[] Build()
        {
            var body = new Asn1EncodableVector();
            if (!Version1) body.Add(new DerTaggedObject(true, 0, DerInteger.ValueOf(2)));
            body.Add(DerInteger.ValueOf(5), Inner, new X509Name(Issuer), new DerSequence(new Time(Start.UtcDateTime), new Time(End.UtcDateTime)),
                new X509Name(Subject), new SubjectPublicKeyInfo(Key, PublicKey));
            if (Extensions.Count > 0)
            {
                // Built by hand, because the library refuses to write a repeated extension.
                var list = Extensions.Select(e => e.Critical
                    ? new DerSequence(e.Oid, DerBoolean.True, Octets(e.Value))
                    : new DerSequence(e.Oid, Octets(e.Value)));
                body.Add(new DerTaggedObject(true, 3, new DerSequence(list.ToArray<Asn1Encodable>())));
            }
            var signedPart = new DerSequence(body);
            return new DerSequence(signedPart, Outer, new DerBitString(Signature(SignWith, signedPart.GetDerEncoded()))).GetDerEncoded();
        }
    }

    private static void AssertRefused(string problem, Action<Builder> change)
    {
        Certificates.Read(new Builder().Build()); // The control.
        var builder = new Builder();
        change(builder);
        Assert.Contains(problem, Assert.Throws<FormatException>(() => Certificates.Read(builder.Build())).Message);
    }

    [Fact]
    public async Task Creates_an_issuer_certificate()
    {
        var info = Certificates.Read(await Certificates.CreateIssuerAsync(Issuer, "Zoë, O=Fake \"Bank\"", MdocClaim.AgeOver18.DocType, NotBefore, NotAfter));
        Assert.Equal(Issuer.PublicKey, info.PublicKey);
        Assert.Equal((NotBefore, NotAfter, null, "eu.europa.ec.av.1"), (info.NotBefore, info.NotAfter, info.Host, info.DocType));
    }

    [Fact]
    public async Task A_name_cannot_add_other_parts()
    {
        var der = await Certificates.CreateIssuerAsync(Issuer, "A, O=Bank", MdocClaim.AgeOver18.DocType, NotBefore, NotAfter);
        var subject = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der)).Subject;
        Assert.Equal(["A, O=Bank"], subject.GetValueList());
    }

    [Theory]
    [InlineData("shop.example")]
    [InlineData("a.b.c.shop.example")]
    [InlineData("a23456789012345678901234567890123456789012345678901234567890.b23456789012345678901234567890.example")] // Longer than a common name may be.
    public async Task Creates_a_site_certificate(string host)
    {
        var info = Certificates.Read(await Certificates.CreateVerifierAsync(Site, host, NotBefore, NotAfter));
        Assert.Equal(Site.PublicKey, info.PublicKey);
        Assert.Equal((NotBefore, NotAfter, host, null), (info.NotBefore, info.NotAfter, info.Host, info.DocType));
    }

    [Fact]
    public async Task Dates_work_after_2050_and_drop_fractions()
    {
        var (start, end) = (new DateTimeOffset(2049, 12, 31, 23, 59, 59, 900, TimeSpan.Zero), new DateTimeOffset(2051, 1, 1, 2, 0, 0, TimeSpan.FromHours(2)));
        var info = Certificates.Read(await Certificates.CreateIssuerAsync(Issuer, "Test", MdocClaim.AgeOver18.DocType, start, end));
        Assert.Equal(new DateTimeOffset(2049, 12, 31, 23, 59, 59, TimeSpan.Zero), info.NotBefore);
        Assert.Equal(end, info.NotAfter);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 65
    public async Task Refuses_a_bad_name(string name)
    {
        await Certificates.CreateIssuerAsync(Issuer, new string('a', 64), MdocClaim.AgeOver18.DocType, NotBefore, NotAfter);
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateIssuerAsync(Issuer, name, MdocClaim.AgeOver18.DocType, NotBefore, NotAfter));
    }

    [Theory]
    [InlineData("")]
    [InlineData("https://shop.example")]
    [InlineData("shop.example/path")]
    [InlineData("shop.example.")]
    [InlineData("shop.example:443")]
    [InlineData("*.shop.example")]
    [InlineData("shop example")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task Refuses_a_host_that_is_not_a_dns_name(string host)
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateVerifierAsync(Site, host, NotBefore, NotAfter));
        AssertRefused(host == "" ? "" : "bad host", b => b.SetNames(new GeneralName(GeneralName.DnsName, host)));
    }

    [Fact]
    public async Task Refuses_to_create_one_that_ends_before_it_starts()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateIssuerAsync(Issuer, "Test", MdocClaim.AgeOver18.DocType, NotBefore, NotBefore));
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateVerifierAsync(Site, "shop.example", NotAfter, NotBefore));
    }

    private sealed class WrongKey : ISigningKey
    {
        public byte[] PublicKey => Issuer.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Site.SignAsync(message, ct);
    }

    [Fact]
    public async Task Refuses_a_key_service_that_signs_wrongly() =>
        await Assert.ThrowsAsync<FormatException>(() => Certificates.CreateIssuerAsync(new WrongKey(), "Test", MdocClaim.AgeOver18.DocType, NotBefore, NotAfter));

    [Fact]
    public void Reads_openssl_certificates()
    {
        var issuer = Certificates.Read(Vector("openssl/issuer.der"));
        Assert.Equal(Vector("openssl/public.bin"), issuer.PublicKey);
        Assert.Equal((new DateTimeOffset(2026, 12, 21, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 12, 20, 0, 0, 0, TimeSpan.Zero), "eu.europa.ec.av.1"), (issuer.NotBefore, issuer.NotAfter, issuer.DocType));
        Assert.Equal("shop.example", Certificates.Read(Vector("openssl/site.der")).Host);
        Assert.Throws<FormatException>(() => Certificates.Read(Vector("openssl/authority.der")));
    }

    // check-ours.sh has OpenSSL read and verify these same files.
    [Fact]
    public void Reads_our_certificates_that_openssl_accepted()
    {
        Assert.Equal("eu.europa.ec.av.1", Certificates.Read(Vector("openssl/ours-issuer.der")).DocType);
        Assert.Equal("shop.example", Certificates.Read(Vector("openssl/ours-site.der")).Host);
    }

    [Fact] public void Version_1() => AssertRefused("version", b => { b.Version1 = true; b.Extensions.Clear(); });
    [Fact] public void Outer_algorithm() => AssertRefused("signature algorithm", b => b.Outer = new(X9ObjectIdentifiers.ECDsaWithSha384));
    [Fact] public void Inner_algorithm() => AssertRefused("signature algorithm", b => b.Inner = new(X9ObjectIdentifiers.ECDsaWithSha384));
    [Fact] public void Outer_parameters() => AssertRefused("signature algorithm", b => b.Outer = new(X9ObjectIdentifiers.ECDsaWithSha256, DerNull.Instance));
    [Fact] public void Inner_parameters() => AssertRefused("signature algorithm", b => b.Inner = new(X9ObjectIdentifiers.ECDsaWithSha256, DerNull.Instance));
    [Fact] public void Key_algorithm() => AssertRefused("key algorithm", b => b.Key = new(X9ObjectIdentifiers.IdECPublicKey, Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers.SecP384r1));
    [Fact] public void Key_parameters() => AssertRefused("key algorithm", b => b.Key = new(X9ObjectIdentifiers.IdECPublicKey));
    [Fact] public void Key_size() => AssertRefused("not a P-256 key", b => b.PublicKey = [.. b.PublicKey, 0]);
    [Fact] public void Key_in_another_form() => AssertRefused("not a P-256 key", b => b.PublicKey[0] = 6);
    [Fact] public void Key_that_is_not_on_the_curve() => AssertRefused("own key", b => b.PublicKey = Flip(b.PublicKey, 64));
    [Fact] public void Issued_by_someone_else() => AssertRefused("self-issued", b => b.Issuer = "CN=Other");
    [Fact] public void Signed_by_another_key() => AssertRefused("own key", b => b.SignWith = IssuerSeed);
    [Fact] public void Ends_when_it_starts() => AssertRefused("ends before", b => b.End = b.Start);
    [Fact] public void No_extensions() => AssertRefused("no extensions", b => b.Extensions.Clear());
    [Fact] public void No_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, null));
    [Fact] public void Extra_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.KeyCertSign)));
    [Fact] public void Extra_key_usage_in_the_second_byte() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.DecipherOnly)));
    [Fact] public void Other_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.NonRepudiation)));
    [Fact] public void No_basic_constraints() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, null));
    [Fact] public void An_authority() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new BasicConstraints(true)));
    [Fact] public void Unknown_critical_extension() => AssertRefused("critical", b => b.Extensions.Add((new DerObjectIdentifier("1.2.3.4"), true, DerNull.Instance)));
    [Fact] public void Repeated_extension() => AssertRefused("", b => b.Extensions.Add(b.Extensions[1]));
    [Fact] public void Constraints_that_spell_out_the_default() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new DerSequence(DerBoolean.False)));
    [Fact] public void Constraints_with_a_path_length() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new DerSequence(DerInteger.ValueOf(0))));
    [Fact] public void Key_usage_with_a_spare_byte() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new DerBitString([0x80, 0], 7)));
    [Fact] public void Host_in_a_loose_encoding() => AssertRefused("not DER", b => b.SetNames(new Loose([0x30, 0x80, 0x82, 12, .. "shop.example"u8, 0, 0])));

    /// <summary>Goes into the certificate exactly as given.</summary>
    private sealed class Loose(byte[] bytes) : Asn1Encodable
    {
        public byte[] Bytes => bytes;
        public override Asn1Object ToAsn1Object() => Asn1Object.FromByteArray(bytes);
    }

    [Fact] public void Two_hosts() => AssertRefused("exactly one host", b => b.SetNames(new(GeneralName.DnsName, "a.example"), new(GeneralName.DnsName, "b.example")));
    [Fact] public void Host_and_email() => AssertRefused("exactly one host", b => b.SetNames(new(GeneralName.DnsName, "a.example"), new(GeneralName.Rfc822Name, "a@b.example")));
    [Fact] public void Address_and_not_a_host() => AssertRefused("exactly one host", b => b.SetNames(new GeneralName(GeneralName.IPAddress, "127.0.0.1")));
    [Fact] public void No_host_or_document_type() => AssertRefused("exactly one host", b => b.SetNames((Asn1Encodable?)null));
    [Fact] public void Host_and_document_type() => AssertRefused("exactly one host", b => b.SetNames(new(GeneralName.DnsName, "a.example"), Builder.DocTypeName("a.b")));
    [Fact] public void Two_document_types() => AssertRefused("exactly one host", b => b.SetNames(Builder.DocTypeName("a.b"), Builder.DocTypeName("a.c")));
    [Fact] public void Another_kind_of_address() => AssertRefused("bad document type", b => b.SetNames(new GeneralName(GeneralName.UniformResourceIdentifier, "https://a.example")));
    [Fact] public void Document_type_with_a_space() => AssertRefused("bad document type", b => b.SetNames(Builder.DocTypeName("two words")));
    [Fact] public void Empty_document_type() => AssertRefused("bad document type", b => b.SetNames(Builder.DocTypeName("")));
    [Fact] public void Empty_alternative_name() => AssertRefused("", b => b.SetNames());
    [Fact] public void Host_with_a_hidden_end() => AssertRefused("bad host", b => b.SetNames(new GeneralName(GeneralName.DnsName, "shop.example\0.evil.example")));

    [Fact]
    public void Unknown_extensions_are_allowed_unless_critical()
    {
        var builder = new Builder();
        builder.Extensions.Add((new DerObjectIdentifier("1.2.3.4"), false, DerNull.Instance));
        builder.SetNames(new GeneralName(GeneralName.DnsName, "shop.example"));
        Assert.Equal("shop.example", Certificates.Read(builder.Build()).Host);
    }

    [Theory]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("a/b")]
    [InlineData("é")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 101
    public async Task Refuses_a_bad_document_type(string docType) =>
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateIssuerAsync(Issuer, "Test", docType, NotBefore, NotAfter));

    [Fact]
    public async Task Dotnet_accepts_what_we_make()
    {
        foreach (var der in new[] { IssuerCertificate, await Certificates.CreateVerifierAsync(Site, "shop.example", NotBefore, NotAfter) })
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            using var chain = new X509Chain { ChainPolicy = { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck, VerificationTime = Now.UtcDateTime } };
            chain.ChainPolicy.CustomTrustStore.Add(certificate);
            Assert.True(chain.Build(certificate));
            Assert.Equal([4, .. Certificates.Read(der).PublicKey], certificate.PublicKey.EncodedKeyValue.RawData);
        }
    }

    [Fact]
    public void Refuses_other_kinds_of_key()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);
        foreach (var request in new[] { new CertificateRequest("CN=Test", p384, HashAlgorithmName.SHA256), new CertificateRequest("CN=Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) })
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            var der = request.CreateSelfSigned(NotBefore, NotAfter).RawData;
            Assert.Contains("algorithm", Assert.Throws<FormatException>(() => Certificates.Read(der)).Message);
        }
    }

    [Fact]
    public void Accepts_only_one_encoding()
    {
        var good = new Builder().Build();
        Certificates.Read(good);
        Assert.Throws<FormatException>(() => Certificates.Read([.. good, 0]));
        Assert.Throws<FormatException>(() => Certificates.Read([.. good, .. good]));

        // The same certificate, with the outer size written in three bytes instead of two.
        Assert.Equal([0x30, 0x82], good[..2]);
        Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x83, 0x00, .. good[2..]]));
        // The same again, with an indefinite size.
        Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x80, .. good[4..], 0, 0]));

        var pem = "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(good) + "\n-----END CERTIFICATE-----\n";
        Assert.Throws<FormatException>(() => Certificates.Read(System.Text.Encoding.ASCII.GetBytes(pem)));
    }

    /// <summary>Correctly signed, but the serial number's size takes two bytes instead of one.</summary>
    [Fact]
    public void Refuses_looser_encoding_inside_the_signed_part()
    {
        byte[] Certificate(string serial)
        {
            var signedPart = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(new Builder().Build())).TbsCertificate.GetDerEncoded();
            Assert.Equal("A003020102020105", Convert.ToHexString(signedPart[4..12])); // Version 3, then serial number 5.
            var changed = Sequence([.. signedPart[4..9], .. Convert.FromHexString(serial), .. signedPart[12..]]);
            return Sequence([.. changed, .. Es256.GetDerEncoded(), .. new DerBitString(Signature(SiteSeed, changed)).GetDerEncoded()]);
        }
        static byte[] Sequence(byte[] content) => [0x30, 0x82, (byte)(content.Length >> 8), (byte)content.Length, .. content];

        Certificates.Read(Certificate("020105"));
        Assert.Contains("not DER", Assert.Throws<FormatException>(() => Certificates.Read(Certificate("02810105"))).Message);
    }

    /// <summary>A stack overflow would end the whole process, so this runs on a small stack, with far more levels than any real input.</summary>
    [Theory]
    [InlineData(100)]
    [InlineData(15_000)]
    [InlineData(1_000_000)]
    public void Deep_nesting_does_not_crash(int levels)
    {
        var sized = new byte[levels * 6];
        for (var i = 0; i < levels; i++)
        {
            sized[i * 6] = 0x30;
            sized[i * 6 + 1] = 0x84;
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(sized.AsSpan(i * 6 + 2), (levels - i - 1) * 6);
        }
        byte[] indefinite = [.. Enumerable.Repeat(new byte[] { 0x30, 0x80 }, levels).SelectMany(b => b)];

        Exception? error = null;
        var thread = new Thread(() => error = Record.Exception(() =>
        {
            Assert.Throws<FormatException>(() => Certificates.Read(sized));
            Assert.Throws<FormatException>(() => Certificates.Read(indefinite));
            Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x84, .. Size(sized.Length + 4), 0x30, 0x02, 0x05, 0x00, .. sized]));
        }), 256 * 1024);
        thread.Start();
        thread.Join();
        Assert.Null(error);

        static byte[] Size(int size) => [(byte)(size >> 24), (byte)(size >> 16), (byte)(size >> 8), (byte)size];
    }

    [Fact]
    public void Missing_or_random_data_is_a_format_error()
    {
        Assert.Throws<FormatException>(() => Certificates.Read(null!));
        Assert.Throws<FormatException>(() => Certificates.Read([]));
        var random = new Random(1);
        for (var i = 0; i < 10_000; i++)
        {
            var data = new byte[random.Next(1, 200)];
            random.NextBytes(data);
            if (i % 2 == 0) data[0] = 0x30;
            Assert.Throws<FormatException>(() => Certificates.Read(data));
        }
    }
}
