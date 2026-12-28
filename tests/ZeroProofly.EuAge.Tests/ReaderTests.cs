using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using ZeroProofly.EuAge.Tests.Support;

namespace ZeroProofly.EuAge.Tests;

/// <summary>The EU's real lists, and attacks on them. Signed XML is a known source of attacks, so each one must be refused.</summary>
public class ReaderTests
{
    private static EuAgeListContent Read(byte[] xml, EuAgeList? list = null, DateTimeOffset? now = null) => EuAgeListReader.Read(xml, list ?? EuAgeList.Live, now ?? Lists.ReadAt);

    private static void Refused(byte[] xml, EuAgeList? list = null, DateTimeOffset? now = null, string? because = null)
    {
        var e = Assert.Throws<MalformedEuAgeListException>(() => Read(xml, list, now));
        if (because is not null) Assert.Contains(because, e.Message);
    }

    private static byte[] Replace(byte[] xml, string from, string to)
    {
        var text = Encoding.UTF8.GetString(xml);
        Assert.Contains(from, text);
        return Encoding.UTF8.GetBytes(text.Replace(from, to));
    }

    private const string Injected = """<TrustServiceProvider xmlns="http://uri.etsi.org/02231/v2#"><TSPInformation><TSPName><Name xml:lang="en">Attacker</Name></TSPName></TSPInformation><TSPServices><TSPService><ServiceInformation><ServiceTypeIdentifier>http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa</ServiceTypeIdentifier><ServiceName><Name xml:lang="en">Attacker</Name></ServiceName><ServiceDigitalIdentity><DigitalId><X509Certificate>AAAA</X509Certificate></DigitalId></ServiceDigitalIdentity><ServiceStatus>http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized</ServiceStatus><StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime></ServiceInformation></TSPService></TSPServices></TrustServiceProvider>""";

    [Fact]
    public void The_live_list_holds_denmarks_altid_signed_by_the_commission()
    {
        var list = Read(Lists.Live);
        Assert.Equal((5L, Lists.Time("2026-11-05T16:00:00Z"), Lists.Time("2027-04-28T13:00:00Z")), (list.Sequence, list.IssuedAt, list.NextUpdate));
        var service = Assert.Single(list.Services);
        Assert.Equal(("DK", "AltID Bevisudstedelsesservice"), (service.Country, service.Name));
        Assert.Equal("1dc89e870cddac99", Convert.ToHexStringLower(SHA256.HashData(Assert.Single(service.Certificates)))[..16]);
    }

    [Fact]
    public void The_test_list_holds_the_recognised_test_issuers_and_the_eus_reference_issuer()
    {
        var list = Read(Lists.Test, EuAgeList.Test);
        Assert.Equal(19L, list.Sequence);
        // Italy's POC service is deprecated now, though recognised in its history, so it is not there.
        Assert.Equal(["AT", "AT", "DK", "DK", "DK", "ES", "FR", "FR", "IE", "IE", "IS", "IT"], list.Services.Select(s => s.Country).Order());
        Assert.DoesNotContain(list.Services, s => s.Name == "Age Verification Issuer");
        Assert.Contains(list.Services, s => s.Name == "Age Verification Reference Implementation"
            && Convert.ToHexStringLower(SHA256.HashData(s.Certificates[0])) == "edacf96827f6dfc280411792a00ab6d002becda099aa7f1e1ada019ba86a08c5");
    }

    /// <summary>The Official Journal, C/2026/1944, publishes these six. The live list names the same ones for itself.</summary>
    [Fact]
    public void The_shipped_live_signers_are_the_six_in_the_official_journal()
    {
        string[] published =
        [
            "E0A620FBB6747362BB933AC44169D676A553444716CF5F31605F12A22B8396B1", "C0641C4F7D56C431B1C924742DB7FCE9C1EEF7D7FD212113A2768486B3ABCDC5",
            "DF7E29360C34B2B8D6D5F40325C1D4D12C9922CECD33B7407674A74B2B3CA1E5", "B63D416744E7098BF9EC2CAA596A93BC2468E37F8284BA65ECC061711BCBAA18",
            "236103F03A8031AE8F47F9059BF8DE38564CDBFEBEDDE4A597D50F8980AA653B", "D2064FDD70F6982DCC516B86D9D5C56AEA939417C624B2E478C0B29DE54F8474",
        ];
        Assert.Equal(published.Order(), EuAgeList.Live.Signers.Select(s => Convert.ToHexString(SHA256.HashData(s))).Order());
        Assert.Equal(["0CCF87A5ABF4DB89BDE4E10202E2523296BEA7D835BA6A5A41054B9E1E6B8949"], EuAgeList.Test.Signers.Select(s => Convert.ToHexString(SHA256.HashData(s))));
    }

    [Fact]
    public void Each_list_needs_its_own_signers_and_type()
    {
        Refused(Lists.Live, EuAgeList.Test, because: "pinned");
        Refused(Lists.Test, EuAgeList.Live, because: "pinned");
        // The right signer, but the live list where the test list is expected.
        Refused(Lists.Live, EuAgeList.Test with { Signers = EuAgeList.Live.Signers }, because: "another type");
    }

    [Fact]
    public void A_changed_byte_is_refused()
    {
        Refused(Replace(Lists.Live, "Danish Agency for Digital Government", "Danish Agency for Digital Governmant"), because: "does not hold");
        Refused(Replace(Lists.Live, "<TSLSequenceNumber>5<", "<TSLSequenceNumber>6<"), because: "does not hold");
    }

    /// <summary>The enveloped signature leaves itself out, so SignedXml says that such a list holds. It must still be refused.</summary>
    [Theory]
    [InlineData("<ds:Object>", "<ds:Object>" + Injected, true)]
    [InlineData("</ds:Object>", "</ds:Object><ds:Object>" + Injected + "</ds:Object>", true)]
    [InlineData("</xades:SignedProperties>", "</xades:SignedProperties>" + Injected, true)]
    [InlineData("<ds:X509Data>", "<ds:X509Data>" + Injected, true)]
    [InlineData("</ds:KeyInfo>", "</ds:KeyInfo>" + Injected, false)]
    public void A_provider_hidden_in_the_signature_is_refused(string at, string with, bool signedXmlAccepts)
    {
        var xml = Replace(Lists.Live, at, with);
        // Where SignedXml accepts it, the attack is real.
        Assert.Equal(signedXmlAccepts, SignedXmlAlone(xml));
        Refused(xml);
    }

    private static bool SignedXmlAlone(byte[] xml)
    {
        try
        {
            return SignedXmlChecks(xml);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool SignedXmlChecks(byte[] xml)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.Load(new MemoryStream(xml));
        var signed = new SignedXml(document);
        signed.LoadXml((XmlElement)document.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)[0]!);
        using var signer = X509CertificateLoader.LoadCertificate(EuAgeList.Live.Signers.First(s =>
            Convert.ToHexString(SHA256.HashData(s)).StartsWith("E0A620FB", StringComparison.Ordinal)));
        return signed.CheckSignature(signer.GetRSAPublicKey()!);
    }

    [Theory]
    [InlineData("<TrustServiceProviderList>", "<TrustServiceProviderList>" + Injected)]
    [InlineData("</TrustServiceProviderList>", "</TrustServiceProviderList><TrustServiceProviderList>" + Injected + "</TrustServiceProviderList>")]
    [InlineData("</TrustServiceStatusList>", Injected + "</TrustServiceStatusList>")]
    public void A_provider_added_elsewhere_is_refused(string at, string with) => Refused(Replace(Lists.Live, at, with));

    [Fact]
    public void A_second_signature_is_refused()
    {
        var text = Encoding.UTF8.GetString(Lists.Live);
        var signature = text[text.IndexOf("<ds:Signature ", StringComparison.Ordinal)..text.IndexOf("</TrustServiceStatusList>", StringComparison.Ordinal)];
        Refused(Encoding.UTF8.GetBytes(text.Replace("</TrustServiceStatusList>", signature + "</TrustServiceStatusList>")), because: "exactly one signature");
        Refused(Replace(Lists.Live, "</SchemeInformation>", signature + "</SchemeInformation>"), because: "exactly one signature");
    }

    [Fact]
    public void A_removed_reference_is_refused()
    {
        var text = Encoding.UTF8.GetString(Lists.Live);
        var start = text.IndexOf("<ds:Reference Type=", StringComparison.Ordinal);
        var end = text.IndexOf("</ds:Reference>", start, StringComparison.Ordinal) + "</ds:Reference>".Length;
        Refused(Encoding.UTF8.GetBytes(text.Remove(start, end - start)), because: "cover the whole list");
    }

    /// <summary>Signed properly, but only part of the list is covered, or more than the list.</summary>
    [Fact]
    public void A_list_whose_signature_does_not_cover_exactly_the_whole_list_and_its_properties_is_refused()
    {
        var list = new TestList();
        Assert.Equal(7, Read(list.Signed(), TestList.Ours).Sequence); // (control)
        Refused(list.Signed(shape: new() { PropertiesReference = false }), TestList.Ours, because: "cover the whole list");
        Refused(list.Signed(shape: new() { ExtraReference = true }), TestList.Ours, because: "cover the whole list");
        Refused(list.Signed(shape: new() { WholeTransforms = [SignedXml.XmlDsigEnvelopedSignatureTransformUrl] }), TestList.Ours, because: "enveloped");
        Refused(list.Signed(shape: new() { WholeTransforms = [SignedXml.XmlDsigExcC14NTransformUrl] }), TestList.Ours, because: "enveloped");
        Refused(list.Signed(shape: new() { Canonicalization = SignedXml.XmlDsigC14NTransformUrl }), TestList.Ours, because: "exclusive C14N");
        Refused(list.Signed(shape: new() { SignatureMethod = SignedXml.XmlDsigRSASHA1Url }), TestList.Ours, because: "SHA-2");
    }

    [Theory]
    [InlineData("<!DOCTYPE TrustServiceStatusList>")]
    [InlineData("<!DOCTYPE TrustServiceStatusList [<!ENTITY x \"y\">]>")]
    [InlineData("<!DOCTYPE TrustServiceStatusList SYSTEM \"https://attacker.example/x.dtd\">")]
    public void A_document_type_declaration_is_refused(string declaration) =>
        Refused(Replace(Lists.Live, "?><TrustServiceStatusList", "?>" + declaration + "<TrustServiceStatusList"));

    [Theory]
    [InlineData("<!-- a comment -->")]
    [InlineData("<?attacker here?>")]
    [InlineData("<![CDATA[text]]>")]
    public void Comments_instructions_and_cdata_are_refused(string node) => Refused(Replace(Lists.Live, "<SchemeInformation>", "<SchemeInformation>" + node));

    [Fact]
    public void A_list_wrapped_in_another_root_is_refused()
    {
        var text = Encoding.UTF8.GetString(Lists.Live);
        var start = text.IndexOf("<TrustServiceStatusList", StringComparison.Ordinal);
        Refused(Encoding.UTF8.GetBytes(text[..start] + "<Wrapper>" + text[start..] + "</Wrapper>"));
    }

    [Fact]
    public void A_list_that_is_too_large_or_too_deep_is_refused()
    {
        Refused(new byte[EuAgeListReader.MaxSize + 1], because: "2 MB");
        var deep = string.Concat(Enumerable.Repeat("<a>", 40)) + string.Concat(Enumerable.Repeat("</a>", 40));
        Refused(Replace(Lists.Live, "<SchemeInformation>", "<SchemeInformation>" + deep), because: "nested");
    }

    [Fact]
    public void A_list_after_its_next_update_is_refused()
    {
        Assert.Equal(5, Read(Lists.Live, now: Lists.Time("2027-04-28T12:59:59Z")).Sequence);
        Refused(Lists.Live, now: Lists.Time("2027-04-28T13:00:00Z"), because: "next update");
    }

    [Fact]
    public void A_list_signed_by_a_certificate_that_has_ended_is_refused()
    {
        // The live list's signer ends on 17 November 2027, after the list's next update. Our own signer shows it.
        var ended = TestList.NewSigner("Ended", notAfter: Lists.ReadAt.AddDays(-1));
        Refused(new TestList().Signed(ended), TestList.Ours with { Signers = [ended.RawData] }, because: "not valid now");
    }

    [Fact]
    public void A_list_from_a_signer_that_is_not_pinned_is_refused()
    {
        var other = TestList.NewSigner("Other");
        Refused(new TestList().Signed(other), because: "pinned", list: TestList.Ours);
        // The signer's certificate is a hint only. A pinned certificate in KeyInfo with another key's signature does not hold.
        Refused(new TestList().Signed(other, shape: new() { KeyInfo = TestList.Signer, Named = TestList.Signer }), TestList.Ours, because: "does not hold");
    }

    [Fact]
    public void The_signed_properties_must_name_the_signer() =>
        Refused(new TestList().Signed(shape: new() { Named = TestList.NewSigner("Someone else") }), TestList.Ours, because: "another signing certificate");

    [Fact]
    public void An_element_that_shares_the_signed_properties_id_is_refused()
    {
        var list = new TestList();
        Refused(list.Signed(change: d =>
        {
            var copy = d.CreateElement("Copy", TestList.Tsl);
            copy.SetAttribute("Id", "xades-id-test");
            d.DocumentElement!.FirstChild!.AppendChild(copy);
        }), TestList.Ours);
    }

    [Theory]
    [InlineData("sequence")]
    [InlineData("type")]
    [InlineData("closed")]
    [InlineData("future")]
    [InlineData("version")]
    [InlineData("territory")]
    public void A_list_with_a_wrong_field_is_refused(string field)
    {
        var list = field switch
        {
            "sequence" => new TestList { Sequence = 0 },
            "type" => new TestList { ListType = EuAgeList.Live.ListType },
            "closed" => new TestList { NextUpdate = null },
            "future" => new TestList { IssuedAt = Lists.ReadAt.AddHours(1) },
            "version" => new TestList { Version = "7" },
            _ => new TestList { Territory = "Europe" },
        };
        Refused(list.Signed(), TestList.Ours);
    }

    [Fact]
    public void Only_services_that_are_recognised_proof_of_age_providers_now_are_read()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList
        {
            Providers =
            [
                new("DK", "DK",
                    new TestList.Service("Recognised", [anchor]),
                    new TestList.Service("Withdrawn", [anchor], Status: "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/withdrawn"),
                    new TestList.Service("Deprecated, recognised before", [anchor], Status: TestList.Deprecated) { History = TestList.Recognized },
                    new TestList.Service("Another type", [anchor], Type: "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/other"),
                    new TestList.Service("The old address", [anchor], Type: "http://ec.europa.eu/tools/lotl/av/TrstSvc/Svctype/PAA"),
                    new TestList.Service("Not yet", [anchor], Since: Lists.ReadAt.AddMinutes(1))),
            ],
        };
        Assert.Equal(["Recognised"], Read(list.Signed(), TestList.Ours).Services.Select(s => s.Name));
    }

    [Fact]
    public void The_country_comes_from_the_providers_address_on_the_list_then_its_postal_address_then_the_territory()
    {
        var anchor = Certs.Authority().RawData;
        TestList.Provider With(string? country, string? postal) => new(country, postal, new TestList.Service($"{country}/{postal}", [anchor]));
        var list = new TestList { Providers = [With("DK", "SE"), With(null, "FR"), With(null, null), With(null, "fr")] };
        Assert.Equal(["DK", "FR", "EU", "EU"], Read(list.Signed(), TestList.Ours).Services.Select(s => s.Country));
    }

    [Fact]
    public void The_same_list_signed_again_has_the_same_content_hash()
    {
        var list = new TestList();
        var (first, second) = (list.Signed(), list.Signed(shape: new() { Id = "id-again", SigningTime = "2026-12-02T10:00:00Z" }));
        Assert.NotEqual(first, second); // Another signature, Id and signing time.
        Assert.Equal(Read(first, TestList.Ours).ContentHash, Read(second, TestList.Ours).ContentHash);
        Assert.NotEqual(Read(first, TestList.Ours).ContentHash, Read((list with { Sequence = 8 }).Signed(), TestList.Ours).ContentHash);
    }

    /// <summary>A service that would not be used anyway cannot stop the list. One that would be used, but cannot be read, is left out alone.</summary>
    [Fact]
    public void A_service_that_cannot_be_read_is_left_out_alone()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList
        {
            Providers =
            [
                new("DK", "DK",
                    new TestList.Service("Good", [anchor]),
                    new TestList.Service("Bad time, another type", [anchor], Type: "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/other") { SinceText = "soon" },
                    new TestList.Service("Bad time, deprecated", [anchor], Status: TestList.Deprecated) { SinceText = "soon" },
                    new TestList.Service("Bad time, recognised", [anchor]) { SinceText = "2026-01-01" }),
            ],
        };
        var content = Read(list.Signed(), TestList.Ours);
        Assert.Equal(["Good"], content.Services.Select(s => s.Name));
        Assert.Contains("Service 4 of provider 1 (DK)", Assert.Single(content.Problems));
    }

    /// <summary>A doubled element of a service that would be used is the list's shape, not its content, so the whole list is refused.</summary>
    [Theory]
    [InlineData("StatusStartingTime")]
    [InlineData("ServiceDigitalIdentity")]
    [InlineData("ServiceName")]
    public void A_service_with_a_doubled_element_refuses_the_whole_list(string element)
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList { Providers = [new("DK", "DK", new TestList.Service("Good", [anchor]), new TestList.Service("Doubled", [anchor]))] };
        Assert.Equal(2, Read(list.Signed(), TestList.Ours).Services.Count); // (control)
        Refused(list.Signed(change: d =>
        {
            var names = new XmlNamespaceManager(d.NameTable);
            names.AddNamespace("t", TestList.Tsl);
            var doubled = d.SelectNodes($"//t:TSPService[2]/t:ServiceInformation/t:{element}", names)!.Cast<XmlNode>().Single();
            doubled.ParentNode!.InsertAfter(doubled.CloneNode(true), doubled);
        }), TestList.Ours, because: element);
    }

    [Fact]
    public void A_service_without_a_status_refuses_the_whole_list()
    {
        var list = new TestList { Providers = [new("DK", "DK", new TestList.Service("Good", [Certs.Authority().RawData]), new TestList.Service("No status", [], Status: null))] };
        Refused(list.Signed(), TestList.Ours, because: "ServiceStatus");
    }
}
