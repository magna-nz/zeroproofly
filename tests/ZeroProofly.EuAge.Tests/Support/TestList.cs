using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace ZeroProofly.EuAge.Tests.Support;

/// <summary>A list of our own, signed as the Commission signs, so that tests can change any one part.</summary>
internal sealed record TestList
{
    public const string Tsl = "http://uri.etsi.org/02231/v2#";
    public const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    public const string Paa = "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa";
    public const string Recognized = "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized";
    public const string Deprecated = "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/deprecated";
    public const string CountryAddress = "http://trust.tech.ec.europa.eu/lists/age-verification/paap/";

    /// <summary>The address and pins of our own list.</summary>
    public static readonly X509Certificate2 Signer = NewSigner("Test list signer");
    public static EuAgeList Ours => new(new Uri("https://list.example/av-tl.xml"), EuAgeList.Test.ListType, [Signer.RawData]);

    public long Sequence { get; init; } = 7;
    public string ListType { get; init; } = EuAgeList.Test.ListType;
    public string Version { get; init; } = "6";
    public DateTimeOffset IssuedAt { get; init; } = Lists.ReadAt.AddDays(-10);
    public DateTimeOffset? NextUpdate { get; init; } = Lists.ReadAt.AddDays(100);
    public string Territory { get; init; } = "EU";
    public IReadOnlyList<Provider> Providers { get; init; } = [];

    public sealed record Provider(string? Country, string? PostalCountry, params Service[] Services);

    /// <param name="Status">Null to leave it out.</param>
    public sealed record Service(string Name, IReadOnlyList<byte[]> Certificates, string Type = Paa, string? Status = Recognized, DateTimeOffset? Since = null)
    {
        public string? History { get; init; }
        /// <summary>The text of StatusStartingTime, in place of <see cref="Since"/>.</summary>
        public string? SinceText { get; init; }
    }

    public static Provider One(string country, string name, params byte[][] certificates) => new(country, country, new Service(name, certificates));

    public XDocument Unsigned()
    {
        XNamespace t = Tsl;
        static string When(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        return new XDocument(new XDeclaration("1.0", "UTF-8", null), new XElement(t + "TrustServiceStatusList", new XAttribute("TSLTag", "http://uri.etsi.org/19612/TSLTag"),
            new XElement(t + "SchemeInformation",
                new XElement(t + "TSLVersionIdentifier", Version),
                new XElement(t + "TSLSequenceNumber", Sequence),
                new XElement(t + "TSLType", ListType),
                new XElement(t + "SchemeTerritory", Territory),
                new XElement(t + "ListIssueDateTime", When(IssuedAt)),
                new XElement(t + "NextUpdate", NextUpdate is { } next ? new XElement(t + "dateTime", When(next)) : null)),
            new XElement(t + "TrustServiceProviderList", Providers.Select(p => new XElement(t + "TrustServiceProvider",
                new XElement(t + "TSPInformation",
                    new XElement(t + "TSPName", new XElement(t + "Name", new XAttribute(XNamespace.Xml + "lang", "en"), "A provider")),
                    p.PostalCountry is null ? null : new XElement(t + "TSPAddress", new XElement(t + "PostalAddresses",
                        new XElement(t + "PostalAddress", new XElement(t + "CountryName", p.PostalCountry)))),
                    p.Country is null ? null : new XElement(t + "TSPInformationURI", new XElement(t + "URI", CountryAddress + p.Country))),
                new XElement(t + "TSPServices", p.Services.Select(s => new XElement(t + "TSPService",
                    new XElement(t + "ServiceInformation",
                        new XElement(t + "ServiceTypeIdentifier", s.Type),
                        new XElement(t + "ServiceName", new XElement(t + "Name", new XAttribute(XNamespace.Xml + "lang", "en"), s.Name)),
                        new XElement(t + "ServiceDigitalIdentity", s.Certificates.Select(c => new XElement(t + "DigitalId", new XElement(t + "X509Certificate", Convert.ToBase64String(c))))),
                        s.Status is null ? null : new XElement(t + "ServiceStatus", s.Status),
                        new XElement(t + "StatusStartingTime", s.SinceText ?? When(s.Since ?? Lists.ReadAt.AddDays(-30)))),
                    s.History is null ? null : new XElement(t + "ServiceHistory", new XElement(t + "ServiceHistoryInstance",
                        new XElement(t + "ServiceTypeIdentifier", Paa),
                        new XElement(t + "ServiceStatus", s.History),
                        new XElement(t + "StatusStartingTime", When(Lists.ReadAt.AddDays(-60)))))))))))));
    }

    /// <summary>What a signer may get wrong.</summary>
    public sealed record Shape
    {
        public string Canonicalization { get; init; } = SignedXml.XmlDsigExcC14NTransformUrl;
        public string SignatureMethod { get; init; } = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
        public string[] WholeTransforms { get; init; } = [SignedXml.XmlDsigEnvelopedSignatureTransformUrl, SignedXml.XmlDsigExcC14NTransformUrl];
        public bool PropertiesReference { get; init; } = true;
        public bool ExtraReference { get; init; }
        /// <summary>The certificate in KeyInfo, if not the signer's.</summary>
        public X509Certificate2? KeyInfo { get; init; }
        /// <summary>The certificate that the signed properties name, if not the signer's.</summary>
        public X509Certificate2? Named { get; init; }
        public string Id { get; init; } = "id-test";
        public string SigningTime { get; init; } = "2026-12-01T10:00:00Z";
    }

    /// <summary>Signed by <paramref name="signer"/>, or our own. <paramref name="change"/> can change the document before it is signed.</summary>
    public byte[] Signed(X509Certificate2? signer = null, Action<XmlDocument>? change = null, Shape? shape = null)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(Unsigned().Declaration + Unsigned().ToString(SaveOptions.DisableFormatting));
        change?.Invoke(document);
        return Sign(document, signer ?? Signer, shape ?? new Shape());
    }

    /// <summary>
    /// As the Commission signs: XAdES with an enveloped reference to the whole list, and one to the signed properties. Made by hand, because SignedXml
    /// cannot sign a reference into an Object of its own.
    /// </summary>
    public static byte[] Sign(XmlDocument document, X509Certificate2 signer, Shape shape)
    {
        const string ds = SignedXml.XmlDsigNamespaceUrl;
        var id = shape.Id;
        var whole = SHA512.HashData(Canonical(document, SignedXml.XmlDsigExcC14NTransformUrl));
        var named = shape.Named ?? signer;
        var properties = $"""<xades:SignedProperties xmlns:xades="{Xades}" xmlns:ds="{ds}" Id="xades-{id}"><xades:SignedSignatureProperties><xades:SigningTime>{shape.SigningTime}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA512Url}"/><ds:DigestValue>{Convert.ToBase64String(SHA512.HashData(named.RawData))}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties>""";
        var propertiesDigest = SHA512.HashData(Canonical(Load(properties), SignedXml.XmlDsigExcC14NTransformUrl));

        string Transforms(IEnumerable<string> algorithms) => string.Concat(algorithms.Select(a => $"""<ds:Transform Algorithm="{a}"/>"""));
        var references = $"""<ds:Reference Id="ref-whole" URI=""><ds:Transforms>{Transforms(shape.WholeTransforms)}</ds:Transforms><ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA512Url}"/><ds:DigestValue>{Convert.ToBase64String(whole)}</ds:DigestValue></ds:Reference>""";
        if (shape.PropertiesReference)
            references += $"""<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#xades-{id}"><ds:Transforms>{Transforms([SignedXml.XmlDsigExcC14NTransformUrl])}</ds:Transforms><ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA512Url}"/><ds:DigestValue>{Convert.ToBase64String(propertiesDigest)}</ds:DigestValue></ds:Reference>""";
        if (shape.ExtraReference)
            references += $"""<ds:Reference URI="#xades-{id}"><ds:Transforms>{Transforms([SignedXml.XmlDsigExcC14NTransformUrl])}</ds:Transforms><ds:DigestMethod Algorithm="{SignedXml.XmlDsigSHA512Url}"/><ds:DigestValue>{Convert.ToBase64String(propertiesDigest)}</ds:DigestValue></ds:Reference>""";
        var signedInfo = $"""<ds:SignedInfo xmlns:ds="{ds}"><ds:CanonicalizationMethod Algorithm="{shape.Canonicalization}"/><ds:SignatureMethod Algorithm="{shape.SignatureMethod}"/>{references}</ds:SignedInfo>""";
        var hash = shape.SignatureMethod.EndsWith("sha1", StringComparison.Ordinal) ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA512;
        var value = signer.GetRSAPrivateKey()!.SignData(Canonical(Load(signedInfo), shape.Canonicalization), hash, RSASignaturePadding.Pkcs1);

        var signature = $"""<ds:Signature xmlns:ds="{ds}" Id="{id}">{signedInfo.Replace($" xmlns:ds=\"{ds}\"", "")}<ds:SignatureValue>{Convert.ToBase64String(value)}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String((shape.KeyInfo ?? signer).RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties xmlns:xades="{Xades}" Target="#{id}">{properties.Replace($" xmlns:xades=\"{Xades}\" xmlns:ds=\"{ds}\"", "")}</xades:QualifyingProperties></ds:Object></ds:Signature>""";
        var holder = document.CreateElement("holder");
        holder.InnerXml = signature;
        document.DocumentElement!.AppendChild(holder.FirstChild!);
        return Encoding.UTF8.GetBytes(document.OuterXml);
    }

    private static XmlDocument Load(string xml)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(xml);
        return document;
    }

    private static byte[] Canonical(XmlDocument document, string algorithm)
    {
        Transform transform = algorithm == SignedXml.XmlDsigExcC14NTransformUrl ? new XmlDsigExcC14NTransform() : new XmlDsigC14NTransform();
        transform.LoadInput(document);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        using var copy = new MemoryStream();
        output.CopyTo(copy);
        return copy.ToArray();
    }

    public static X509Certificate2 NewSigner(string name, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(notBefore ?? Lists.ReadAt.AddYears(-1), notAfter ?? Lists.ReadAt.AddYears(2));
    }
}
