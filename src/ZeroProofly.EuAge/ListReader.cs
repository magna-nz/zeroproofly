using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace ZeroProofly.EuAge;

/// <summary>The list is not one that can be used. Nothing on it is trusted.</summary>
public sealed class MalformedEuAgeListException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>One service on the list that is a recognised proof of age attestation provider now.</summary>
/// <param name="Country">Two capital letters, from the provider's entry, or the list's territory.</param>
/// <param name="Provider">Which provider on the list it belongs to, counted from 0.</param>
/// <param name="Certificates">Its trust anchors. Each is base64 that decoded, but may not be a certificate.</param>
internal sealed record ListedService(int Provider, string Country, string Name, IReadOnlyList<byte[]> Certificates);

/// <param name="ContentHash">SHA-256 of the signed digest of the whole list. The same for the same list signed again.</param>
/// <param name="Problems">Services that would be used but cannot be read, and are left out.</param>
internal sealed record EuAgeListContent(long Sequence, DateTimeOffset IssuedAt, DateTimeOffset NextUpdate, byte[] ContentHash, IReadOnlyList<ListedService> Services, IReadOnlyList<string> Problems);

/// <summary>
/// Reads the EU's age verification trusted list (ETSI TS 119 612). Signed XML is a known source of attacks, so this is strict: one signature on the root,
/// covering the whole list, from a pinned certificate, and the list is read only from exact places under the root, never from inside the signature.
/// </summary>
internal static class EuAgeListReader
{
    public const int MaxSize = 2 * 1024 * 1024;
    private const int MaxDepth = 32;
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    private const string Tsl = "http://uri.etsi.org/02231/v2#";
    private const string Dsig = SignedXml.XmlDsigNamespaceUrl;
    private const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
    private const string SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties";
    internal const string PaaType = "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa";
    internal const string Recognized = "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized";
    private const string CountryAddress = "http://trust.tech.ec.europa.eu/lists/age-verification/paap/";

    private static readonly string[] SignatureMethods =
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"];

    private static readonly Dictionary<string, HashAlgorithmName> Digests = new()
    {
        [SignedXml.XmlDsigSHA256Url] = HashAlgorithmName.SHA256,
        ["http://www.w3.org/2001/04/xmldsig-more#sha384"] = HashAlgorithmName.SHA384,
        [SignedXml.XmlDsigSHA512Url] = HashAlgorithmName.SHA512,
    };

    /// <exception cref="MalformedEuAgeListException"></exception>
    public static EuAgeListContent Read(byte[] xml, EuAgeList list, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(xml);
        ArgumentNullException.ThrowIfNull(list);
        if (xml.Length > MaxSize) throw Malformed("it is larger than 2 MB");
        try
        {
            var document = Load(xml);
            var hash = Verify(document, list, now);
            return ReadContent(document.DocumentElement!, list, hash, now);
        }
        catch (Exception e) when (e is XmlException or CryptographicException or FormatException or OverflowException)
        {
            throw Malformed(e.Message, e);
        }
    }

    private static XmlDocument Load(byte[] xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersFromEntities = 0, MaxCharactersInDocument = MaxSize,
            IgnoreComments = false, IgnoreProcessingInstructions = false,
        };
        // First, only elements, attributes, text and whitespace, not deeply nested. Comments are not signed, and a deep list could use up the stack.
        using (var reader = XmlReader.Create(new MemoryStream(xml), settings))
        {
            while (reader.Read())
            {
                switch (reader.NodeType)
                {
                    case XmlNodeType.Element when reader.Depth > MaxDepth:
                        throw Malformed("it is nested too deeply");
                    case XmlNodeType.Element or XmlNodeType.EndElement or XmlNodeType.Text or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace or XmlNodeType.XmlDeclaration:
                        break;
                    default:
                        throw Malformed($"it has a {reader.NodeType}");
                }
            }
        }

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using (var reader = XmlReader.Create(new MemoryStream(xml), settings)) document.Load(reader);
        if (document.DocumentElement is not { LocalName: "TrustServiceStatusList", NamespaceURI: Tsl }) throw Malformed("it is not a TrustServiceStatusList");
        return document;
    }

    /// <summary>Checks the one signature, and gives the hash of its digest of the whole list.</summary>
    private static byte[] Verify(XmlDocument document, EuAgeList list, DateTimeOffset now)
    {
        var root = document.DocumentElement!;
        var signatures = document.GetElementsByTagName("Signature", Dsig); // Only counted. Nothing is read through it.
        if (signatures.Count != 1 || signatures[0] is not XmlElement signature || signature.ParentNode != root) throw Malformed("it needs exactly one signature, on the list itself");
        var signatureId = signature.GetAttribute("Id");
        if (signatureId.Length == 0) throw Malformed("the signature has no Id");

        // The signature's own shape, exactly, so that nothing unsigned can hide in it.
        var parts = Elements(signature);
        if (parts.Length != 4 || !Is(parts[0], Dsig, "SignedInfo") || !Is(parts[1], Dsig, "SignatureValue") || !Is(parts[2], Dsig, "KeyInfo") || !Is(parts[3], Dsig, "Object"))
            throw Malformed("the signature must have SignedInfo, SignatureValue, KeyInfo and one Object, in that order");
        var signerDer = SignerCertificate(parts[2]);
        var qualifying = Only(Elements(parts[3]), Xades, "QualifyingProperties", "the signature's Object");
        var signedProperties = Only(Elements(qualifying), Xades, "SignedProperties", "QualifyingProperties");
        if (qualifying.GetAttribute("Target") != "#" + signatureId) throw Malformed("QualifyingProperties is for another signature");
        var propertiesId = signedProperties.GetAttribute("Id");
        if (propertiesId.Length == 0 || !propertiesId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) throw Malformed("SignedProperties has no Id, or an Id of other characters");

        var signed = new SignedXml(document);
        signed.LoadXml(signature);
        var info = signed.SignedInfo ?? throw Malformed("the signature has no SignedInfo");
        if (info.CanonicalizationMethod != SignedXml.XmlDsigExcC14NTransformUrl) throw Malformed("the signature is not canonicalised with exclusive C14N");
        if (!SignatureMethods.Contains(info.SignatureMethod)) throw Malformed("the signature is not RSA with SHA-2");
        var references = info.References.Cast<Reference>().ToArray();
        var whole = references.Where(r => r.Uri == "").ToArray();
        var properties = references.Where(r => r.Uri == "#" + propertiesId).ToArray();
        if (references.Length != 2 || whole.Length != 1 || properties.Length != 1) throw Malformed("the signature must cover the whole list and its signed properties, and nothing else");
        if (!HasTransforms(whole[0], SignedXml.XmlDsigEnvelopedSignatureTransformUrl, SignedXml.XmlDsigExcC14NTransformUrl))
            throw Malformed("the signature's reference to the list must be enveloped, then exclusive C14N");
        if (properties[0].Type != SignedPropertiesType || !HasTransforms(properties[0], SignedXml.XmlDsigExcC14NTransformUrl))
            throw Malformed("the signature's reference to its signed properties is not one");
        if (!Digests.ContainsKey(whole[0].DigestMethod) || !Digests.ContainsKey(properties[0].DigestMethod)) throw Malformed("a reference's digest is not SHA-2");
        // SignedXml finds "#id" by the attributes Id, id and ID. It must be exactly the element above.
        if (document.SelectNodes($"//*[@Id='{propertiesId}' or @id='{propertiesId}' or @ID='{propertiesId}']")?.Count != 1)
            throw Malformed("the signed properties' Id is not unique");

        var pin = list.Signers.FirstOrDefault(p => p is not null && p.AsSpan().SequenceEqual(signerDer)) ?? throw Malformed("it is not signed by a pinned certificate");
        using var pinned = X509CertificateLoader.LoadCertificate(pin);
        if (now < pinned.NotBefore.ToUniversalTime() || now > pinned.NotAfter.ToUniversalTime()) throw Malformed("its signing certificate is not valid now");
        using var key = pinned.GetRSAPublicKey() ?? throw Malformed("its signing certificate has no RSA key");
        if (!signed.CheckSignature(key)) throw Malformed("its signature does not hold");
        RequireSigningCertificate(signedProperties, pin);
        return SHA256.HashData(whole[0].DigestValue ?? throw Malformed("the reference to the list has no digest"));
    }

    private static bool HasTransforms(Reference reference, params string[] algorithms)
    {
        var chain = reference.TransformChain;
        if (chain.Count != algorithms.Length) return false;
        for (var i = 0; i < chain.Count; i++)
            if (chain[i].Algorithm != algorithms[i]) return false;
        return true;
    }

    /// <summary>KeyInfo is only a hint, matched to the pins. It must hold exactly one certificate.</summary>
    private static byte[] SignerCertificate(XmlElement keyInfo)
    {
        var data = Only(Elements(keyInfo), Dsig, "X509Data", "KeyInfo");
        var certificate = Only(Elements(data), Dsig, "X509Certificate", "X509Data");
        return Convert.FromBase64String(Text(certificate));
    }

    /// <summary>XAdES: the signed properties name the certificate that signed.</summary>
    private static void RequireSigningCertificate(XmlElement signedProperties, byte[] signer)
    {
        var signatureProperties = Single(signedProperties, Xades, "SignedSignatureProperties");
        var named = Elements(signatureProperties).Where(e => e.NamespaceURI == Xades && e.LocalName is "SigningCertificateV2" or "SigningCertificate").ToArray();
        if (named.Length != 1) throw Malformed("the signed properties must name one signing certificate");
        var cert = Only(Elements(named[0]), Xades, "Cert", named[0].LocalName);
        var digest = Single(cert, Xades, "CertDigest");
        var method = Single(digest, Dsig, "DigestMethod").GetAttribute("Algorithm");
        if (!Digests.TryGetValue(method, out var algorithm)) throw Malformed("the signing certificate's digest is not SHA-2");
        var expected = algorithm == HashAlgorithmName.SHA256 ? SHA256.HashData(signer) : algorithm == HashAlgorithmName.SHA384 ? SHA384.HashData(signer) : SHA512.HashData(signer);
        if (!Convert.FromBase64String(Text(Single(digest, Dsig, "DigestValue"))).AsSpan().SequenceEqual(expected))
            throw Malformed("the signed properties name another signing certificate");
    }

    private static EuAgeListContent ReadContent(XmlElement root, EuAgeList list, byte[] hash, DateTimeOffset now)
    {
        var scheme = Single(root, Tsl, "SchemeInformation");
        var version = int.Parse(Text(Single(scheme, Tsl, "TSLVersionIdentifier")), NumberStyles.None, CultureInfo.InvariantCulture);
        if (version is not (5 or 6)) throw Malformed($"its version is {version}, not 5 or 6");
        var sequence = long.Parse(Text(Single(scheme, Tsl, "TSLSequenceNumber")), NumberStyles.None, CultureInfo.InvariantCulture);
        if (sequence < 1) throw Malformed("its sequence is not positive");
        if (Text(Single(scheme, Tsl, "TSLType")) != list.ListType) throw Malformed("it is a list of another type");
        var issuedAt = Time(Single(scheme, Tsl, "ListIssueDateTime"));
        // A list without a next update is closed, and is not used.
        var nextUpdate = Time(Single(Single(scheme, Tsl, "NextUpdate"), Tsl, "dateTime"));
        var territory = Text(Single(scheme, Tsl, "SchemeTerritory"));
        if (!IsCountry(territory)) throw Malformed("its territory is not two capital letters");
        // Five minutes, as for proofs, so that a server whose clock is a little slow still takes a new list. The signature is what makes it the Commission's.
        if (issuedAt > now + ClockAllowance) throw Malformed("it was issued in the future");
        if (nextUpdate <= issuedAt) throw Malformed("its next update is before it was issued");
        if (nextUpdate <= now) throw Malformed($"its next update was due on {nextUpdate:u}");

        var (services, problems) = (new List<ListedService>(), new List<string>());
        var providerLists = Children(root, Tsl, "TrustServiceProviderList");
        if (providerLists.Length > 1) throw Malformed("it has two lists of providers");
        foreach (var (provider, index) in providerLists.SelectMany(l => Children(l, Tsl, "TrustServiceProvider")).Select((p, i) => (p, i)))
        {
            var information = Single(provider, Tsl, "TSPInformation");
            var country = Country(information) ?? territory;
            foreach (var (service, number) in Children(Single(provider, Tsl, "TSPServices"), Tsl, "TSPService").Select((s, i) => (s, i + 1)))
            {
                // The list's shape. Anything wrong here refuses the whole list.
                var about = Single(service, Tsl, "ServiceInformation");
                var type = Text(Single(about, Tsl, "ServiceTypeIdentifier"));
                var status = Text(Single(about, Tsl, "ServiceStatus"));
                if (type != PaaType || status != Recognized) continue;

                // Still the shape: a missing or doubled element, or one that is not text, refuses the whole list.
                var sinceElement = Single(about, Tsl, "StatusStartingTime");
                _ = Text(sinceElement);
                var name = Children(Single(about, Tsl, "ServiceName"), Tsl, "Name").Select(Text).FirstOrDefault() ?? "";
                var identity = Single(about, Tsl, "ServiceDigitalIdentity");
                var certificates = Children(identity, Tsl, "DigitalId").SelectMany(id => Children(id, Tsl, "X509Certificate")).Select(Text).ToArray();

                // Content that cannot be read leaves out only this service: a time that is not a time here, and a certificate that is not
                // base64, which Decode makes empty for the build to leave out.
                DateTimeOffset since;
                try
                {
                    since = Time(sinceElement);
                }
                catch (MalformedEuAgeListException e)
                {
                    problems.Add($"Service {number} of provider {index + 1} ({country}) on the EU's age verification list is left out, because it cannot be read: {e.Message}");
                    continue;
                }
                // Only the current status counts. A status in the future, or in the service's history, does not.
                if (since > now) continue;
                services.Add(new ListedService(index, country, name, Array.AsReadOnly(certificates.Select(Decode).ToArray())));
            }
        }
        return new EuAgeListContent(sequence, issuedAt, nextUpdate, hash, services.AsReadOnly(), problems.AsReadOnly());
    }

    /// <summary>Empty for text that is not base64, so that only that entry is left out.</summary>
    private static byte[] Decode(string text)
    {
        try
        {
            return Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            return [];
        }
    }

    /// <summary>From the provider's address on the list, such as …/paap/DK, or else its postal addresses if they agree.</summary>
    private static string? Country(XmlElement information)
    {
        var fromAddress = Children(information, Tsl, "TSPInformationURI").SelectMany(u => Children(u, Tsl, "URI")).Select(Text)
            .Where(u => u.StartsWith(CountryAddress, StringComparison.Ordinal) && IsCountry(u[CountryAddress.Length..])).Select(u => u[CountryAddress.Length..]).Distinct().ToArray();
        if (fromAddress.Length == 1) return fromAddress[0];
        if (fromAddress.Length > 1) return null;
        var postal = Children(information, Tsl, "TSPAddress").SelectMany(a => Children(a, Tsl, "PostalAddresses")).SelectMany(a => Children(a, Tsl, "PostalAddress"))
            .SelectMany(a => Children(a, Tsl, "CountryName")).Select(Text).Distinct().ToArray();
        return postal is [var only] && IsCountry(only) ? only : null;
    }

    private static bool IsCountry(string text) => text is [>= 'A' and <= 'Z', >= 'A' and <= 'Z'];

    private static DateTimeOffset Time(XmlElement element)
    {
        string[] formats = ["yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyy-MM-dd'T'HH:mm:sszzz", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz"];
        return DateTimeOffset.TryParseExact(Text(element), formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)
            ? time.ToUniversalTime() : throw Malformed($"{element.LocalName} is not a time with a time zone");
    }

    /// <summary>The element's text. It must have no elements in it.</summary>
    private static string Text(XmlElement element)
    {
        if (element.ChildNodes.Cast<XmlNode>().Any(n => n.NodeType is not (XmlNodeType.Text or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace)))
            throw Malformed($"{element.LocalName} is not text");
        return element.InnerText.Trim();
    }

    /// <summary>The element children, in order. Any other text than whitespace beside them is refused.</summary>
    private static XmlElement[] Elements(XmlElement parent)
    {
        var elements = new List<XmlElement>();
        foreach (XmlNode node in parent.ChildNodes)
        {
            if (node is XmlElement element) elements.Add(element);
            else if (node.NodeType is not (XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace)) throw Malformed($"{parent.LocalName} has text beside its elements");
        }
        return [.. elements];
    }

    private static XmlElement[] Children(XmlElement parent, string ns, string name) => [.. Elements(parent).Where(e => Is(e, ns, name))];

    private static XmlElement Single(XmlElement parent, string ns, string name) =>
        Children(parent, ns, name) is [var only] ? only : throw Malformed($"{parent.LocalName} must have exactly one {name}");

    /// <summary>The only element, which must be this one.</summary>
    private static XmlElement Only(XmlElement[] elements, string ns, string name, string where) =>
        elements is [var only] && Is(only, ns, name) ? only : throw Malformed($"{where} must hold exactly one {name}, and nothing else");

    private static bool Is(XmlElement element, string ns, string name) => element.NamespaceURI == ns && element.LocalName == name;

    private static MalformedEuAgeListException Malformed(string problem, Exception? inner = null) => new($"EU age verification list refused: {problem}.", inner);
}
