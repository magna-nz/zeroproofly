using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using ZeroProofly.EuAge;

// Probe: does EuAgeListReader notice when the list content covered by the signature's digest
// is changed after signing? The reader verifies with SignedXml.CheckSignature only.

const string Dsig = "http://www.w3.org/2000/09/xmldsig#";
const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
const string Tsl = "http://uri.etsi.org/02231/v2#";
const string PaaType = "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa";
const string Recognized = "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized";
const string ListType = "https://example.test/tsl-type";
const string CountryAddress = "http://trust.tech.ec.europa.eu/lists/age-verification/paap/";

var now = DateTimeOffset.UtcNow;

// --- Certificates ---
using var rsa = RSA.Create(2048);
var signerCert = new CertificateRequest("CN=Probe Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
byte[] signerDer = signerCert.Export(X509ContentType.Cert);

byte[] anchorDer;
{
    using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var anchorReq = new CertificateRequest("CN=Probe Anchor", p256, HashAlgorithmName.SHA256);
    var anchor = anchorReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(365));
    anchorDer = anchor.Export(X509ContentType.Cert);
}

// --- The list, without its signature ---
string ListXml(string territory, string country, string sequence, string anchorBase64, string serviceName) => $"""
<?xml version="1.0" encoding="utf-8"?>
<tsl:TrustServiceStatusList xmlns:tsl="{Tsl}" xmlns:ds="{Dsig}" xmlns:xades="{Xades}">
  <tsl:SchemeInformation>
    <tsl:TSLVersionIdentifier>6</tsl:TSLVersionIdentifier>
    <tsl:TSLSequenceNumber>{sequence}</tsl:TSLSequenceNumber>
    <tsl:TSLType>{ListType}</tsl:TSLType>
    <tsl:ListIssueDateTime>{now.AddDays(-1):yyyy-MM-dd'T'HH:mm:ss'Z'}</tsl:ListIssueDateTime>
    <tsl:NextUpdate><tsl:dateTime>{now.AddDays(7):yyyy-MM-dd'T'HH:mm:ss'Z'}</tsl:dateTime></tsl:NextUpdate>
    <tsl:SchemeTerritory>{territory}</tsl:SchemeTerritory>
  </tsl:SchemeInformation>
  <tsl:TrustServiceProviderList>
    <tsl:TrustServiceProvider>
      <tsl:TSPInformation>
        <tsl:TSPInformationURI><tsl:URI>{CountryAddress}{country}</tsl:URI></tsl:TSPInformationURI>
      </tsl:TSPInformation>
      <tsl:TSPServices>
        <tsl:TSPService>
          <tsl:ServiceInformation>
            <tsl:ServiceTypeIdentifier>{PaaType}</tsl:ServiceTypeIdentifier>
            <tsl:ServiceStatus>{Recognized}</tsl:ServiceStatus>
            <tsl:StatusStartingTime>{now.AddDays(-100):yyyy-MM-dd'T'HH:mm:ss'Z'}</tsl:StatusStartingTime>
            <tsl:ServiceName><tsl:Name xml:lang="en">{serviceName}</tsl:Name></tsl:ServiceName>
            <tsl:ServiceDigitalIdentity>
              <tsl:DigitalId><tsl:X509Certificate>{anchorBase64}</tsl:X509Certificate></tsl:DigitalId>
            </tsl:ServiceDigitalIdentity>
          </tsl:ServiceInformation>
        </tsl:TSPService>
      </tsl:TSPServices>
    </tsl:TrustServiceProvider>
  </tsl:TrustServiceProviderList>
</tsl:TrustServiceStatusList>
""";

string AnchorB64 = Convert.ToBase64String(anchorDer);
string SignerB64 = Convert.ToBase64String(signerDer);
string CertDigestB64 = Convert.ToBase64String(SHA256.HashData(signerDer));

// --- Sign it with SignedXml itself, in exactly the shape the reader demands ---
byte[] Sign(string unsignedXml)
{
    var doc = new XmlDocument { PreserveWhitespace = true };
    doc.LoadXml(unsignedXml);
    var root = doc.DocumentElement!;

    // A skeleton signature in the document, with the XAdES structure the reader demands, and
    // empty digests. .NET then fills them in and signs the SignedInfo over it.
    var sigEl = doc.CreateElement("ds", "Signature", Dsig);
    sigEl.SetAttribute("Id", "sig-1");
    var signedInfo = doc.CreateElement("ds", "SignedInfo", Dsig);
    var cm = doc.CreateElement("ds", "CanonicalizationMethod", Dsig);
    cm.SetAttribute("Algorithm", SignedXml.XmlDsigExcC14NTransformUrl);
    var sm = doc.CreateElement("ds", "SignatureMethod", Dsig);
    sm.SetAttribute("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");

    var r1 = doc.CreateElement("ds", "Reference", Dsig);
    r1.SetAttribute("URI", "");
    var t1 = doc.CreateElement("ds", "Transforms", Dsig);
    var tr1a = doc.CreateElement("ds", "Transform", Dsig);
    tr1a.SetAttribute("Algorithm", SignedXml.XmlDsigEnvelopedSignatureTransformUrl);
    var tr1b = doc.CreateElement("ds", "Transform", Dsig);
    tr1b.SetAttribute("Algorithm", SignedXml.XmlDsigExcC14NTransformUrl);
    t1.AppendChild(tr1a); t1.AppendChild(tr1b);
    var dm1 = doc.CreateElement("ds", "DigestMethod", Dsig);
    dm1.SetAttribute("Algorithm", SignedXml.XmlDsigSHA256Url);
    var dv1 = doc.CreateElement("ds", "DigestValue", Dsig);
    dv1.InnerText = "AA==";
    r1.AppendChild(t1); r1.AppendChild(dm1); r1.AppendChild(dv1);

    var r2 = doc.CreateElement("ds", "Reference", Dsig);
    r2.SetAttribute("URI", "#props-1");
    r2.SetAttribute("Type", "http://uri.etsi.org/01903#SignedProperties");
    var t2 = doc.CreateElement("ds", "Transforms", Dsig);
    var tr2 = doc.CreateElement("ds", "Transform", Dsig);
    tr2.SetAttribute("Algorithm", SignedXml.XmlDsigExcC14NTransformUrl);
    t2.AppendChild(tr2);
    var dm2 = doc.CreateElement("ds", "DigestMethod", Dsig);
    dm2.SetAttribute("Algorithm", SignedXml.XmlDsigSHA256Url);
    var dv2 = doc.CreateElement("ds", "DigestValue", Dsig);
    dv2.InnerText = "AA==";
    r2.AppendChild(t2); r2.AppendChild(dm2); r2.AppendChild(dv2);

    signedInfo.AppendChild(cm); signedInfo.AppendChild(sm);
    signedInfo.AppendChild(r1); signedInfo.AppendChild(r2);

    var signatureValue = doc.CreateElement("ds", "SignatureValue", Dsig);
    var keyInfo = doc.CreateElement("ds", "KeyInfo", Dsig);
    var x509Data = doc.CreateElement("ds", "X509Data", Dsig);
    var x509Cert = doc.CreateElement("ds", "X509Certificate", Dsig);
    x509Cert.InnerText = SignerB64;
    x509Data.AppendChild(x509Cert); keyInfo.AppendChild(x509Data);

    var obj = doc.CreateElement("ds", "Object", Dsig);
    var qp = doc.CreateElement("xades", "QualifyingProperties", Xades);
    qp.SetAttribute("Target", "#sig-1");
    var sp = doc.CreateElement("xades", "SignedProperties", Xades);
    sp.SetAttribute("Id", "props-1");
    var ssp = doc.CreateElement("xades", "SignedSignatureProperties", Xades);
    var scv2 = doc.CreateElement("xades", "SigningCertificateV2", Xades);
    var cert = doc.CreateElement("xades", "Cert", Xades);
    var certDigest = doc.CreateElement("xades", "CertDigest", Xades);
    var cdm = doc.CreateElement("ds", "DigestMethod", Dsig);
    cdm.SetAttribute("Algorithm", SignedXml.XmlDsigSHA256Url);
    var cdv = doc.CreateElement("ds", "DigestValue", Dsig);
    cdv.InnerText = CertDigestB64;
    certDigest.AppendChild(cdm); certDigest.AppendChild(cdv);
    cert.AppendChild(certDigest); scv2.AppendChild(cert); ssp.AppendChild(scv2); sp.AppendChild(ssp);
    qp.AppendChild(sp); obj.AppendChild(qp);

    sigEl.AppendChild(signedInfo); sigEl.AppendChild(signatureValue);
    sigEl.AppendChild(keyInfo); sigEl.AppendChild(obj);
    root.AppendChild(sigEl);

    var signed = new SignedXml(doc);
    signed.LoadXml(sigEl);
    signed.SigningKey = rsa;
    signed.ComputeSignature();
    var el = signed.GetXml();

    // Swap the skeleton for the signed element.
    root.RemoveChild(sigEl);
    root.AppendChild(doc.ImportNode(el, true));

    var output = new MemoryStream();
    using (var writer = new XmlTextWriter(output, new UTF8Encoding(false)))
    {
        doc.WriteTo(writer);
        writer.Flush();
    }
    return output.ToArray();
}

var list = new EuAgeList(new Uri("https://example.test/list.xml"), ListType, [signerDer]);

void TryRead(string label, string xml)
{
    try
    {
        var content = EuAgeListReader.Read(Encoding.UTF8.GetBytes(xml), list, DateTimeOffset.UtcNow);
        var first = content.Services.FirstOrDefault();
        Console.WriteLine($"{label}: ACCEPTED sequence={content.Sequence} services={content.Services.Count} country={first?.Country} name={first?.Name} certMatches={first?.Certificates.Count == 1 && first.Certificates[0].AsSpan().SequenceEqual(anchorDer)}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{label}: REFUSED ({e.GetType().Name}) {e.Message}");
        for (var inner = e.InnerException; inner != null; inner = inner.InnerException)
            Console.WriteLine($"    inner: {inner.GetType().FullName}: {inner.Message}\n    {inner.StackTrace?.Split('\n').FirstOrDefault()?.Trim()}");
    }
}

// 1. The honest list.
byte[] signed = Sign(ListXml("EU", "DK", "1", AnchorB64, "Honest Provider"));
File.WriteAllBytes("/Users/danielanderson/Desktop/repos/zeroproofly/security-review/round-2/probe-01/signed.xml", signed);
TryRead("1 honest          ", Encoding.UTF8.GetString(signed));

// 2. Territory changed after signing.
byte[] tamperedTerritory = Sign(ListXml("EU", "DK", "1", AnchorB64, "Honest Provider"));
string honestText = Encoding.UTF8.GetString(tamperedTerritory);
string territoryTampered = honestText.Replace("<tsl:SchemeTerritory>EU</tsl:SchemeTerritory>", "<tsl:SchemeTerritory>US</tsl:SchemeTerritory>");
TryRead("2 territory EU->US", territoryTampered);

// 3. Country of the provider changed after signing.
string countryTampered = honestText.Replace($"{CountryAddress}DK", $"{CountryAddress}NO");
TryRead("3 country DK->NO  ", countryTampered);

// 4. The anchor certificate replaced after signing (attacker's own certificate).
using var evilEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
byte[] evilDer = new CertificateRequest("CN=Evil", evilEcdsa, HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1), now.AddDays(365)).Export(X509ContentType.Cert);
string certTampered = honestText.Replace(AnchorB64, Convert.ToBase64String(evilDer));
TryRead("4 anchor replaced ", certTampered);

// 5. Sequence number changed after signing (an older list made to look newer).
string seqTampered = honestText.Replace("<tsl:TSLSequenceNumber>1</tsl:TSLSequenceNumber>", "<tsl:TSLSequenceNumber>99</tsl:TSLSequenceNumber>");
TryRead("5 sequence 1->99  ", seqTampered);

// 5b. The signature's Id duplicated on an earlier element, to see which one the enveloped
// transform removes. The content change alone already breaks the digest if it is verified.
string dupId = honestText.Replace("<tsl:TrustServiceProviderList>", """<tsl:TrustServiceProviderList Id="sig-1">""");
TryRead("5b duplicate sig Id", dupId);

// 7. The signing certificate named inside the signed properties, changed after signing.
string propsTampered = honestText.Replace(CertDigestB64, Convert.ToBase64String(SHA256.HashData(evilDer)));
TryRead("7 props cert hash ", propsTampered);

// 6. A second service added after signing (a new issuer injected).
string withExtra = honestText.Replace(
    "      </tsl:TSPServices>",
    $"""
      <tsl:TSPService>
        <tsl:ServiceInformation>
          <tsl:ServiceTypeIdentifier>{PaaType}</tsl:ServiceTypeIdentifier>
          <tsl:ServiceStatus>{Recognized}</tsl:ServiceStatus>
          <tsl:StatusStartingTime>{now.AddDays(-1):yyyy-MM-dd'T'HH:mm:ss'Z'}</tsl:StatusStartingTime>
          <tsl:ServiceName><tsl:Name xml:lang="en">Injected</tsl:Name></tsl:ServiceName>
          <tsl:ServiceDigitalIdentity>
            <tsl:DigitalId><tsl:X509Certificate>{Convert.ToBase64String(evilDer)}</tsl:X509Certificate></tsl:DigitalId>
          </tsl:ServiceDigitalIdentity>
        </tsl:ServiceInformation>
      </tsl:TSPService>
      </tsl:TSPServices>
""");
TryRead("6 service injected", withExtra);