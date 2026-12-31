using System.Formats.Cbor;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Issuer;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>
/// <c>ForEuAgeApp</c>, from ZeroProofly.EuAge.Issuer, over HTTP as the EU's age verification app uses it (SPEC.md section 6), and a ZeroProofly verifier that
/// takes its credentials, which hold several ages, with a proof or without one.
/// </summary>
public class EuAgeAppIssuerTests
{
    private const string IssuerId = "https://id.example";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly ECDsa CaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly X509Certificate2 Ca = MakeCa();
    private static readonly (byte[] Key, byte[] Certificate) Signer = NewSigner();
    private static readonly (SoftwareSigningKey Key, byte[] Certificate) Attester = NewAttester();
    private static readonly MdocClaim Over21 = MdocClaim.AgeOver18 with { Element = "age_over_21" };

    private static X509Certificate2 MakeCa()
    {
        var request = new CertificateRequest("CN=Test CA", CaKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(Now.AddYears(-1), Now.AddYears(5));
    }

    private static (byte[] Key, byte[] Certificate) NewSigner()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test DS", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.0.18013.5.1.2")], true));
        using var made = request.Create(Ca.SubjectName, X509SignatureGenerator.CreateForECDsa(CaKey), Now.AddDays(-30), Now.AddYears(2), RandomNumberGenerator.GetBytes(16));
        return (key.ExportParameters(true).D!, made.RawData);
    }

    /// <summary>A wallet provider, such as the EU's, and the certificate that it sends in x5c.</summary>
    private static (SoftwareSigningKey Key, byte[] Certificate) NewAttester()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var made = new CertificateRequest("CN=Wallet provider", key, HashAlgorithmName.SHA256).CreateSelfSigned(Now.AddDays(-1), Now.AddYears(1));
        return (new SoftwareSigningKey(key.ExportParameters(true).D!), made.RawData);
    }

    /// <param name="forSetupTests">Keeps the verifier's own issuers, for <see cref="SetupTests.StartAsync"/>.</param>
    private static Dictionary<string, string?> Settings(bool forSetupTests = false)
    {
        var settings = SetupTests.Good().Where(s => forSetupTests || !s.Key.StartsWith("ZeroProofly:Verifier:Issuers:", StringComparison.Ordinal)).ToDictionary();
        foreach (var name in new[] { "ZeroProofly:Issuer:Key", "ZeroProofly:Issuer:Certificate" }) settings.Remove(name);
        settings["ZeroProofly:Issuer:Authority:Key"] = Convert.ToBase64String(Signer.Key);
        settings["ZeroProofly:Issuer:Authority:Certificate"] = Convert.ToBase64String(Signer.Certificate);
        settings["ZeroProofly:Issuer:Authority:CaCertificate"] = Convert.ToBase64String(Ca.RawData);
        settings["ZeroProofly:Issuer:EuAge:TrustedAttesters"] = $"{Convert.ToBase64String(NewAttester().Certificate)} {Convert.ToBase64String(Attester.Certificate)}";
        return settings;
    }

    /// <summary>Trusts the app's own issuer as an issuer with an authority, as a verifier elsewhere would from the EU's list.</summary>
    private sealed class Trust : ITrustSource
    {
        private readonly AuthorityChecks _checks = new() { Store = new InMemoryTransactionStore(), Warn = _ => { } };
        public WebApplication? App { get; set; }

        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) =>
            ValueTask.FromResult(new TrustSnapshot([], []) { AuthorityIssuers = [App!.Services.GetRequiredService<OpenIdIssuer>().GetAuthorityIssuer()], AuthorityChecks = _checks });
    }

    /// <summary>
    /// Stands in for the circuits, which need Linux. It checks what they would about the one element shown: the issuer's signature with the key it is given,
    /// the element's digest in the MSO, its value, and the device's signature. The MSO may hold more digests.
    /// </summary>
    private sealed class CredentialProofs : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = new PretendProofs().SystemIds;
        public List<(byte[] Key, MdocClaim Claim)> Asked { get; } = [];

        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
        {
            Asked.Add((proof.IssuerKey, proof.Claim));
            var response = DeviceResponse.Parse(proof.Proof);
            var item = Assert.Single(response.IssuerSigned.Items);
            return Task.FromResult(item.Element == proof.Claim.Element && item.Value is true && response.IssuerSigned.DocType == proof.Claim.DocType
                && IsSigned(IssuerSignedOf(proof.Proof), proof.IssuerKey)
                && response.VerifyDevice(PretendProofs.Bind(proof.SessionTranscript, proof.Timestamp, proof.Claim.DocType)));
        }
    }

    /// <summary>The <c>issuerSigned</c> of the one document, as sent.</summary>
    private static byte[] IssuerSignedOf(byte[] deviceResponse)
    {
        var reader = new CborReader(deviceResponse);
        reader.ReadStartMap();
        while (reader.ReadTextString() != "documents") reader.SkipValue();
        reader.ReadStartArray();
        reader.ReadStartMap();
        while (reader.ReadTextString() != "issuerSigned") reader.SkipValue();
        return reader.ReadEncodedValue().ToArray();
    }

    private static async Task<LiveApp> StartAsync(Action<EuAgeAppSetup>? eu = null, Dictionary<string, string?>? settings = null, IZeroKnowledgeProofs? proofs = null,
        bool withOver21 = true)
    {
        var (builder, logs) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(settings ?? Settings());
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        var trust = new Trust();
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddZeroProoflyIssuer<Users>(IssuerId, setup =>
        {
            if (withOver21) setup.Facts.Add(Fact.AgeAtLeast(21));
            if (withOver21) setup.Facts.Add(Fact.AgeAtLeast(18));
            setup.ForEuAgeApp(eu);
        });
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup => setup.Proofs = _ => proofs ?? new PretendProofs());
        var app = builder.Build();
        trust.App = app;
        app.MapZeroProoflyIssuer();
        app.MapZeroProoflyVerifier();
        IResult Show(HttpContext _, ProofResult result) => Results.Text(result.IsValid ? $"Welcome {result.Facts[0].Claim.Element}" : $"No: {result.Failure}");
        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, Show, browserApi: true);
        app.MapZeroProoflyCheck("/over-21", Over21, Show, browserApi: true);
        return await LiveApp.ServeAsync(app, logs, trust);
    }

    /// <summary>A wallet like the EU's app, over HTTP: its attested key, and its DPoP key.</summary>
    private sealed class App(LiveApp live)
    {
        public HttpClient Http { get; } = new(live.Handler()) { BaseAddress = new(IssuerId) };
        public SoftwareSigningKey ClientKey { get; } = new(RandomNumberGenerator.GetBytes(32));
        public SoftwareSigningKey DpopKey { get; } = new(RandomNumberGenerator.GetBytes(32));
        public string ClientId { get; } = Guid.NewGuid().ToString();

        public async Task<Dictionary<string, string>> AttestationAsync(SoftwareSigningKey? attester = null, TimeSpan? lifetime = null)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var attestation = await SignedJwt.CreateAsync(attester ?? Attester.Key, "oauth-client-attestation+jwt",
                new JsonObject { ["x5c"] = new JsonArray(Convert.ToBase64String(Attester.Certificate)) },
                new JsonObject
                {
                    ["iss"] = "https://wallet-provider.example", ["sub"] = ClientId, ["iat"] = now, ["exp"] = now + (long)(lifetime ?? TimeSpan.FromMinutes(5)).TotalSeconds,
                    ["cnf"] = new JsonObject { ["jwk"] = Jwk.FromPublicKey(ClientKey.PublicKey) },
                });
            var proof = await SignedJwt.CreateAsync(ClientKey, "oauth-client-attestation-pop+jwt", new JsonObject(),
                new JsonObject { ["iss"] = ClientId, ["aud"] = IssuerId, ["jti"] = Guid.NewGuid().ToString(), ["iat"] = now, ["nbf"] = now });
            return new() { ["OAuth-Client-Attestation"] = attestation, ["OAuth-Client-Attestation-PoP"] = proof };
        }

        public async Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string path, HttpContent? content, Dictionary<string, string> headers)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };
            foreach (var (name, value) in headers) request.Headers.Add(name, value);
            using var reply = await Http.SendAsync(request);
            return (reply.StatusCode, JsonElement.Parse(await reply.Content.ReadAsStringAsync()));
        }

        public Task<string> DpopAsync(string path, string? accessToken = null)
        {
            var claims = new JsonObject { ["htm"] = "POST", ["htu"] = IssuerId + path, ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["jti"] = Guid.NewGuid().ToString() };
            if (accessToken is not null) claims["ath"] = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
            return SignedJwt.CreateAsync(DpopKey, "dpop+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(DpopKey.PublicKey) }, claims);
        }

        public async Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(CredentialOffer offer, Dictionary<string, string>? attestation)
        {
            var json = JsonElement.Parse(Uri.UnescapeDataString(offer.Link.Split("credential_offer=")[1]));
            var code = json.GetProperty("grants").GetProperty("urn:ietf:params:oauth:grant-type:pre-authorized_code").GetProperty("pre-authorized_code").GetString()!;
            var form = new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:pre-authorized_code", ["pre-authorized_code"] = code, ["client_id"] = ClientId };
            if (offer.TransactionCode is not null) form["tx_code"] = offer.TransactionCode;
            var headers = new Dictionary<string, string>(attestation ?? []) { ["DPoP"] = await DpopAsync("/token") };
            return await PostAsync("/token", new FormUrlEncodedContent(form), headers);
        }

        /// <summary>Collects a batch, one credential for each new device key, as the app does with plain JWT proofs.</summary>
        public async Task<List<(byte[] Credential, SoftwareSigningKey Device)>> CollectAsync(CredentialOffer offer, int count)
        {
            var (status, token) = await TokenAsync(offer, await AttestationAsync());
            Assert.True(status == HttpStatusCode.OK, token.ToString());
            var accessToken = token.GetProperty("access_token").GetString()!;
            var nonce = (await PostAsync("/nonce", null, [])).Body.GetProperty("c_nonce").GetString()!;
            var devices = Enumerable.Range(0, count).Select(_ => new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32))).ToArray();
            var proofs = new JsonArray();
            foreach (var device in devices)
                proofs.Add((JsonNode)await SignedJwt.CreateAsync(device, "openid4vci-proof+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(device.PublicKey) },
                    new JsonObject { ["aud"] = IssuerId, ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["nonce"] = nonce, ["iss"] = ClientId }));
            var body = new JsonObject { ["credential_configuration_id"] = EuAgeIssuerOptions.ConfigurationId, ["proofs"] = new JsonObject { ["jwt"] = proofs } };
            var (credentialStatus, reply) = await PostAsync("/credential", new StringContent(body.ToJsonString(), new MediaTypeHeaderValue("application/json")),
                new() { ["Authorization"] = $"DPoP {accessToken}", ["DPoP"] = await DpopAsync("/credential", accessToken) });
            Assert.True(credentialStatus == HttpStatusCode.OK, reply.ToString());
            var credentials = reply.GetProperty("credentials");
            Assert.Equal(count, credentials.GetArrayLength()); // Zip below would hide a short or long reply.
            return [.. credentials.EnumerateArray().Zip(devices, (c, d) => (Base64Url.Decode(c.GetProperty("credential").GetString()!), d))];
        }
    }

    private static Task<CredentialOffer?> OfferAsync(LiveApp app) =>
        app.App.Services.GetRequiredService<OpenIdIssuer>().CreateOfferAsync("user", EuAgeIssuerOptions.ConfigurationId);

    [Fact]
    public async Task The_eus_app_collects_a_batch_of_30_with_its_wallet_attestation_and_every_credential_holds_both_ages()
    {
        await using var live = await StartAsync();
        Assert.DoesNotContain(live.Logs.From(LogLevel.Warning), l => l.Contains("wallet attestation", StringComparison.OrdinalIgnoreCase)); // It is asked for.
        var app = new App(live);
        var server = JsonElement.Parse(await app.Http.GetStringAsync("/.well-known/oauth-authorization-server"));
        Assert.Equal(["attest_jwt_client_auth"], server.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.Contains("ES256", server.GetProperty("client_attestation_pop_signing_alg_values_supported").EnumerateArray().Select(m => m.GetString()));
        var metadata = JsonElement.Parse(await app.Http.GetStringAsync("/.well-known/openid-credential-issuer"));
        Assert.Equal(30, metadata.GetProperty("batch_credential_issuance").GetProperty("batch_size").GetInt32());

        var offer = (await OfferAsync(live))!;
        Assert.Matches("^[0-9]{6}$", offer.TransactionCode);
        var batch = await app.CollectAsync(offer, 30);
        Assert.Equal(30, batch.Count);
        foreach (var (bytes, device) in batch)
        {
            var credential = IssuerSigned.Parse(bytes);
            Assert.Equal(device.PublicKey, credential.DevicePublicKey);
            Assert.Equal(Signer.Certificate, credential.CertificateDer);
            Assert.Equal([("age_over_18", (object?)true), ("age_over_21", true)], credential.Items.Select(i => (i.Element, i.Value)));
        }
    }

    [Fact]
    public async Task A_token_request_without_a_trusted_wallet_attestation_is_refused_through_the_web_server()
    {
        await using var live = await StartAsync();
        var app = new App(live);
        var offer = (await OfferAsync(live))!;
        var (status, body) = await app.TokenAsync(offer, null);
        Assert.Equal((HttpStatusCode.Unauthorized, "invalid_client"), (status, body.GetProperty("error").GetString()));
        (status, body) = await app.TokenAsync(offer, await app.AttestationAsync(new SoftwareSigningKey(RandomNumberGenerator.GetBytes(32))));
        Assert.Equal((HttpStatusCode.Unauthorized, "invalid_client"), (status, body.GetProperty("error").GetString()));
        Assert.Equal(HttpStatusCode.OK, (await app.TokenAsync(offer, await app.AttestationAsync())).Status);
    }

    /// <summary>What a wallet shows of a credential without a proof: the one element asked for, and the issuer's signature as it was.</summary>
    private static byte[] Disclose(byte[] issuerSigned, string element)
    {
        var reader = new CborReader(issuerSigned);
        reader.ReadStartMap();
        byte[]? item = null, issuerAuth = null;
        string? nameSpace = null;
        for (var i = 0; i < 2; i++)
        {
            if (reader.ReadTextString() == "issuerAuth")
            {
                issuerAuth = reader.ReadEncodedValue().ToArray();
                continue;
            }
            reader.ReadStartMap();
            nameSpace = reader.ReadTextString();
            reader.ReadStartArray();
            while (reader.PeekState() != CborReaderState.EndArray)
            {
                var encoded = reader.ReadEncodedValue().ToArray();
                var inner = new CborReader(encoded);
                inner.ReadTag();
                var fields = new CborReader(inner.ReadByteString());
                fields.ReadStartMap();
                while (fields.PeekState() != CborReaderState.EndMap)
                {
                    if (fields.ReadTextString() != "elementIdentifier") fields.SkipValue();
                    else if (fields.ReadTextString() == element) item = encoded;
                }
            }
            reader.ReadEndArray();
            reader.ReadEndMap();
        }
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        writer.WriteStartMap(1);
        writer.WriteTextString(nameSpace!);
        writer.WriteStartArray(1);
        writer.WriteEncodedValue(item!);
        writer.WriteEndArray();
        writer.WriteEndMap();
        writer.WriteTextString("issuerAuth");
        writer.WriteEncodedValue(issuerAuth!);
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>The issuer's signature, with .NET, and the shown element's digest in the MSO, which may hold others.</summary>
    private static bool IsSigned(byte[] issuerSigned, byte[] publicKey)
    {
        var reader = new CborReader(issuerSigned);
        reader.ReadStartMap();
        reader.ReadTextString();
        reader.ReadStartMap();
        var nameSpace = reader.ReadTextString();
        reader.ReadStartArray();
        var item = reader.ReadEncodedValue().ToArray();
        reader.ReadEndArray();
        reader.ReadEndMap();
        reader.ReadTextString();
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
        using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = publicKey[..32], Y = publicKey[32..] } });
        if (!key.VerifyData(signed.Encode(), signature, HashAlgorithmName.SHA256)) return false;

        var mso = new CborReader(payload);
        mso.ReadTag();
        mso = new CborReader(mso.ReadByteString());
        mso.ReadStartMap();
        while (mso.ReadTextString() != "valueDigests") mso.SkipValue();
        mso.ReadStartMap();
        Assert.Equal(nameSpace, mso.ReadTextString());
        var digests = new List<byte[]>();
        var count = mso.ReadStartMap();
        for (var i = 0; i < count; i++)
        {
            mso.ReadInt64();
            digests.Add(mso.ReadByteString());
        }
        Assert.True(digests.Count > 1, "The MSO should hold the other age too.");
        return digests.Any(d => d.AsSpan().SequenceEqual(SHA256.HashData(item)));
    }

    private static async Task<string> FinishAsync(HttpClient browser, string redirect)
    {
        var back = redirect.Split("#response_code=");
        var page = await browser.GetStringAsync(back[0]);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), SetupTests.Code(back[1]));
        return await finish.Content.ReadAsStringAsync();
    }

    [Theory]
    [InlineData("/age-check", "age_over_18")]
    [InlineData("/over-21", "age_over_21")]
    public async Task A_verifier_takes_one_element_of_each_credential_without_a_proof_once(string path, string element)
    {
        await using var live = await StartAsync();
        var batch = await new App(live).CollectAsync((await OfferAsync(live))!, 2);
        var claim = MdocClaim.AgeOver18 with { Element = element };
        var wallet = live.Wallet();
        wallet.Add(batch.Select(c =>
        {
            var shown = Disclose(c.Credential, element);
            var parsed = IssuerSigned.Parse(shown);
            return new WalletCredential(shown, c.Device, claim, IssuerId, parsed.CertificateDer, parsed.Validity, FromAuthority: true);
        }));
        using var browser = live.Browser();
        for (var left = 1; left >= 0; left--)
        {
            using var start = await browser.PostAsync(path, null);
            Assert.Equal($"Welcome {element}", await FinishAsync(browser, (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!));
            Assert.Equal(left, wallet.CredentialsLeft(claim));
        }
    }

    [Fact]
    public async Task A_credential_that_shows_all_its_ages_is_refused()
    {
        await using var live = await StartAsync();
        var batch = await new App(live).CollectAsync((await OfferAsync(live))!, 1);
        var (bytes, device) = batch[0];
        var wallet = live.Wallet();
        wallet.Add([new WalletCredential(bytes, device, MdocClaim.AgeOver18, IssuerId, Signer.Certificate, IssuerSigned.Parse(bytes).Validity, FromAuthority: true)]);
        using var browser = live.Browser();
        using var start = await browser.PostAsync("/age-check", null);
        Assert.Equal("No: ProfileViolation", await FinishAsync(browser, (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!));
    }

    [Theory]
    [InlineData("/age-check", "age_over_18")]
    [InlineData("/over-21", "age_over_21")]
    public async Task A_verifier_takes_a_proof_of_one_element_with_the_document_signing_key(string path, string element)
    {
        var proofs = new CredentialProofs();
        await using var live = await StartAsync(proofs: proofs);
        var (bytes, device) = (await new App(live).CollectAsync((await OfferAsync(live))!, 1))[0];
        var claim = MdocClaim.AgeOver18 with { Element = element };
        using var browser = live.Browser();

        async Task<(HttpStatusCode Status, string Body)> PostAsync(string to, string body)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, to) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            request.Headers.Add("Sec-Fetch-Site", "same-origin");
            using var reply = await browser.SendAsync(request);
            return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
        }

        // What a wallet sends through the browser's API: a proof about one element, which here holds that element.
        var (protocol, data) = BrowserRequests.Choose((await PostAsync($"{path}/browser", "{}")).Body, IsoEncryption.Protocol);
        var asked = BrowserRequests.ReadIso(data, "https://shop.example");
        Assert.Equal(claim, Assert.Single(asked.Facts).Claim);
        var now = DateTimeOffset.UtcNow;
        var proof = await DeviceResponse.CreateAsync(Disclose(bytes, element), device, PretendProofs.Bind(asked.Transcript, PretendProofs.Format(now), claim.DocType));
        var response = PretendProofs.WriteResponse([PretendProofs.WriteDocument(proof, claim, Signer.Certificate, now, requestId: 0)]);
        var answer = new JsonObject { ["protocol"] = protocol, ["data"] = new JsonObject { ["response"] = IsoEncryption.Encrypt(asked.EncryptionInfo, asked.Transcript, response) } };

        var (status, body) = await PostAsync($"{path}/browser/answer", answer.ToJsonString());
        Assert.True(status == HttpStatusCode.OK, body);
        using var finish = await browser.PostAsync($"{path}/finish", SetupTests.Code(JsonElement.Parse(body).GetProperty("response_code").GetString()!));
        Assert.Equal($"Welcome {element}", await finish.Content.ReadAsStringAsync());
        var (key, provedClaim) = Assert.Single(proofs.Asked);
        Assert.Equal(ClientAttestationOptions.KeyOf(Signer.Certificate), key);
        Assert.Equal(claim, provedClaim);
    }

    [Fact]
    public async Task With_no_facts_it_offers_age_over_18_alone()
    {
        await using var live = await StartAsync(withOver21: false);
        var (bytes, _) = (await new App(live).CollectAsync((await OfferAsync(live))!, 1))[0];
        Assert.Equal(["age_over_18"], IssuerSigned.Parse(bytes).Items.Select(i => i.Element));
    }

    [Fact]
    public async Task Code_can_add_trusted_attesters_and_set_the_batch()
    {
        var settings = Settings();
        settings.Remove("ZeroProofly:Issuer:EuAge:TrustedAttesters");
        await using var live = await StartAsync(eu => { eu.TrustedAttesters.Add(Attester.Certificate); eu.BatchSize = 5; eu.LifetimeMonths = 1; }, settings);
        var app = new App(live);
        Assert.Equal(5, JsonElement.Parse(await app.Http.GetStringAsync("/.well-known/openid-credential-issuer")).GetProperty("batch_credential_issuance").GetProperty("batch_size").GetInt32());
        var (bytes, _) = (await app.CollectAsync((await OfferAsync(live))!, 5))[0];
        var validity = IssuerSigned.Parse(bytes).Validity;
        Assert.Equal(validity.ValidFrom.AddMonths(1), validity.ValidUntil);
    }

    /// <summary>An attestation that lasts for longer than the EU allows is refused, unless the issuer says that its wallet provider's may.</summary>
    [Theory]
    [InlineData(null, 23, true)]
    [InlineData(null, 25, false)]
    [InlineData(48, 25, true)]
    [InlineData(1, 23, false)]
    public async Task Code_can_set_how_long_a_wallet_attestation_may_last(int? maxHours, int lastsHours, bool isTaken)
    {
        await using var live = await StartAsync(maxHours is { } max ? eu => eu.MaxAttestationLifetime = TimeSpan.FromHours(max) : null);
        var app = new App(live);
        var (status, body) = await app.TokenAsync((await OfferAsync(live))!, await app.AttestationAsync(lifetime: TimeSpan.FromHours(lastsHours)));
        Assert.Equal(isTaken ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, status);
        if (!isTaken) Assert.Equal("invalid_client", body.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(-60)]
    [InlineData((366 * 24 * 60) + 1)]
    public async Task A_silly_time_for_wallet_attestations_stops_the_app_from_starting(int minutes)
    {
        var error = await Assert.ThrowsAsync<ArgumentException>(() => StartAsync(eu => eu.MaxAttestationLifetime = TimeSpan.FromMinutes(minutes)));
        Assert.Contains("wallet attestation may have left is 5 minutes to 366 days", error.Message);
    }

    [Fact]
    public async Task Turned_off_it_asks_for_no_wallet_attestation_and_warns()
    {
        var settings = Settings();
        settings.Remove("ZeroProofly:Issuer:EuAge:TrustedAttesters");
        await using var live = await StartAsync(eu => eu.RequireWalletAttestation = false, settings);
        var app = new App(live);
        var server = JsonElement.Parse(await app.Http.GetStringAsync("/.well-known/oauth-authorization-server"));
        Assert.Equal(["none"], server.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.Equal(HttpStatusCode.OK, (await app.TokenAsync((await OfferAsync(live))!, null)).Status);
        Assert.Contains("Wallet attestation is off", Assert.Single(live.Logs.From(LogLevel.Warning), l => l.Contains("wallet attestation", StringComparison.OrdinalIgnoreCase)));
    }

    public static TheoryData<string, string> WrongSettings() => [.. Wrong.Select(w => new TheoryDataRow<string, string>(w.Key, w.Value.Problem))];

    private static readonly Dictionary<string, (Action<Dictionary<string, string?>> Change, Action<EuAgeAppSetup>? Eu, string Problem)> Wrong = new()
    {
        ["no trusted attesters"] = (s => s.Remove("ZeroProofly:Issuer:EuAge:TrustedAttesters"), null, "TrustedAttesters is not set"),
        ["an attester that is not base64"] = (s => s["ZeroProofly:Issuer:EuAge:TrustedAttesters"] = "not-base64!", null, "TrustedAttesters cannot be used"),
        ["an attester that is not a certificate"] = (s => s["ZeroProofly:Issuer:EuAge:TrustedAttesters"] = "AAEC", null, "TrustedAttesters cannot be used"),
        ["an attester in code that is not a certificate"] = (s => s.Remove("ZeroProofly:Issuer:EuAge:TrustedAttesters"), eu => eu.TrustedAttesters.Add([1, 2]), "TrustedAttesters cannot be used"),
        ["attesters with attestation off"] = (_ => { }, eu => eu.RequireWalletAttestation = false, "RequireWalletAttestation is false"),
        ["the weekly key too"] = (s => s["ZeroProofly:Issuer:Key"] = SetupTests.Good()["ZeroProofly:Issuer:Key"], null, "Never use one key for both"),
        ["no document signing certificate"] = (s => s.Remove("ZeroProofly:Issuer:Authority:Certificate"), null, "Authority:Certificate is not set"),
    };

    [Theory]
    [MemberData(nameof(WrongSettings))]
    public async Task A_wrong_setting_stops_the_app_from_starting(string name, string problem)
    {
        var settings = Settings();
        Wrong[name].Change(settings);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Wrong[name].Eu, settings));
        Assert.Contains(problem, error.Message);
    }

    [Fact]
    public async Task Facts_without_age_over_18_stop_the_app_from_starting()
    {
        var error = await Assert.ThrowsAnyAsync<Exception>(() => SetupTests.StartAsync(Settings(forSetupTests: true), issuer: setup =>
        {
            setup.Facts.Clear();
            setup.Facts.Add(Fact.AgeAtLeast(21));
            setup.ForEuAgeApp();
        }));
        Assert.Contains("age_over_18", error.ToString());
    }

    [Fact]
    public async Task Its_settings_without_ForEuAgeApp_stop_the_app_from_starting()
    {
        var settings = SetupTests.Good();
        settings["ZeroProofly:Issuer:EuAge:TrustedAttesters"] = Convert.ToBase64String(Attester.Certificate);
        Assert.Contains("ForEuAgeApp", (await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(settings))).Message);
        Assert.Contains("ForEuAgeApp", (await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(Settings(forSetupTests: true), issuer: s => s.UseAuthorityCertificate()))).Message);
    }

    [Fact]
    public async Task It_is_called_once_and_not_with_UseAuthorityCertificate()
    {
        foreach (var both in new Action<IssuerSetup>[] { s => { s.ForEuAgeApp(); s.ForEuAgeApp(); }, s => { s.ForEuAgeApp(); s.UseAuthorityCertificate(); }, s => { s.UseAuthorityCertificate(); s.ForEuAgeApp(); } })
            await Assert.ThrowsAsync<InvalidOperationException>(() => SetupTests.StartAsync(Settings(forSetupTests: true), issuer: both));
    }
}
