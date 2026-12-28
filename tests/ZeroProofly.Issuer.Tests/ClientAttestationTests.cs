using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Issuer.Tests.Support;

namespace ZeroProofly.Issuer.Tests;

/// <summary>
/// Wallet attestation at the token endpoint, as the EU's age verification app sends it (OAuth 2.0 Attestation-Based Client Authentication, SPEC.md section 6).
/// Each check fails without it: every broken request differs from a good one in one way only.
/// </summary>
public class ClientAttestationTests
{
    private static World World() => EuAgeIssuerTests.EuWorld().World;

    /// <summary>One way to break the headers, given a wallet that would otherwise send good ones.</summary>
    private static readonly Dictionary<string, Func<Wallet, Task<ClientAttestationHeaders>>> Broken = new()
    {
        ["no headers"] = _ => Task.FromResult(ClientAttestationHeaders.None),
        ["no proof"] = async w => (await w.AttestationHeadersAsync()) with { Proof = [] },
        ["no attestation"] = async w => (await w.AttestationHeadersAsync()) with { Attestation = [] },
        ["two attestations"] = async w => { var h = await w.AttestationHeadersAsync(); return h with { Attestation = [h.Attestation[0], h.Attestation[0]] }; },
        ["two proofs"] = async w => { var h = await w.AttestationHeadersAsync(); return h with { Proof = [h.Proof[0], (await w.AttestationHeadersAsync()).Proof[0]] }; },
        ["an attestation from an untrusted provider"] = w => w.AttestationHeadersAsync(attester: Wallet.NewKey()),
        ["an attestation signed by the wallet itself"] = w => w.AttestationHeadersAsync(attester: w.ClientKey),
        ["an attestation with a damaged signature"] = w => w.AttestationHeadersAsync(attestation: Change(w.Attestation(), j => j.Change = Jwt.DamageSignature)),
        ["an attestation of another type"] = w => w.AttestationHeadersAsync(attestation: Change(w.Attestation(), j => j.Type = "jwt")),
        ["an attestation that has expired"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("exp", w.Now.ToUnixTimeSeconds())),
        ["an attestation with no exp"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("exp", null)),
        ["an attestation that starts later"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("nbf", w.Now.AddMinutes(6).ToUnixTimeSeconds())),
        ["an attestation issued later"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("iat", w.Now.AddMinutes(6).ToUnixTimeSeconds())),
        ["an attestation with no iss"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("iss", null)),
        // Each with a proof that does not say who sent it, so that only the attestation is wrong.
        ["an attestation with no sub"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("sub", null), proof: w.AttestationProof().With("iss", null)),
        ["an attestation with an empty sub"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("sub", ""), proof: w.AttestationProof().With("iss", null)),
        ["an attestation with a long sub"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("sub", new string('a', 257)), proof: w.AttestationProof().With("iss", null)),
        ["an attestation with no cnf"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("cnf", null)),
        ["an attestation with no cnf.jwk"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("cnf", new JsonObject())),
        ["an attestation with a private key"] = w => w.AttestationHeadersAsync(attestation: w.Attestation().With("cnf", new JsonObject
        {
            ["jwk"] = WithPrivatePart(w.ClientKey),
        })),
        ["a proof signed by another key"] = w => w.AttestationHeadersAsync(prover: Wallet.NewKey()),
        ["a proof signed by the provider"] = w => w.AttestationHeadersAsync(prover: Support.World.AttesterKey),
        ["a proof with a damaged signature"] = w => w.AttestationHeadersAsync(proof: Change(w.AttestationProof(), j => j.Change = Jwt.DamageSignature)),
        ["a proof of another type"] = w => w.AttestationHeadersAsync(proof: Change(w.AttestationProof(), j => j.Type = "oauth-client-attestation+jwt")),
        ["a proof for another server"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("aud", "https://other.example")),
        ["a proof for two servers"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("aud", new JsonArray(Support.World.IssuerId, "https://other.example"))),
        ["a proof with no aud"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("aud", null)),
        ["a proof from another client"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("iss", "someone-else")),
        ["a proof that is too old"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("iat", w.Now.AddMinutes(-5).ToUnixTimeSeconds())),
        ["a proof from the future"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("iat", w.Now.AddMinutes(6).ToUnixTimeSeconds())),
        ["a proof with no iat"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("iat", null)),
        ["a proof that starts later"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("nbf", w.Now.AddMinutes(6).ToUnixTimeSeconds())),
        ["a proof that has expired"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("exp", w.Now.ToUnixTimeSeconds())),
        ["a proof with no jti"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("jti", null)),
        ["a proof with a long jti"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("jti", new string('a', 129))),
        ["a proof with a challenge that was not given"] = w => w.AttestationHeadersAsync(proof: w.AttestationProof().With("challenge", "abc")),
    };

    private static Jwt Change(Jwt jwt, Action<Jwt> change)
    {
        change(jwt);
        return jwt;
    }

    private static JsonObject WithPrivatePart(SoftwareSigningKey key)
    {
        var jwk = Core.Jose.Jwk.FromPublicKey(key.PublicKey);
        jwk["d"] = "AAAA";
        return jwk;
    }

    public static TheoryData<string> BrokenNames() => [.. Broken.Keys];

    [Theory]
    [MemberData(nameof(BrokenNames))]
    public async Task A_token_request_without_a_good_wallet_attestation_is_refused_and_uses_nothing_up(string name)
    {
        var world = World();
        var wallet = new Wallet(world);
        var offer = await wallet.OfferAsync();
        (await wallet.SendTokenAsync(Wallet.CodeForm(offer), attestation: await Broken[name](wallet))).AssertError("invalid_client", 401);
        Assert.Equal("invalid_client", world.LastRefusal.Error);
        // The same request with good headers then works: the code was not used up.
        Assert.Equal(200, (await wallet.RedeemAsync(offer)).Status);
    }

    [Fact]
    public async Task A_good_wallet_attestation_works_also_with_the_audience_in_a_list_and_without_the_optional_claims()
    {
        var world = World();
        var wallet = new Wallet(world);
        var proof = wallet.AttestationProof().With("aud", new JsonArray(Support.World.IssuerId)).With("iss", null).With("nbf", null);
        var attestation = wallet.Attestation().With("iat", null).With("nbf", null);
        var reply = await wallet.SendTokenAsync(Wallet.CodeForm(await wallet.OfferAsync()), attestation: await wallet.AttestationHeadersAsync(attestation, proof));
        Assert.True(reply.Status == 200, reply.Body);
    }

    [Fact]
    public async Task A_proof_works_once()
    {
        var world = World();
        var wallet = new Wallet(world);
        var headers = await wallet.AttestationHeadersAsync();
        Assert.Equal(200, (await wallet.SendTokenAsync(Wallet.CodeForm(await wallet.OfferAsync()), attestation: headers)).Status);
        (await wallet.SendTokenAsync(Wallet.CodeForm(await wallet.OfferAsync()), attestation: headers)).AssertError("invalid_client", 401);
        // Another wallet's proof with the same ID is another proof.
        var other = new Wallet(world);
        var same = other.AttestationProof().With("jti", "same");
        Assert.Equal(200, (await wallet.SendTokenAsync(Wallet.CodeForm(await wallet.OfferAsync()), attestation: await wallet.AttestationHeadersAsync(proof: wallet.AttestationProof().With("jti", "same")))).Status);
        Assert.Equal(200, (await other.SendTokenAsync(Wallet.CodeForm(await other.OfferAsync()), attestation: await other.AttestationHeadersAsync(proof: same))).Status);
    }

    [Fact]
    public async Task A_client_id_in_the_form_must_be_the_attested_one()
    {
        var world = World();
        var wallet = new Wallet(world);
        var form = Wallet.CodeForm(await wallet.OfferAsync());
        form["client_id"] = "someone-else";
        (await wallet.SendTokenAsync(form)).AssertError("invalid_client", 401);
        form["client_id"] = wallet.ClientId;
        Assert.Equal(200, (await wallet.SendTokenAsync(form)).Status);
    }

    [Fact]
    public async Task A_refill_needs_a_wallet_attestation_too()
    {
        var world = World();
        var wallet = await Wallet.ReadyAsync(world);
        var form = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = wallet.RefreshToken! };
        (await wallet.SendTokenAsync(form, attestation: ClientAttestationHeaders.None)).AssertError("invalid_client", 401);
        Assert.Equal(200, (await wallet.RefillAsync()).Status);
    }

    [Fact]
    public async Task The_wallet_providers_key_can_come_from_its_certificate()
    {
        using var ecdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = Support.World.AttesterKey.PublicKey[..32], Y = Support.World.AttesterKey.PublicKey[32..] },
        });
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Wallet provider", ecdsa, HashAlgorithmName.SHA256);
        using var certificate = request.Create(new X500DistinguishedName("CN=Provider CA"), X509SignatureGenerator.CreateForECDsa(other), DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1), [1]);
        Assert.Equal(Support.World.AttesterKey.PublicKey, ClientAttestationOptions.KeyOf(certificate.RawData));

        var (world, _) = EuAgeIssuerTests.EuWorld();
        world.EuAge = (world.EuAge!.Value.Options with { WalletAttestation = new() { TrustedKeys = [ClientAttestationOptions.KeyOf(certificate.RawData)] } }, world.EuAge.Value.Signer);
        Assert.Equal(200, (await new Wallet(world).RedeemAsync(await new Wallet(world).OfferAsync())).Status);

        Assert.Throws<ArgumentException>(() => ClientAttestationOptions.KeyOf([1, 2, 3]));
        using var rsa = RSA.Create(2048);
        using var rsaCertificate = new CertificateRequest("CN=RSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        Assert.Throws<ArgumentException>(() => ClientAttestationOptions.KeyOf(rsaCertificate.RawData));
    }
}
