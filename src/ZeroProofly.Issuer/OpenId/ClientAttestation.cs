using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Issuer.OpenId;

/// <summary>
/// Wallet attestation at the token endpoint: OAuth 2.0 Attestation-Based Client Authentication, as the EU's age verification app sends it (SPEC.md section 6).
/// The wallet's provider signs an attestation of the wallet's key, and the wallet signs a proof with that key for each request.
/// </summary>
public sealed record ClientAttestationOptions
{
    /// <summary>
    /// The P-256 keys whose attestations are accepted, 64 bytes each (x then y), such as from <see cref="KeyOf"/>. At least one. The EU asks issuers to accept
    /// the apps on the Commission's list of compliant apps. That list is not published yet, so give the keys of the wallet providers you accept.
    /// </summary>
    public required IReadOnlyList<byte[]> TrustedKeys { get; init; }

    /// <summary>
    /// The most time that an attestation may still have before its <c>exp</c>, 5 minutes to 366 days. One that lasts for longer is refused: its provider says
    /// that an app is genuine long after it last looked. 24 hours if not set, which is the EU's own limit (technical specification TS3, section 2.2.1.1). Its age
    /// verification app sends one of 5 minutes. A clock that is up to 5 minutes ahead is allowed for on top of this.
    /// </summary>
    public TimeSpan MaxLifetime { get; init; } = TimeSpan.FromHours(24);

    internal static readonly TimeSpan LeastMaxLifetime = TimeSpan.FromMinutes(5), MostMaxLifetime = TimeSpan.FromDays(366);

    /// <summary>The P-256 key of a certificate in DER, such as a wallet provider's signing certificate. Nothing else of the certificate is checked.</summary>
    /// <exception cref="ArgumentException">It is not a certificate with a P-256 key.</exception>
    public static byte[] KeyOf(byte[] certificateDer)
    {
        ArgumentNullException.ThrowIfNull(certificateDer);
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(certificateDer);
            using var key = certificate.GetECDsaPublicKey() ?? throw new ArgumentException("The certificate has no P-256 key.", nameof(certificateDer));
            var point = key.ExportParameters(false);
            if (point.Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value) throw new ArgumentException("The certificate has no P-256 key.", nameof(certificateDer));
            byte[] publicKey = [.. point.Q.X!, .. point.Q.Y!];
            P256.RequirePublicKey(publicKey);
            return publicKey;
        }
        catch (CryptographicException e)
        {
            throw new ArgumentException("This is not a certificate in DER.", nameof(certificateDer), e);
        }
    }
}

/// <summary>The two headers of a token request that carry a wallet attestation. Give every one that was sent.</summary>
public sealed record ClientAttestationHeaders(IReadOnlyList<string> Attestation, IReadOnlyList<string> Proof)
{
    public const string AttestationName = "OAuth-Client-Attestation";
    public const string ProofName = "OAuth-Client-Attestation-PoP";
    public static ClientAttestationHeaders None { get; } = new([], []);
}

/// <param name="KeyId">Hex thumbprint of the wallet's attested key.</param>
/// <param name="ExpiresAt">Until then the proof's ID must stay marked as used.</param>
internal sealed record CheckedAttestation(string ClientId, string KeyId, string ProofId, DateTimeOffset ExpiresAt);

internal static class ClientAttestation
{
    public const string Method = "attest_jwt_client_auth";
    public const string AttestationType = "oauth-client-attestation+jwt";
    public const string ProofType = "oauth-client-attestation-pop+jwt";
    private const int MaxClientIdLength = 256;
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    /// <summary>Checks all but whether the proof's ID was used before. Uses no storage.</summary>
    /// <param name="formClientId">The token request's <c>client_id</c>, if it has one.</param>
    public static CheckedAttestation Check(ClientAttestationOptions options, ClientAttestationHeaders headers, string issuerId, string? formClientId, DateTimeOffset now)
    {
        if (headers.Attestation is not [var attestationText] || headers.Proof is not [var proofText])
            throw Refuse($"There must be one {ClientAttestationHeaders.AttestationName} header and one {ClientAttestationHeaders.ProofName} header.");

        SignedJwt attestation, proof;
        byte[] walletKey;
        try
        {
            attestation = SignedJwt.Parse(attestationText, AttestationType, Dpop.MaxJwtChars);
            proof = SignedJwt.Parse(proofText, ProofType, Dpop.MaxJwtChars);
        }
        catch (MalformedJoseException e)
        {
            throw Refuse($"The wallet attestation or its proof is malformed. {e.Message}");
        }

        // The attestation: signed by a provider we trust, for now, about one wallet's key.
        if (!options.TrustedKeys.Any(attestation.Verify)) throw Refuse("The wallet attestation is not signed by a trusted key.");
        if (StrictJson.Text(attestation.Claims, "iss") is not { Length: > 0 }) throw Refuse("The wallet attestation has no iss.");
        if (StrictJson.Text(attestation.Claims, "sub") is not { Length: >= 1 and <= MaxClientIdLength } clientId) throw Refuse("The wallet attestation has no usable sub.");
        if (JsonFields.Time(attestation.Claims, "exp") is not { } expiresAt || expiresAt <= now) throw Refuse("The wallet attestation has expired, or has no exp.");
        if (expiresAt - now > options.MaxLifetime + ClockAllowance) throw Refuse($"The wallet attestation lasts for too long. It ends at {expiresAt:u}, and may have {options.MaxLifetime} left.");
        RequireStarted(attestation.Claims, now, "The wallet attestation");
        try
        {
            walletKey = attestation.Claims.TryGetProperty("cnf", out var cnf) && cnf.ValueKind == JsonValueKind.Object && cnf.TryGetProperty("jwk", out var jwk)
                ? Jwk.ToPublicKey(jwk) : throw Refuse("The wallet attestation has no cnf.jwk.");
        }
        catch (MalformedJoseException e)
        {
            throw Refuse($"The wallet attestation's key is not allowed. {e.Message}");
        }

        // The proof: signed by that wallet's key, for us, now, and only once.
        if (!proof.Verify(walletKey)) throw Refuse("The wallet attestation's proof is not signed by the attested key.");
        if (proof.Claims.TryGetProperty("iss", out _) && StrictJson.Text(proof.Claims, "iss") != clientId) throw Refuse("The wallet attestation's proof is from another client.");
        if (!IsFor(proof.Claims, issuerId)) throw Refuse("The wallet attestation's proof is for another server.");
        if (JsonFields.Time(proof.Claims, "iat") is not { } issuedAt || !Dpop.IsRecent(issuedAt, now)) throw Refuse("The wallet attestation's proof is too old, or from the future.");
        RequireStarted(proof.Claims, now, "The wallet attestation's proof");
        if (proof.Claims.TryGetProperty("exp", out _) && (JsonFields.Time(proof.Claims, "exp") is not { } proofEnd || proofEnd <= now))
            throw Refuse("The wallet attestation's proof has expired.");
        if (StrictJson.Text(proof.Claims, "jti") is not { Length: >= 1 and <= 128 } proofId) throw Refuse("The wallet attestation's proof has no usable jti.");
        // We never give a challenge, so one that is sent was not ours.
        if (proof.Claims.TryGetProperty("challenge", out _)) throw Refuse("The wallet attestation's proof has a challenge that this server did not give.");
        if (formClientId is not null && formClientId != clientId) throw Refuse("client_id is not the attested client.");

        return new CheckedAttestation(clientId, Convert.ToHexString(Jwk.Thumbprint(walletKey)), proofId, issuedAt + Dpop.MaxAge);
    }

    /// <summary>The audience is our issuer ID, alone, as a text or a list of one.</summary>
    private static bool IsFor(JsonElement claims, string issuerId)
    {
        if (!claims.TryGetProperty("aud", out var audience)) return false;
        if (audience.ValueKind == JsonValueKind.Array) return audience.GetArrayLength() == 1 && audience[0].ValueKind == JsonValueKind.String && audience[0].GetString() == issuerId;
        return audience.ValueKind == JsonValueKind.String && audience.GetString() == issuerId;
    }

    /// <summary><c>nbf</c> and <c>iat</c> are optional, but if given must not be in the future, by more than a few minutes for a clock that is ahead.</summary>
    private static void RequireStarted(JsonElement claims, DateTimeOffset now, string what)
    {
        foreach (var name in new[] { "nbf", "iat" })
        {
            if (!claims.TryGetProperty(name, out _)) continue;
            if (JsonFields.Time(claims, name) is not { } time || time - now > ClockAllowance) throw Refuse($"{what} is not valid yet, or its {name} is not a time.");
        }
    }

    private static RefusedException Refuse(string detail) => new("invalid_client", detail, 401);
}
