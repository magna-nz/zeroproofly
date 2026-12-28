using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Issuer.OpenId;

/// <summary>
/// A key whose document signing certificate a certificate authority made, the issuer's own or a qualified provider's, as the EU's age verification profile
/// asks (SPEC.md section 6). It replaces the weekly self-signed certificates of section 4. <b>Never</b> use the key for both kinds.
/// </summary>
public sealed class DocumentSigner
{
    /// <param name="key">The document signing key, such as in a key service. P-256.</param>
    /// <param name="certificate">The document signing certificate, in DER. It goes in every credential, alone.</param>
    /// <param name="authorityCertificate">The authority's own certificate, in DER, which then must have signed <paramref name="certificate"/>. Verifiers trust it.</param>
    /// <exception cref="ArgumentException">The certificate is not allowed now, with the reason, or it is for another key.</exception>
    public DocumentSigner(ISigningKey key, byte[] certificate, byte[]? authorityCertificate = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(certificate);
        (_certificate, _authorityCertificate) = ([.. certificate], authorityCertificate is null ? null : [.. authorityCertificate]);
        AuthorityCertificate checkedCertificate;
        try
        {
            checkedCertificate = AuthorityCertificates.RequireIssuerSigner(_certificate, _authorityCertificate, (clock ?? TimeProvider.System).GetUtcNow());
        }
        catch (FormatException e)
        {
            throw new ArgumentException(e.Message, nameof(certificate), e);
        }
        if (!checkedCertificate.PublicKey!.AsSpan().SequenceEqual(key.PublicKey)) throw new ArgumentException("The document signing certificate is for another key.", nameof(key));
        (Key, NotBefore, NotAfter) = (key, checkedCertificate.NotBefore, checkedCertificate.NotAfter);
        if (_authorityCertificate is not null)
        {
            var authority = AuthorityCertificates.Read(_authorityCertificate); // Already checked above.
            (AuthorityNotBefore, AuthorityNotAfter) = (authority.NotBefore, authority.NotAfter);
        }
    }

    // Kept here and handed out as copies, so that a caller who changes an array cannot make the certificates differ from the dates read from them.
    private readonly byte[] _certificate;
    private readonly byte[]? _authorityCertificate;

    public ISigningKey Key { get; }
    /// <summary>A copy, each time.</summary>
    public byte[] Certificate => [.. _certificate];
    /// <summary>A copy, each time.</summary>
    public byte[]? AuthorityCertificate => _authorityCertificate is null ? null : [.. _authorityCertificate];
    /// <summary>When the document signing certificate is valid.</summary>
    public DateTimeOffset NotBefore { get; }
    public DateTimeOffset NotAfter { get; }
    /// <summary>When the authority's certificate is valid, if it was given. A verifier refuses a credential once either has ended, so both must cover it.</summary>
    public DateTimeOffset? AuthorityNotBefore { get; }
    public DateTimeOffset? AuthorityNotAfter { get; }

    internal CertifiedKey Certified => new(Key, _certificate);
}

/// <summary>
/// An issuer of the EU's age credentials that signs with a <see cref="DocumentSigner"/> (SPEC.md section 6). Its credentials are one-use when shown without a
/// proof, so a wallet gets a batch, each with its own device key.
/// </summary>
public sealed record EuAgeIssuerOptions
{
    /// <summary>The one credential configuration, the EU reference issuer's ID for it. Offers name it.</summary>
    public const string ConfigurationId = "eu.europa.ec.eudi.age_verification_mdoc";

    /// <summary>An HTTPS address with no path, such as <c>https://id.example</c>.</summary>
    public required string IssuerId { get; init; }
    /// <summary>
    /// Only <c>age_over_NN</c> facts, from <see cref="Core.Rules.Fact.AgeAtLeast"/>, at most 10, with <c>age_over_18</c>. Every credential holds all of them,
    /// each true or false, as the EU's profile has <c>age_over_18</c> in every credential (Annex A.4.2). Only a user who is over 18 gets credentials.
    /// </summary>
    public required IReadOnlyList<Core.Rules.Fact> Facts { get; init; }
    /// <summary>
    /// The wallet providers whose attestations the token endpoint takes, and then requires. The EU's age verification app always sends one, and collects
    /// nothing from an issuer that does not ask for it. Null turns this off, for testing with other wallets only: the EU asks issuers to check that the app is
    /// genuine before issuing (section 4.3).
    /// </summary>
    public required ClientAttestationOptions? WalletAttestation { get; init; }
    /// <summary>Secret holding the nonce keys, at least 32 bytes each. Shared by all servers for this issuer.</summary>
    public string NonceSecretName { get; init; } = "zeroproofly-nonce-keys";
    public bool AllowRefills { get; init; } = true;
    /// <summary>1 hour to 90 days: the EU asks for the user to be identified again at least every 3 months (section 3.4.2).</summary>
    public TimeSpan RefillLifetime { get; init; } = TimeSpan.FromDays(90);
    /// <summary>For each user and fact, each UTC day. 1 to 1000.</summary>
    public int MaxBatchesPerDay { get; init; } = 10;
    /// <summary>The most credentials in a batch, 1 to 100. The EU recommends 30 (section 3.4.1).</summary>
    public int BatchSize { get; init; } = 30;
    /// <summary>1 to 3 months, from 00:00:00 UTC of the day of issuing. The EU recommends at most 3 (section 3.4.3).</summary>
    public int LifetimeMonths { get; init; } = 3;
}
