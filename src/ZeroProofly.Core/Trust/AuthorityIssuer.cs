using ZeroProofly.Core.Crypto;

namespace ZeroProofly.Core.Trust;

/// <summary>
/// An issuer whose document signing certificates come from an authority, such as one on the EU's age verification list (SPEC.md section 4).
/// It may state only <c>age_over_NN</c> in <c>eu.europa.ec.av.1</c>.
/// </summary>
/// <param name="IssuerId">What a verifier's code sees as the fact's issuer. Never the document signing certificate.</param>
/// <param name="Anchors">
/// DER certificates. An authority (basicConstraints CA=true) may sign document signing certificates, with no certificate between. Any other certificate is
/// trusted only as exactly itself, and its own issuer is not trusted.
/// </param>
public sealed record AuthorityIssuer(string IssuerId, IReadOnlySet<MdocClaim> AllowedClaims, IReadOnlyList<byte[]> Anchors);

public enum RevocationStatus { NotRevoked, Revoked, Unknown }

/// <summary>Whether a document signing certificate has been revoked. Answer from what was fetched before: never fetch while a visitor waits.</summary>
public interface IRevocationCheck
{
    /// <param name="issuer">The authority that signed it. Null when the certificate is itself an anchor.</param>
    /// <returns><see cref="RevocationStatus.Unknown"/> when its list cannot be fetched. An exception counts as unknown.</returns>
    Task<RevocationStatus> CheckAsync(byte[] certificate, byte[]? issuer, CancellationToken ct = default);
}

/// <summary>How a verifier checks proofs from <see cref="AuthorityIssuer"/>s. The defaults follow the EU's.</summary>
public sealed record AuthorityChecks
{
    /// <summary>Where new document signing certificates are counted. Several servers need a shared one.</summary>
    public required ITransactionStore Store { get; init; }

    /// <summary>Null: every certificate's status is unknown.</summary>
    public IRevocationCheck? Revocation { get; init; }

    /// <summary>False, as the EU says: a certificate whose status is unknown is accepted, with a warning.</summary>
    public bool RefuseUnknownRevocation { get; init; }

    /// <summary>An issuer that gives people certificates of their own can mark them, so more new ones than this in <see cref="NewCertificateWindow"/> are reported. At least 1.</summary>
    public int NewCertificateLimit
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxNewCertificateLimit);
            field = value;
        }
    } = 3;

    /// <summary>1 to 366 days.</summary>
    public TimeSpan NewCertificateWindow
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.FromDays(1));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromDays(366));
            field = value;
        }
    } = TimeSpan.FromDays(30);

    /// <summary>False: above the limit, a warning only. True: proofs with a certificate above the limit are refused as <c>UntrustedIssuer</c>.</summary>
    public bool BlockAboveLimit { get; init; }

    /// <summary>Gets warnings, such as to a log. They name the issuer and the SHA-256 of the certificate's signed part, and nothing about visitors. Required, so that none is lost.</summary>
    public required Action<string> Warn
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            field = value;
        }
    }

    internal const int MaxNewCertificateLimit = 100;
}

/// <summary>The rules of section 4 for <see cref="AuthorityIssuer"/>s that need no store.</summary>
internal static class AuthorityTrust
{
    private const string EuAgeType = "eu.europa.ec.av.1";

    /// <summary>What a list in code must be. A trust source of an app's own is checked again for each proof.</summary>
    /// <exception cref="FormatException"></exception>
    public static AuthorityCertificate[] RequireAllowed(AuthorityIssuer issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer.IssuerId) || issuer.IssuerId.Length > TrustList.MaxTextLength || issuer.IssuerId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new FormatException("An authority's issuer needs an ID of 1 to 255 characters, without spaces.");
        if (issuer.AllowedClaims.Count == 0 || !issuer.AllowedClaims.All(IsEuAge))
            throw new FormatException($"{issuer.IssuerId} may state only age_over_NN in {EuAgeType}.");
        if (issuer.Anchors.Count == 0) throw new FormatException($"{issuer.IssuerId} has no certificate.");
        return [.. issuer.Anchors.Select(AuthorityCertificates.Read)];
    }

    public static bool IsEuAge(MdocClaim? claim) =>
        claim is { DocType: EuAgeType, Namespace: EuAgeType, Element: { } element }
        && element.StartsWith("age_over_", StringComparison.Ordinal) && element["age_over_".Length..] is [>= '0' and <= '9', >= '0' and <= '9'] and not "00";

    /// <summary>The keys of all anchors, so that no two issuers can vouch with one key.</summary>
    public static IEnumerable<string> Keys(IEnumerable<AuthorityCertificate> anchors) =>
        anchors.Where(a => a.PublicKey is not null).Select(a => Convert.ToHexString(a.PublicKey!)).Distinct();
}
