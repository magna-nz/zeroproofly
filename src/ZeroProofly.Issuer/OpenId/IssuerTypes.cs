using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Rules;

namespace ZeroProofly.Issuer.OpenId;

/// <summary>Your user records. Asked again before every batch.</summary>
public interface IAttributeSource
{
    /// <summary>Null if the user no longer exists or may not have credentials.</summary>
    Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default);
}

public sealed record OpenIdIssuerOptions
{
    /// <summary>An HTTPS address with no path, such as <c>https://id.example</c>.</summary>
    public required string IssuerId { get; init; }
    /// <summary>
    /// All must have one document type, which each of this issuer's certificates must name: see <see cref="Certificates.CreateIssuerAsync"/>. A new document type
    /// needs new keys, and no other issuer may use these, because a proof does not say which type it came from. The issuer remembers each key's type in the
    /// store, so that needs a store that outlives a restart.
    /// </summary>
    public required IReadOnlyList<Fact> Facts { get; init; }
    /// <summary>Secret holding the nonce keys, at least 32 bytes each. Shared by all servers for this issuer.</summary>
    public string NonceSecretName { get; init; } = "zeroproofly-nonce-keys";
    public bool AllowRefills { get; init; } = true;
    public TimeSpan RefillLifetime { get; init; } = TimeSpan.FromDays(90);
    /// <summary>For each user and fact, each UTC day. 1 to 1000.</summary>
    public int MaxBatchesPerDay { get; init; } = 10;
    /// <summary>1 to 12.</summary>
    public int LifetimeWeeks { get; init; } = 2;
    /// <summary>1 to 100.</summary>
    public int MaxBatchSize { get; init; } = 20;
}

/// <param name="TransactionCode">Show or send this separately from the link. Null if turned off.</param>
public sealed record CredentialOffer(string Link, string? TransactionCode)
{
    /// <summary>Shows neither value, so they are not logged by accident.</summary>
    public override string ToString() => nameof(CredentialOffer);
}

/// <summary>Why a request was refused. For the app's logs, never for the caller.</summary>
public sealed record IssuerRefusal(string Error, string Detail)
{
    /// <summary>The issuer, or something it depends on, failed. Otherwise the request was at fault.</summary>
    public bool IsFault { get; init; }
}
