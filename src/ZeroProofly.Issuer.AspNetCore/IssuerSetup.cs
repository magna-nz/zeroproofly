using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.OpenId;

namespace ZeroProofly.Issuer.AspNetCore;

/// <summary>
/// An issuer whose keys come from .NET configuration: <c>ZeroProofly:Issuer:Key</c>, <c>ZeroProofly:Issuer:Certificate</c> and <c>ZeroProofly:Issuer:NonceKey</c>.
/// Each may hold several values, separated by spaces.
/// </summary>
public sealed class IssuerSetup
{
    internal IssuerSetup() { }

    internal bool IsDevelopment { get; private set; }

    /// <summary>What it can say about people. At least one.</summary>
    public IList<Fact> Facts { get; } = [];

    /// <summary>
    /// To sign with a key service instead of <c>ZeroProofly:Issuer:Key</c>. Its keys and certificates are not checked when the app starts, in case the service is
    /// briefly unreachable, so add the health check.
    /// </summary>
    public Func<IServiceProvider, IKeyRing>? Keys { get; set; }

    /// <summary>Uses throwaway keys and in-memory storage for whatever is not set. The app does not start with this unless its environment is Development.</summary>
    /// <remarks>With <see cref="UseAuthorityCertificate"/>, only the storage and nonce key: there is no throwaway authority.</remarks>
    public void UseDevelopmentDefaults() => IsDevelopment = true;

    internal AuthoritySetup? Authority { get; private set; }

    /// <summary>
    /// Signs the EU's age credentials with a document signing certificate from a certificate authority, in place of weekly self-signed certificates (SPEC.md
    /// section 6). From the settings <c>ZeroProofly:Issuer:Authority:Key</c> (the document signing key, 32 bytes in base64), <c>ZeroProofly:Issuer:Authority:Certificate</c>
    /// and, if you have it, the authority's own <c>ZeroProofly:Issuer:Authority:CaCertificate</c>, each one DER certificate in base64. The certificates are
    /// checked when the app starts. <c>ZeroProofly:Issuer:Key</c>, <c>ZeroProofly:Issuer:Certificate</c> and <see cref="Keys"/> must not be set.
    /// </summary>
    /// <remarks>
    /// It asks for no wallet attestation, so any wallet can collect the credentials, and a warning is logged outside Development. For the EU's age
    /// verification app, call <c>ForEuAgeApp</c> from <c>ZeroProofly.EuAge.Issuer</c> instead.
    /// </remarks>
    public void UseAuthorityCertificate(Action<AuthoritySetup>? configure = null)
    {
        if (Authority is not null) throw new InvalidOperationException(WalletAttestation is null ? "UseAuthorityCertificate was already called. Call it once." : "ForEuAgeApp already uses the authority's certificate.");
        Authority = new AuthoritySetup();
        configure?.Invoke(Authority);
    }

    /// <summary>
    /// Set by <c>ForEuAgeApp</c> in <c>ZeroProofly.EuAge.Issuer</c>: the wallet attestations that the token endpoint takes, made when the app starts. It
    /// returns null to turn them off.
    /// </summary>
    internal Func<IServiceProvider, ClientAttestationOptions?>? WalletAttestation { get; set; }

    /// <summary>Facts to use if <see cref="Facts"/> is empty.</summary>
    internal IReadOnlyList<Fact> DefaultFacts { get; set; } = [];
}

/// <summary>For <see cref="IssuerSetup.UseAuthorityCertificate"/>.</summary>
public sealed class AuthoritySetup
{
    internal AuthoritySetup() { }

    /// <summary>The most credentials in a batch, 1 to 100. The EU recommends 30.</summary>
    public int BatchSize { get; set; } = 30;

    /// <summary>1 to 3 months, from 00:00:00 UTC of the day of issuing.</summary>
    public int LifetimeMonths { get; set; } = 3;

    /// <summary>To sign with a key service instead of <c>ZeroProofly:Issuer:Authority:Key</c>. Its key must be the certificate's.</summary>
    public Func<IServiceProvider, ISigningKey>? Key { get; set; }
}
