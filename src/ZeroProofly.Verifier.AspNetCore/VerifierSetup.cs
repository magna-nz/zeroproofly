using System.Collections.Frozen;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.DependencyInjection;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;

// TrustEuAgeList sets Authorities and AuthorityFacts. They are always released together, with the same version.
[assembly: InternalsVisibleTo("ZeroProofly.EuAge")]
[assembly: InternalsVisibleTo("ZeroProofly.EuAge.Tests")]

namespace ZeroProofly.Verifier.AspNetCore;

/// <summary>
/// A verifier whose keys come from .NET configuration: <c>ZeroProofly:Verifier:Key</c> and <c>ZeroProofly:Verifier:Certificate</c>.
/// Each may hold several values, separated by spaces.
/// </summary>
public sealed class VerifierSetup
{
    internal VerifierSetup(IServiceCollection services) => Services = services;

    /// <summary>The app's, for packages that add to a verifier.</summary>
    internal IServiceCollection Services { get; }

    internal bool IsDevelopment { get; private set; }
    internal Dictionary<string, HashSet<MdocClaim>> Trusted { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Issuers with an authority, such as those on the EU's age verification list. Set by <c>TrustEuAgeList</c> from the package ZeroProofly.EuAge.
    /// Given the checks with the verifier's store and log, it gives a source of them. They are trusted beside the issuers of <see cref="Trust"/>.
    /// </summary>
    internal Func<IServiceProvider, AuthorityChecks, ITrustSource>? Authorities { get; set; }

    /// <summary>All that <see cref="Authorities"/> can be trusted for, also while it has no list. Set with it.</summary>
    internal IReadOnlySet<MdocClaim> AuthorityFacts { get; set; } = FrozenSet<MdocClaim>.Empty;

    /// <summary>
    /// Required. What checks the mathematics of the proofs. For real ones, call <c>UseLongfellow</c> from the package ZeroProofly.Longfellow, which sets this. To test
    /// without a phone, use <c>PretendProofs</c> from the package ZeroProofly.Testing, which works only with that package's <c>TestWallet</c>.
    /// </summary>
    public Func<IServiceProvider, IZeroKnowledgeProofs>? Proofs { get; set; }

    /// <summary>
    /// To sign with a key service instead of <c>ZeroProofly:Verifier:Key</c>. Its keys and certificates are not checked when the app starts, in case the service is
    /// briefly unreachable, so add the health check.
    /// </summary>
    public Func<IServiceProvider, IKeyRing>? Keys { get; set; }

    /// <summary>
    /// Trusts one issuer, for these facts only. Its public details come from the setting <c>ZeroProofly:Verifier:Issuers:{name}</c>: the text that the
    /// issuer gives you (<see cref="IssuerDescription.ToText"/>). Get that text in a way you trust, and again when the issuer changes its key.
    /// For many issuers, register an <see cref="Core.Trust.ITrustSource"/> instead.
    /// </summary>
    /// <param name="name">Your own name for the issuer.</param>
    public void Trust(string name, params MdocClaim[] facts)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(facts);
        if (facts.Length == 0) throw new ArgumentException("Name the facts that this issuer is trusted for.", nameof(facts));
        if (name.Contains(':')) throw new ArgumentException("A name cannot contain a colon.", nameof(name));
        if (!Trusted.TryAdd(name, [.. facts])) throw new ArgumentException($"{name} is already trusted. List all its facts together.", nameof(name));
    }

    /// <summary>
    /// Uses throwaway keys and in-memory storage for whatever is not set, and trusts an issuer in the same app. Set <see cref="Proofs"/> as well.
    /// The app does not start with this unless its environment is Development.
    /// </summary>
    public void UseDevelopmentDefaults() => IsDevelopment = true;
}
