using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;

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
    public void UseDevelopmentDefaults() => IsDevelopment = true;
}
