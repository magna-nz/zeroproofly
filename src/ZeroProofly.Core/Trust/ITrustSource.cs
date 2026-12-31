using System.Collections.Frozen;

namespace ZeroProofly.Core.Trust;

public sealed class TrustUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>A wallet maker whose wallets issuers may give credentials to.</summary>
public sealed record WalletAttester(string Name, byte[] PublicKey);

/// <summary>Who is trusted, and for which facts. Anyone not in it is not trusted.</summary>
/// <param name="Issuers">Issuers with weekly certificates of their own (SPEC.md section 4).</param>
public sealed record TrustSnapshot(IReadOnlyList<TrustedIssuer> Issuers, IReadOnlyList<WalletAttester> WalletAttesters)
{
    /// <summary>Issuers whose document signing certificates come from an authority. Tried only for a certificate that no issuer in <see cref="Issuers"/> lists.</summary>
    public IReadOnlyList<AuthorityIssuer> AuthorityIssuers { get; init; } = [];

    /// <summary>Needed when <see cref="AuthorityIssuers"/> has any.</summary>
    public AuthorityChecks? AuthorityChecks { get; init; }

    /// <summary>
    /// The facts that issuers with an authority would be trusted for, if their list could be used now. Null if none is missing. Then
    /// <see cref="AuthorityIssuers"/> is empty, and nobody new is trusted. Only the reason changes for a certificate that such a list could have vouched for:
    /// <c>TrustUnavailable</c>, as nobody can say that its issuer is not trusted.
    /// </summary>
    internal IReadOnlySet<MdocClaim>? AuthoritiesUnavailableFor { get; init; }
}

/// <summary>Ask again for every use, so that a removed issuer stops being trusted.</summary>
/// <remarks>List each issuer once, with all its certificates and facts. Proofs from an issuer that is listed twice are refused.</remarks>
public interface ITrustSource
{
    /// <exception cref="TrustUnavailableException">There is no list that is still valid.</exception>
    ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
}

/// <summary>A fixed list given in code. Of the checks of <see cref="TrustList.Read"/>, it makes only the ones below.</summary>
public sealed class StaticTrustSource : ITrustSource
{
    private readonly TrustSnapshot _snapshot;

    /// <exception cref="ArgumentException">An issuer is listed twice, two issuers share a key, or there are authority issuers without <see cref="TrustSnapshot.AuthorityChecks"/>.</exception>
    /// <exception cref="FormatException">An issuer's certificate is not allowed, an issuer has facts of two document types or namespaces, or an authority's issuer has a fact that it may not state.</exception>
    public StaticTrustSource(TrustSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        // A copy, so that a later change to the caller's lists cannot get past these checks.
        snapshot = new TrustSnapshot(
            Array.AsReadOnly(snapshot.Issuers.Select(i => new TrustedIssuer(i.Issuer with { Certificates = Array.AsReadOnly(i.Issuer.Certificates.ToArray()) }, i.AllowedClaims.ToFrozenSet())).ToArray()),
            Array.AsReadOnly(snapshot.WalletAttesters.ToArray()))
        {
            AuthorityIssuers = Array.AsReadOnly((snapshot.AuthorityIssuers ?? []).Select(i =>
                new AuthorityIssuer(i.IssuerId, i.AllowedClaims.ToFrozenSet(), Array.AsReadOnly(i.Anchors.Select(a => (byte[])[.. a]).ToArray()))).ToArray()),
            AuthorityChecks = snapshot.AuthorityChecks,
        };
        // Which certificate is current can only be worked out from all of them together.
        var ids = snapshot.Issuers.Select(i => i.Issuer.IssuerId).Concat(snapshot.AuthorityIssuers.Select(i => i.IssuerId)).ToArray();
        if (ids.Distinct().Count() != ids.Length)
            throw new ArgumentException("An issuer is listed twice. Put all its certificates and facts in one entry.", nameof(snapshot));
        foreach (var issuer in snapshot.Issuers) TrustList.RequireProvable(issuer);
        if (TrustList.ShareKey(snapshot.Issuers)) throw new ArgumentException("Two issuers share a key.", nameof(snapshot));
        if (snapshot.AuthorityIssuers.Count > 0)
        {
            if (snapshot.AuthorityChecks is null) throw new ArgumentException("Issuers with an authority need AuthorityChecks.", nameof(snapshot));
            var anchorKeys = snapshot.AuthorityIssuers.SelectMany(i => AuthorityTrust.Keys(AuthorityTrust.RequireAllowed(i)));
            var ownKeys = snapshot.Issuers.SelectMany(i => i.Issuer.Certificates.Select(c => Convert.ToHexString(Crypto.Certificates.Read(c).PublicKey)).Distinct());
            var keys = anchorKeys.Concat(ownKeys).ToArray();
            if (keys.Distinct().Count() != keys.Length) throw new ArgumentException("Two issuers share a key.", nameof(snapshot));
        }
        _snapshot = snapshot;
    }

    public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(_snapshot);
}
