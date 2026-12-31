using System.Globalization;
using System.Security.Cryptography;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>Everything that a zero-knowledge proof does not cover, and then the proof.</summary>
internal static class ZeroKnowledgeChecker
{
    internal static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan CheckTime = TimeSpan.FromSeconds(10);

    /// <exception cref="FailedException"></exception>
    public static async Task<ProvedFact> CheckAsync(IZeroKnowledgeProofs proofs, ZeroKnowledgeResponse response, TrustSnapshot trusted, byte[] transcript, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (!response.IsTrue || !proofs.SystemIds.Contains(response.SystemId, StringComparer.Ordinal)) throw new FailedException(ProofFailure.ProfileViolation);
        var issuer = trusted.Issuers.FirstOrDefault(i => IsComplete(i) && Allows(i.AllowedClaims, response.Claim) && Lists(i, response.CertificateDer));
        if (issuer is null)
        {
            // Without the broken entry, nobody can say that the issuer is not trusted.
            var broken = !trusted.Issuers.All(IsComplete);
            // A certificate of our own issuers is never also one of an authority's.
            if (trusted.Issuers.Any(i => IsComplete(i) && Lists(i, response.CertificateDer))) throw new FailedException(broken ? ProofFailure.TrustUnavailable : ProofFailure.UntrustedIssuer);
            if (trusted.AuthorityIssuers is not { Count: > 0 }) throw NoAuthority(trusted, response.CertificateDer, response.Claim, now, broken);
            return await CheckFromAuthorityAsync(proofs, response, trusted, transcript, clock, now, broken, ct).ConfigureAwait(false);
        }
        if (!IsInUse(trusted, issuer, response.CertificateDer, now)) throw new FailedException(ProofFailure.UntrustedIssuer);
        if ((response.Time - now).Duration() > ClockAllowance) throw new FailedException(ProofFailure.NotValidNow);

        var publicKey = Certificates.Read(response.CertificateDer).PublicKey;
        var proof = new ZeroKnowledgeProof(response.SystemId, response.Claim, response.Timestamp, publicKey, transcript, response.Proof);
        return await HoldsAsync(proofs, proof, clock, ct).ConfigureAwait(false) ? new ProvedFact(response.Claim, issuer.Issuer.IssuerId) : throw new FailedException(ProofFailure.InvalidProof);
    }

    /// <summary>
    /// Why a certificate that none of our own issuers lists is refused when no issuer with an authority is trusted. Without their list, nobody can say that the
    /// issuer is not trusted, unless no such list could ever vouch for this certificate or this fact.
    /// </summary>
    /// <param name="broken">Whether an entry of our own issuers is broken.</param>
    internal static FailedException NoAuthority(TrustSnapshot trusted, byte[] certificate, MdocClaim claim, DateTimeOffset now, bool broken) =>
        new(broken || (trusted.AuthoritiesUnavailable && AuthorityTrust.IsEuAge(claim) && AuthorityCertificates.CouldBeVouchedFor(certificate, now))
            ? ProofFailure.TrustUnavailable : ProofFailure.UntrustedIssuer);

    /// <summary>Section 4's rules for an issuer whose document signing certificates come from an authority, then everything that a proof needs.</summary>
    /// <exception cref="FailedException"></exception>
    /// <param name="broken">Whether an entry of our own issuers is broken.</param>
    private static async Task<ProvedFact> CheckFromAuthorityAsync(IZeroKnowledgeProofs proofs, ZeroKnowledgeResponse response, TrustSnapshot trusted, byte[] transcript, TimeProvider clock, DateTimeOffset now, bool broken, CancellationToken ct)
    {
        var checks = trusted.AuthorityChecks ?? throw new FailedException(ProofFailure.TrustUnavailable);
        AuthorityCertificate signer;
        try
        {
            signer = AuthorityCertificates.Read(response.CertificateDer);
        }
        catch (FormatException)
        {
            throw new FailedException(ProofFailure.UntrustedIssuer); // Nobody could have listed it.
        }

        var (issuer, anchor) = FindAuthority(trusted, signer, now, broken);
        if (!AuthorityTrust.IsEuAge(response.Claim) || !Allows(issuer.AllowedClaims, response.Claim)) throw new FailedException(ProofFailure.UntrustedIssuer);
        await RequireNotRevokedAsync(checks, issuer, signer, anchor, ct).ConfigureAwait(false);
        if ((response.Time - now).Duration() > ClockAllowance) throw new FailedException(ProofFailure.NotValidNow);

        var proof = new ZeroKnowledgeProof(response.SystemId, response.Claim, response.Timestamp, [.. signer.PublicKey!], transcript, response.Proof);
        if (!await HoldsAsync(proofs, proof, clock, ct).ConfigureAwait(false)) throw new FailedException(ProofFailure.InvalidProof);
        // Only after the mathematics, so that only certificates that really signed a credential are counted.
        await CountAsync(checks, issuer, signer, now, ct).ConfigureAwait(false);
        return new ProvedFact(response.Claim, issuer.IssuerId);
    }

    /// <summary>The one authority's issuer that vouches for this certificate, and the anchor that does.</summary>
    /// <param name="broken">Whether an entry of our own issuers is broken. Broken entries are left out, as section 4 says, but then nobody can say that the issuer is not trusted.</param>
    /// <exception cref="FailedException"></exception>
    internal static (AuthorityIssuer Issuer, AuthorityCertificate Anchor) FindAuthority(TrustSnapshot trusted, AuthorityCertificate signer, DateTimeOffset now, bool broken)
    {
        var vouching = new List<(AuthorityIssuer, AuthorityCertificate)>();
        foreach (var issuer in trusted.AuthorityIssuers)
        {
            try
            {
                // From an app's own trust source, so anything may be missing.
                if (issuer is not { IssuerId: not null, AllowedClaims: not null, Anchors: not null } || issuer.Anchors.Any(a => a is null))
                    throw new FormatException("An authority's issuer is incomplete.");
                // An authority first, so that a revocation check is told who signed it. Then by their bytes, such as for a renewed authority with the
                // same key and name, so that the order of the anchors never matters.
                var anchor = AuthorityTrust.RequireAllowed(issuer).Where(a => AuthorityCertificates.Vouches(a, signer, now))
                    .OrderByDescending(a => a.IsAuthority).ThenBy(a => a.Der, ByteOrder).FirstOrDefault();
                if (anchor is not null) vouching.Add((issuer, anchor));
            }
            catch (Exception)
            {
                broken = true;
            }
        }
        if (vouching.Count == 0) throw new FailedException(broken ? ProofFailure.TrustUnavailable : ProofFailure.UntrustedIssuer);
        // Then the fact would count as either issuer's. The list is wrong, not the wallet.
        if (vouching.Count > 1) throw new FailedException(ProofFailure.TrustUnavailable);
        var found = vouching[0];
        var id = found.Item1.IssuerId;
        if (trusted.AuthorityIssuers.Count(i => i?.IssuerId == id) != 1 || trusted.Issuers.Any(i => i?.Issuer?.IssuerId == id)
            || trusted.Issuers.Any(i => (i?.Issuer?.Certificates ?? []).Any(c => c is not null && HasKey(c, signer.PublicKey!))))
            throw new FailedException(ProofFailure.TrustUnavailable);
        return found;

        static bool HasKey(byte[] der, byte[] key)
        {
            try
            {
                return der.AsSpan().IndexOf(key) >= 0 && Certificates.Read(der).PublicKey.AsSpan().SequenceEqual(key);
            }
            catch (FormatException)
            {
                return false; // No proof can use it.
            }
        }
    }

    /// <summary>Revoked is refused. Unknown, such as a list that cannot be fetched, is accepted with a warning, as the EU says, unless the verifier says otherwise.</summary>
    /// <exception cref="FailedException"></exception>
    internal static async Task RequireNotRevokedAsync(AuthorityChecks checks, AuthorityIssuer issuer, AuthorityCertificate signer, AuthorityCertificate anchor, CancellationToken ct)
    {
        RevocationStatus status;
        try
        {
            status = checks.Revocation is { } revocation
                ? await revocation.CheckAsync([.. signer.Der], anchor.IsAuthority ? [.. anchor.Der] : null, ct).ConfigureAwait(false)
                : RevocationStatus.Unknown;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            status = RevocationStatus.Unknown;
        }
        switch (status)
        {
            case RevocationStatus.NotRevoked:
                return;
            case RevocationStatus.Revoked:
                throw new FailedException(ProofFailure.UntrustedIssuer);
            case RevocationStatus.Unknown:
                Warn(checks, $"Whether a certificate of {issuer.IssuerId} is revoked is unknown{(checks.RefuseUnknownRevocation ? ", so its proof was refused" : "")}. The SHA-256 of its signed part: {Hash(signer)}.");
                if (checks.RefuseUnknownRevocation) throw new FailedException(ProofFailure.TrustUnavailable);
                return;
            default:
                throw new FailedException(ProofFailure.TrustUnavailable); // Not a status.
        }
    }

    /// <summary>
    /// An issuer with an authority could give each person a certificate of their own, which every verifier would then see. So the new ones that each issuer
    /// uses are counted in the store, by hashes of the issuer and the certificate. Nothing about the visitor is kept, and each time is rounded up to a day.
    /// Each new certificate takes a slot for the window, also above the limit, up to <see cref="ExtraSlots"/> more, so that the count stays right as
    /// slots end at different times.
    /// </summary>
    /// <exception cref="FailedException"></exception>
    internal static async Task CountAsync(AuthorityChecks checks, AuthorityIssuer issuer, AuthorityCertificate signer, DateTimeOffset now, CancellationToken ct)
    {
        // Its signed part, not all of it: anyone can write an ECDSA signature again as (r, n - s), which gives other bytes for the same certificate.
        var certificate = SHA256.HashData(signer.SignedPart);
        var known = StoreKey.Hash("zeroproofly-authority-certificate", issuer.IssuerId, Convert.ToHexString(certificate));
        try
        {
            if (await checks.Store.GetAsync(known, ct).ConfigureAwait(false) is not null) return;

            var limit = checks.NewCertificateLimit;
            var slots = limit + ExtraSlots;
            var owner = StoreKey.Hash("zeroproofly-authority-new", issuer.IssuerId);
            // All of them first, so that a certificate that another server, or an earlier try that then failed, already counted is not counted twice.
            var (others, counted, free) = (0, false, new List<byte[]>());
            for (var slot = 0; slot < slots; slot++)
            {
                var key = StoreKey.Hash("zeroproofly-authority-new", issuer.IssuerId, slot.ToString(CultureInfo.InvariantCulture));
                var held = await checks.Store.GetAsync(key, ct).ConfigureAwait(false);
                if (held is null) free.Add(key);
                else if (held.AsSpan().SequenceEqual(certificate)) counted = true;
                else others++;
            }

            if (!counted)
            {
                if (others >= limit) ReportAboveLimit();
                var expiresAt = NextDay(now + checks.NewCertificateWindow);
                // An entry is never dropped for its owner's limit, which is the number of slots. With every slot taken, the count stays above the limit.
                foreach (var key in free)
                {
                    if (await checks.Store.TryAddAsync(owner, key, certificate, expiresAt, slots, ct).ConfigureAwait(false)
                        || (await checks.Store.GetAsync(key, ct).ConfigureAwait(false))?.AsSpan().SequenceEqual(certificate) == true) // Another server, at the same moment.
                        break;
                    // Another certificate took it after the slots were read, so it counts too. Otherwise several at the same moment could all pass the limit.
                    if (++others == limit) ReportAboveLimit();
                }
            }
            // Kept for a day after the certificate ends, as it is still valid at its last second.
            await checks.Store.TryAddAsync(known, known, [1], KnownUntil(signer.NotAfter), ownerLimit: 1, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not FailedException && !ct.IsCancellationRequested)
        {
            Warn(checks, $"New certificates of {issuer.IssuerId} could not be counted{(checks.BlockAboveLimit ? ", so its proof was refused" : "")}: {e.GetType().Name}.");
            if (checks.BlockAboveLimit) throw new FailedException(ProofFailure.TrustUnavailable);
        }

        void ReportAboveLimit()
        {
            Warn(checks, $"{issuer.IssuerId} used more than {checks.NewCertificateLimit} new certificates in {checks.NewCertificateWindow.TotalDays:0} days, which could mark people{(checks.BlockAboveLimit ? ", so its proof was refused" : "")}. The SHA-256 of the new one's signed part: {Hash(signer)}.");
            // Not counted, and refused again, until a slot ends.
            if (checks.BlockAboveLimit) throw new FailedException(ProofFailure.UntrustedIssuer);
        }
    }

    /// <summary>Slots beyond the limit, so that certificates above it are counted too.</summary>
    private const int ExtraSlots = 16;

    private static readonly Comparer<byte[]> ByteOrder = Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b));

    /// <summary>The latest whole day that a time can have.</summary>
    private static readonly DateTimeOffset LastDay = new(DateTime.MaxValue.Date, TimeSpan.Zero);

    /// <summary>A day after the day that the certificate ends, or the latest day there is, for a certificate that never ends.</summary>
    private static DateTimeOffset KnownUntil(DateTimeOffset notAfter) => notAfter < LastDay.AddDays(-2) ? NextDay(notAfter).AddDays(1) : LastDay;

    private static DateTimeOffset NextDay(DateTimeOffset time)
    {
        var day = new DateTimeOffset(time.UtcDateTime.Date, TimeSpan.Zero);
        return day < time ? day.AddDays(1) : day;
    }

    private static string Hash(AuthorityCertificate certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.SignedPart));

    private static void Warn(AuthorityChecks checks, string message)
    {
        try
        {
            checks.Warn?.Invoke(message);
        }
        catch (Exception)
        {
            // A failing log must not decide a proof.
        }
    }

    /// <summary>Exactly, whatever comparer the app's own set has.</summary>
    internal static bool Allows(IEnumerable<MdocClaim?> allowed, MdocClaim claim) => allowed.Any(c => c == claim);

    internal static bool Lists(TrustedIssuer issuer, byte[] certificate) => issuer.Issuer.Certificates.Any(c => c.AsSpan().SequenceEqual(certificate));

    /// <summary>An app's own trust source may leave something out. That must not stop the other issuers, and is not the wallet's fault.</summary>
    internal static bool IsComplete(TrustedIssuer? issuer) => issuer is { AllowedClaims: not null, Issuer: { IssuerId: not null, Certificates: not null } };

    /// <summary>
    /// Whether the issuer could have made a credential with this certificate that is still valid. The credential's own dates are hidden, so without this a
    /// stolen old key would work until its certificate ends, and an issuer could mark each person with a certificate of their own.
    /// </summary>
    /// <exception cref="FailedException">The trust list has something that must not be trusted. A list that this library reads is refused earlier.</exception>
    private static bool IsInUse(TrustSnapshot trusted, TrustedIssuer issuer, byte[] certificate, DateTimeOffset now)
    {
        try
        {
            TrustList.RequireProvable(issuer);
            // Also not under the same name as an authority's issuer, whose facts would then look like ours.
            if (!TrustList.SharesKey(issuer, trusted.Issuers) && trusted.Issuers.Count(i => i?.Issuer?.IssuerId == issuer.Issuer.IssuerId) == 1
                && !(trusted.AuthorityIssuers ?? []).Any(a => a?.IssuerId == issuer.Issuer.IssuerId))
                return issuer.Issuer.CouldBeInUse(certificate, now);
        }
        catch (Exception)
        {
            // Whatever is wrong with this issuer, such as a fact that is null, the app's own trust source put it there.
        }
        throw new FailedException(ProofFailure.TrustUnavailable);
    }

    private static async Task<bool> HoldsAsync(IZeroKnowledgeProofs proofs, ZeroKnowledgeProof proof, TimeProvider clock, CancellationToken ct)
    {
        var stop = new CancellationTokenSource();
        Task<bool>? check = null;
        try
        {
            // On a thread of its own, so that a check that never yields is given up too, and does not take one that answers the app's visitors.
            check = Task.Factory.StartNew(() => proofs.VerifyAsync(proof, stop.Token), stop.Token, TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach, TaskScheduler.Default).Unwrap();
            return await check.WaitAsync(CheckTime, clock, ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested) // Also if the computer has no thread left. That is not the wallet's fault.
        {
            throw new FailedException(ProofFailure.CheckUnavailable);
        }
        finally
        {
            // Only a check that was given up is told to stop. Nobody waits for it, so its errors end here and cannot reach the app.
            if (check is not null) Forget(check);
            if (check is { IsCompleted: false }) Forget(stop.CancelAsync());
        }
    }

    private static void Forget(Task task) => _ = task.ContinueWith(t => t.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
}
