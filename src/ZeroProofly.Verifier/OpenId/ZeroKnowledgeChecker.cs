using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>Everything that a zero-knowledge proof does not cover, and then the proof.</summary>
internal static class ZeroKnowledgeChecker
{
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan CheckTime = TimeSpan.FromSeconds(10);

    /// <exception cref="FailedException"></exception>
    public static async Task<ProvedFact> CheckAsync(IZeroKnowledgeProofs proofs, ZeroKnowledgeResponse response, TrustSnapshot trusted, byte[] transcript, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (!response.IsTrue || !proofs.SystemIds.Contains(response.SystemId, StringComparer.Ordinal)) throw new FailedException(ProofFailure.ProfileViolation);
        var issuer = trusted.Issuers.FirstOrDefault(i => IsComplete(i) && i.AllowedClaims.Contains(response.Claim)
            && i.Issuer.Certificates.Any(c => c.AsSpan().SequenceEqual(response.CertificateDer)))
            // Without the broken entry, nobody can say that the issuer is not trusted.
            ?? throw new FailedException(trusted.Issuers.All(IsComplete) ? ProofFailure.UntrustedIssuer : ProofFailure.TrustUnavailable);
        if (!IsInUse(trusted, issuer, response.CertificateDer, now)) throw new FailedException(ProofFailure.UntrustedIssuer);
        if ((response.Time - now).Duration() > ClockAllowance) throw new FailedException(ProofFailure.NotValidNow);

        var publicKey = Certificates.Read(response.CertificateDer).PublicKey;
        var proof = new ZeroKnowledgeProof(response.SystemId, response.Claim, response.Timestamp, publicKey, transcript, response.Proof);
        return await HoldsAsync(proofs, proof, clock, ct).ConfigureAwait(false) ? new ProvedFact(response.Claim, issuer.Issuer.IssuerId) : throw new FailedException(ProofFailure.InvalidProof);
    }

    /// <summary>An app's own trust source may leave something out. That must not stop the other issuers, and is not the wallet's fault.</summary>
    private static bool IsComplete(TrustedIssuer? issuer) => issuer is { AllowedClaims: not null, Issuer: { IssuerId: not null, Certificates: not null } };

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
            if (!TrustList.SharesKey(issuer, trusted.Issuers) && trusted.Issuers.Count(i => i?.Issuer?.IssuerId == issuer.Issuer.IssuerId) == 1)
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
