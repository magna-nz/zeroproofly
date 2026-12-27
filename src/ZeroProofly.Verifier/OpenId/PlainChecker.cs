using System.Security.Cryptography;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>Where a site remembers the credentials that were shown without a proof, which the EU calls single-use.</summary>
/// <param name="Scope">Keeps one site's marks apart from another's in a shared store.</param>
internal sealed record UsedCredentials(ITransactionStore Store, string Scope);

/// <summary>A credential to mark used once its answer has passed.</summary>
/// <param name="Credential">The SHA-256 of the bytes that its issuer signed, in hex.</param>
internal sealed record UsedMark(string Credential, DateTimeOffset Until);

/// <summary>
/// A credential shown without a proof, from an issuer with an authority only (SPEC.md section 13). The site then sees the credential, so everything that a proof
/// would show is checked here instead, and the credential is never kept.
/// </summary>
internal static class PlainChecker
{
    private const int MinRandomSize = 16; // ISO 18013-5's least.

    /// <summary>The one fact that it shows, as the wallet states it.</summary>
    /// <exception cref="FailedException">It shows more or less than one.</exception>
    public static MdocClaim Claim(PlainDocument document)
    {
        var credential = document.IssuerSigned;
        if (credential.NamespaceCount != 1 || credential.Items.Count != 1) throw new FailedException(ProofFailure.ProfileViolation); // Anything more tells the site more.
        return new MdocClaim(document.DocType, credential.Items[0].Namespace, credential.Items[0].Element);
    }

    /// <summary>Every check but the mark of a second use, which <see cref="MarkUsedAsync"/> makes only once the whole answer has passed. The mark is never null.</summary>
    /// <param name="asked">Already the same as <see cref="Claim"/>.</param>
    /// <param name="transcript">Of our saved request.</param>
    /// <exception cref="FailedException"></exception>
    public static async Task<(ProvedFact Fact, UsedMark? Mark)> CheckAsync(PlainDocument document, MdocClaim asked, TrustSnapshot trusted, byte[] transcript, TimeProvider clock, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var credential = document.IssuerSigned;
        RequireProfile(document, asked);

        // ZeroProofly's own issuers' credentials are never shown, because their certificates and dates could mark people.
        var certificate = credential.CertificateDer;
        var broken = !trusted.Issuers.All(ZeroKnowledgeChecker.IsComplete);
        if (trusted.Issuers.Any(i => ZeroKnowledgeChecker.IsComplete(i) && ZeroKnowledgeChecker.Lists(i, certificate))) throw new FailedException(ProofFailure.ProfileViolation);
        if (trusted.AuthorityIssuers is not { Count: > 0 }) throw new FailedException(broken ? ProofFailure.TrustUnavailable : ProofFailure.UntrustedIssuer);
        var checks = trusted.AuthorityChecks ?? throw new FailedException(ProofFailure.TrustUnavailable);
        AuthorityCertificate signer;
        try
        {
            signer = AuthorityCertificates.Read(certificate);
        }
        catch (FormatException)
        {
            throw new FailedException(ProofFailure.UntrustedIssuer); // Nobody could have listed it.
        }
        var (issuer, anchor) = ZeroKnowledgeChecker.FindAuthority(trusted, signer, now, broken);
        if (!AuthorityTrust.IsEuAge(asked) || !ZeroKnowledgeChecker.Allows(issuer.AllowedClaims, asked)) throw new FailedException(ProofFailure.UntrustedIssuer);
        await ZeroKnowledgeChecker.RequireNotRevokedAsync(checks, issuer, signer, anchor, ct).ConfigureAwait(false);

        var validity = credential.Validity;
        var allowance = ZeroKnowledgeChecker.ClockAllowance;
        if (now + allowance < validity.ValidFrom || now - allowance > validity.ValidUntil) throw new FailedException(ProofFailure.NotValidNow);

        // Over the received bytes: the issuer's signature and the digest of the one element, then the device's signature over our own transcript.
        if (!credential.VerifyIssuer([.. signer.PublicKey!]) || !document.VerifyDevice(transcript)) throw new FailedException(ProofFailure.InvalidProof);

        // Only after every check, as for a proof, so that only certificates that really signed a credential are counted. A certificate is counted once,
        // however often it is seen, so a credential that is then refused as used costs nothing.
        await ZeroKnowledgeChecker.CountAsync(checks, issuer, signer, now, ct).ConfigureAwait(false);
        return (new ProvedFact(asked, issuer.IssuerId), Mark(credential, signer, validity));
    }

    /// <summary>
    /// Marks every credential of an answer used, the last step, once every fact of it has passed: a credential is not used up by an answer that was refused.
    /// The same credential twice in one answer, for two of its elements, is one use.
    /// </summary>
    /// <exception cref="FailedException">Any one was used before, or a mark could not be made. Marks already made then stay, which refuses no more than a
    /// second use.</exception>
    public static async Task MarkUsedAsync(UsedCredentials? used, IReadOnlyCollection<UsedMark> marks, CancellationToken ct)
    {
        if (marks.Count == 0) return;
        if (used is null) throw new FailedException(ProofFailure.CheckUnavailable);
        foreach (var mark in marks.DistinctBy(m => m.Credential))
        {
            var key = StoreKey.Hash("zeroproofly-verifier", used.Scope, "used-credential", mark.Credential);
            bool isNew;
            try
            {
                isNew = await used.Store.TryMarkUsedAsync(key, mark.Until, ct).ConfigureAwait(false);
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                throw new FailedException(ProofFailure.CheckUnavailable); // Without the mark, a second use could not be noticed.
            }
            if (!isNew) throw new FailedException(ProofFailure.AlreadyUsed);
        }
    }

    /// <summary>What the EU's profile allows, and nothing else that could tell the site more.</summary>
    private static void RequireProfile(PlainDocument document, MdocClaim asked)
    {
        var credential = document.IssuerSigned;
        var item = credential.Items.Count == 1 ? credential.Items[0] : throw new FailedException(ProofFailure.ProfileViolation);
        var isAllowed = document.UnknownFields.Count == 0 && !document.UsesMac && document.HasDetachedEs256Signature && document.HasNoDeviceElements
            && credential.DocType == document.DocType && credential.DocType == asked.DocType && item.Namespace == asked.Namespace && item.Element == asked.Element
            && item.Value is true && item.Random.Length >= MinRandomSize
            && credential.MsoVersion == "1.0" && credential.DigestAlgorithm == "SHA-256" && credential.IssuerAlgorithm == P256.CoseAlgorithm
            && credential.DeviceKeyType == 2 && credential.DeviceKeyCurve == 1
            && credential.Validity.ValidFrom <= credential.Validity.ValidUntil;
        if (!isAllowed) throw new FailedException(ProofFailure.ProfileViolation);
    }

    /// <summary>
    /// A second use of the same credential is refused. It is known by the bytes that its issuer signed, which differ for every credential, and are kept only as a
    /// hash until it ends, or its certificate does if that is sooner.
    /// </summary>
    private static UsedMark Mark(IssuerSigned credential, AuthorityCertificate signer, ValidityPeriod validity)
    {
        var end = validity.ValidUntil < signer.NotAfter ? validity.ValidUntil : signer.NotAfter;
        var until = end > DateTimeOffset.MaxValue - ZeroKnowledgeChecker.ClockAllowance ? DateTimeOffset.MaxValue : end + ZeroKnowledgeChecker.ClockAllowance;
        return new UsedMark(Convert.ToHexString(SHA256.HashData(credential.SignedPayload)), until);
    }
}
