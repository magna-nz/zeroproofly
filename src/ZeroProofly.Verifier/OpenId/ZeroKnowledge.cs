using ZeroProofly.Core;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>Checks the mathematics of zero-knowledge proofs, with a library of your choice. Safe to share between requests.</summary>
/// <remarks>Strangers can send bad proofs, and a check can need 200 MB, so limit how many run at once.</remarks>
public interface IZeroKnowledgeProofs
{
    /// <summary>
    /// The proof systems that wallets may use, best first. Only Longfellow for one fact, such as <c>longfellow-libzk-v1_7_1_4151_4096_8d07…</c>:
    /// the system, version, number of facts, two block sizes and the circuit's hash.
    /// </summary>
    IReadOnlyList<string> SystemIds { get; }

    /// <summary>Whether the proof holds for exactly these values. Return false for a bad proof. Throw only if it cannot be checked now.</summary>
    /// <remarks>Each call starts on a thread of its own, so it may block that one. What runs after an <c>await</c> shares the app's threads, so do not block there.</remarks>
    /// <param name="ct">Cancelled after 10 seconds. The answer then counts as not checked, even if this carries on.</param>
    Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default);
}

/// <summary>
/// What a proof must show: that the holder of <paramref name="IssuerKey"/> signed the claim as true, in a credential that was valid at
/// <paramref name="Timestamp"/>, for a device key that signed <paramref name="SessionTranscript"/>.
/// </summary>
/// <param name="SystemId">One of <see cref="IZeroKnowledgeProofs.SystemIds"/>.</param>
/// <param name="Timestamp">The text the wallet sent, already checked against the clock.</param>
/// <param name="IssuerKey">A trusted issuer's P-256 key: x and y, 32 bytes each.</param>
/// <param name="SessionTranscript">CBOR.</param>
public sealed record ZeroKnowledgeProof(string SystemId, MdocClaim Claim, string Timestamp, byte[] IssuerKey, byte[] SessionTranscript, byte[] Proof);
