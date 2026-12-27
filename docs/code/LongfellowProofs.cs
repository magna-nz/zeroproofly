using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.Core.Mdoc.Zk;
using ZeroProofly.Verifier.OpenId;

namespace Docs;

/// <summary>Checks real proofs, on Linux x64 only.</summary>
public sealed class LongfellowProofs : IZeroKnowledgeProofs, IDisposable
{
    private static readonly byte[] True = [0xf5]; // "true" in CBOR.

    // Each check that runs at the same time can need 200 MB. The others wait.
    private readonly LongfellowProofVerifier _verifier = new(maxConcurrentProofs: 2);

    public LongfellowProofs() => SystemIds = [.. _verifier.SystemIds.Reverse()]; // Newest first.

    public IReadOnlyList<string> SystemIds { get; }

    public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) =>
        _verifier.VerifyAsync(new ZkProofRequest
        {
            ZkSystemId = proof.SystemId,
            CircuitHash = proof.SystemId[(proof.SystemId.LastIndexOf('_') + 1)..],
            DocType = proof.Claim.DocType,
            Timestamp = proof.Timestamp,
            SessionTranscript = proof.SessionTranscript,
            IssuerKeyX = proof.IssuerKey[..32],
            IssuerKeyY = proof.IssuerKey[32..],
            Disclosures = [new ZkDisclosure(proof.Claim.Namespace, proof.Claim.Element, True)],
            Proof = proof.Proof,
        }, ct);

    public void Dispose() => _verifier.Dispose();
}
