using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>Thrown and caught inside the checks.</summary>
internal sealed class FailedException(ProofFailure failure) : Exception
{
    public ProofFailure Failure { get; } = failure;
}

/// <summary>The checks of section 7, steps 2 to 9, in that order.</summary>
internal sealed class AnswerChecker(ITrustSource trust, TimeProvider clock, IZeroKnowledgeProofs proofs)
{
    /// <summary>Never throws for something in the answer, whatever it holds.</summary>
    public async Task<ProofResult> CheckAsync(SavedRequest request, JsonElement? vpToken, CancellationToken ct)
    {
        var relayProtected = request.Flow == ProofFlow.SameDevice;
        try
        {
            return new ProofResult(ProofFailure.None, await ProveAsync(request, vpToken, ct).ConfigureAwait(false), relayProtected);
        }
        catch (FailedException e)
        {
            return new ProofResult(e.Failure, [], relayProtected);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new ProofResult(ProofFailure.Malformed, [], relayProtected); // Whatever went wrong, it is not a proof.
        }
    }

    private async Task<IReadOnlyList<ProvedFact>> ProveAsync(SavedRequest request, JsonElement? vpToken, CancellationToken ct)
    {
        var responses = new List<ZeroKnowledgeResponse>();
        foreach (var (expected, bytes) in ReadEntries(request.Policy, vpToken))
        {
            try
            {
                responses.Add(ZeroKnowledgeResponse.Parse(bytes));
            }
            catch (MalformedMdocException)
            {
                throw new FailedException(ProofFailure.Malformed);
            }
            if (responses[^1].Claim != expected) throw new FailedException(ProofFailure.WrongClaim);
        }

        var trusted = await GetTrustAsync(ct).ConfigureAwait(false);
        var transcript = request.SessionTranscript();
        // Together, so that two facts take no longer than one before they are given up.
        return await Task.WhenAll(responses.Select(r => ZeroKnowledgeChecker.CheckAsync(proofs, r, trusted, transcript, clock, ct))).ConfigureAwait(false);
    }

    /// <summary>The claim that each entry was asked for, and what was sent for it.</summary>
    private static IEnumerable<(MdocClaim Expected, byte[] Response)> ReadEntries(ProofPolicy policy, JsonElement? vpToken)
    {
        if (vpToken is not { ValueKind: JsonValueKind.Object } entries) throw new FailedException(ProofFailure.Malformed);
        var sent = entries.EnumerateObject().Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        var index = Array.FindIndex(SavedRequest.EntryIds(policy), sent.SetEquals);
        if (index < 0) throw new FailedException(ProofFailure.WrongClaim); // Not exactly the entries of one group.

        foreach (var (id, expected) in SavedRequest.EntryIds(policy)[index].Zip(policy.Groups[index]))
        {
            var list = entries.GetProperty(id);
            if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() != 1 || list[0].ValueKind != JsonValueKind.String)
                throw new FailedException(ProofFailure.Malformed);

            byte[] response;
            try
            {
                response = Base64Url.Decode(list[0].GetString()!);
            }
            catch (MalformedJoseException)
            {
                throw new FailedException(ProofFailure.Malformed);
            }
            yield return (expected, response);
        }
    }

    private async Task<TrustSnapshot> GetTrustAsync(CancellationToken ct)
    {
        try
        {
            // An app's own trust source may give nothing. That is not the wallet's fault.
            return await trust.GetAsync(ct).ConfigureAwait(false) is { Issuers: not null } trusted ? trusted : throw new FailedException(ProofFailure.TrustUnavailable);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            throw new FailedException(ProofFailure.TrustUnavailable);
        }
    }
}
