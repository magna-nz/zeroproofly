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
    /// <summary>For an answer over OpenID4VP. Never throws for something in the answer, whatever it holds.</summary>
    public Task<ProofResult> CheckTokenAsync(ProofPolicy policy, byte[] transcript, JsonElement? vpToken, bool relayProtected, CancellationToken ct) =>
        CheckAsync(() => ReadToken(policy, vpToken), transcript, relayProtected, ct);

    /// <summary>For an answer over <c>org-iso-mdoc</c>. Never throws for something in the answer, whatever it holds.</summary>
    public Task<ProofResult> CheckIsoAsync(ProofPolicy policy, byte[] transcript, byte[] response, bool relayProtected, CancellationToken ct) =>
        CheckAsync(() => ReadIso(policy.Groups[0], response), transcript, relayProtected, ct);

    private async Task<ProofResult> CheckAsync(Func<List<ZeroKnowledgeResponse>> read, byte[] transcript, bool relayProtected, CancellationToken ct)
    {
        try
        {
            var responses = read();
            var trusted = await GetTrustAsync(ct).ConfigureAwait(false);
            // Together, so that two facts take no longer than one before they are given up.
            var facts = await Task.WhenAll(responses.Select(r => ZeroKnowledgeChecker.CheckAsync(proofs, r, trusted, transcript, clock, ct))).ConfigureAwait(false);
            return new ProofResult(ProofFailure.None, facts, relayProtected);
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

    /// <summary>One proof for each fact that was asked for, in the same order.</summary>
    private static List<ZeroKnowledgeResponse> ReadToken(ProofPolicy policy, JsonElement? vpToken)
    {
        if (vpToken is not { ValueKind: JsonValueKind.Object } entries) throw new FailedException(ProofFailure.Malformed);
        var sent = entries.EnumerateObject().Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        var index = Array.FindIndex(SavedRequest.EntryIds(policy), sent.SetEquals);
        if (index < 0) throw new FailedException(ProofFailure.WrongClaim); // Not exactly the entries of one group.

        var responses = new List<ZeroKnowledgeResponse>();
        foreach (var (id, expected) in SavedRequest.EntryIds(policy)[index].Zip(policy.Groups[index]))
        {
            var list = entries.GetProperty(id);
            if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() != 1 || list[0].ValueKind != JsonValueKind.String)
                throw new FailedException(ProofFailure.Malformed);
            try
            {
                responses.Add(ZeroKnowledgeResponse.Parse(Base64Url.Decode(list[0].GetString()!)));
            }
            catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
            {
                throw new FailedException(ProofFailure.Malformed);
            }
            if (responses[^1].Claim != expected) throw new FailedException(ProofFailure.WrongClaim);
        }
        return responses;
    }

    /// <summary>The same. The proofs may come in any order, and each may say which request it answers.</summary>
    private static List<ZeroKnowledgeResponse> ReadIso(IReadOnlyList<MdocClaim> asked, byte[] response)
    {
        IReadOnlyList<ZeroKnowledgeResponse> sent;
        try
        {
            sent = ZeroKnowledgeResponse.ParseAll(response, asked.Count);
        }
        catch (MalformedMdocException)
        {
            throw new FailedException(ProofFailure.Malformed);
        }
        // The parser allows no more than were asked for, and every one must be there, so there is nothing else.
        var responses = asked.Select(claim => sent.FirstOrDefault(r => r.Claim == claim) ?? throw new FailedException(ProofFailure.WrongClaim)).ToList();
        if (responses.Where((r, i) => r.RequestId is { } id && id != i).Any()) throw new FailedException(ProofFailure.Malformed);
        return responses;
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
