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

/// <summary>One fact's answer: a proof, or a credential without one.</summary>
internal sealed record AnsweredFact(MdocClaim Claim, ZeroKnowledgeResponse? Proof, PlainDocument? Plain);

/// <summary>The checks of section 7, steps 2 to 9, in that order. Credentials without a proof are checked as section 13 says, and only where the request allowed them.</summary>
/// <param name="used">Where credentials shown without a proof are remembered. Without it, they are refused.</param>
internal sealed class AnswerChecker(ITrustSource trust, TimeProvider clock, IZeroKnowledgeProofs proofs, UsedCredentials? used = null)
{
    /// <summary>For an answer over OpenID4VP. Never throws for something in the answer, whatever it holds.</summary>
    /// <param name="plainOnly">For the EU's profile of OpenID4VP, which asks for credentials without a proof, and allows nothing else.</param>
    public Task<ProofResult> CheckTokenAsync(ProofPolicy policy, byte[] transcript, JsonElement? vpToken, bool relayProtected, CancellationToken ct, bool plainOnly = false) =>
        CheckAsync(() => ReadToken(policy, vpToken, plainOnly), transcript, relayProtected, ct);

    /// <summary>For an answer over <c>org-iso-mdoc</c>. Never throws for something in the answer, whatever it holds.</summary>
    /// <param name="allowPlain">The request said that a credential without a proof would do (<c>zkRequired</c> false).</param>
    public Task<ProofResult> CheckIsoAsync(ProofPolicy policy, byte[] transcript, byte[] response, bool relayProtected, CancellationToken ct, bool allowPlain = false) =>
        CheckAsync(() => ReadIso(policy.Groups[0], response, allowPlain), transcript, relayProtected, ct);

    private async Task<ProofResult> CheckAsync(Func<List<AnsweredFact>> read, byte[] transcript, bool relayProtected, CancellationToken ct)
    {
        try
        {
            var answers = read();
            var trusted = await GetTrustAsync(ct).ConfigureAwait(false);
            // Together, so that two facts take no longer than one before they are given up.
            var checkedFacts = await Task.WhenAll(answers.Select(a => a.Proof is { } proof
                ? ProveAsync(proof, trusted, transcript, ct)
                : PlainChecker.CheckAsync(a.Plain!, a.Claim, trusted, transcript, clock, ct))).ConfigureAwait(false);
            // Last, once every fact has passed, so that a refused answer uses up no credential.
            await PlainChecker.MarkUsedAsync(used, [.. checkedFacts.Select(f => f.Mark).OfType<UsedMark>()], ct).ConfigureAwait(false);
            return new ProofResult(ProofFailure.None, [.. checkedFacts.Select(f => f.Fact)], relayProtected);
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

    private async Task<(ProvedFact Fact, UsedMark? Mark)> ProveAsync(ZeroKnowledgeResponse proof, TrustSnapshot trusted, byte[] transcript, CancellationToken ct) =>
        (await ZeroKnowledgeChecker.CheckAsync(proofs, proof, trusted, transcript, clock, ct).ConfigureAwait(false), null);

    /// <summary>One proof for each fact that was asked for, in the same order.</summary>
    private static List<AnsweredFact> ReadToken(ProofPolicy policy, JsonElement? vpToken, bool plainOnly)
    {
        if (vpToken is not { ValueKind: JsonValueKind.Object } entries) throw new FailedException(ProofFailure.Malformed);
        var sent = entries.EnumerateObject().Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        var index = Array.FindIndex(SavedRequest.EntryIds(policy), sent.SetEquals);
        if (index < 0) throw new FailedException(ProofFailure.WrongClaim); // Not exactly the entries of one group.

        var answers = new List<AnsweredFact>();
        foreach (var (id, expected) in SavedRequest.EntryIds(policy)[index].Zip(policy.Groups[index]))
        {
            var list = entries.GetProperty(id);
            if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() == 0 || list.EnumerateArray().Any(e => e.ValueKind != JsonValueKind.String))
                throw new FailedException(ProofFailure.Malformed);
            if (list.GetArrayLength() > 1) throw new FailedException(ProofFailure.SeveralCredentials); // Never pick one, because we asked for one.
            AnsweredFact answer;
            try
            {
                var bytes = Base64Url.Decode(list[0].GetString()!);
                if (plainOnly)
                {
                    var (zk, plain) = ZeroKnowledgeResponse.ParseWithPlain(bytes, 1);
                    if (zk.Count > 0) throw new FailedException(ProofFailure.ProfileViolation); // Not what was asked for.
                    answer = new AnsweredFact(PlainChecker.Claim(plain[0]), null, plain[0]);
                }
                else
                {
                    var proof = ZeroKnowledgeResponse.Parse(bytes);
                    answer = new AnsweredFact(proof.Claim, proof, null);
                }
            }
            catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
            {
                throw new FailedException(ProofFailure.Malformed);
            }
            if (answer.Claim != expected) throw new FailedException(ProofFailure.WrongClaim);
            answers.Add(answer);
        }
        return answers;
    }

    /// <summary>The same. The answers may come in any order, and each proof may say which request it answers.</summary>
    private static List<AnsweredFact> ReadIso(IReadOnlyList<MdocClaim> asked, byte[] response, bool allowPlain)
    {
        var sent = new List<AnsweredFact>();
        try
        {
            if (allowPlain)
            {
                var (proofs, plain) = ZeroKnowledgeResponse.ParseWithPlain(response, asked.Count);
                sent.AddRange(proofs.Select(p => new AnsweredFact(p.Claim, p, null)));
                sent.AddRange(plain.Select(p => new AnsweredFact(PlainChecker.Claim(p), null, p)));
            }
            else
            {
                sent.AddRange(ZeroKnowledgeResponse.ParseAll(response, asked.Count).Select(p => new AnsweredFact(p.Claim, p, null)));
            }
        }
        catch (MalformedMdocException)
        {
            throw new FailedException(ProofFailure.Malformed);
        }
        // The parser allows no more than were asked for, and every one must be there, so there is nothing else.
        var answers = asked.Select(claim => sent.FirstOrDefault(r => r.Claim == claim) ?? throw new FailedException(ProofFailure.WrongClaim)).ToList();
        if (answers.Where((r, i) => r.Proof?.RequestId is { } id && id != i).Any()) throw new FailedException(ProofFailure.Malformed);
        return answers;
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
