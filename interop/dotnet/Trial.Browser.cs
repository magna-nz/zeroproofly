using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Interop;

/// <summary>The same through the browser's Digital Credentials API. Multipaz does what it does on a phone. There is no browser: the origin is what one would say.</summary>
internal sealed partial class Trial
{
    private const string Iso = "org-iso-mdoc", Signed = "openid4vp-v1-signed";
    private static readonly string[] Both = [Iso, Signed];

    private async Task BrowserAsync(OpenIdVerifier shop, OpenIdVerifier plain)
    {
        foreach (var protocol in Both)
        {
            var before = proofs.Asked.Count;
            var first = await AnswerAsync(shop, "ann", Age, protocol);
            var asked = proofs.Asked.Skip(before).ToArray();
            Check($"ZeroProofly.Longfellow checks the proof, and it holds for this request only, {protocol}", first.Result.IsValid && asked.Length == 1 && await proofs.HoldsAsync(asked[0])
                && !await proofs.HoldsAsync(asked[0] with { SessionTranscript = [.. asked[0].SessionTranscript[..^1], (byte)(asked[0].SessionTranscript[^1] ^ 1)] }), first.Reply, first.Result);
            foreach (var (name, policy, fact, host) in new[] { ("over 18", Age, Over18, AgeHost), ("club member", Club, Member, ClubHost) })
            {
                var (reply, result) = await AnswerAsync(shop, "ann", policy, protocol);
                Check($"{name}, {protocol}", result.IsValid && result.Facts.Single() == new ProvedFact(fact.Claim, $"https://{host}") && result.RelayProtected, reply, result);
            }
            var both = await AnswerAsync(shop, "ann", ProofPolicy.AllOf(Over18.Claim, Member.Claim), protocol);
            Check($"two facts from two issuers in one answer, {protocol}", both.Result.IsValid && both.Result.Facts.Count == 2, both.Reply, both.Result);
        }
        var either = await AnswerAsync(shop, "ann", ProofPolicy.AnyOf(Club, Age), Signed);
        Check($"one of two facts, {Signed}", either.Result.IsValid && either.Result.Facts.Count == 1, either.Reply, either.Result);

        // On a page of another site, which got hold of the request.
        const string evil = "https://evil.example";
        var session = NewSession();
        var requests = await AskAsync(shop, session, Age);
        var refused = await AskWalletAsync("ann", requests, Signed, evil);
        Check($"the wallet refuses the request on another page, {Signed}", !IsOk(refused) && refused.GetProperty("error").GetString()!.Contains("origin", StringComparison.OrdinalIgnoreCase), refused);
        var moved = await AskWalletAsync("ann", requests, Iso, evil);
        Check($"the site refuses an answer from another page, {Iso}", IsOk(moved) && (await SendAsync(shop, session, Answer(moved))).Status == 400, moved);

        foreach (var protocol in Both)
        {
            requests = await AskAsync(shop, session, Age);
            var answer = Answer(await AskWalletAsync("ann", requests, protocol));
            var other = NewSession();
            await AskAsync(shop, other, Age);
            Check($"an answer in another session, {protocol}", (await SendAsync(shop, other, answer)).Status == 400);
            var swapped = answer.DeepClone().AsObject();
            swapped["protocol"] = Both.Single(p => p != protocol);
            Check($"an answer under the other protocol's name, {protocol}", (await SendAsync(shop, session, swapped)).Status == 400);
            var good = await SendAsync(shop, session, answer);
            Check($"(control) the answer is good, {protocol}", good.Status == 200 && (await FinishAsync(shop, session, Age, good)).IsValid, good);
            Check($"a second answer to one request, {protocol}", (await SendAsync(shop, session, answer)).Status == 400);
            await AskAsync(shop, session, Age);
            Check($"an answer to an earlier request, {protocol}", (await SendAsync(shop, session, answer)).Status == 400);
        }

        // A proof that can be read, at a site that does not encrypt, so that only the proof itself can be wrong.
        var response = Token(Answer(await AskWalletAsync("ann", await AskAsync(plain, session, Age), Signed, "https://plain.example")));
        await AskAsync(plain, session, Age);
        Check("a readable proof for an earlier request", (await FinishAsync(plain, session, Age, await SendAsync(plain, session, Readable(response)))).Failure == ProofFailure.InvalidProof);
        var link = await ReadAsync((await plain.CreateRequestAsync(session, Age, ProofFlow.SameDevice)).Link);
        var (_, code) = await PostAsync(link, Base64Url.Decode(response));
        Check("a readable proof through the browser, sent to a link's request", (await plain.CompleteAsync(session, Age, code)).Failure == ProofFailure.InvalidProof);
        var (fromLink, _) = await PresentPlainAsync(plain, "ann");
        await AskAsync(plain, session, Age);
        Check("a readable proof through a link, sent to the browser's request",
            (await FinishAsync(plain, session, Age, await SendAsync(plain, session, Readable(Base64Url.Encode(fromLink.Response))))).Failure == ProofFailure.InvalidProof);
    }

    private static string NewSession() => Guid.NewGuid().ToString();
    private static async Task<string> AskAsync(OpenIdVerifier site, string session, ProofPolicy policy) => (await site.CreateBrowserRequestAsync(session, policy)).Json;
    private Task<JsonElement> AskWalletAsync(string wallet, string requests, string protocol, string origin = "https://shop.example") => WalletAsync("answer", requests, wallet, "--protocol", protocol, "--origin", origin);
    private static JsonObject Answer(JsonElement reply) => IsOk(reply) ? JsonNode.Parse(reply.GetProperty("answer").GetRawText())!.AsObject() : throw new InvalidOperationException($"The wallet did not answer: {reply}");
    private static string Token(JsonObject answer) => (string)answer["data"]!["vp_token"]!["proof"]![0]!;
    private static JsonObject Readable(string response) => new() { ["protocol"] = Signed, ["data"] = new JsonObject { ["vp_token"] = new JsonObject { ["proof"] = new JsonArray(response) } } };

    private static Task<ProtocolReply> SendAsync(OpenIdVerifier site, string session, JsonObject answer) =>
        site.ReceiveBrowserAnswerAsync(session, "application/json", Encoding.UTF8.GetBytes(answer.ToJsonString()));

    private static Task<ProofResult> FinishAsync(OpenIdVerifier site, string session, ProofPolicy policy, ProtocolReply reply) =>
        site.CompleteAsync(session, policy, reply.Status == 200 ? JsonElement.Parse(reply.Body).GetProperty("response_code").GetString() : null);

    private async Task<(JsonElement Reply, ProofResult Result)> AnswerAsync(OpenIdVerifier site, string wallet, ProofPolicy policy, string protocol)
    {
        var session = NewSession();
        var reply = await AskWalletAsync(wallet, await AskAsync(site, session, policy), protocol);
        return (reply, await FinishAsync(site, session, policy, await SendAsync(site, session, Answer(reply))));
    }
}
