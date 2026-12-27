using System.Text.Json;
using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.Core.Mdoc.Zk;

namespace ZeroProofly.Interop.Checker;

/// <summary>Checks proofs for the sites in ../dotnet, because the proof library only runs on Linux x64. One JSON object on each line, both ways.</summary>
internal static class Program
{
    private static readonly byte[] True = [0xf5];

    internal sealed record Request(int Id, string SystemId, string DocType, string Namespace, string Element, string Timestamp, byte[] IssuerKey, byte[] SessionTranscript, byte[] Proof);
    internal sealed record Reply(int Id, bool? Holds, string? Error);

    private static async Task Main()
    {
        using var proofs = new LongfellowProofVerifier(maxConcurrentProofs: 4);
        using var output = new SemaphoreSlim(1);
        await WriteAsync(new Reply(0, null, null)); // Ready.
        var running = new List<Task>();
        while (await Console.In.ReadLineAsync() is { } line)
        {
            var request = JsonSerializer.Deserialize<Request>(line)!;
            running.Add(Task.Run(async () => await WriteAsync(await CheckAsync(proofs, request))));
        }
        await Task.WhenAll(running);

        async Task WriteAsync(Reply reply)
        {
            await output.WaitAsync();
            await Console.Out.WriteLineAsync(JsonSerializer.Serialize(reply));
            await Console.Out.FlushAsync();
            output.Release();
        }
    }

    private static async Task<Reply> CheckAsync(LongfellowProofVerifier proofs, Request request)
    {
        try
        {
            return new(request.Id, await proofs.VerifyAsync(new ZkProofRequest
            {
                ZkSystemId = request.SystemId, CircuitHash = request.SystemId[(request.SystemId.LastIndexOf('_') + 1)..], DocType = request.DocType,
                Timestamp = request.Timestamp, SessionTranscript = request.SessionTranscript, IssuerKeyX = request.IssuerKey[..32], IssuerKeyY = request.IssuerKey[32..],
                Disclosures = [new ZkDisclosure(request.Namespace, request.Element, True)], Proof = request.Proof,
            }), null);
        }
        catch (Exception e)
        {
            return new(request.Id, null, e.Message);
        }
    }
}
