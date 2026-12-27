using System.Text.Json;
using ZeroProofly.Longfellow;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Interop.Checker;

/// <summary>Checks proofs for the sites in ../dotnet, with the package that sites install, because it only runs on Linux x64. One JSON object on each line, both ways.</summary>
internal static class Program
{
    internal sealed record Request(int Id, ZeroKnowledgeProof Proof);
    internal sealed record Reply(int Id, bool? Holds, string? Error);

    private static async Task Main()
    {
        var proofs = new LongfellowProofs(maxAtOnce: 4);
        using var output = new SemaphoreSlim(1);
        await WriteAsync(proofs.SystemIds); // Ready.
        var running = new List<Task>();
        while (await Console.In.ReadLineAsync() is { } line)
        {
            var request = JsonSerializer.Deserialize<Request>(line)!;
            running.Add(Task.Run(async () => await WriteAsync(await CheckAsync(proofs, request))));
        }
        await Task.WhenAll(running);

        async Task WriteAsync(object reply)
        {
            await output.WaitAsync();
            await Console.Out.WriteLineAsync(JsonSerializer.Serialize(reply));
            await Console.Out.FlushAsync();
            output.Release();
        }
    }

    private static async Task<Reply> CheckAsync(LongfellowProofs proofs, Request request)
    {
        try
        {
            return new(request.Id, await proofs.VerifyAsync(request.Proof), null);
        }
        catch (Exception e)
        {
            return new(request.Id, null, e.Message);
        }
    }
}
