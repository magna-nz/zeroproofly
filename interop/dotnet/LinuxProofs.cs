using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Interop;

/// <summary>
/// Sends each proof to ../checker, in a Linux x64 container with no network. A site on Linux x64 would call <c>UseLongfellow</c>.
/// Also remembers what it was asked, which is everything the site learns.
/// </summary>
internal sealed class LinuxProofs : IZeroKnowledgeProofs, IAsyncDisposable
{
    private sealed record Reply(int Id, bool? Holds, string? Error);

    private readonly Process _process;
    private readonly ConcurrentDictionary<int, TaskCompletionSource<bool>> _waiting = [];
    private readonly SemaphoreSlim _input = new(1);
    private readonly Task _reading;
    private int _lastId;

    /// <summary>As the package lists them: the newest circuit, and the one before.</summary>
    public IReadOnlyList<string> SystemIds { get; }

    public ConcurrentQueue<ZeroKnowledgeProof> Asked { get; } = [];
    public ConcurrentQueue<TimeSpan> Times { get; } = [];

    private LinuxProofs(Process process, string[] systemIds) => (_process, SystemIds, _reading) = (process, systemIds, ReadAsync(process.StandardOutput));

    public static async Task<LinuxProofs> StartAsync(string app)
    {
        var start = new ProcessStartInfo("docker") { RedirectStandardInput = true, RedirectStandardOutput = true };
        foreach (var argument in new[] { "run", "--rm", "-i", "--platform", "linux/amd64", "--network", "none", "-v", $"{app}:/app:ro", "mcr.microsoft.com/dotnet/aspnet:10.0-noble", "dotnet", "/app/ZeroProofly.Interop.Checker.dll" })
            start.ArgumentList.Add(argument);
        var process = Process.Start(start)!;
        var ready = await process.StandardOutput.ReadLineAsync() ?? throw new InvalidOperationException("The proof checker did not start.");
        return new LinuxProofs(process, JsonSerializer.Deserialize<string[]>(ready)!);
    }

    public async Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
    {
        Asked.Enqueue(proof);
        var began = Stopwatch.GetTimestamp();
        var holds = await HoldsAsync(proof, ct);
        Times.Enqueue(Stopwatch.GetElapsedTime(began));
        return holds;
    }

    public async Task<bool> HoldsAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
    {
        var id = Interlocked.Increment(ref _lastId);
        var reply = _waiting[id] = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var line = JsonSerializer.Serialize(new { Id = id, Proof = proof });
        await _input.WaitAsync(ct);
        try
        {
            await _process.StandardInput.WriteLineAsync(line);
            await _process.StandardInput.FlushAsync(ct);
        }
        finally
        {
            _input.Release();
        }
        return await reply.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
    }

    private async Task ReadAsync(StreamReader output)
    {
        while (await output.ReadLineAsync() is { } line)
        {
            var reply = JsonSerializer.Deserialize<Reply>(line)!;
            if (!_waiting.TryRemove(reply.Id, out var waiting)) continue;
            if (reply.Holds is { } holds) waiting.SetResult(holds);
            else waiting.SetException(new InvalidOperationException(reply.Error));
        }
        foreach (var waiting in _waiting.Values) waiting.TrySetException(new InvalidOperationException("The proof checker stopped."));
    }

    public async ValueTask DisposeAsync()
    {
        _process.StandardInput.Close(); // It then ends, and Docker removes the container.
        await _reading;
        await _process.WaitForExitAsync();
        _process.Dispose();
    }
}
