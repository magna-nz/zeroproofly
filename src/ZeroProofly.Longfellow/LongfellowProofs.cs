using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;
using Tessio.Verifier.Core.Mdoc;
using Tessio.Verifier.Core.Mdoc.Zk;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow;

/// <summary>
/// Checks real proofs, on Linux x64. Google's Longfellow code does the mathematics, through the package Tessio.Verifier.Core.Mdoc.Zk. We have not reviewed
/// either. Make one for the whole app.
/// </summary>
/// <remarks>If the server has no memory left during a check, that code ends the whole app.</remarks>
public sealed class LongfellowProofs : IZeroKnowledgeProofs
{
    /// <summary>A check needed up to 170 MB when we measured it.</summary>
    private const long MemoryForEach = 200_000_000;
    /// <summary>As much as a verifier reads in one answer. A real proof has about 360 KB.</summary>
    private const int MaxProofSize = 512 * 1024;

    /// <summary>For each one that is checked. A check takes about 0.3 seconds and a visitor's is given up after 10, so any more would hardly ever have their turn.</summary>
    private const int MostWaiting = 100;

    private static readonly byte[] True = [0xf5]; // In CBOR.

    private readonly Library _library;
    private int _inside;

    /// <summary>Also checks a stored proof, so that a server that cannot check any fails now. That took 5 seconds when we measured it, on a slow system.</summary>
    /// <param name="maxAtOnce">
    /// How many proofs are checked at the same time. The others wait. Each one needs up to 200 MB of memory and keeps one processor busy. If not set, checks use
    /// at most half of the memory, and leave one processor free.
    /// </param>
    /// <exception cref="PlatformNotSupportedException">This is not Linux x64, or something that the library needs is missing. The message says what to do.</exception>
    /// <exception cref="InvalidOperationException">The library gives wrong answers on this server, or none.</exception>
    public LongfellowProofs(int? maxAtOnce = null) : this(Load(maxAtOnce), TimeProvider.System)
    {
    }

    /// <summary>Tests use a stand-in for the library.</summary>
    /// <param name="library">It checks no more than its limit at the same time.</param>
    internal LongfellowProofs(Library library, TimeProvider clock)
    {
        _library = library;
        SystemIds = Array.AsReadOnly(library.SystemIds.Reverse().ToArray()); // Newest first.
        // Not through the queue: a full one is not a broken library.
        Working = new WorkingCheck(() => CheckAnswersAsync(proof => AskAsync(proof, default)), clock);
        var check = Working.CheckNowAsync();
        try
        {
            check.WaitAsync(WorkingCheck.StuckAfter, clock).GetAwaiter().GetResult();
        }
        catch (TimeoutException e) when (!check.IsCompleted)
        {
            throw new InvalidOperationException("The proof library did not check the stored proofs in a minute, so it cannot be used on this server.", e);
        }
    }

    internal sealed record Library(Func<ZkProofRequest, CancellationToken, Task<bool>> VerifyAsync, IEnumerable<string> SystemIds, int MaxAtOnce);

    private static Library Load(int? maxAtOnce)
    {
        if (maxAtOnce is { } most) ArgumentOutOfRangeException.ThrowIfLessThan(most, 1, nameof(maxAtOnce));
        if (WhyUnsupported(OperatingSystem.IsLinux(), RuntimeInformation.ProcessArchitecture, RuntimeInformation.RuntimeIdentifier) is { } reason) throw new PlatformNotSupportedException(reason);
        var atOnce = maxAtOnce ?? DefaultAtOnce(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes, Environment.ProcessorCount);
        try
        {
            var library = new LongfellowProofVerifier(atOnce);
            return new Library(library.VerifyAsync, library.SystemIds, atOnce);
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            throw new PlatformNotSupportedException(CannotLoad, e);
        }
    }

    public IReadOnlyList<string> SystemIds { get; }

    internal int MaxAtOnce => _library.MaxAtOnce;
    internal WorkingCheck Working { get; }

    /// <summary>Real, from the Multipaz wallet library and the newest circuit. Its keys were made for one run of our interop test, and nobody uses them.</summary>
    internal static ZeroKnowledgeProof StoredProof { get; } = ReadStoredProof();

    /// <exception cref="InvalidOperationException">Too many proofs are waiting. Each one holds memory.</exception>
    public async Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (!SystemIds.Contains(proof.SystemId, StringComparer.Ordinal) || !IsReadable(proof)) return false;
        try
        {
            if (Interlocked.Increment(ref _inside) > MaxAtOnce * (1L + MostWaiting)) throw new InvalidOperationException("Too many proofs are waiting to be checked.");
            return await AskAsync(proof, ct).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _inside);
        }
    }

    private async Task<bool> AskAsync(ZeroKnowledgeProof proof, CancellationToken ct)
    {
        var holds = await _library.VerifyAsync(new ZkProofRequest
        {
            ZkSystemId = proof.SystemId,
            CircuitHash = proof.SystemId[(proof.SystemId.LastIndexOf('_') + 1)..],
            DocType = proof.Claim.DocType,
            Timestamp = proof.Timestamp,
            SessionTranscript = proof.SessionTranscript,
            IssuerKeyX = proof.IssuerKey.AsMemory(0, 32),
            IssuerKeyY = proof.IssuerKey.AsMemory(32),
            Disclosures = [new ZkDisclosure(proof.Claim.Namespace, proof.Claim.Element, True)],
            Proof = proof.Proof,
        }, ct).ConfigureAwait(false);
        Working.Answered();
        return holds;
    }

    /// <summary>Asks about a proof that holds, and about the same one for another time, which does not.</summary>
    private static async Task CheckAnswersAsync(Func<ZeroKnowledgeProof, Task<bool>> verify)
    {
        var another = StoredProof with { Timestamp = "2000-01-01T00:00:00Z" };
        if (!await verify(StoredProof).ConfigureAwait(false) || await verify(another).ConfigureAwait(false))
            throw new InvalidOperationException("The proof library gave a wrong answer about a stored proof, so it cannot be trusted on this server.");
    }

    /// <summary>
    /// The library passes two texts to C code without their length. That code reads 20 characters of the time, however long it is, and stops at the first zero in
    /// the document type, so it would accept another type that only starts the same.
    /// </summary>
    internal static bool IsReadable(ZeroKnowledgeProof proof) =>
        proof.IssuerKey.Length == 64 && proof.Proof.Length <= MaxProofSize && !proof.Claim.DocType.Contains('\0')
        && DateTimeOffset.TryParseExact(proof.Timestamp, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _);

    /// <param name="memory">In a container, .NET says 75% of its limit.</param>
    internal static int DefaultAtOnce(long memory, int processors) => (int)Math.Clamp(memory / 2 / MemoryForEach, 1, Math.Max(1, processors - 1));

    private const string WhatToDo =
        "In development, use PretendProofs from the package ZeroProofly.Testing instead. For real proofs, run the verifier on Linux x64, for example in the image mcr.microsoft.com/dotnet/aspnet:10.0-noble.";

    internal const string CannotLoad =
        "The library that checks proofs could not be loaded. It needs glibc 2.32, OpenSSL 3, zlib, zstd, and libstdc++ from GCC 11, or later ones. " +
        "On Ubuntu 24.04, install libssl3t64, zlib1g, libzstd1 and libstdc++6. The image mcr.microsoft.com/dotnet/aspnet:10.0-noble has them all, but its small \"chiseled\" variant does not.";

    internal static string? WhyUnsupported(bool isLinux, Architecture processor, string runtime) =>
        !isLinux || processor != Architecture.X64 ? $"Real proofs can be checked on Linux x64 only, and this is {runtime}. {WhatToDo}"
        : runtime.Contains("musl", StringComparison.Ordinal) || runtime.StartsWith("alpine", StringComparison.Ordinal) ? $"Real proofs can be checked only on a Linux with glibc. Alpine Linux has musl instead. {WhatToDo}"
        : null;

    private static ZeroKnowledgeProof ReadStoredProof()
    {
        using var file = typeof(LongfellowProofs).Assembly.GetManifestResourceStream("StoredProof.json")!;
        return JsonSerializer.Deserialize<ZeroKnowledgeProof>(file)!;
    }
}
