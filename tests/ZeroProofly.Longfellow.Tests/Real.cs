using System.Runtime.InteropServices;
using System.Text.Json;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow.Tests;

/// <summary>Real proofs, and what checks them. The library runs on Linux x64 only. There, CI fails if these tests were skipped.</summary>
internal static class Real
{
    public static bool IsPossible { get; } = OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;

    private static readonly Lazy<LongfellowProofs> Shared = new(() => new LongfellowProofs());

    public static LongfellowProofs Proofs
    {
        get
        {
            Require();
            return Shared.Value;
        }
    }

    public static void Require() => Assert.SkipUnless(IsPossible, "Real proofs can be checked on Linux x64 only.");

    /// <summary>Both came from one run of the interop test, for two sites, and from one credential.</summary>
    public static ZeroKnowledgeProof Newest => LongfellowProofs.StoredProof;
    public static ZeroKnowledgeProof Older { get; } = Read();

    public static ZeroKnowledgeProof Of(string circuit) => circuit == "newest" ? Newest : Older;

    private static ZeroKnowledgeProof Read()
    {
        using var file = typeof(Real).Assembly.GetManifestResourceStream("older-circuit.json")!;
        return JsonSerializer.Deserialize<ZeroKnowledgeProof>(file)!;
    }
}
