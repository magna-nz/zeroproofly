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
    public static ZeroKnowledgeProof Older { get; } = Read("older-circuit.json");

    /// <summary>
    /// From the EU's age verification app, a debug build of release 2026.11-1, on 28 December 2026. Its credential came from the EU's test issuer,
    /// with no personal data. The issuer's key is that of the certificate "Age Verification DS - 003". See design/eu-age-trust.md.
    /// </summary>
    public static ZeroKnowledgeProof EuApp { get; } = Read("eu-age-app.json");

    /// <summary>
    /// From the same app, on an Android emulator, on 28 December 2026. Its credential came from a test issuer made with ZeroProofly.EuAge.Issuer, for a made-up
    /// person. It holds over 18 (yes), over 21 (yes) and over 65 (no), and the proof is of over 21.
    /// </summary>
    public static ZeroKnowledgeProof SeveralAges { get; } = Read("eu-age-app-several-ages.json");

    public static ZeroKnowledgeProof Of(string proof) => proof switch { "newest" => Newest, "older" => Older, "eu-app" => EuApp, "several-ages" => SeveralAges, _ => throw new ArgumentOutOfRangeException(nameof(proof)) };

    private static ZeroKnowledgeProof Read(string name)
    {
        using var file = typeof(Real).Assembly.GetManifestResourceStream(name)!;
        return JsonSerializer.Deserialize<ZeroKnowledgeProof>(file)!;
    }
}
