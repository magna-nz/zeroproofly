using ZeroProofly.Longfellow;
using ZeroProofly.Verifier.AspNetCore;

namespace Docs;

/// <summary>Compiled, but not run: it needs Linux x64. The package has tests of its own.</summary>
internal static class Checking
{
    public static void Limit(VerifierSetup verifier)
    {
        verifier.UseLongfellow(maxAtOnce: 2);
    }
}
