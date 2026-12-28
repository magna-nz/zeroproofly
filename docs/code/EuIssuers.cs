using ZeroProofly.Core;
using ZeroProofly.EuAge;
using ZeroProofly.Longfellow;
using ZeroProofly.Verifier.AspNetCore;

namespace Docs;

/// <summary>Compiled, but not run: it fetches the EU's list, and real proofs need Linux x64. The package has tests of its own.</summary>
internal static class EuIssuers
{
    public static void BuildForTheEuOnly(WebApplicationBuilder builder)
    {
        builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
        {
            verifier.UseLongfellow();
            verifier.TrustEuAgeList(EuAgeList.Live); // Or EuAgeList.Test, never for real visitors.
        });
    }

    public static void Build(WebApplicationBuilder builder)
    {
        builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
        {
            verifier.Trust("ExampleBank", MdocClaim.AgeOver18);
            verifier.UseLongfellow();
            verifier.TrustEuAgeList(EuAgeList.Live); // Or EuAgeList.Test, never for real visitors.
        });
    }

    public static void Limit(VerifierSetup verifier)
    {
        verifier.TrustEuAgeList(EuAgeList.Live, only: ["DK"], ages: [18, 21]);
    }

    public static void Stricter(VerifierSetup verifier)
    {
        verifier.TrustEuAgeList(EuAgeList.Live, refuseUnknownRevocation: true, blockAboveLimit: true);
    }
}
