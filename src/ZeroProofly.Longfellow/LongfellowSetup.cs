using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Longfellow;

public static class LongfellowSetup
{
    /// <summary>
    /// Checks real proofs with <see cref="LongfellowProofs"/>. It works on Linux x64 only, and anywhere else the app does not start. So in development, set
    /// <see cref="VerifierSetup.Proofs"/> to <c>PretendProofs</c> from the package ZeroProofly.Testing instead.
    /// </summary>
    /// <param name="maxAtOnce">
    /// How many proofs are checked at the same time. The others wait. Each one needs up to 200 MB of memory and keeps one processor busy. If not set, checks use
    /// at most half of the memory, and leave one processor free.
    /// </param>
    public static void UseLongfellow(this VerifierSetup verifier, int? maxAtOnce = null)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        if (maxAtOnce is { } most) ArgumentOutOfRangeException.ThrowIfLessThan(most, 1, nameof(maxAtOnce));
        verifier.Proofs = _ => new LongfellowProofs(maxAtOnce);
    }

    /// <summary>
    /// Asks the verifier's <see cref="LongfellowProofs"/> about a stored proof that holds and one that does not, at most once a minute while the answers are right.
    /// Degraded if there are too many proofs to check in time. In development, also healthy if the verifier uses something else.
    /// </summary>
    public static IHealthChecksBuilder AddZeroProoflyLongfellow(this IHealthChecksBuilder builder, string name = "zeroproofly-longfellow")
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.Add(new HealthCheckRegistration(name, provider => new LongfellowHealth(
            (provider.GetRequiredService<OpenIdVerifierOptions>().Proofs as LongfellowProofs)?.Working,
            provider.GetRequiredService<IHostEnvironment>().IsDevelopment(),
            provider.GetRequiredService<ILoggerFactory>().CreateLogger<LongfellowProofs>()), null, null));
    }
}
