using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.Longfellow;

/// <param name="working">Null if the verifier checks proofs with something else.</param>
internal sealed class LongfellowHealth(WorkingCheck? working, bool isDevelopment, ILogger logger) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        if (working is null)
            return isDevelopment ? HealthCheckResult.Healthy() : new HealthCheckResult(context.Registration.FailureStatus, "The verifier does not use LongfellowProofs.");
        try
        {
            if (await working.IsReadyAsync(ct).ConfigureAwait(false)) return HealthCheckResult.Healthy();
            logger.LogWarning("There are more proofs than this server can check in time.");
            // Not unhealthy: strangers can cause this, and a load balancer would then take the whole site away.
            return HealthCheckResult.Degraded("Busy.");
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            logger.LogError("{Name} cannot check proofs. {Reason}", context.Registration.Name, $"{e.GetType().Name}: {e.Message}");
            return new HealthCheckResult(context.Registration.FailureStatus, $"Not ready: {e.GetType().Name}."); // Only the type: health pages are often public.
        }
    }
}
