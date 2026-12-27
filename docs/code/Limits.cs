using System.Threading.RateLimiting;

namespace Docs;

/// <summary>Only so that these small apps run. samples/Website/Program.cs has limits to copy.</summary>
internal static class Limits
{
    public static void Add(IServiceCollection services) => services.AddRateLimiter(limits =>
    {
        limits.AddPolicy("wallets", _ => RateLimitPartition.GetNoLimiter(""));
        limits.AddPolicy("visitors", _ => RateLimitPartition.GetNoLimiter(""));
    });
}
