using System.Collections.Concurrent;
using System.Threading.RateLimiting;

namespace Docs;

/// <summary>Limits nothing. It notes which addresses would be limited, for Program.cs to check. samples/Website/Program.cs has limits to copy.</summary>
internal static class Limits
{
    public static ConcurrentDictionary<string, bool> Seen { get; } = new();

    public static void Add(IServiceCollection services) => services.AddRateLimiter(limits =>
    {
        limits.AddPolicy("wallets", Note);
        limits.AddPolicy("visitors", Note);
    });

    private static RateLimitPartition<string> Note(HttpContext http)
    {
        Seen[http.Request.Host.Host + http.Request.Path] = true;
        return RateLimitPartition.GetNoLimiter("");
    }
}
