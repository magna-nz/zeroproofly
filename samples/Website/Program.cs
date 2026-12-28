// A shop with a page that only adults may see. Copy it to start checking proofs on your own site.
using System.Net;
using System.Security.Claims;
using System.Threading.RateLimiting;
using ZeroProofly.Core;
using ZeroProofly.Longfellow;
using ZeroProofly.Redis;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using StackExchange.Redis;

WineShop.Build(args).Run();

public static class WineShop
{
    private static readonly MdocClaim AgeOver65 = MdocClaim.AgeOver18 with { Element = "age_over_65" };

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var isDevelopment = builder.Environment.IsDevelopment();

        // Always set ZeroProofly:Verifier:Issuers:ExampleBank. In production, also set ZeroProofly:Verifier:Key and Certificate. See "Keys and storage" in the docs.
        builder.Services.AddZeroProoflyVerifier(builder.Configuration["Address"]!, verifier =>
        {
            verifier.Trust("ExampleBank", MdocClaim.AgeOver18, AgeOver65);
            if (isDevelopment)
            {
                // Only the pretend wallet can make these.
                verifier.Proofs = _ => new PretendProofs();
                verifier.UseDevelopmentDefaults();
            }
            else
            {
                verifier.UseLongfellow(); // Real proofs. On Linux x64 only.
            }
        });
        if (!isDevelopment)
        {
            var redis = builder.Configuration.GetConnectionString("Redis") ?? throw new InvalidOperationException("ConnectionStrings:Redis is not set.");
            builder.Services.AddSingleton<ITransactionStore>(new RedisTransactionStore(ConnectionMultiplexer.Connect(redis)));
        }
        builder.Services.AddHealthChecks().AddZeroProoflyVerifier().AddZeroProoflyLongfellow();

        // Behind a proxy, set up forwarded headers too, or every visitor shares one limit.
        builder.Services.AddRateLimiter(limits =>
        {
            limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Marks which addresses have the two limits below.
            limits.AddPolicy("visitors", _ => RateLimitPartition.GetNoLimiter(""));
            // A customer can have thousands of IPv6 /64 networks inside one /48. The smaller limit is first, so that one visitor cannot use up the shared one.
            limits.GlobalLimiter = PartitionedRateLimiter.CreateChained(PerMinute(60, bits: 64), PerMinute(600, bits: 48));
        });

        // This site's own cookie, which remembers the answer for a day. With more than one server, share the data protection keys too.
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(cookie =>
        {
            cookie.LoginPath = "/";
            cookie.ExpireTimeSpan = TimeSpan.FromDays(1);
            cookie.SlidingExpiration = false;
        });
        builder.Services.AddAuthorization(rules => rules.AddPolicy("adults", rule => rule.RequireClaim("over_18")));

        var app = builder.Build();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapHealthChecks("/health");
        app.MapZeroProoflyVerifier().RequireRateLimiting("visitors");

        app.MapGet("/", () => Page("""
            <p>You must be over 18 to see our wine.</p>
            <form method="post" action="/age-check" data-zeroproofly><button>Prove I'm over 18</button> <span data-zeroproofly-retry hidden>No proof yet. Press again to open a wallet app.</span></form>
            <form method="post" action="/discount" data-zeroproofly><button>Prove I'm over 65 for a discount</button> <span data-zeroproofly-retry hidden>No proof yet. Press again to open a wallet app.</span></form>
            <script src="/zeroproofly/check.js" defer></script>
            """));

        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
        {
            if (!result.IsValid)
            {
                return Results.Redirect("/sorry");
            }
            var visitor = new ClaimsPrincipal(new ClaimsIdentity([new Claim("over_18", "yes")], "ZeroProofly"));
            return Results.SignIn(visitor, new() { RedirectUri = "/wine" });
        }, browserApi: true).RequireRateLimiting("visitors");

        app.MapZeroProoflyCheck("/discount", AgeOver65, (http, result) =>
        {
            if (!result.IsValid)
            {
                return Results.Redirect("/sorry");
            }
            return Page("<p>Your discount code is EXAMPLE10.</p>");
        }, browserApi: true).RequireRateLimiting("visitors");

        app.MapGet("/wine", () => Page("<p>Welcome to the wine section.</p>")).RequireAuthorization("adults");
        app.MapGet("/sorry", () => Page("<p>We couldn't check that. <a href=\"/\">Try again</a></p>"));
        return app;
    }

    /// <summary>The network a visitor is in. One home or phone has at least a whole IPv6 /64, so its addresses must share a limit.</summary>
    private static string Network(HttpContext http, int bits)
    {
        var address = http.Connection.RemoteIpAddress ?? IPAddress.None;
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        // All of an IPv4 address, or the start of an IPv6 one.
        return Convert.ToHexString(address.GetAddressBytes().Take(bits / 8).ToArray());
    }

    private static PartitionedRateLimiter<HttpContext> PerMinute(int calls, int bits) => PartitionedRateLimiter.Create<HttpContext, string>(http =>
        http.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>() is null
            ? RateLimitPartition.GetNoLimiter("")
            : RateLimitPartition.GetFixedWindowLimiter(Network(http, bits), _ => new FixedWindowRateLimiterOptions { PermitLimit = calls, Window = TimeSpan.FromMinutes(1) }));

    private static IResult Page(string body) => Results.Content($"<!doctype html><html lang=\"en\"><title>Example Shop</title><h1>Example Shop</h1>{body}</html>", "text/html; charset=utf-8");
}
