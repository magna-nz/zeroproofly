using ZeroProofly.Core.Rules;
using ZeroProofly.EuAge.Issuer;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;

namespace Docs;

/// <summary>Compiled, but not run: it needs a certificate from an authority, and a wallet provider's. The package has tests of its own.</summary>
internal static class EuIssuing
{
    public static WebApplication Build(WebApplicationBuilder builder)
    {
        builder.Services.AddZeroProoflyIssuer<UserRecords>("https://id.example", issuer =>
        {
            issuer.Facts.Add(Fact.AgeAtLeast(18));
            issuer.ForEuAgeApp(eu =>
            {
                eu.BatchSize = 30;     // 1 to 100. The EU recommends 30.
                eu.LifetimeMonths = 3; // 1 to 3. The EU's most.
            });
        });

        var app = builder.Build();
        app.UseRateLimiter();
        app.MapZeroProoflyIssuer().RequireRateLimiting("wallets");
        return app;
    }

    public static async Task<IResult> OfferAsync(OpenIdIssuer issuer, string userId)
    {
        // userId is the person who is signed in, and whose age you have checked.
        var offer = await issuer.CreateOfferAsync(userId, EuAgeIssuerOptions.ConfigurationId);
        if (offer is null)
        {
            return Results.Text("We can't confirm this for you."); // Not over 18, or not known.
        }
        return Results.Json(new { offer.Link, offer.TransactionCode });
    }
}
