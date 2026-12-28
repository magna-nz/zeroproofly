using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;

namespace Docs;

/// <summary>An issuer that says who is over 18.</summary>
public static class Bank
{
    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        Limits.Add(builder.Services);

        builder.Services.AddZeroProoflyIssuer<UserRecords>("https://id.example", issuer =>
        {
            issuer.Facts.Add(Fact.AgeAtLeast(18));
            if (builder.Environment.IsDevelopment())
            {
                issuer.UseDevelopmentDefaults();
            }
        });

        var app = builder.Build();
        app.UseRateLimiter();
        app.MapZeroProoflyIssuer().RequireRateLimiting("wallets");
        return app;
    }

    public static async Task<IResult> OfferAsync(OpenIdIssuer issuer, string userId)
    {
        // userId is the person who is signed in.
        var offer = await issuer.CreateOfferAsync(userId, "age_over_18");
        if (offer is null)
        {
            return Results.Text("We can't confirm this for you."); // Not over 18, or not known.
        }
        return Results.Json(new { offer.Link, offer.TransactionCode });
    }

    public static async Task<string> TextForVerifiersAsync(OpenIdIssuer issuer)
    {
        var description = await issuer.GetDescriptionAsync();
        return description.ToText();
    }
}

public sealed class UserRecords : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
    {
        // Look the user up in your own database. Null means no credentials.
        return Task.FromResult(userId == "alice"
            ? new UserAttributes().Set("birth_date", new DateOnly(1990, 4, 12))
            : null);
    }
}
