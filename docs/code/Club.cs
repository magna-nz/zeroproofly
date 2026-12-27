using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;

namespace Docs;

/// <summary>Another issuer, in an app of its own and with keys of its own, because its fact has another document type.</summary>
public static class Club
{
    public static readonly Fact Member = Fact.Define(
        id: "member",
        version: 1,
        docType: "example.club.facts.1",
        name: "Club member",
        Rule.All(
            Rule.IsTrue("has_paid"),
            Rule.StillValid("membership_ends")));

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        Limits.Add(builder.Services);

        builder.Services.AddZeroProoflyIssuer<ClubRecords>("https://club.example", issuer =>
        {
            issuer.Facts.Add(Member);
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
}

public sealed class ClubRecords : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
    {
        return Task.FromResult<UserAttributes?>(new UserAttributes()
            .Set("has_paid", userId == "alice")
            .Set("membership_ends", DateOnly.FromDateTime(DateTime.UtcNow).AddYears(1)));
    }
}
