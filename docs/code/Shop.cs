using ZeroProofly.Core;
using ZeroProofly.Longfellow;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace Docs;

/// <summary>A verifier that trusts the bank for one fact and the club for another.</summary>
public static class Shop
{
    private static readonly MdocClaim Member = new(
        "example.club.facts.1", // Document type
        "example.club.facts.1", // Namespace: the same
        "member_v1");           // Name and version

    // Both facts.
    private static readonly ProofPolicy AdultMember =
        ProofPolicy.AllOf(MdocClaim.AgeOver18, Member);

    // Either fact. result.Facts says which one it was.
    private static readonly ProofPolicy AdultOrMember =
        ProofPolicy.AnyOf(
            ProofPolicy.Require(MdocClaim.AgeOver18),
            ProofPolicy.Require(Member));

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        Limits.Add(builder.Services);

        builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
        {
            verifier.Trust("ExampleBank", MdocClaim.AgeOver18);
            verifier.Trust("ExampleClub", Member);
            if (builder.Environment.IsDevelopment())
            {
                verifier.Proofs = _ => new PretendProofs(); // Works only with the test wallet.
                verifier.UseDevelopmentDefaults();
            }
            else
            {
                verifier.UseLongfellow(); // Real proofs. On Linux x64 only.
            }
        });

        var app = builder.Build();
        app.UseRateLimiter();
        app.MapZeroProoflyVerifier().RequireRateLimiting("visitors");

        app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
        {
            if (!result.IsValid)
            {
                return Results.Redirect("/sorry");
            }
            // The visitor is over 18. Remember it in your own session, then:
            return Results.Redirect("/wine");
        }).RequireRateLimiting("visitors");

        app.MapZeroProoflyCheck("/club-wine", AdultMember, (http, result) =>
            Results.Redirect(result.IsValid ? "/wine" : "/sorry")).RequireRateLimiting("visitors");

        app.MapZeroProoflyCheck("/tasting", AdultOrMember, (http, result) =>
            Results.Redirect(result.IsValid ? "/wine" : "/sorry")).RequireRateLimiting("visitors");

        // Also through the browser, for wallets that need it.
        app.MapZeroProoflyCheck("/cellar", MdocClaim.AgeOver18, (http, result) =>
            Results.Redirect(result.IsValid ? "/wine" : "/sorry"), browserApi: true).RequireRateLimiting("visitors");

        var over18 = ProofPolicy.Require(MdocClaim.AgeOver18);

        app.MapPost("/scan/start", async (HttpContext http, BrowserProofs proofs, CancellationToken ct) =>
        {
            var request = await proofs.StartAsync(http, over18, ProofFlow.OtherDevice, ct);
            return Results.Json(new { request.Link }); // Your page shows it as a QR code.
        }).RequireRateLimiting("visitors");

        // Your page asks every few seconds, until there is an answer.
        app.MapPost("/scan/finish", async (HttpContext http, BrowserProofs proofs, CancellationToken ct) =>
        {
            var result = await proofs.FinishAsync(http, over18, responseCode: null, ct);
            if (result.Failure == ProofFailure.NotAnswered)
            {
                return Results.Accepted();
            }
            // Remember the answer in your own session. It can be read only once.
            return Results.Json(new { result.IsValid });
        }).RequireRateLimiting("visitors");

        return app;
    }
}
