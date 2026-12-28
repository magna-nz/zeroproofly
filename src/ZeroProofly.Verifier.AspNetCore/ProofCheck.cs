using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using ZeroProofly.AspNetCore;
using ZeroProofly.Core;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.Verifier.AspNetCore;

/// <summary>A whole proof behind one button: starting it with a link or through the browser, the page the wallet returns to, and finishing it.</summary>
internal static class ProofCheck
{
    public const string ReturnPath = "/zeroproofly/return";
    public const string ScriptPath = "/zeroproofly/check.js";

    /// <summary>Holds the address of the check that this browser started, so that the return page knows where to send the code.</summary>
    private const string CookieName = "__Host-zeroproofly-check";
    private const int MaxFormBytes = 1024;

    // Wallets put the code after the #, which browsers never send to servers. So a script has to read it.
    // On one line, because browsers change some line endings before they check the hash.
    private const string Script = """const form = document.forms[0]; form.elements.code.value = new URLSearchParams(location.hash.slice(1)).get("response_code") ?? ""; """
        + """history.replaceState(null, "", location.pathname); form.submit();""";

    /// <summary>For the app's own pages. A file, so that it works with <c>script-src 'self'</c>.</summary>
    private static readonly string CheckScript = ReadScript();

    private static readonly string Policy = $"default-src 'none'; script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script)))}'; "
        + "form-action 'self' https:; base-uri 'none'; frame-ancestors 'none'";

    private static readonly CookieOptions Cookie = new() { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true };

    /// <summary>Registered if the return address is <see cref="ReturnPath"/>.</summary>
    public sealed class Marker;

    public static IEndpointConventionBuilder Map(IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, Task<IResult>> finish, bool browserApi)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(finish);
        if (endpoints.ServiceProvider.GetService<Marker>() is null)
            throw new InvalidOperationException("MapZeroProoflyCheck needs AddZeroProoflyVerifier(address, setup). With your own OpenIdVerifierOptions, use BrowserProofs.");
        // Without its last part, {path}/finish would start another check.
        if (RoutePatternFactory.Parse(path).Parameters.Any(p => p.IsOptional || p.Default is not null))
            throw new ArgumentException("A check's path cannot have optional parts. Map one check for each address.", nameof(path));
        var proofs = endpoints.ServiceProvider.GetRequiredService<BrowserProofs>();

        var group = endpoints.MapGroup("");
        group.MapPost(path, (HttpContext context) => StartAsync(context, proofs, policy));
        group.MapPost($"{path.TrimEnd('/')}/finish", (HttpContext context) => FinishAsync(context, proofs, policy, finish));
        if (browserApi)
        {
            group.MapPost($"{path.TrimEnd('/')}/browser", (HttpContext context) => StartInBrowserAsync(context, proofs, policy));
            group.MapPost($"{path.TrimEnd('/')}/browser/answer", (HttpContext context) => proofs.ReceiveBrowserAnswerAsync(context));
        }
        return group.ExcludeFromDescription();
    }

    public static async Task ReturnAsync(HttpContext context)
    {
        Protect(context.Response);
        if (BrowserProofs.ReadCookie(context, CookieName) is not { } check || !IsLocalPath(check))
        {
            // Some wallets open the way back in the phone's default browser, whichever one the check began in.
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("This check cannot be finished here. It has ended, or it began in another browser. Open the site in this browser, and start again.", context.RequestAborted);
            return;
        }
        context.Response.ContentType = "text/html; charset=utf-8";
        context.Response.Headers.ContentSecurityPolicy = Policy;
        await context.Response.WriteAsync($"""
            <!doctype html>
            <html lang="en">
            <head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Finishing the check</title></head>
            <body>
            <p>Finishing the check…</p>
            <noscript><p>Turn on JavaScript to finish.</p></noscript>
            <form method="post" action="{HtmlEncoder.Default.Encode(check)}"><input type="hidden" name="code"></form>
            <script>{Script}</script>
            </body>
            </html>
            """, context.RequestAborted);
    }

    public static Task SendScriptAsync(HttpContext context)
    {
        context.Response.ContentType = "text/javascript; charset=utf-8";
        context.Response.Headers.CacheControl = "max-age=3600";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return context.Response.WriteAsync(CheckScript, context.RequestAborted);
    }

    private static string ReadScript()
    {
        using var reader = new StreamReader(typeof(ProofCheck).Assembly.GetManifestResourceStream("check.js")!);
        return reader.ReadToEnd();
    }

    private static async Task StartInBrowserAsync(HttpContext context, BrowserProofs proofs, ProofPolicy policy)
    {
        Protect(context.Response);
        if (!BrowserProofs.IsFromOwnPage(context)) return;
        var request = await proofs.StartBrowserAsync(context, policy, context.RequestAborted);
        context.Response.ContentType = HttpText.Json;
        await context.Response.WriteAsync(request.Json, context.RequestAborted);
    }

    private static async Task StartAsync(HttpContext context, BrowserProofs proofs, ProofPolicy policy)
    {
        Protect(context.Response);
        if (IsFromAnotherSite(context)) return;
        // The EU's age app reads only its own kind of link, so a fact that only the EU's issuers can state is asked for in its way.
        var request = await proofs.StartLinkAsync(context, policy, ProofFlow.SameDevice, context.RequestAborted);
        context.Response.Cookies.Append(CookieName, $"{Escape((context.Request.PathBase + context.Request.Path).Value!.TrimEnd('/'))}/finish", Cookie);
        context.Response.StatusCode = StatusCodes.Status303SeeOther;
        context.Response.Headers.Location = request.Link;
    }

    private static async Task FinishAsync(HttpContext context, BrowserProofs proofs, ProofPolicy policy, Func<HttpContext, ProofResult, Task<IResult>> finish)
    {
        Protect(context.Response);
        if (IsFromAnotherSite(context)) return;
        var (body, refusal) = await HttpReplies.ReadAsync(context, MaxFormBytes);
        if (body is null)
        {
            context.Response.StatusCode = refusal;
            return;
        }
        string? code = null; // Never passed on as null, which would mean a proof from another device, and those can be relayed.
        try
        {
            code = HttpText.ParseForm(body, MaxFormBytes).GetValueOrDefault("code");
        }
        catch (MalformedFormException)
        {
            // Then there is no code, and the proof counts as not answered.
        }
        var result = await proofs.FinishAsync(context, policy, code ?? "", context.RequestAborted);
        // This check is over. Otherwise a later one that began in another browser, and came back in this one, would look like this one.
        if (result.Failure != ProofFailure.NotAnswered) context.Response.Cookies.Delete(CookieName, Cookie);
        await (await finish(context, result)).ExecuteAsync(context);
    }

    /// <summary>The path arrives decoded, so that an ID with a ? or # in it would otherwise end the address early.</summary>
    private static string Escape(string path) => string.Join('/', path.Split('/').Select(Uri.EscapeDataString));

    /// <summary>Another site, or another subdomain, could otherwise start a proof in a visitor's name or replace one that is under way. Old browsers do not say.</summary>
    private static bool IsFromAnotherSite(HttpContext context)
    {
        if (context.Request.Headers["Sec-Fetch-Site"].ToString() is "" or "same-origin" or "none") return false;
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return true;
    }

    private static bool IsLocalPath(string path) => path is ['/', not ('/' or '\\'), ..] && !path.Any(char.IsControl);

    private static void Protect(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
    }
}
