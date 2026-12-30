using System.Security.Cryptography;
using ZeroProofly.AspNetCore;
using ZeroProofly.Core.Jose;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.Verifier.AspNetCore;

/// <summary>Asks for proofs from your pages. Ties each one to the browser with a cookie that holds only a random number.</summary>
public sealed class BrowserProofs(OpenIdVerifier verifier, ILogger<BrowserProofs> logger)
{
    /// <summary>The prefix makes browsers refuse this cookie from other hosts, subdomains included.</summary>
    public const string CookieName = "__Host-zeroproofly";
    private const int SecretSize = 32;
    private const int CookieLength = 43;

    /// <summary>After this, a check that starts now can no longer finish.</summary>
    internal TimeSpan CheckLifetime => verifier.CheckLifetime;

    private static readonly CookieOptions Cookie = new() { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true };

    /// <summary>
    /// Starts a proof, replacing this browser's earlier one. Show the link as a button on a phone, or as a QR code elsewhere.
    /// Call it from a POST, and not after the response has started. Add a rate limit to that page: each start uses storage for 5 minutes by default,
    /// and anyone can open it.
    /// </summary>
    public Task<ProofRequest> StartAsync(HttpContext context, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return verifier.CreateRequestAsync(OpenSession(context), policy, flow, ct);
    }

    /// <summary>
    /// The same with the EU's profile of OpenID4VP: an <c>av://</c> link, for the EU's age verification app and others like it when the browser's API cannot be
    /// used. Only for one <c>age_over_NN</c> fact that an issuer with an authority, such as one of the EU's, is trusted for. The verifier then sees the credential
    /// itself, as SPEC.md section 7 says. A Content-Security-Policy with form-action must allow <c>av:</c>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The policy is not such a fact.</exception>
    public Task<ProofRequest> StartEuAgeAsync(HttpContext context, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return verifier.CreateEuAgeRequestAsync(OpenSession(context), policy, flow, ct);
    }

    /// <summary>The EU's way for a policy that only issuers with an authority can meet, and the signed link otherwise.</summary>
    internal Task<ProofRequest> StartLinkAsync(HttpContext context, ProofPolicy policy, ProofFlow flow, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        return verifier.CreateLinkRequestAsync(OpenSession(context), policy, flow, ct);
    }

    /// <summary>
    /// The same through the browser's Digital Credentials API, for a page with a script of your own. Needs <see cref="OpenIdVerifierOptions.Origin"/>.
    /// Your script gives the request to <c>navigator.credentials.get</c>, and posts the answer to an address that calls <see cref="ReceiveBrowserAnswerAsync"/>.
    /// <c>MapZeroProoflyCheck</c> does all of this with <c>browserApi: true</c>.
    /// </summary>
    public Task<BrowserProofRequest> StartBrowserAsync(HttpContext context, ProofPolicy policy, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return verifier.CreateBrowserRequestAsync(OpenSession(context), policy, ct);
    }

    /// <summary>
    /// Reads the answer that your script posts, as JSON: <c>{"protocol":"...","data":{...}}</c>. Writes the reply too, which holds the <c>response_code</c> for
    /// <see cref="FinishAsync"/>. Refuses a page of any other origin, subdomains included.
    /// </summary>
    public async Task ReceiveBrowserAnswerAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        context.Response.Headers.CacheControl = "no-store";
        if (!IsFromOwnPage(context)) return;
        // Before the body is read, so that strangers cannot fill the memory with large ones.
        var session = ReadSession(context);
        var refusal = session is null ? OpenIdVerifier.UnknownAnswer : await verifier.RefuseUnknownBrowserAnswerAsync(session, context.RequestAborted);
        await (refusal is not null ? HttpReplies.SendAsync(context.Response, refusal) : HttpReplies.HandleAsync(context, OpenIdVerifier.MaxBodyBytes, (request, body, ct) =>
            verifier.ReceiveBrowserAnswerAsync(session!, HttpReplies.ContentType(request), body, ct)));
    }

    /// <summary>Every browser with the Digital Credentials API sends this header, and no page can change it. Otherwise refuses the request.</summary>
    internal static bool IsFromOwnPage(HttpContext context)
    {
        if (context.Request.Headers["Sec-Fetch-Site"].ToString() == "same-origin") return true;
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return false;
    }

    private static string OpenSession(HttpContext context)
    {
        if (ReadSession(context) is { } known) return known;
        var session = Base64Url.Encode(RandomNumberGenerator.GetBytes(SecretSize));
        context.Response.Cookies.Append(CookieName, session, Cookie);
        return session;
    }

    /// <summary>
    /// The result, once. While it is <see cref="ProofFailure.NotAnswered"/>, a page showing a QR code may ask again every few seconds.
    /// Keep what you decide in your own session.
    /// </summary>
    /// <param name="policy">What this page needs. It must equal the one the proof was started with.</param>
    /// <param name="responseCode">For a same-device proof, the <c>response_code</c> after the # of the return address. For the browser's API, the one in the reply. Null for a QR code.</param>
    public async Task<ProofResult> FinishAsync(HttpContext context, ProofPolicy policy, string? responseCode, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);
        if (ReadSession(context) is not { } session) return new ProofResult(ProofFailure.NotAnswered, [], RelayProtected: false);
        var result = await verifier.CompleteAsync(session, policy, responseCode, ct);
        if (result.Failure is not (ProofFailure.None or ProofFailure.NotAnswered)) logger.LogInformation("A proof failed with {Failure}.", result.Failure);
        return result;
    }

    /// <summary>The browser's session, from the cookie with exactly this name. Null if it has none.</summary>
    internal static string? ReadSession(HttpContext context) => ReadCookie(context, CookieName) is { Length: CookieLength } value ? value : null;

    /// <summary>
    /// ASP.NET Core ignores case in cookie names, but a browser may protect only the exact <c>__Host-</c>. A subdomain could then set <c>__host-</c>.
    /// Only plain spaces are skipped, because other white space could hide the prefix from the browser in the same way.
    /// </summary>
    internal static string? ReadCookie(HttpContext context, string name)
    {
        var start = name + "=";
        var cookie = context.Request.Headers.Cookie.SelectMany(header => (header ?? "").Split(';')).Select(c => c.TrimStart(' ')).LastOrDefault(c => c.StartsWith(start, StringComparison.Ordinal));
        return cookie is null ? null : Uri.UnescapeDataString(cookie[start.Length..]);
    }
}
