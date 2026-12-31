using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using ZeroProofly.AspNetCore;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace ZeroProofly.Verifier.AspNetCore;

/// <summary>
/// For a verifier that runs as a program of its own beside an app, which may be in any language (SPEC.md section 14). Says where and to whom a result is
/// given. Use it with <c>MapZeroProoflyHandOver</c> and <c>MapZeroProoflyResult</c>.
/// </summary>
public sealed record HandOverOptions
{
    /// <summary>Where the app's server asks for a result, on the private listener only.</summary>
    public const string ResultPath = "/zeroproofly/result";

    /// <summary>
    /// The port of the private listener, which only the app's server may reach. A result is given on this port and on no other. It is found from the
    /// connection, never from the <c>Host</c> header, which the caller chooses. It must not be reachable from the internet.
    /// </summary>
    public required int PrivatePort { get; init; }

    /// <summary>
    /// What the app's server sends as <c>Authorization: Bearer</c>. Each is 32 random bytes or more, in base64. Give one, or two while one is replaced.
    /// Secret: never put one in source control, a log or a page.
    /// </summary>
    public required IReadOnlyList<string> Secrets { get; init; }
}

/// <summary>Hands the result of a check to an app that runs beside this verifier: a code for the browser, and the result for the app's server (SPEC.md section 14).</summary>
internal sealed class HandOver(string host, ITransactionStore store, TimeProvider clock, ILogger logger)
{
    private const string Reserved = "/zeroproofly";
    private const string Bearer = "Bearer ";
    private const int MaxBodyBytes = 1024;
    private const int CodeSize = 32;
    private const int MinSecretSize = 32;
    private const int MaxSecrets = 2;
    private const int TimeSize = sizeof(long);

    /// <summary>How long a result waits to be read.</summary>
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    /// <summary>How long after the first read the same call gets the same reply, because the first reply can be lost on its way to the app.</summary>
    private static readonly TimeSpan RepeatedFor = TimeSpan.FromSeconds(60);

    /// <summary>Also the reply for a result whose time is over, and for a wrong code, session or check. An app cannot tell these apart.</summary>
    internal const string NotAnswered = """{"valid":false,"failure":"NotAnswered","relay_protected":false,"facts":[]}""";

    private readonly Lock _lock = new();
    private readonly List<(string Path, string Return)> _checks = [];

    /// <summary>Remembers a check and where its result goes, so that no path of one is also a path of another.</summary>
    /// <exception cref="ArgumentException">A path is not allowed.</exception>
    public void Register(string path, string returnPath)
    {
        RequireCheckPath(path);
        RequireReturnPath(returnPath);
        lock (_lock)
        {
            (string Path, string Return)[] all = [.. _checks, (path, returnPath)];
            if (_checks.Any(c => IsAtOrUnder(path, c.Path) || IsAtOrUnder(c.Path, path)))
                throw new ArgumentException($"The check {path} is the same as another check, or one is under the other. Each check needs a path of its own.", nameof(path));
            // The proxy sends a check's path to this verifier, so a page of the app cannot be there.
            if (all.Any(c => IsAtOrUnder(returnPath, c.Path)))
                throw new ArgumentException($"The return path {returnPath} is under the check {all.First(c => IsAtOrUnder(returnPath, c.Path)).Path}. It must be a page of the app.", nameof(returnPath));
            if (_checks.Any(c => IsAtOrUnder(c.Return, path)))
                throw new ArgumentException($"The check {path} is over the return path {_checks.First(c => IsAtOrUnder(c.Return, path)).Return}, which must be a page of the app.", nameof(path));
            // The app knows which check a result is for only by the page that the visitor came back to.
            if (_checks.Any(c => string.Equals(c.Return, returnPath, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException($"The return path {returnPath} is already used by another check. Each check needs its own, or a proof of one fact could pass for another.", nameof(returnPath));
            _checks.Add((path, returnPath));
        }
    }

    /// <exception cref="ArgumentException">Not a path that a check with a hand-over can have.</exception>
    internal static void RequireCheckPath(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (Fault(path) is { } fault) throw new ArgumentException($"A check's path must be like /age-check. {fault}", nameof(path));
        if (path.EndsWith('/')) throw new ArgumentException("A check's path must be like /age-check, with no / at its end.", nameof(path));
        // The app names a check by its path, so each path is one check.
        if (path.Contains('{') || path.Contains('}') || path.Contains('*') || !IsPlainRoute(path))
            throw new ArgumentException("A check that hands its result to an app cannot have parts such as {id} in its path.", nameof(path));
        if (IsAtOrUnder(path, Reserved)) throw new ArgumentException($"A check's path cannot be under {Reserved}, which the verifier uses itself.", nameof(path));
    }

    /// <summary>The app's own setup chooses the return path, so this stops a mistake there. Nothing in a request can change where a visitor is sent.</summary>
    /// <exception cref="ArgumentException">Not a page of the app.</exception>
    internal static void RequireReturnPath(string returnPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(returnPath);
        if (Fault(returnPath) is { } fault) throw new ArgumentException($"A return path must be like /age-checked. {fault}", nameof(returnPath));
        if (IsAtOrUnder(returnPath, Reserved)) throw new ArgumentException($"A return path cannot be under {Reserved}. It must be a page of the app.", nameof(returnPath));
    }

    /// <summary>
    /// Why a path is not one on this origin that every browser, proxy and server reads in the same way. Null if it is. Two slashes or a backslash first
    /// would name another host, a ? or # would end the path early, and browsers drop tabs and line ends before they read an address. A path is also
    /// compared here as it is written, so it must have no other way of being read: a browser takes out a part that is . or .., many proxies take out an
    /// empty part, and a % can stand for any character, also for one that is refused here. So /x/../age-check or /%61ge-check would be another check's
    /// path to them, and not to this. Only visible ASCII is left, so that the address never has to be changed to send it.
    /// </summary>
    private static string? Fault(string path)
    {
        if (path is not ['/', ..]) return "It must start with /.";
        if (!path.All(c => c is > ' ' and <= '~' and not ('?' or '#' or '\\' or '%')))
            return "It cannot have ?, #, \\, %, a space, a control character, or a character outside ASCII.";
        if (path.Contains("//", StringComparison.Ordinal) || path.Split('/').Any(part => part is "." or ".."))
            return "It cannot have a part that is empty, . or .., as in /a//b or /a/../b. A browser or a proxy takes such a part out.";
        return null;
    }

    /// <summary>Whether routing reads the path as plain text. A path that routing cannot read at all is not one either.</summary>
    private static bool IsPlainRoute(string path)
    {
        try
        {
            return RoutePatternFactory.Parse(path).Parameters.Count == 0;
        }
        catch (RoutePatternException)
        {
            return false;
        }
    }

    /// <summary>Addresses are matched without regard to case, so these are too.</summary>
    private static bool IsAtOrUnder(string path, string parent) =>
        path.Equals(parent, StringComparison.OrdinalIgnoreCase) || path.StartsWith(parent + "/", StringComparison.OrdinalIgnoreCase);

    /// <summary>The hashes of the secrets, so that the texts are not kept.</summary>
    /// <exception cref="ArgumentException">A secret is not allowed. The message never holds one.</exception>
    internal static byte[][] ReadSecrets(IReadOnlyList<string>? secrets)
    {
        if (secrets is not { Count: >= 1 and <= MaxSecrets }) throw new ArgumentException($"Give 1 or {MaxSecrets} secrets.", nameof(secrets));
        foreach (var secret in secrets)
        {
            var bytes = new byte[secret?.Length ?? 0];
            // White space too, which the decoder would skip: the app's server would then send a text that is not this one.
            if (string.IsNullOrEmpty(secret) || secret.Any(char.IsWhiteSpace) || !Convert.TryFromBase64String(secret, bytes, out var size))
                throw new ArgumentException("A secret is not base64.", nameof(secrets));
            CryptographicOperations.ZeroMemory(bytes);
            if (size < MinSecretSize) throw new ArgumentException($"A secret is too short. It must be at least {MinSecretSize} random bytes in base64.", nameof(secrets));
        }
        if (secrets.Distinct(StringComparer.Ordinal).Count() != secrets.Count) throw new ArgumentException("The two secrets are the same.", nameof(secrets));
        return [.. secrets.Select(Hash)];
    }

    private static byte[] Hash(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    /// <summary>
    /// The last step of a check: saves the result under a new code, and sends the browser to the app's page with that code. The caller has already set
    /// <c>Cache-Control</c> and <c>Referrer-Policy</c>.
    /// </summary>
    /// <param name="check">The check's path, from the app's own setup. Never from the request.</param>
    /// <param name="returnPath">From the app's own setup. Never from the request.</param>
    public async Task<IResult> SendBackAsync(HttpContext context, string check, string returnPath, ProofResult result)
    {
        var location = returnPath;
        // Not answered means that nothing was read: a wrong or used response code, another check, or no session. Then nothing is saved, because saving
        // drops the session's earlier result, and any site can send a visitor to the return page, whose script then finishes with nothing to show.
        // The app loses nothing: for such a code it would be told the same as for no code at all.
        if (result.Failure != ProofFailure.NotAnswered && BrowserProofs.ReadSession(context) is { } session)
        {
            var code = Base64Url.Encode(RandomNumberGenerator.GetBytes(CodeSize));
            try
            {
                // One for each session, so the earlier one is dropped, also if it was read and could still be given again. The store keeps a result for longer
                // than it waits to be read, so that one read at the last moment has its 60 seconds too. Not cancelled, because the verifier gave it only once.
                var waitsUntil = clock.GetUtcNow() + Lifetime;
                var isSaved = await store.TryAddAsync(Key("owner", session), ResultKey(code, session, check), [.. Write(waitsUntil), .. Write(result)], waitsUntil + RepeatedFor, ownerLimit: 1, CancellationToken.None);
                // A code is random, so a store has none like it. One that says no all the same has saved nothing, and the visitor gets no code for it.
                if (isSaved) location += "?code=" + code;
                else logger.LogWarning("A result could not be saved for the app. {Reason}", "The store did not save it.");
            }
            catch (Exception e)
            {
                // The visitor still goes back to the app, which is told that there is no result. Only the type, because a message could hold a connection string.
                logger.LogWarning("A result could not be saved for the app. {Reason}", e.GetType().Name + ".");
            }
        }
        context.Response.Headers.Location = location;
        return Results.StatusCode(StatusCodes.Status303SeeOther);
    }

    /// <summary>
    /// For the app's server: gives a result to whoever has the secret, the code, the session and the check's path. The same call gets it again until
    /// <see cref="RepeatedFor"/> after the first.
    /// </summary>
    /// <param name="secrets">From <see cref="ReadSecrets"/>.</param>
    public async Task RedeemAsync(HttpContext context, int privatePort, byte[][] secrets)
    {
        var (request, response) = (context.Request, context.Response);
        // By the port that the connection came in on. On any other, this address does not exist.
        if (context.Connection.LocalPort != privatePort)
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
        if (!HttpMethods.IsPost(request.Method))
        {
            response.Headers.Allow = HttpMethods.Post;
            response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return;
        }
        // Before the body is read, so that only the app's server can make this verifier do any work.
        if (!HasSecret(request, secrets))
        {
            response.Headers[HeaderNames.WWWAuthenticate] = "Bearer";
            await SendAsync(response, StatusCodes.Status401Unauthorized, """{"error":"invalid_token"}""");
            return;
        }
        if (await ReadAsync(context) is not var (check, code, session))
        {
            await SendAsync(response, StatusCodes.Status400BadRequest, """{"error":"invalid_request"}""");
            return;
        }

        string? result;
        context.RequestAborted.ThrowIfCancellationRequested();
        try
        {
            result = await FindAsync(code, session, check);
        }
        catch (Exception e) // Also a cancellation, which is then the store's own: no call to it is cancelled here.
        {
            logger.LogWarning("A result could not be read for the app. {Reason}", e.GetType().Name + ".");
            await SendAsync(response, StatusCodes.Status503ServiceUnavailable, """{"error":"temporarily_unavailable"}""");
            return;
        }
        await SendAsync(response, StatusCodes.Status200OK, result ?? NotAnswered);
    }

    /// <summary>
    /// The result, if it may be given now. Null if not. It stays in the store, and the time of the first read is saved beside it, once. So calls at the same
    /// moment all get it, on any number of servers with one store, and no later call moves that time.
    /// </summary>
    private async Task<string?> FindAsync(string code, string session, string check)
    {
        // A call is in time if it came in time, however slow the store is. So two calls at the same moment get the same.
        var came = clock.GetUtcNow();
        // All three are in the key, so a wrong one finds nothing, and then nothing is saved.
        if (await store.GetAsync(ResultKey(code, session, check), CancellationToken.None) is not { } saved) return null;
        var (waitsUntil, result) = (ReadTime(saved), Encoding.UTF8.GetString(saved.AsSpan(TimeSize)));
        var keptUntil = waitsUntil + RepeatedFor;

        var readKey = Key("first-read", code, session, check);
        var firstRead = await store.GetAsync(readKey, CancellationToken.None);
        if (firstRead is null)
        {
            if (came >= waitsUntil) return null;
            var isFirst = await SaveFirstReadAsync(readKey, came, keptUntil);
            // Another call was first, a moment ago. If the store fails now, the app can ask again.
            if (!isFirst) firstRead = await store.GetAsync(readKey, CancellationToken.None);
            // A store that took until now may have forgotten an earlier read, and then nobody can say that this is the first.
            if (clock.GetUtcNow() >= keptUntil) return null;
            if (!isFirst && firstRead is null) WarnNotSaved("The store did not save it.");
        }
        return firstRead is null || came < ReadTime(firstRead) + RepeatedFor ? result : null;
    }

    /// <summary>
    /// If this fails, nobody had read the result when this call asked, so this call gets it all the same. The result is then still one that nobody read, as
    /// nothing says otherwise: calls get it until its 2 minutes are over, and the first whose time can be saved starts the 60 seconds.
    /// </summary>
    /// <returns>False if the store has the time of another call's read.</returns>
    private async Task<bool> SaveFirstReadAsync(byte[] readKey, DateTimeOffset came, DateTimeOffset keptUntil)
    {
        try
        {
            // An owner of its own, so that it takes the place of no result. It ends with the result, and not before.
            return await store.TryAddAsync(readKey, readKey, Write(came), keptUntil, ownerLimit: 1, CancellationToken.None);
        }
        catch (Exception e)
        {
            WarnNotSaved(e.GetType().Name + ".");
            return true;
        }
    }

    private void WarnNotSaved(string reason) => logger.LogWarning("The time of a result's first read could not be saved. {Reason}", reason);

    /// <summary>Compares hashes, and every one of them, so that the time taken says nothing about a secret or which one it was.</summary>
    private static bool HasSecret(HttpRequest request, byte[][] secrets)
    {
        if (request.Headers.Authorization is not [{ } header] || !header.StartsWith(Bearer, StringComparison.OrdinalIgnoreCase)) return false;
        var given = Hash(header[Bearer.Length..]);
        var isKnown = false;
        foreach (var secret in secrets) isKnown |= CryptographicOperations.FixedTimeEquals(given, secret);
        return isKnown;
    }

    /// <summary>Null for anything but a JSON object of at most 1 KiB, read by the rules of section 5, with these three as text.</summary>
    private static async Task<(string Check, string Code, string Session)?> ReadAsync(HttpContext context)
    {
        if (!HttpText.IsType(HttpReplies.ContentType(context.Request), HttpText.Json)) return null;
        if ((await HttpReplies.ReadAsync(context, MaxBodyBytes)).Body is not { } body) return null;
        try
        {
            var json = StrictJson.ParseObject(body, MaxBodyBytes);
            return StrictJson.Text(json, "check") is { } check && StrictJson.Text(json, "code") is { } code && StrictJson.Text(json, "session") is { } session ? (check, code, session) : null;
        }
        catch (MalformedJoseException)
        {
            return null;
        }
    }

    private static Task SendAsync(HttpResponse response, int status, string json)
    {
        response.StatusCode = status;
        response.ContentType = HttpText.Json;
        return response.WriteAsync(json, response.HttpContext.RequestAborted);
    }

    /// <summary>What a result holds, and nothing else: no certificate, date or key.</summary>
    internal static byte[] Write(ProofResult result)
    {
        var facts = new JsonArray();
        if (result.IsValid)
        {
            foreach (var fact in result.Facts)
                facts.Add((JsonNode)new JsonObject { ["doctype"] = fact.Claim.DocType, ["namespace"] = fact.Claim.Namespace, ["element"] = fact.Claim.Element, ["issuer_id"] = fact.IssuerId });
        }
        var reply = new JsonObject { ["valid"] = result.IsValid, ["failure"] = result.IsValid ? null : result.Failure.ToString(), ["relay_protected"] = result.RelayProtected, ["facts"] = facts };
        return Encoding.UTF8.GetBytes(reply.ToJsonString());
    }

    private static byte[] Write(DateTimeOffset time)
    {
        var bytes = new byte[TimeSize];
        BinaryPrimitives.WriteInt64BigEndian(bytes, time.UtcTicks);
        return bytes;
    }

    private static DateTimeOffset ReadTime(ReadOnlySpan<byte> saved) => new(BinaryPrimitives.ReadInt64BigEndian(saved), TimeSpan.Zero);

    /// <summary>Up to 0.4.1 the name was "result", for a result with no time before it. So servers of both versions can share a store, and neither reads the other's.</summary>
    private byte[] ResultKey(string code, string session, string check) => Key("timed-result", code, session, check);

    /// <summary>The store holds only this hash, never a code or a session.</summary>
    private byte[] Key(params string[] parts) => StoreKey.Hash(["zeroproofly-handover", host, .. parts]);
}
