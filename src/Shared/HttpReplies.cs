using System.Buffers;
using System.Text;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace ZeroProofly.AspNetCore;

/// <summary>Between ASP.NET Core and the libraries. Compiled into both hosting packages.</summary>
internal static class HttpReplies
{
    /// <summary>A body is kept in memory until it is complete, so a sender may not take as long as they like.</summary>
    internal static readonly TimeSpan BodyTime = TimeSpan.FromSeconds(30);

    /// <summary>Joined if sent more than once, because Multipaz may do that.</summary>
    public static string? ContentType(HttpRequest request) => request.Headers.ContentType is { Count: > 0 } values ? string.Join(",", values.ToArray()) : null;

    public static IReadOnlyList<string> Header(HttpRequest request, string name) => [.. request.Headers[name].Select(v => v ?? "")];

    /// <summary>Reads the body, and handles it only if it is not too large or too slow.</summary>
    public static async Task HandleAsync(HttpContext context, int maxBytes, Func<HttpRequest, ReadOnlyMemory<byte>, CancellationToken, Task<ProtocolReply>> handle)
    {
        var (body, refusal) = await ReadAsync(context, maxBytes);
        await SendAsync(context.Response, body is null
            ? new ProtocolReply(refusal, "application/json", """{"error":"invalid_request"}""")
            : await handle(context.Request, body, context.RequestAborted));
    }

    public static async Task SendAsync(HttpResponse response, ProtocolReply reply)
    {
        response.StatusCode = reply.Status;
        response.ContentType = reply.ContentType;
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
        if (reply.Status == StatusCodes.Status401Unauthorized) response.Headers[HeaderNames.WWWAuthenticate] = new StringValues($"DPoP algs=\"{P256.JoseName}\"");
        // A refusal can leave before the body was read. A proxy that is still sending the body may then close the connection once it has the reply's text, as
        // Caddy does. Without a length, the reply's end would come after the text, and get lost: the caller would see a broken reply, not the refusal.
        response.ContentLength = Encoding.UTF8.GetByteCount(reply.Body);
        try
        {
            await response.WriteAsync(reply.Body, response.HttpContext.RequestAborted);
        }
        catch when (!response.HasStarted)
        {
            // The call was over before the reply began. The host may still answer it, with a text of its own or none, which the length would not fit.
            response.ContentLength = null;
            throw;
        }
    }

    /// <summary>
    /// The body, or the status to refuse it with. Never keeps more than the limit, or for longer than <see cref="BodyTime"/>. A body that the web server
    /// cannot read is refused too, and is not an exception.
    /// </summary>
    public static async Task<(byte[]? Body, int Refusal)> ReadAsync(HttpContext context, int maxBytes)
    {
        var (request, ct) = (context.Request, context.RequestAborted);
        if (request.ContentLength > maxBytes) return (null, StatusCodes.Status413PayloadTooLarge);
        using var timer = new CancellationTokenSource(BodyTime, context.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, timer.Token);
        try
        {
            while (true)
            {
                var read = await request.BodyReader.ReadAsync(either.Token);
                var isTooLarge = read.Buffer.Length > maxBytes;
                var body = read.IsCompleted && !isTooLarge ? read.Buffer.ToArray() : null;
                request.BodyReader.AdvanceTo(isTooLarge || body is not null ? read.Buffer.End : read.Buffer.Start, read.Buffer.End);
                if (isTooLarge) return (null, StatusCodes.Status413PayloadTooLarge);
                if (body is not null) return (body, 0);
            }
        }
        catch (OperationCanceledException) when (timer.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            return (null, StatusCodes.Status408RequestTimeout);
        }
        catch (IOException e)
        {
            // The web server could not read the body: a chunk whose size is not a number, a body that ends before its length, or a sender who is too slow
            // for the server or went away. That is the sender's mistake, like a body that is too large, and anyone can make it as often as they like. So it
            // is refused here, and does not go on as a failure of the app. The server names the status, if it names one.
            return (null, e is BadHttpRequestException { StatusCode: >= 400 and < 500 } unread ? unread.StatusCode : StatusCodes.Status400BadRequest);
        }
    }
}
