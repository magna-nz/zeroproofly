using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using ZeroProofly.Service.Tests.Support;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// What the service does with a failure that nothing else answered for: what the caller is told, and what goes to the log. The tests with a running
/// service are in <see cref="ServiceTests"/> and <see cref="ServiceAttackTests"/>. These give the service's own handler each kind of failure by hand.
/// </summary>
public class FailureTests
{
    /// <summary>What a library could put into its message: where the store is, and how to get in.</summary>
    private const string Inside = "redis.internal:6379,password=hunter2";

    private static async Task<(int Status, string Body, string? Connection, Logs Logs)> FailAsync(Exception failure, bool isGone = false)
    {
        var logs = new Logs();
        var context = new DefaultHttpContext { Response = { Body = new MemoryStream() }, RequestAborted = new CancellationToken(isGone) };
        await ServiceApp.AnswerFailuresAsync(context, _ => throw failure, logs);
        return (context.Response.StatusCode, System.Text.Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray()), context.Response.Headers.Connection, logs);
    }

    public static TheoryData<Exception, int, string> Failures => new()
    {
        { new RedisException(Inside), 503, "This cannot be done at the moment. Try again shortly." },
        { new RedisException(Inside, new IOException(Inside)), 503, "This cannot be done at the moment. Try again shortly." },
        { new TimeoutException(Inside), 503, "This cannot be done at the moment. Try again shortly." },
        { new InvalidOperationException(Inside, new IOException(Inside)), 500, "Something went wrong here." },
        { new AggregateException(Inside, new RedisException(Inside)), 500, "Something went wrong here." },
        { new IOException(Inside), 500, "Something went wrong here." },
        { new OperationCanceledException(Inside), 500, "Something went wrong here." }, // Not the caller's doing: the caller is still there.
    };

    /// <summary>
    /// A failure's message is written by another library, and could hold an address or a secret. So it is not sent, and it is not written to the log:
    /// only the kind of failure and the place are.
    /// </summary>
    [Theory]
    [MemberData(nameof(Failures))]
    public async Task A_failures_message_is_not_sent_and_not_logged(Exception failure, int status, string text)
    {
        var (answered, body, _, logs) = await FailAsync(failure);
        Assert.Equal((status, text), (answered, body));
        var line = Assert.Single(logs.From(LogLevel.Error));
        Assert.StartsWith($"A call could not be answered. {failure.GetType().FullName} ", line);
        foreach (var part in new[] { Inside, "hunter2", "redis.internal" }) Assert.DoesNotContain(part, logs.All);
    }

    /// <summary>
    /// A request that the server could not read is the caller's mistake. It gets the status that the server gave it, the connection is closed, and it is
    /// no error in the log, where any caller could otherwise write as often as they like.
    /// </summary>
    [Theory]
    [InlineData(400, 400)]
    [InlineData(408, 408)] // The body came too slowly.
    [InlineData(413, 413)] // The body is too large.
    [InlineData(500, 400)] // Never a status that says the service failed.
    [InlineData(200, 400)]
    [InlineData(302, 400)]
    public async Task A_request_that_cannot_be_read_is_the_callers_mistake(int given, int status)
    {
        var (answered, body, connection, logs) = await FailAsync(new BadHttpRequestException(Inside, given));
        Assert.Equal((status, "This request cannot be read.", "close"), (answered, body, connection));
        foreach (var level in new[] { LogLevel.Information, LogLevel.Warning, LogLevel.Error, LogLevel.Critical }) Assert.Empty(logs.From(level));
        Assert.Equal("A request could not be read. Microsoft.AspNetCore.Http.BadHttpRequestException", Assert.Single(logs.From(LogLevel.Debug)));
    }

    /// <summary>
    /// A caller who went away gets no reply, and their going is no error. What failed for another reason at that moment is still an error, and still
    /// without its message: it does not go on to the server, which would write all of it to the log.
    /// </summary>
    [Fact]
    public async Task A_caller_who_went_away_is_no_error_and_a_failure_at_that_moment_is_still_logged_without_its_message()
    {
        foreach (var going in new Exception[] { new OperationCanceledException(Inside), new TaskCanceledException(Inside), new IOException(Inside), new BadHttpRequestException(Inside) })
        {
            var (status, body, _, logs) = await FailAsync(going, isGone: true);
            Assert.Equal((200, ""), (status, body)); // Nothing was written.
            foreach (var level in new[] { LogLevel.Information, LogLevel.Warning, LogLevel.Error, LogLevel.Critical }) Assert.Empty(logs.From(level));
            Assert.DoesNotContain(Inside, logs.All);
        }

        var (_, written, _, failed) = await FailAsync(new RedisException(Inside), isGone: true);
        Assert.Equal("", written);
        Assert.StartsWith("A call could not be answered. StackExchange.Redis.RedisException ", Assert.Single(failed.From(LogLevel.Error)));
        Assert.DoesNotContain(Inside, failed.All);
    }
}
