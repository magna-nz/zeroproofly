using System.Net;
using System.Text.Json.Nodes;
using ZeroProofly.Service.Tests.Support;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// What a stranger can try against the program itself: the wrong port, a <c>Host</c> header of their choosing, and headers that only a proxy should send.
/// The attacks on the hand-over are in <c>HandOverAttackTests</c>, beside the library.
/// </summary>
public class ServiceAttackTests
{
    private static async Task<string> ShapeAsync(HttpResponseMessage reply) =>
        $"{(int)reply.StatusCode} [{string.Join(",", reply.Headers.Concat(reply.Content.Headers).Select(h => h.Key).Where(h => h != "Date").Order())}] {await reply.Content.ReadAsStringAsync()}";

    private static HttpRequestMessage Call(string method, string path, string? host = null)
    {
        var request = new HttpRequestMessage(new(method), path) { Headers = { { "Sec-Fetch-Site", "same-origin" } } };
        if (method == "POST") request.Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
        if (host is not null) request.Headers.Host = host;
        return request;
    }

    // The two ports.

    /// <summary>
    /// The private port has no rate limit, and its callers are trusted. So nothing that a browser or a wallet calls may exist there, or a proxy that sent
    /// one path too many would open the whole service without limits.
    /// </summary>
    [Theory]
    [InlineData("POST", "/age-check")]
    [InlineData("POST", "/age-check/finish")]
    [InlineData("POST", "/age-check/browser")]
    [InlineData("POST", "/age-check/browser/answer")]
    [InlineData("POST", "/discount")]
    [InlineData("GET", "/zeroproofly/return")]
    [InlineData("GET", "/zeroproofly/check.js")]
    [InlineData("GET", "/zeroproofly/request/x")]
    [InlineData("POST", "/zeroproofly/response/x")]
    public async Task A_public_address_does_not_exist_on_the_private_port(string method, string path)
    {
        await using var world = await StartAsync();
        using HttpClient site = world.SiteServer(), proxy = world.Proxy();
        using var unknown = await site.SendAsync(Call(method, "/no-such-address"));
        var expected = await ShapeAsync(unknown);
        Assert.StartsWith("404 ", expected);

        foreach (var host in new[] { null, "shop.example", $"127.0.0.1:{world.PublicPort}", $"shop.example:{world.PublicPort}" })
        {
            using var reply = await site.SendAsync(Call(method, path, host));
            Assert.Equal(expected, await ShapeAsync(reply));
            Assert.False(reply.Headers.Contains("Set-Cookie"));
        }
        // The control: on the public port it is there, and answers in its own way.
        using var there = await proxy.SendAsync(Call(method, path));
        Assert.NotEqual(expected, await ShapeAsync(there));
    }

    /// <summary>Which port a call came in on is read from the connection. The caller chooses the <c>Host</c> header and every forwarded header.</summary>
    [Theory]
    [InlineData("POST", "/zeroproofly/result")]
    [InlineData("GET", "/zeroproofly/result")]
    [InlineData("GET", "/health")]
    [InlineData("HEAD", "/health")]
    [InlineData("GET", "/openapi.yaml")]
    public async Task A_private_address_does_not_exist_on_the_public_port(string method, string path)
    {
        // Every caller counts as a proxy here, so that a forwarded header is read, and still changes nothing.
        await using var world = await StartAsync(s => s["ZeroProofly:Service:Proxies"] = "127.0.0.1");
        var wallet = await world.WalletAsync();
        using var browser = world.Browser();
        var code = CodeIn(await VisitAsync(browser, wallet));
        var body = new JsonObject { ["check"] = Check, ["code"] = code, ["session"] = browser.Session }.ToJsonString();
        using HttpClient proxy = world.Proxy(), stranger = world.Stranger();

        using var unknown = await proxy.SendAsync(new HttpRequestMessage(new(method), "/no-such-address"));
        var expected = await ShapeAsync(unknown);
        Assert.StartsWith("404 ", expected);

        foreach (var client in new[] { proxy, stranger })
        {
            foreach (var host in new[] { null, $"127.0.0.1:{world.PrivatePort}", $"localhost:{world.PrivatePort}", $"shop.example:{world.PrivatePort}" })
            {
                using var request = Ask(body, world.Secret);
                (request.Method, request.RequestUri) = (new(method), new(path, UriKind.Relative));
                if (method != "POST") request.Content = null;
                if (host is not null)
                {
                    request.Headers.Host = host;
                    foreach (var (name, value) in new[]
                    {
                        ("X-Forwarded-Host", host), ("X-Forwarded-Port", $"{world.PrivatePort}"), ("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Proto", "http"),
                        ("Forwarded", $"for=127.0.0.1;host={host};proto=http"), ("X-Original-URL", path), ("X-Rewrite-URL", path),
                    })
                    {
                        request.Headers.TryAddWithoutValidation(name, value);
                    }
                }
                using var reply = await client.SendAsync(request);
                Assert.Equal(expected, await ShapeAsync(reply));
            }
        }
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session)); // Nothing was used up.
    }

    [Fact]
    public async Task A_spoofed_Host_header_changes_nothing_that_a_visitor_or_a_wallet_is_told()
    {
        await using var world = await StartAsync();
        var wallet = await world.WalletAsync();
        using var browser = world.Stranger(); // It keeps cookies as a browser does.

        using var first = Call("POST", Check, "evil.example");
        first.Headers.TryAddWithoutValidation("X-Forwarded-Host", "evil.example");
        using var start = await browser.SendAsync(first);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var link = Uri.UnescapeDataString(start.Headers.Location!.OriginalString);
        Assert.DoesNotContain("evil", link);
        Assert.Contains("https://shop.example/zeroproofly/request/", link);
        Assert.All(start.Headers.GetValues("Set-Cookie"), cookie => Assert.DoesNotContain("domain", cookie, StringComparison.OrdinalIgnoreCase));

        // The wallet is sent back to the shop, whatever the browser said.
        var back = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=");
        Assert.Equal("https://shop.example/zeroproofly/return", back[0]);
        using var last = new HttpRequestMessage(HttpMethod.Post, $"{Check}/finish") { Content = new FormUrlEncodedContent([new("code", back[1])]) };
        last.Headers.Host = "evil.example";
        using var finish = await browser.SendAsync(last);
        Assert.Matches("^/age-checked\\?code=[A-Za-z0-9_-]{43}$", finish.Headers.Location!.OriginalString);
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(CodeIn(finish.Headers.Location!.OriginalString), browser.Session));
    }

    // Who a visitor is.

    private static async Task<HttpStatusCode> CallAsync(HttpClient proxy, string? forwardedFor, string path = "/zeroproofly/check.js")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (forwardedFor is not null)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", forwardedFor);
            // Headers that some proxies send, and that this service never reads.
            request.Headers.TryAddWithoutValidation("X-Real-IP", forwardedFor.Split(',')[^1].Trim());
            request.Headers.TryAddWithoutValidation("Forwarded", $"for=\"{forwardedFor.Split(',')[^1].Trim()}\"");
            request.Headers.TryAddWithoutValidation("X-Client-IP", forwardedFor.Split(',')[^1].Trim());
        }
        using var reply = await proxy.SendAsync(request);
        return reply.StatusCode;
    }

    /// <summary>Otherwise anyone could give each of their calls a new address, and no limit would ever be reached.</summary>
    [Theory]
    [InlineData(null)] // No proxy is named.
    [InlineData("10.9.9.9")]
    [InlineData("10.0.0.0/8 2001:db8::/32, 192.168.1.1")]
    [InlineData("127.0.0.2")] // Close, and not this caller.
    [InlineData("::1")] // This caller comes over IPv4.
    public async Task A_forwarded_header_from_an_address_that_is_not_a_named_proxy_is_not_believed(string? proxies)
    {
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = (proxies, "3"));
        using var caller = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(caller, $"203.0.113.{i}"));
        // Every one of them counted as the caller itself.
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "203.0.113.200"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "2001:db8:5::1"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, null));
    }

    /// <summary>ASP.NET Core believes this computer's own IPv6 address unless it is told not to. Another program on the same computer is not the proxy.</summary>
    [Fact]
    public async Task This_computer_itself_is_not_a_proxy_over_IPv6_either()
    {
        Assert.SkipUnless(System.Net.Sockets.Socket.OSSupportsIPv6, "This computer has no IPv6.");
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("10.9.9.9", "3"), listen: IPAddress.IPv6Loopback);
        using var caller = new HttpClient { BaseAddress = new($"http://[::1]:{world.PublicPort}") };
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(caller, $"203.0.113.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "203.0.113.200"));
    }

    /// <summary>
    /// A listener on every address gets an IPv4 caller as an IPv6 address, ::ffff:127.0.0.1. That is still the IPv4 caller, and no IPv6 network holds it,
    /// whatever the network's size and wherever it starts.
    /// </summary>
    [Theory]
    [InlineData("2001:db8::/33")]
    [InlineData("2001:db8::/65")]
    [InlineData("::/97")]
    [InlineData("10.9.9.9 fc00::/7 2001:db8::/33 ::1")]
    public async Task An_IPv6_network_does_not_make_an_IPv4_caller_a_proxy(string proxies)
    {
        Assert.SkipUnless(System.Net.Sockets.Socket.OSSupportsIPv6, "This computer has no IPv6.");
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = (proxies, "3"), listen: IPAddress.IPv6Any);
        using var caller = world.Proxy(); // Over IPv4.
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(caller, $"203.0.113.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "203.0.113.200"));
    }

    /// <summary>The same listener, with the caller named as it is, or as the IPv6 address that it arrives as: both name the IPv4 proxy.</summary>
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("127.0.0.0/8")]
    [InlineData("::ffff:127.0.0.0/104")]
    public async Task A_proxy_that_arrives_as_an_IPv6_address_is_the_IPv4_proxy_that_was_named(string proxies)
    {
        Assert.SkipUnless(System.Net.Sockets.Socket.OSSupportsIPv6, "This computer has no IPv6.");
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = (proxies, "3"), listen: IPAddress.IPv6Any);
        using var proxy = world.Proxy(); // Over IPv4.
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.5"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "203.0.113.5"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.9"));
        // Over IPv6 this computer is another caller, which nobody named.
        using var other = new HttpClient { BaseAddress = new($"http://[::1]:{world.PublicPort}") };
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(other, $"198.51.100.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(other, "198.51.100.200"));
    }

    /// <summary>
    /// A proxy that listens on every address writes an IPv4 visitor as ::ffff:100.64.0.9. That visitor is not a proxy because an IPv6 network is named,
    /// so what the visitor wrote before it is not believed. And it is the same visitor as 100.64.0.9.
    /// </summary>
    [Fact]
    public async Task A_visitor_that_the_proxy_writes_as_an_IPv6_address_is_that_IPv4_visitor()
    {
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("127.0.0.1 2001:db8::/33", "3"));
        using var proxy = world.Proxy();
        for (var i = 0; i < 2; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, $"198.51.100.{i}, ::ffff:100.64.0.9"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "198.51.100.2, 100.64.0.9"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "198.51.100.3, ::ffff:100.64.0.9"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "198.51.100.4, [::ffff:100.64.0.9]:4711"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "100.64.0.9"));
    }

    /// <summary>ASP.NET Core has a setting that believes this header from anyone. This program does not read it.</summary>
    [Fact]
    public async Task No_other_setting_makes_every_caller_a_proxy()
    {
        await using var world = await StartAsync(s => (s["ForwardedHeaders_Enabled"], s["ZeroProofly:Service:Limits:Visitor"]) = ("true", "3"));
        using var caller = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(caller, $"203.0.113.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "203.0.113.200"));
        Assert.Contains(world.Logs.From(Microsoft.Extensions.Logging.LogLevel.Warning), l => l.StartsWith("ForwardedHeaders_Enabled is set, and is not used here."));
    }

    /// <summary>The same setting beside a named proxy: still only that proxy is believed.</summary>
    [Fact]
    public async Task Nor_does_it_beside_a_named_proxy()
    {
        await using var world = await StartAsync(s =>
            (s["ForwardedHeaders_Enabled"], s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("true", "10.9.9.9", "3"));
        using var caller = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(caller, $"203.0.113.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(caller, "203.0.113.200"));
    }

    [Fact]
    public async Task A_named_proxy_says_who_each_visitor_is()
    {
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("127.0.0.1", "3"));
        using var proxy = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.5"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "203.0.113.5"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.9")); // Another visitor is not held up.

        // One home has a whole IPv6 /64, so its addresses share a limit. The next /64 is someone else.
        foreach (var address in new[] { "2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "[2001:db8:1:2::3]:4711" }) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, address));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "2001:db8:1:2:abcd::1"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "2001:db8:1:3::1"));
    }

    /// <summary>A proxy adds the visitor's address after whatever the visitor sent. Only that last part is the proxy's word.</summary>
    [Fact]
    public async Task A_visitor_gets_no_new_limit_by_sending_the_header_themself()
    {
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("127.0.0.1", "3"));
        using var proxy = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, $"198.51.100.{i}, 203.0.113.5"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "198.51.100.77, 203.0.113.5"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "127.0.0.1, 203.0.113.5")); // Not by naming the proxy either.
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.5, 203.0.113.9"));
    }

    /// <summary>Two proxies in a row, such as a network in front of the site's own proxy, work when both are named.</summary>
    [Fact]
    public async Task With_two_named_proxies_in_a_row_the_visitor_is_the_first_address_that_is_neither()
    {
        await using var world = await StartAsync(s => (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"]) = ("127.0.0.1 192.0.2.0/24", "3"));
        using var proxy = world.Proxy();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, $"198.51.100.{i}, 203.0.113.5, 192.0.2.7"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "203.0.113.5, 192.0.2.8"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "203.0.113.9, 192.0.2.7"));
    }

    [Fact]
    public async Task A_network_of_many_visitors_has_a_limit_too()
    {
        await using var world = await StartAsync(s =>
            (s["ZeroProofly:Service:Proxies"], s["ZeroProofly:Service:Limits:Visitor"], s["ZeroProofly:Service:Limits:Network"]) = ("127.0.0.1", "3", "5"));
        using var proxy = world.Proxy();
        // One customer with a /48 can use a new /64 for every call.
        for (var i = 0; i < 5; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, $"2001:db8:7:{i:x}::1"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(proxy, "2001:db8:7:ffff::1"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(proxy, "2001:db8:8::1"));
    }

    // A request that cannot be read.

    /// <summary>Sends the bytes as they are, and gives back all that comes until the service closes the connection.</summary>
    private static async Task<string> RawAsync(int port, string request)
    {
        using var caller = new System.Net.Sockets.TcpClient();
        await caller.ConnectAsync(IPAddress.Loopback, port);
        var stream = caller.GetStream();
        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(request));
        using var reader = new StreamReader(stream, System.Text.Encoding.ASCII);
        return await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(20));
    }

    /// <summary>
    /// A body that is not what its headers say cannot be read at all. That is the caller's mistake, so the reply is a 400 and the connection is closed.
    /// And it is no error here: anyone can send one, on the public port with no secret and no cookie, and each would otherwise be an entry in the log.
    /// </summary>
    [Theory]
    // A chunk whose size is not a number.
    [InlineData(true, "ZZ\r\n{}")]
    [InlineData(false, "ZZ\r\ncode=x")]
    // A chunk that is longer than its size says.
    [InlineData(true, "2\r\n{}XX")]
    [InlineData(false, "4\r\ncode=x")]
    // A size that is larger than any number. The web server fails on these in another way than on the ones above.
    [InlineData(true, "FFFFFFFFFFFFFFFFFF\r\n{}")]
    [InlineData(false, "FFFFFFFFFFFFFFFFFF\r\ncode=x")]
    [InlineData(true, "80000000\r\n{}")]
    [InlineData(false, "80000000\r\ncode=x")]
    public async Task A_body_that_cannot_be_read_gets_a_400_and_is_no_error_in_the_log(bool isPrivate, string chunk)
    {
        await using var world = await StartAsync();
        var warnings = world.Logs.From(Microsoft.Extensions.Logging.LogLevel.Warning).Count();
        // On the private port with the right secret, as the site's own server would send it. On the public port to the last step, which anyone can call.
        var head = isPrivate
            ? $"POST {ResultPath} HTTP/1.1\r\nHost: shop.example\r\nAuthorization: Bearer {world.Secret}\r\nContent-Type: application/json\r\n"
            : $"POST {Check}/finish HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\n";
        // A second request follows on the same connection. Where the first one's body ends is not known, so nothing after it may be read as a request.
        var second = $"GET {(isPrivate ? "/health" : "/zeroproofly/check.js")} HTTP/1.1\r\nHost: shop.example\r\n\r\n";

        for (var i = 0; i < 3; i++)
        {
            var answer = await RawAsync(isPrivate ? world.PrivatePort : world.PublicPort, $"{head}Transfer-Encoding: chunked\r\n\r\n{chunk}\r\n0\r\n\r\n{second}");
            Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", answer);
            if (isPrivate) Assert.Contains("""{"error":"invalid_request"}""", answer); // As for any other body that cannot be used.
            Assert.Single(System.Text.RegularExpressions.Regex.Matches(answer, "HTTP/1.1 "));
            Assert.DoesNotContain("chunk", answer.Replace("Transfer-Encoding: chunked", ""), StringComparison.OrdinalIgnoreCase); // Not the words of the server's own failure.
        }

        foreach (var level in new[] { Microsoft.Extensions.Logging.LogLevel.Error, Microsoft.Extensions.Logging.LogLevel.Critical }) Assert.Empty(world.Logs.From(level));
        Assert.Equal(warnings, world.Logs.From(Microsoft.Extensions.Logging.LogLevel.Warning).Count());
        Assert.DoesNotContain("Exception", world.Logs.All);
        // And the service is as well as before.
        Assert.Equal((HttpStatusCode.OK, NotAnswered), await world.RedeemAsync("a-code", "a-session"));
    }
}
