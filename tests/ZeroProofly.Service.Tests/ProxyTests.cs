using System.Net;
using ZeroProofly.Service.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The service behind a real nginx, beside a shop, as it runs for real: nginx answers HTTPS for the shop's one address, and passes the service's paths to
/// the service's public port. What nginx is told is the example in service/examples/nginx.conf. Needs Docker, and the name of an nginx image in
/// ZEROPROOFLY_NGINX. Without it these tests are skipped.
/// </summary>
public class ProxyTests
{
    private const string S = "ZeroProofly:Service:";

    /// <summary>The largest body that the service reads: a wallet's answer.</summary>
    private const int MaxAnswer = 1536 * 1024;
    private const int TwoMegabytes = 2 * 1024 * 1024;

    /// <summary>On Linux nginx shares this computer's network. Elsewhere Docker runs in a virtual machine, whose calls arrive from this computer itself.</summary>
    private const string NginxAddress = "127.0.0.1 ::1";

    [Fact]
    public async Task The_proxy_sends_the_services_paths_to_the_service_and_all_else_to_the_shop()
    {
        await using var shop = await Shop.StartAsync();
        await using var world = await StartAsync(s => s[S + "Proxies"] = NginxAddress);
        await using var nginx = await Nginx.StartAsync(shop.Port, world.PublicPort);
        world.TlsPort = nginx.Ports[0];
        var wallet = await world.WalletAsync(2);
        using var browser = world.Browser();

        Assert.Equal("the shop: /", await browser.GetStringAsync("/"));
        Assert.Equal("the shop: /cart/3", await browser.GetStringAsync("/cart/3"));
        Assert.Contains("data-zeroproofly", await browser.GetStringAsync("/zeroproofly/check.js"));

        // A whole check with a link. Every call of the browser and of the wallet goes through nginx.
        var location = await VisitAsync(browser, wallet);
        var code = CodeIn(location);
        // The page that the visitor comes back to is the shop's own, though its path starts like the check's.
        Assert.Equal("the shop: /age-checked", await browser.GetStringAsync(location));

        // The result is not for the internet: through the proxy it does not exist, with the right secret too. Nothing is used up.
        using (var outside = await browser.SendAsync(Ask($$"""{"check":"{{Check}}","code":"{{code}}","session":"{{browser.Session}}"}""", world.Secret)))
        {
            Assert.Equal(HttpStatusCode.NotFound, outside.StatusCode);
            Assert.Equal("", await outside.Content.ReadAsStringAsync());
        }
        // Health is not the internet's business either. The shop answers for that path.
        Assert.Equal("the shop: /health", await browser.GetStringAsync("/health"));
        // The shop's server asks on the private port, which the proxy does not know.
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));

        // And through the browser's API.
        code = CodeIn(await VisitThroughBrowserAsync(browser, wallet));
        Assert.Equal((HttpStatusCode.OK, Over18), await world.RedeemAsync(code, browser.Session));
    }

    /// <summary>The proxy's limit of 2 MB is above all that the service reads, so the service decides what is too large.</summary>
    [Fact]
    public async Task The_proxys_body_limit_lets_through_all_that_the_service_reads()
    {
        await using var shop = await Shop.StartAsync();
        await using var world = await StartAsync(s => s[S + "Proxies"] = NginxAddress);
        await using var nginx = await Nginx.StartAsync(shop.Port, world.PublicPort);
        world.TlsPort = nginx.Ports[0];
        using var browser = world.Browser();

        async Task<(HttpStatusCode Status, string Body)> AnswerAsync(int size)
        {
            // A check that waits for an answer, so that the body is read.
            using var started = await browser.SendAsync(FromOwnPage($"{Check}/browser", "{}"));
            Assert.Equal(HttpStatusCode.OK, started.StatusCode);
            using var reply = await browser.SendAsync(FromOwnPage($"{Check}/browser/answer", new string(' ', size)));
            return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
        }

        // The largest that the service reads. It is not an answer, and the service says so.
        var (status, body) = await AnswerAsync(MaxAnswer);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.DoesNotContain("nginx", body);
        // One byte more: the service refuses it, not the proxy.
        Assert.Equal((HttpStatusCode.RequestEntityTooLarge, """{"error":"invalid_request"}"""), await AnswerAsync(MaxAnswer + 1));
        Assert.Equal((HttpStatusCode.RequestEntityTooLarge, """{"error":"invalid_request"}"""), await AnswerAsync(TwoMegabytes));
        // Past the proxy's limit, the service never sees it.
        (status, body) = await AnswerAsync(TwoMegabytes + 1);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, status);
        Assert.Contains("nginx", body);
    }

    private static async Task<HttpStatusCode> CallAsync(HttpClient browser, string visitor, string? ownHeader = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/zeroproofly/check.js");
        request.Headers.TryAddWithoutValidation(Nginx.VisitorHeader, visitor);
        if (ownHeader is not null) request.Headers.TryAddWithoutValidation("X-Forwarded-For", ownHeader);
        using var reply = await browser.SendAsync(request);
        return reply.StatusCode;
    }

    [Fact]
    public async Task The_visitors_address_reaches_the_rate_limit_through_the_proxy()
    {
        await using var shop = await Shop.StartAsync();
        await using var world = await StartAsync(s => (s[S + "Proxies"], s[S + "Limits:Visitor"]) = (NginxAddress, "3"));
        // The same, but the proxy is not named.
        await using var unnamed = await StartAsync(s => (s[S + "Proxies"], s[S + "Limits:Visitor"]) = (null, "3"), world.Bank);
        await using var nginx = await Nginx.StartAsync(shop.Port, world.PublicPort, unnamed.PublicPort);
        (world.TlsPort, unnamed.TlsPort) = (nginx.Ports[0], nginx.Ports[1]);
        using Visitor browser = world.Browser(), other = unnamed.Browser();

        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(browser, "203.0.113.5"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(browser, "203.0.113.5"));
        // Another visitor is not held up, at IPv4 or at IPv6.
        Assert.Equal(HttpStatusCode.OK, await CallAsync(browser, "203.0.113.9"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(browser, "2001:db8:1:2::7"));
        // A header that the visitor sends does not make them someone else: nginx puts the real address after it.
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(browser, "203.0.113.5", ownHeader: "198.51.100.77"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(browser, "203.0.113.5", ownHeader: "198.51.100.78, 127.0.0.1"));
        // Nor does it use up someone else's calls.
        for (var i = 0; i < 5; i++) Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(browser, "203.0.113.5", ownHeader: "203.0.113.44"));
        Assert.Equal(HttpStatusCode.OK, await CallAsync(browser, "203.0.113.44"));
        // The shop's pages have no limit here. They are not the service's.
        Assert.Equal("the shop: /", await browser.GetStringAsync("/"));

        // Without the proxy's name in the settings, every visitor counts as the proxy, and they share one limit.
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await CallAsync(other, $"203.0.113.{i}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await CallAsync(other, "203.0.113.200"));
    }

    /// <summary>Stands in for the site: every path that is not the service's ends here.</summary>
    private sealed class Shop(WebApplication app, int port) : IAsyncDisposable
    {
        public int Port => port;

        public static async Task<Shop> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
            builder.Logging.ClearProviders();
            var app = builder.Build();
            app.Run(context => context.Response.WriteAsync($"the shop: {context.Request.Path}"));
            await app.StartAsync();
            return new Shop(app, new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port);
        }

        public ValueTask DisposeAsync() => app.DisposeAsync();
    }

    /// <summary>One nginx in Docker, with a port for each service that it stands in front of.</summary>
    private sealed class Nginx(string container, int[] ports) : IAsyncDisposable
    {
        /// <summary>
        /// Only for these tests. Every call here comes from this computer, so nginx is told to take a visitor's address from this header instead, as if the
        /// visitor had connected from there. What nginx then sends on is its own doing.
        /// </summary>
        public const string VisitorHeader = "X-Test-Visitor";

        public int[] Ports => ports;

        /// <summary>
        /// The example's nginx.conf as it is, but for what differs in a test: the port, the certificate, where the service and the shop are, the header
        /// above, and a second check beside the first.
        /// </summary>
        private static string Server(string listen, int port, string upstream, int servicePort, int shopPort)
        {
            var config = File.ReadAllText(Path.Combine(Repo.Examples, "nginx.conf")).ReplaceLineEndings("\n");
            void Change(string from, string to)
            {
                Assert.Contains(from, config);
                config = config.Replace(from, to);
            }
            Change("listen 443 ssl;", $"listen {listen}:{port} ssl;\n    set_real_ip_from 0.0.0.0/0;\n    real_ip_header {VisitorHeader};");
            Change("ssl_certificate /etc/nginx/tls/shop.example.pem;", "ssl_certificate /tmp/tls.pem;");
            Change("ssl_certificate_key /etc/nginx/tls/shop.example.key;", "ssl_certificate_key /tmp/tls.pem;");
            // The example has one check. The other gets the same two lines.
            string[] lines = [.. config.Split('\n').Where(line => line.Contains($"location = {Check} ") || line.Contains($"location {Check}/ "))];
            Assert.Equal(2, lines.Length);
            Change(lines[1], $"{lines[1]}\n{string.Join('\n', lines).Replace(Check, Discount)}");
            Change("http://verifier:8080", $"http://{upstream}:{servicePort}");
            Change("http://shop:8000", $"http://{upstream}:{shopPort}");
            return config;
        }

        public static async Task<Nginx> StartAsync(int shopPort, params int[] servicePorts)
        {
            var image = Environment.GetEnvironmentVariable("ZEROPROOFLY_NGINX");
            Assert.SkipWhen(string.IsNullOrEmpty(image), "Set ZEROPROOFLY_NGINX to the name of an nginx image, such as nginx:stable-alpine. Needs Docker.");
            var isLinux = OperatingSystem.IsLinux();
            var (upstream, listen) = isLinux ? ("127.0.0.1", "127.0.0.1") : ("host.docker.internal", "0.0.0.0");
            var ports = FreePorts(servicePorts.Length);
            var config = string.Concat(servicePorts.Zip(ports, (service, port) => Server(listen, port, upstream, service, shopPort)));
            string[] network = isLinux ? ["--network", "host"] : [.. ports.SelectMany(p => new[] { "-p", $"127.0.0.1:{p}:{p}" })];
            // Given in variables, so that Docker needs no access to a folder. Stops by itself after 5 minutes, in case this test is killed.
            var id = await Docker.RunAsync(["run", "--rm", "-d", .. network, "-e", "CONFIG", "-e", "TLS", image!, "sh", "-c",
                "printf %s \"$TLS\" > /tmp/tls.pem && printf %s \"$CONFIG\" > /etc/nginx/conf.d/default.conf && exec timeout 300 nginx -g 'daemon off;'"], ("CONFIG", config), ("TLS", Tls.Pem));
            var nginx = new Nginx(id, ports);
            try
            {
                await nginx.WaitAsync();
                return nginx;
            }
            catch
            {
                await nginx.DisposeAsync();
                throw;
            }
        }

        private async Task WaitAsync()
        {
            foreach (var port in ports)
            {
                using var http = new HttpClient(Tls.Handler(_ => port)) { BaseAddress = new(Origin) };
                for (var attempt = 0; ; attempt++)
                {
                    try
                    {
                        // A page of the shop, so that waiting uses none of the calls that a test counts.
                        using var reply = await http.GetAsync("/");
                        if (reply.StatusCode == HttpStatusCode.OK) break;
                        Assert.True(attempt < 60, $"nginx replies {reply.StatusCode}.");
                    }
                    catch (HttpRequestException) when (attempt < 60)
                    {
                        // Not started yet.
                    }
                    await Task.Delay(500);
                }
            }
        }

        public async ValueTask DisposeAsync() => await Docker.RunAsync(["rm", "-f", container]);
    }
}
