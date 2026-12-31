using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ZeroProofly.Service.Tests.Support;
using ZeroProofly.Testing;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The example in service/examples with its files as they are: Caddy, Redis, the shop in PHP and the built image, started with Compose in development.
/// A pretend wallet takes a visitor through it, with no phone. Needs Docker, and the name of the built image in ZEROPROOFLY_IMAGE. Without it these tests
/// are skipped.
/// </summary>
/// <remarks>
/// Every call from this computer reaches the service as one visitor, who has 60 calls a minute. All tests here together stay under that: a visit is
/// about five calls. A wait asks the shop, which has no limit.
/// </remarks>
public class ExampleTests(ExampleTests.Example example) : IClassFixture<ExampleTests.Example>
{
    private const string Yes = "You have shown that you are over 18.", No = "That did not show that you are over 18.";

    /// <summary>The largest body that the service reads: a wallet's answer.</summary>
    private const int MaxAnswer = 1536 * 1024;

    /// <summary>Opens the page that the service sent the visitor to. The shop asks for the result, and sends the visitor on.</summary>
    private static async Task<string> ComeBackAsync(HttpClient browser, string location)
    {
        using var back = await browser.GetAsync(location);
        Assert.Equal(HttpStatusCode.SeeOther, back.StatusCode);
        return back.Headers.Location!.OriginalString;
    }

    [Fact]
    public async Task A_visitor_reaches_a_yes_through_the_shop_with_a_link()
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var browser = example.Browser();

        var page = await browser.GetStringAsync("/");
        Assert.Contains("""<form method="post" action="/age-check" data-zeroproofly>""", page);
        Assert.DoesNotContain("id=\"answer\"", page);
        Assert.Contains("data-zeroproofly", await browser.GetStringAsync("/zeroproofly/check.js"));

        // Every call of the browser and of the wallet goes through Caddy, over TLS with Caddy's own certificate.
        var location = await VisitAsync(browser, wallet);
        Assert.StartsWith("/age-checked?code=", location);
        // The shop's server asks the service on the private port, and keeps the answer in its own session.
        Assert.Equal("/", await ComeBackAsync(browser, location));
        Assert.Contains(Yes, await browser.GetStringAsync("/"));

        // The same address again does not undo it. And it gives nobody else a yes: the code is used up, and it was this browser's alone.
        Assert.Equal("/", await ComeBackAsync(browser, location));
        Assert.Contains(Yes, await browser.GetStringAsync("/"));
        using var other = example.Browser();
        Assert.Equal("/", await ComeBackAsync(other, location));
        page = await other.GetStringAsync("/");
        Assert.Contains(No, page);
        Assert.DoesNotContain(Yes, page);
    }

    [Theory]
    [InlineData("org-iso-mdoc")]
    [InlineData("openid4vp-v1-signed")]
    public async Task And_through_the_browsers_own_API(string protocol)
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var browser = example.Browser();
        await browser.GetStringAsync("/");

        var location = await VisitThroughBrowserAsync(browser, wallet, protocol: protocol, origin: Example.Site);

        Assert.Equal("/", await ComeBackAsync(browser, location));
        Assert.Contains(Yes, await browser.GetStringAsync("/"));
    }

    [Fact]
    public async Task Without_a_proof_the_shop_says_no()
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var browser = example.Browser();

        // The visitor says no in the wallet.
        Assert.Equal("/", await ComeBackAsync(browser, await VisitAsync(browser, wallet, agree: false)));
        var page = await browser.GetStringAsync("/");
        Assert.Contains(No, page);
        Assert.DoesNotContain(Yes, page);
        // The form is still there, to try again.
        Assert.Contains("data-zeroproofly", page);

        // A visitor who only opens the page that others come back to, with a code of their own making or with none.
        foreach (var address in new[] { "/age-checked?code=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "/age-checked?code[]=a", "/age-checked" })
        {
            using var stranger = example.Browser();
            Assert.Equal("/", await ComeBackAsync(stranger, address));
            Assert.Contains(No, await stranger.GetStringAsync("/"));
        }
    }

    /// <summary>An error from the service, or no reply, is a no. The result is in Redis and not in the service, so it is still there when the service is back.</summary>
    [Fact]
    public async Task While_the_service_is_away_the_shop_says_no_and_the_result_waits()
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var browser = example.Browser();
        var location = await VisitAsync(browser, wallet);

        Assert.Equal(0, (await example.ComposeAsync("stop", "--timeout", "2", "verifier")).Exit);
        try
        {
            Assert.Equal("/", await ComeBackAsync(browser, location));
            var page = await browser.GetStringAsync("/");
            Assert.Contains(No, page);
            Assert.DoesNotContain(Yes, page);
        }
        finally
        {
            var (exit, _, errors) = await example.ComposeAsync("up", "-d", "--no-build", "--wait", "--wait-timeout", "240", "verifier");
            Assert.True(exit == 0, $"The service did not start again. {errors}");
        }

        // Nothing read the result while the service was away. The visitor opens the same address again.
        Assert.Equal("/", await ComeBackAsync(browser, location));
        Assert.Contains(Yes, await browser.GetStringAsync("/"));
    }

    /// <summary>
    /// A browser may protect only the exact name <c>__Host-zeroproofly</c>, so a subdomain could set one that differs in its letters. PHP's own cookie list
    /// would also read some other names as this one. The shop takes neither for the visitor's session.
    /// </summary>
    [Theory]
    [InlineData("__host-zeroproofly")]
    [InlineData("__HOST-ZEROPROOFLY")]
    [InlineData("..Host-zeroproofly")]
    [InlineData("__Host-zeroproofly-check")]
    public async Task A_cookie_with_another_name_is_not_the_visitors_session(string name)
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var visitor = example.Browser();
        var location = await VisitAsync(visitor, wallet);

        // Someone who has the visitor's code and session, but could only plant the session under another name.
        using var thief = example.Browser();
        thief.Cookies.Add(new Uri(Example.Site), new Cookie(name, visitor.Session) { Secure = true });
        Assert.Equal("/", await ComeBackAsync(thief, location));
        Assert.Contains(No, await thief.GetStringAsync("/"));

        // The shop did not ask for the result with it, so the visitor's result is still there.
        Assert.Equal("/", await ComeBackAsync(visitor, location));
        Assert.Contains(Yes, await visitor.GetStringAsync("/"));
    }

    /// <summary>A wallet's answer is larger than some proxies allow unless told. Caddy passes on all that the service reads, and the service decides what is too large.</summary>
    [Fact]
    public async Task The_proxy_lets_through_all_that_the_service_reads()
    {
        await example.StartedAsync();
        using var browser = example.Browser();

        async Task<(HttpStatusCode Status, string Body)> AnswerAsync(int size)
        {
            // A check that waits for an answer, so that the body is read.
            using var started = await browser.SendAsync(FromOwnPage($"{Check}/browser", "{}"));
            Assert.Equal(HttpStatusCode.OK, started.StatusCode);
            using var reply = await browser.SendAsync(FromOwnPage($"{Check}/browser/answer", new string(' ', size)));
            return (reply.StatusCode, await reply.Content.ReadAsStringAsync());
        }

        // The largest that the service reads. It is not an answer, and the service says so.
        Assert.Equal((HttpStatusCode.BadRequest, """{"error":"invalid_request"}"""), await AnswerAsync(MaxAnswer));
        // One byte more: the service refuses it.
        Assert.Equal((HttpStatusCode.RequestEntityTooLarge, """{"error":"invalid_request"}"""), await AnswerAsync(MaxAnswer + 1));
    }

    /// <summary>
    /// The example names Caddy's address as the proxy. So the service counts each visitor by the address that Caddy saw, not all of them as Caddy. The
    /// visitors here are containers on the example's network, each with an address of its own.
    /// </summary>
    [Fact]
    public async Task The_visitors_address_reaches_the_rate_limit_through_the_proxy()
    {
        await example.StartedAsync();

        // 60 calls a minute for a visitor is what the service allows when the settings say nothing, as here.
        var calls = await example.CallsAsync("172.30.14.50", 61);
        Assert.Equal([.. Enumerable.Repeat("200", 60), "429"], calls);
        // Another visitor is not held up.
        Assert.Equal(["200"], await example.CallsAsync("172.30.14.51", 1));
        // A header that the visitor sends does not make them someone else, or the proxy: Caddy does not pass it on.
        Assert.Equal(["429"], await example.CallsAsync("172.30.14.50", 1, header: "203.0.113.7"));
        Assert.Equal(["429"], await example.CallsAsync("172.30.14.50", 1, header: $"203.0.113.7, {Example.Caddy}"));
    }

    [Fact]
    public async Task Only_the_proxy_can_be_reached_from_outside_and_the_service_says_that_it_is_healthy()
    {
        await example.StartedAsync();

        // The private port is for the shop's server alone. Nothing publishes it, or the public one, or the store. Only Caddy has a port on this computer.
        foreach (var service in new[] { "verifier", "redis", "shop" }) Assert.Equal("{}", await example.PublishedAsync(service));
        Assert.Equal($$"""{"8443/tcp":[{"HostIp":"127.0.0.1","HostPort":"{{example.Port}}"}]}""", await example.PublishedAsync("caddy"));
        // Through the proxy, the result and health do not exist: the shop answers for every path that is not the service's.
        using var browser = example.Browser();
        using var result = await browser.PostAsync(ResultPath, null);
        Assert.Equal(HttpStatusCode.NotFound, result.StatusCode);
        using var health = await browser.GetAsync("/health");
        Assert.Equal((HttpStatusCode.NotFound, "There is no such page."), (health.StatusCode, await health.Content.ReadAsStringAsync()));

        // The service has a memory limit, which the proof checker counts with. And the shop does not run as root.
        Assert.Equal($"{1024 * 1024 * 1024}", await Docker.RunAsync(["inspect", "-f", "{{.HostConfig.Memory}}", await example.ContainerAsync("verifier")]));
        var (asked, user, _) = await example.ComposeAsync("exec", "-T", "shop", "id", "-u");
        Assert.Equal(0, asked);
        Assert.NotEqual("0", user);

        // The image's own health check, which Docker runs, and the same command by hand.
        Assert.Equal("healthy", await Docker.RunAsync(["inspect", "-f", "{{.State.Health.Status}}", await example.ContainerAsync("verifier")]));
        var (exit, output, _) = await example.ComposeAsync("exec", "-T", "verifier", "/app/zeroproofly-verifier", "health");
        Assert.Equal((0, "Healthy"), (exit, JsonElement.Parse(output).GetProperty("status").GetString()));
        // It says how it runs. This is the example, and nothing here is for real visitors.
        var logs = (await example.ComposeAsync("logs", "--no-color", "verifier")).Output;
        Assert.Contains("This is development: the proofs are pretend", logs);
        Assert.Contains("Checking /age-check for https://localhost:8443.", logs);
        Assert.DoesNotContain(example.Secret, logs);
    }

    /// <summary>
    /// The secret is between the shop's server and the service. Nothing that a visitor gets holds it: no page, no header and no redirect, whatever the
    /// visitor asked for and however the check went.
    /// </summary>
    [Fact]
    public async Task Nothing_that_a_visitor_gets_holds_the_secret()
    {
        await example.StartedAsync();
        var wallet = await example.WalletAsync();
        using var browser = example.Browser();
        var seen = new List<string>();
        async Task SeeAsync(HttpClient from, HttpMethod method, string address)
        {
            using var reply = await from.SendAsync(new HttpRequestMessage(method, address));
            seen.Add($"{method} {address} {(int)reply.StatusCode}\n{reply.Headers}{reply.Content.Headers}\n{await reply.Content.ReadAsStringAsync()}");
        }

        // Before a check, with a yes, with a no, and as a stranger with a code of their own making.
        var pages = new[] { "/", "/age-checked", "/age-checked?code=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "/age-checked?code[]=a" };
        foreach (var page in pages) await SeeAsync(browser, HttpMethod.Get, page);
        var location = await VisitAsync(browser, wallet);
        foreach (var page in new[] { location, "/", location, "/" }) await SeeAsync(browser, HttpMethod.Get, page);
        using var other = example.Browser();
        foreach (var page in new[] { location, "/" }) await SeeAsync(other, HttpMethod.Get, page);

        // What a visitor might try: the shop's own file, files beside it, and addresses that the service has on its private port. The proxy sends all
        // of these to the shop. The address for results is asked for through the proxy in another test.
        foreach (var address in new[] { "/index.php", "/index.phps", "/index.php~", "/shop/index.php", "/.env", "/?debug=1", "/?phpinfo=1", "/nothing", "/health", "/openapi.yaml" })
        {
            await SeeAsync(other, HttpMethod.Get, address);
            await SeeAsync(other, HttpMethod.Post, address);
        }
        Assert.Contains(seen, page => page.Contains(Yes));
        Assert.Contains(seen, page => page.Contains(No));
        Assert.Equal(30, seen.Count);

        // As it is, as an address would hold it, and its start alone.
        foreach (var secret in new[] { example.Secret, Uri.EscapeDataString(example.Secret), WebUtility.HtmlEncode(example.Secret), example.Secret[..16] })
            Assert.All(seen, page => Assert.DoesNotContain(secret, page));
    }

    /// <summary>
    /// The shop's server sends the secret to the service and to nobody else. PHP follows a redirect by itself unless told not to, and sends the same
    /// headers again to wherever the reply points. So the shop does not follow one. Here a stand-in for the service answers with a redirect, and writes
    /// down what reaches it.
    /// </summary>
    [Fact]
    public async Task The_shop_does_not_send_the_secret_on_to_where_a_reply_points()
    {
        Docker.Image(); // Needs only Docker and PHP's image. Skipped where the other tests here are.
        var secret = NewSecret();
        const string StandIn = """
            <?php
            $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
            file_put_contents('/tmp/calls', $_SERVER['REQUEST_METHOD'] . ' ' . $path . ' ' . ($_SERVER['HTTP_AUTHORIZATION'] ?? 'no secret') . "\n", FILE_APPEND);
            if ($path === '/zeroproofly/result') {
                header('Location: http://127.0.0.1:9000/elsewhere', true, 307);
                exit;
            }
            header('Content-Type: application/json');
            echo '{"valid":true}';
            """;
        const string Script = """
            printf '%s' "$STAND_IN" > /tmp/stand-in.php
            php -S 127.0.0.1:9000 /tmp/stand-in.php >/dev/null 2>&1 &
            VERIFIER=http://127.0.0.1:9000 php -S 127.0.0.1:8000 /shop/index.php >/dev/null 2>&1 &
            # Both must answer first, in whichever order they start. The stand-in writes down this wait's own call too. That is removed before the shop is
            # asked for anything, so that every call of the shop's is seen.
            for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:9000/ && break; sleep 0.2; done
            rm -f /tmp/calls
            for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8000/ && break; sleep 0.2; done
            curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -H 'Cookie: __Host-zeroproofly=a-session' 'http://127.0.0.1:8000/age-checked?code=a-code'
            cat /tmp/calls
            """;

        var output = await Docker.RunAsync(["run", "--rm", "-e", "STAND_IN", "-e", "VERIFIER_SECRET", "-v", $"{Path.Combine(Repo.Examples, "shop")}:/shop:ro", Docker.Php, "sh", "-c", Script],
            ("STAND_IN", StandIn), ("VERIFIER_SECRET", secret));

        // The shop asked once, with the secret, and sent the visitor on. Nothing went to the address that the reply pointed at.
        Assert.Equal(["303 http://127.0.0.1:8000/", $"POST /zeroproofly/result Bearer {secret}"], output.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>The example, running. Started once for all tests here, by the first that asks.</summary>
    public sealed class Example : IAsyncDisposable
    {
        /// <summary>As the example's files have them.</summary>
        public const string Site = "https://localhost:8443", Caddy = "172.30.14.2";

        /// <summary>Not the example's own name, so that a copy that someone is trying is left alone. The two cannot run at once: they have one subnet.</summary>
        private const string Project = "zeroproofly-example-test";

        private readonly Lazy<Task> _started;
        private string[] _compose = [];
        private (string, string)[] _variables = [];
        private string? _folder;
        private Bank? _bank;
        private X509Certificate2? _authority;

        public Example() => _started = new(StartAsync);

        /// <summary>The port on this computer that reaches Caddy.</summary>
        public int Port { get; } = FreePort();
        public string Secret { get; } = NewSecret();

        public Task StartedAsync()
        {
            Docker.Image();
            return _started.Value;
        }

        private async Task StartAsync()
        {
            _bank = await Bank.StartAsync();
            _folder = Directory.CreateTempSubdirectory("zeroproofly-example-").FullName;
            var changes = Path.Combine(_folder, "test.yaml");
            // What the test changes in the example: the built image, a free port, and a bank of the test's own in place of the EU's list, so that it needs
            // no network.
            await File.WriteAllTextAsync(changes, """
                services:
                  caddy:
                    ports: !override ["127.0.0.1:${TEST_PORT}:8443"]
                  verifier:
                    image: ${ZEROPROOFLY_IMAGE}
                    environment:
                      - ZeroProofly__Service__EuAgeList=off
                      - ZeroProofly__Service__Trust__Bank=age_over_18
                      - ZeroProofly__Verifier__Issuers__Bank

                """);
            _compose = ["compose", "-p", Project, "-f", Path.Combine(Repo.Examples, "compose.yaml"), "-f", changes];
            _variables = [("ZEROPROOFLY_SECRET", Secret), ("TEST_PORT", $"{Port}"), ("ZeroProofly__Verifier__Issuers__Bank", _bank.Text)];

            // First, what an earlier run left behind, if it was stopped halfway.
            await ComposeAsync("down", "-v", "--remove-orphans", "--timeout", "1");
            var (exit, _, errors) = await ComposeAsync("up", "-d", "--no-build", "--wait", "--wait-timeout", "240");
            Assert.True(exit == 0, $"The example did not start. {errors}\n{(await ComposeAsync("logs", "--no-color", "--tail", "40")).Output}");

            // Caddy makes its authority when it starts.
            for (var attempt = 0; _authority is null; attempt++)
            {
                var (found, pem, _) = await ComposeAsync("exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt");
                if (found == 0) _authority = X509Certificate2.CreateFromPem(pem);
                else
                {
                    Assert.True(attempt < 60, "Caddy made no certificate.");
                    await Task.Delay(500);
                }
            }
            using var browser = Browser();
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    using var reply = await browser.GetAsync("/");
                    if (reply.StatusCode == HttpStatusCode.OK) break;
                    Assert.True(attempt < 60, $"The shop replies {reply.StatusCode}.");
                }
                catch (HttpRequestException) when (attempt < 60)
                {
                    // Not started yet.
                }
                await Task.Delay(500);
            }
        }

        public Task<(int Exit, string Output, string Errors)> ComposeAsync(params string[] arguments) => Docker.TryAsync([.. _compose, .. arguments], _variables);

        public async Task<string> ContainerAsync(string service) => (await ComposeAsync("ps", "-q", service)).Output;

        /// <summary>The ports of a service that can be reached from this computer, as Docker has them.</summary>
        public async Task<string> PublishedAsync(string service) => await Docker.RunAsync(["inspect", "-f", "{{json .HostConfig.PortBindings}}", await ContainerAsync(service)]);

        /// <summary>A browser: it keeps cookies, shows redirects instead of following them, and believes Caddy's own authority only.</summary>
        internal Visitor Browser() => new(Tls.Handler(_ => Port, authority: _authority), site: Site);

        /// <summary>A wallet with a proof from the test's bank that its holder is over 18.</summary>
        public Task<TestWallet> WalletAsync() => CollectAsync(_bank!, Tls.Handler(host => host == new Uri(_bank!.Address).Host ? _bank.Port : Port, authority: _authority));

        /// <summary>Calls for the service's script from a container on the example's network, as a visitor with that address. Gives each reply's status.</summary>
        /// <param name="header">An <c>X-Forwarded-For</c> header that the visitor writes.</param>
        public async Task<string[]> CallsAsync(string address, int count, string? header = null)
        {
            var own = header is null ? "" : $"-H 'X-Forwarded-For: {header}' ";
            var call = $"curl -sk -o /dev/null -w '%{{http_code}} ' --resolve localhost:8443:{Caddy} {own}{Site}/zeroproofly/check.js";
            var output = await Docker.RunAsync(["run", "--rm", "--network", $"{Project}_site", "--ip", address, Docker.Php, "sh", "-c", $"for i in $(seq {count}); do {call}; done"]);
            return output.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        }

        public async ValueTask DisposeAsync()
        {
            if (_compose.Length > 0) await ComposeAsync("down", "-v", "--remove-orphans", "--timeout", "1");
            if (_folder is not null) Directory.Delete(_folder, recursive: true);
            _authority?.Dispose();
            if (_bank is not null) await _bank.DisposeAsync();
        }
    }
}
