using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;

namespace ZeroProofly.EuAge.Tests;

/// <summary>
/// A revocation list's address may be plain HTTP, so anyone on the way can answer with a redirect. It must never be followed, not even to be refused after,
/// because the second request would already have reached a server of their choice. With a real server and the app's own real HTTP clients.
/// </summary>
public class RedirectTests
{
    private sealed class Wrapper(HttpMessageHandler inner) : DelegatingHandler(inner);

    /// <summary>An extra handler of the app's.</summary>
    private sealed class Counter : DelegatingHandler
    {
        public int Sent;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Sent);
            return base.SendAsync(request, cancellationToken);
        }
    }

    /// <summary>Sets the handler after everything that is configured.</summary>
    private sealed class LateFilter : IHttpMessageHandlerBuilderFilter
    {
        public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next) => builder =>
        {
            next(builder);
            builder.PrimaryHandler = new SocketsHttpHandler();
        };
    }

    public static TheoryData<string, bool> Apps => new()
    {
        { "none", false }, { "plain", false }, { "plain", true }, { "defaults", false }, { "defaults", true }, { "sockets", false }, { "sockets", true },
        { "handler", false }, { "wrapped", false }, { "late", false }, { "late", true }, { "filter", false }, { "filter", true },
    };

    private static void AddClients(IServiceCollection services, string kind)
    {
        switch (kind)
        {
            case "none": break; // The library's own client.
            case "plain": services.AddHttpClient(); break;
            case "defaults": services.ConfigureHttpClientDefaults(all => all.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = true })); break;
            case "sockets": Named().ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = true }); break;
            case "handler": Named().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = true }); break;
            case "wrapped": Named().ConfigurePrimaryHttpMessageHandler(() => new Wrapper(new SocketsHttpHandler())); break;
            case "late": services.AddHttpClient().PostConfigureAll<HttpClientFactoryOptions>(o => o.HttpMessageHandlerBuilderActions.Add(b => b.PrimaryHandler = new SocketsHttpHandler())); break;
            case "filter": services.AddHttpClient().AddSingleton<IHttpMessageHandlerBuilderFilter, LateFilter>(); break;
            case "other": Named().ConfigurePrimaryHttpMessageHandler(() => new FakeWeb()); break;
            case "other wrapped": Named().ConfigurePrimaryHttpMessageHandler(() => new Wrapper(new FakeWeb())); break;
            case "another client's": services.AddHttpClient("another").ConfigurePrimaryHttpMessageHandler(() => new FakeWeb()); break;
            default: throw new ArgumentOutOfRangeException(nameof(kind));
        }

        IHttpClientBuilder Named() => services.AddHttpClient(EuAgeSetup.HttpClientName);
    }

    /// <summary>The services of an app that calls <c>TrustEuAgeList</c>, with its HTTP clients added before or after.</summary>
    private static ServiceProvider App(string clients, bool after, HostingTests.Logs? logs = null) => Services(clients, after, logs).BuildServiceProvider();

    private static ServiceCollection Services(string clients, bool after, HostingTests.Logs? logs)
    {
        var services = new ServiceCollection();
        if (logs is not null) services.AddLogging(l => l.AddProvider(logs));
        if (!after) AddClients(services, clients);
        services.AddZeroProoflyVerifier("https://shop.example", verifier => verifier.TrustEuAgeList(EuAgeList.Test));
        if (after) AddClients(services, clients);
        return services;
    }

    /// <summary>Every host, over HTTP and HTTPS. A list redirects, unless there is one to give.</summary>
    private sealed class Server(WebApplication app) : IAsyncDisposable
    {
        public int Lists, Revocations, Elsewhere;
        public string Address => app.Urls.Single(u => u.StartsWith("http:", StringComparison.Ordinal));
        private int Port(bool tls) => new Uri(app.Urls.Single(u => u.StartsWith("https:", StringComparison.Ordinal) == tls)).Port;

        public static async Task<Server> StartAsync(byte[]? list = null)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var made = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k =>
            {
                k.Listen(IPAddress.Loopback, 0);
                k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(certificate));
            });
            var app = builder.Build();
            var server = new Server(app);
            app.MapGet(EuAgeList.Test.Address.AbsolutePath, () => { Interlocked.Increment(ref server.Lists); return list is null ? Results.Redirect("/elsewhere") : Results.Bytes(list); });
            app.MapGet("/ca.crl", () => { Interlocked.Increment(ref server.Revocations); return Results.Redirect("/elsewhere"); });
            app.MapGet("/elsewhere", () => { Interlocked.Increment(ref server.Elsewhere); return Results.Ok(); });
            await app.StartAsync(TestContext.Current.CancellationToken);
            return server;
        }

        /// <summary>Follows redirects, and reaches this server for every host. Without these settings, it would reach the real ones.</summary>
        public SocketsHttpHandler Handler() => new()
        {
            AllowAutoRedirect = true,
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
            ConnectCallback = async (context, ct) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(IPAddress.Loopback, Port(context.DnsEndPoint.Port == 443), ct);
                return new NetworkStream(socket, ownsSocket: true);
            },
        };

        public ValueTask DisposeAsync() => app.DisposeAsync();
    }

    [Theory]
    [MemberData(nameof(Apps))]
    public async Task A_redirect_is_never_followed_whatever_the_apps_clients_do(string clients, bool after)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var server = await Server.StartAsync();
        await using var app = App(clients, after);
        using var http = EuAgeSetup.NewClient(app);

        var ca = Certs.Authority();
        var signer = Certs.Signer(ca, crl: $"{server.Address}/ca.crl");
        var warnings = new List<string>();
        using var check = new CrlRevocationCheck(http, new Clock(Lists.ReadAt), null, warnings.Add, background: false);
        await check.CheckAsync(signer.RawData, ca.RawData, ct);
        await check.RefreshAsync(ct);

        Assert.Equal(RevocationStatus.Unknown, await check.CheckAsync(signer.RawData, ca.RawData, ct));
        Assert.Equal((1, 0), (server.Revocations, server.Elsewhere));
        Assert.Contains(warnings, w => w.Contains("answered 302", StringComparison.Ordinal));
    }

    /// <summary>With the clients that <c>TrustEuAgeList</c> itself makes, for the list and for revocation. The app's own settings and extra handler must still work.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task In_a_whole_app_neither_lists_redirect_is_followed_and_the_apps_settings_are_kept(bool listRedirects)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var server = await Server.StartAsync(listRedirects ? null : Lists.Test);
        var shop = await NewKey.ForVerifierAsync("shop.example");
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        var logs = new HostingTests.Logs();
        builder.Logging.ClearProviders().AddProvider(logs);
        builder.Configuration["ZeroProofly:Verifier:Key"] = shop.Key;
        builder.Configuration["ZeroProofly:Verifier:Certificate"] = shop.Certificate;
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore()).AddSingleton<TimeProvider>(new Clock(Lists.ReadAt));
        var counters = new List<Counter>();
        builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
        {
            verifier.Proofs = _ => new PretendProofs();
            verifier.TrustEuAgeList(EuAgeList.Test);
        });
        builder.Services.AddHttpClient(EuAgeSetup.HttpClientName).ConfigurePrimaryHttpMessageHandler(server.Handler).AddHttpMessageHandler(() =>
        {
            var counter = new Counter();
            lock (counters) counters.Add(counter);
            return counter;
        });
        await using var app = builder.Build();
        var trust = app.Services.GetRequiredService<CombinedTrust>();

        var refresh = () => Task.CompletedTask;
        if (!listRedirects)
        {
            var checks = (await UntilAsync(async () => await trust.GetAsync(ct))).AuthorityChecks!;
            var ca = Certs.Authority();
            await checks.Revocation!.CheckAsync(Certs.Signer(ca, crl: "http://crl.example/ca.crl").RawData, ca.RawData, ct);
            refresh = () => ((CrlRevocationCheck)checks.Revocation).RefreshAsync(ct); // One in the background may have started too early to see it.
        }
        await UntilAsync(async () => // Logged once the download has ended, so a redirect would have been followed by now.
        {
            await refresh();
            lock (logs.Lines) return logs.Lines.Any(l => l.Contains("answered 302", StringComparison.Ordinal)) ? true : throw new TrustUnavailableException("Not yet.");
        });

        Assert.Equal(0, server.Elsewhere);
        Assert.InRange(listRedirects ? server.Lists : server.Revocations, 1, int.MaxValue);
        lock (counters) Assert.True(counters.Sum(c => c.Sent) >= server.Lists + server.Revocations);

        async Task<T> UntilAsync<T>(Func<Task<T>> get)
        {
            for (var i = 0; i < 200; i++)
            {
                try
                {
                    return await get();
                }
                catch (TrustUnavailableException)
                {
                    await Task.Delay(25, ct);
                }
            }
            lock (logs.Lines) throw new TimeoutException(string.Join('\n', logs.Lines));
        }
    }

    /// <summary>One of another kind cannot be told to stop, so the app is warned. One that was told gives no warning, and nor does another client's.</summary>
    [Theory]
    [MemberData(nameof(Apps))]
    [InlineData("other", false)]
    [InlineData("other", true)]
    [InlineData("other wrapped", false)]
    [InlineData("another client's", false)]
    public async Task A_handler_whose_redirects_cannot_be_turned_off_gives_a_warning(string clients, bool after)
    {
        var logs = new HostingTests.Logs();
        await using var app = App(clients, after, logs);
        using var ours = EuAgeSetup.NewClient(app);
        using var another = app.GetService<IHttpClientFactory>()?.CreateClient("another");
        var warnings = logs.Lines.Where(l => l.StartsWith("Warning:", StringComparison.Ordinal)).ToArray();
        if (!clients.StartsWith("other", StringComparison.Ordinal)) Assert.Empty(warnings);
        else Assert.Contains(typeof(FakeWeb).FullName!, Assert.Single(warnings), StringComparison.Ordinal);
    }

    /// <summary>By default, the factory makes a client's handlers again every few minutes, if the app keeps asking for it. That must not fill the log.</summary>
    [Fact]
    public async Task The_warning_is_given_once_for_each_app_however_often_the_handler_is_made_again()
    {
        var logs = new HostingTests.Logs();
        var services = Services("other", after: false, logs);
        for (var apps = 1; apps <= 2; apps++) // Two from the same services.
        {
            await using var app = services.BuildServiceProvider();
            Parallel.For(0, 50, _ =>
            {
                var builder = app.GetRequiredService<HttpMessageHandlerBuilder>();
                (builder.Name, builder.PrimaryHandler) = (EuAgeSetup.HttpClientName, new FakeWeb());
                app.GetServices<IHttpMessageHandlerBuilderFilter>().First().Configure(_ => { })(builder);
            });
            Assert.Equal(apps, logs.Lines.Count(l => l.StartsWith("Warning:", StringComparison.Ordinal)));
        }
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("defaults")]
    public async Task The_apps_other_clients_still_follow_redirects(string clients)
    {
        await using var server = await Server.StartAsync();
        await using var app = App(clients, after: false);
        using var ours = EuAgeSetup.NewClient(app);
        using var http = app.GetRequiredService<IHttpClientFactory>().CreateClient("another");
        using var reply = await http.GetAsync($"{server.Address}/ca.crl", TestContext.Current.CancellationToken);
        Assert.Equal((1, 1), (server.Revocations, server.Elsewhere));
    }
}
