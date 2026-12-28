using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Verifier.AspNetCore;

namespace ZeroProofly.EuAge.Tests;

/// <summary>
/// A revocation list's address may be plain HTTP, so anyone on the way can answer with a redirect. It must never be followed, not even to be refused after,
/// because the second request would already have reached a server of their choice. With a real server and the app's own real HTTP clients.
/// </summary>
public class RedirectTests
{
    private sealed class Wrapper(HttpMessageHandler inner) : DelegatingHandler(inner);

    public static TheoryData<string, bool> Apps => new()
    {
        { "none", false }, { "plain", false }, { "plain", true }, { "defaults", false }, { "defaults", true },
        { "sockets", false }, { "sockets", true }, { "handler", false }, { "wrapped", false },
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
            default: throw new ArgumentOutOfRangeException(nameof(kind));
        }

        IHttpClientBuilder Named() => services.AddHttpClient(EuAgeSetup.HttpClientName);
    }

    /// <summary>The services of an app that calls <c>TrustEuAgeList</c>, with its HTTP clients added before or after.</summary>
    private static ServiceProvider App(string clients, bool after)
    {
        var services = new ServiceCollection();
        if (!after) AddClients(services, clients);
        services.AddZeroProoflyVerifier("https://shop.example", verifier => verifier.TrustEuAgeList(EuAgeList.Test));
        if (after) AddClients(services, clients);
        return services.BuildServiceProvider();
    }

    private sealed class Server(WebApplication app) : IAsyncDisposable
    {
        public int Lists, Elsewhere;
        public string Address => app.Urls.Single();

        public static async Task<Server> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var app = builder.Build();
            var server = new Server(app);
            app.MapGet("/ca.crl", () => { Interlocked.Increment(ref server.Lists); return Results.Redirect("/elsewhere"); });
            app.MapGet("/elsewhere", () => { Interlocked.Increment(ref server.Elsewhere); return Results.Ok(); });
            await app.StartAsync(TestContext.Current.CancellationToken);
            return server;
        }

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
        Assert.Equal((1, 0), (server.Lists, server.Elsewhere));
        Assert.Contains(warnings, w => w.Contains("answered 302", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_apps_other_clients_still_follow_redirects()
    {
        await using var server = await Server.StartAsync();
        await using var app = App("plain", after: false);
        using var http = app.GetRequiredService<IHttpClientFactory>().CreateClient("another");
        using var reply = await http.GetAsync($"{server.Address}/ca.crl", TestContext.Current.CancellationToken);
        Assert.Equal((1, 1), (server.Lists, server.Elsewhere));
    }
}
