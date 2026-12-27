using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Testing;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>Proxies limit headers, some to 4 KB. A wallet's DPoP header must need no change to their settings.</summary>
public class HeaderSizeTests
{
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task The_DPoP_header_is_small(string version)
    {
        await using var app = await LiveApp.StartAsync();
        var sizes = new Dictionary<string, int>();
        var wallet = new TestWallet(new Recorder(app.Handler(), Version.Parse(version), sizes), app.Trust);
        var offer = (await app.OfferAsync())!;
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        Assert.Equal(["/credential", "/token"], sizes.Keys.Order());
        Assert.All(sizes.Values, size => Assert.InRange(size, 1, 1024));
    }

    private sealed class Recorder(HttpMessageHandler inner, Version version, Dictionary<string, int> sizes) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            (request.Version, request.VersionPolicy) = (version, HttpVersionPolicy.RequestVersionExact);
            if (request.Headers.TryGetValues("DPoP", out var values)) sizes[request.RequestUri!.AbsolutePath] = values.Single().Length;
            var reply = await base.SendAsync(request, ct);
            Assert.Equal(version, reply.Version);
            return reply;
        }
    }
}
