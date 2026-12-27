using System.Net;

namespace ZeroProofly.EuAge;

/// <summary>Fetches one file, with limits on its size and time. Redirects are refused.</summary>
internal static class Download
{
    /// <exception cref="HttpRequestException"></exception>
    public static async Task<byte[]> GetAsync(HttpClient http, Uri address, int maxSize, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, address);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
            // A client that follows redirects reports the last address.
            if (response.RequestMessage?.RequestUri?.AbsoluteUri != address.AbsoluteUri) throw new HttpRequestException($"{address} sent us to another address.");
            if (response.StatusCode != HttpStatusCode.OK) throw new HttpRequestException($"{address} answered {(int)response.StatusCode}.");
            if (response.Content.Headers.ContentLength > maxSize) throw TooLarge(address, maxSize);

            // Counted while reading, because the length header may be missing or false.
            using var body = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
            using var saved = new MemoryStream();
            var buffer = new byte[81_920];
            for (int read; (read = await body.ReadAsync(buffer, limit.Token).ConfigureAwait(false)) > 0;)
            {
                if (saved.Length + read > maxSize) throw TooLarge(address, maxSize);
                saved.Write(buffer, 0, read);
            }
            return saved.ToArray();
        }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw new HttpRequestException($"{address} took longer than {timeout.TotalSeconds:0} seconds.", e);
        }
    }

    private static HttpRequestException TooLarge(Uri address, int maxSize) => new($"{address} is larger than {maxSize / 1024} KB.");

    /// <summary>A client of our own: no redirects, and no cookies.</summary>
    public static HttpClient NewClient() => new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(15) })
    {
        Timeout = Timeout.InfiniteTimeSpan, // Each download has its own.
    };
}
