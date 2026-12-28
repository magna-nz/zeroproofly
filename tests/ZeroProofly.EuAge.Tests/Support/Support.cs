using System.Globalization;
using System.Net;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.EuAge.Tests.Support;

/// <summary>
/// A clock that moves only when told to. Its timestamp moves forward with it, but not back, as a real one does when the wall clock is set back.
/// Its timers are real ones, which these tests do not start.
/// </summary>
internal sealed class Clock(DateTimeOffset now) : TimeProvider
{
    private long _timestamp;

    public DateTimeOffset Now
    {
        get;
        set
        {
            if (value > field) _timestamp += (value - field).Ticks;
            field = value;
        }
    } = now;

    public override DateTimeOffset GetUtcNow() => Now;
    public override long GetTimestamp() => _timestamp;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
}

/// <summary>Answers from pages that a test set. Remembers every address asked for.</summary>
internal sealed class FakeWeb : HttpMessageHandler
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> _pages = [];
    private readonly List<string> _asked = [];

    public string[] Asked
    {
        get { lock (_lock) return [.. _asked]; }
    }

    public void Serve(string address, byte[] body, HttpStatusCode status = HttpStatusCode.OK) =>
        Serve(address, _ => new HttpResponseMessage(status) { Content = new ByteArrayContent(body) });

    public void Serve(string address, Func<HttpRequestMessage, HttpResponseMessage> answer)
    {
        lock (_lock) _pages[new Uri(address).AbsoluteUri] = answer;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Func<HttpRequestMessage, HttpResponseMessage>? answer;
        lock (_lock)
        {
            _asked.Add(request.RequestUri!.AbsoluteUri);
            _pages.TryGetValue(request.RequestUri!.AbsoluteUri, out answer);
        }
        var response = answer?.Invoke(request) ?? new HttpResponseMessage(HttpStatusCode.NotFound);
        response.RequestMessage ??= request;
        return Task.FromResult(response);
    }

    public HttpClient Client() => new(this, disposeHandler: false);
}

internal static class Lists
{
    /// <summary>When we read both lists.</summary>
    public static readonly DateTimeOffset ReadAt = Time("2026-12-28T09:00:00Z");

    public static byte[] Live => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "lists", "live.xml"));
    public static byte[] Test => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "lists", "test.xml"));

    public static DateTimeOffset Time(string text) => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    public static AuthorityChecks Checks(List<string>? warnings = null, IRevocationCheck? revocation = null) => new()
    {
        Store = new Core.InMemoryTransactionStore(),
        Revocation = revocation,
        Warn = m =>
        {
            if (warnings is null) return;
            lock (warnings) warnings.Add(m);
        },
    };

    /// <summary>A source that only fetches when a test says so.</summary>
    public static EuAgeTrustSource Source(FakeWeb web, EuAgeList list, TimeProvider clock, AuthorityChecks? checks = null, EuAgeTrustOptions? options = null) =>
        new(web.Client(), list, checks ?? Checks(), options, clock, background: false, owned: []);
}

/// <summary>The EU age app's real answer, kept in ZeroProofly.Verifier.Tests. See EuAgeAppTests there.</summary>
internal static class EuApp
{
    public static readonly DateTimeOffset AnsweredAt = Lists.Time("2026-12-27T20:36:48Z");
    public static byte[] Response => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "eu-age-app", "response.cbor"));
    public static byte[] Transcript => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "eu-age-app", "transcript.cbor"));

    /// <summary>"Age Verification DS - 003", found as the one certificate in the answer.</summary>
    public static byte[] SignerCertificate()
    {
        var response = Response;
        for (var i = 0; i + 4 < response.Length; i++)
        {
            if (response[i] != 0x30 || response[i + 1] != 0x82) continue;
            var length = 4 + (response[i + 2] << 8 | response[i + 3]);
            if (i + length > response.Length) continue;
            try
            {
                var der = response[i..(i + length)];
                using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der);
                if (certificate.Subject.Contains("Age Verification DS - 003", StringComparison.Ordinal)) return der;
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                // Not one.
            }
        }
        throw new InvalidOperationException("The answer has no signer's certificate.");
    }
}
