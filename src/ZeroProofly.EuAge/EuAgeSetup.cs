using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.EuAge;

public static class EuAgeSetup
{
    /// <summary>
    /// The name of the <see cref="HttpClient"/> that is used, if the app registers an <see cref="IHttpClientFactory"/>. Otherwise one of its own is used.
    /// Either way, a redirect is not followed: that is turned off in a <see cref="SocketsHttpHandler"/> or <see cref="HttpClientHandler"/> that the app sets for this
    /// name. Do not share that handler with another client: that one would stop following redirects too, or, if it was used first, the app would not start.
    /// A handler of any other kind, or a factory other than .NET's own, must not follow redirects itself. A warning is logged for such a handler, but
    /// not for such a factory, which cannot be looked into.
    /// </summary>
    public const string HttpClientName = "ZeroProofly.EuAge";

    /// <summary>The options that <see cref="TrustEuAgeList"/> uses. Tests call it directly.</summary>
    internal static EuAgeTrustOptions Options(IReadOnlyCollection<string>? only, IReadOnlyCollection<int>? ages, TimeSpan? maxAge)
    {
        var options = new EuAgeTrustOptions { Countries = only };
        if (ages is not null) options = options with { Ages = ages };
        if (maxAge is { } age) options = options with { MaxAge = age };
        // So that a short maximum age still leaves time for a fetch to fail and be tried again.
        return options with { RefreshAfter = TimeSpan.FromTicks(Math.Min(TimeSpan.FromHours(1).Ticks, options.MaxAge.Ticks / 2)) };
    }

    /// <summary>
    /// Trusts the issuers on the EU's age verification list for proofs of age, beside those of <see cref="VerifierSetup.Trust"/>. The list and the issuers'
    /// revocation lists are fetched in the background, never while a visitor waits. Warnings go to the app's log.
    /// </summary>
    /// <remarks>
    /// It follows the EU's defaults: a certificate whose revocation is unknown is accepted, and a provider that uses many new certificates, which could mark
    /// people, is only reported. If the verifier's <see cref="Core.ITransactionStore"/> is also an <see cref="ITrustListHistory"/>, such as
    /// <c>RedisTransactionStore</c>, it keeps the list's sequence through a restart.
    /// </remarks>
    /// <param name="list"><see cref="EuAgeList.Live"/>, or <see cref="EuAgeList.Test"/> for the EU's test issuers.</param>
    /// <param name="only">Only providers from these countries, such as <c>["DK"]</c>. All if not given.</param>
    /// <param name="ages">The ages that the verifier accepts, such as <c>[18]</c>. Only 18 if not given. A proof of another age is refused.</param>
    /// <param name="refuseUnknownRevocation">
    /// Refuse a proof whose certificate's revocation is unknown, with <c>TrustUnavailable</c>. A certificate that names no revocation list is not refused:
    /// it counts as not revoked, as the EU does not require revocation, unless a list held from its issuer names it.
    /// </param>
    /// <param name="blockAboveLimit">Refuse a proof from a provider that has used too many new certificates, with <c>UntrustedIssuer</c>.</param>
    /// <param name="maxAge">
    /// How long the list held is used after it was last fetched, if later fetches fail. Then none of its issuers is trusted until a fetch works, and a
    /// warning is logged. 7 days if not given. One hour to 30 days. The list is fetched every hour, or every half of this if that is shorter.
    /// </param>
    /// <exception cref="ArgumentException">A country, an age or the maximum age is not allowed.</exception>
    /// <exception cref="InvalidOperationException">It was already called.</exception>
    /// <remarks>If the verifier's own <see cref="ITrustSource"/> also has issuers with an authority, every proof is refused with <c>TrustUnavailable</c>, and an error is logged.</remarks>
    public static void TrustEuAgeList(this VerifierSetup verifier, EuAgeList list, IReadOnlyCollection<string>? only = null, IReadOnlyCollection<int>? ages = null,
        bool refuseUnknownRevocation = false, bool blockAboveLimit = false, TimeSpan? maxAge = null)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(list);
        if (verifier.Authorities is not null) throw new InvalidOperationException("TrustEuAgeList was already called. Call it once.");
        var options = Options(only, ages, maxAge);
        // The first filter is the outermost, so it runs after the app's own settings for this client's handlers, and after its other filters.
        verifier.Services.Insert(0, ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, NoRedirects>());

        verifier.AuthorityFacts = options.Facts;
        verifier.Authorities = (provider, checks) =>
        {
            var clock = provider.GetService<TimeProvider>() ?? TimeProvider.System;
            var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>();
            var history = checks.Store as ITrustListHistory ?? provider.GetService<ITrustListHistory>();
            var isDevelopment = provider.GetService<IHostEnvironment>()?.IsDevelopment() == true;
            if (history is null && !isDevelopment)
                Warn(() => logger, "The EU's age verification list has no history. After a restart, this server could accept an older list. Use a store that is also an ITrustListHistory, such as RedisTransactionStore.");
            if (list.IsTest && !isDevelopment)
                Warn(() => logger, "The EU's test list of age verification issuers is trusted. Its issuers give credentials to anyone, so anyone can pass the age check. Use EuAgeList.Live for real visitors.");

            var (listClient, revocationClient) = (NewClient(provider), NewClient(provider));
            var revocation = new CrlRevocationCheck(revocationClient, clock, warn: checks.Warn);
            return new EuAgeTrustSource(listClient, list,
                checks with { Revocation = revocation, RefuseUnknownRevocation = refuseUnknownRevocation, BlockAboveLimit = blockAboveLimit },
                options with { History = history }, clock, background: true, owned: [revocation, listClient, revocationClient]);
        };
    }

    /// <summary>
    /// Revocation lists may have plain HTTP addresses, so anyone on the way can answer with a redirect. <see cref="Download"/> sees that only after the
    /// second request was sent, perhaps to a server inside the app's own network.
    /// </summary>
    private sealed class NoRedirects : IHttpMessageHandlerBuilderFilter
    {
        private int _warned;

        public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next) => builder =>
        {
            next(builder);
            if (builder.Name != HttpClientName) return;
            var handler = builder.PrimaryHandler;
            while (handler is DelegatingHandler { InnerHandler: { } inner }) handler = inner;
            switch (handler)
            {
                // Set only if it is on, because a handler that was already used cannot be changed.
                case SocketsHttpHandler sockets:
                    if (sockets.AllowAutoRedirect) sockets.AllowAutoRedirect = false;
                    break;
                case HttpClientHandler client:
                    if (client.AllowAutoRedirect) client.AllowAutoRedirect = false;
                    break;
                default:
                    // Once for each app, because by default the factory makes the handlers again every few minutes if the app keeps asking for this client.
                    if (Interlocked.Exchange(ref _warned, 1) != 0) break;
                    // Found only now, because a logger may itself need an HTTP client.
                    Warn(() => builder.Services?.GetService<ILoggerFactory>()?.CreateLogger(typeof(EuAgeSetup)),
                        $"The HTTP client {HttpClientName} uses a handler, {handler?.GetType().FullName}, whose redirects cannot be turned off here. It must not follow redirects itself, or someone on the network could make this server send a request to an address of their choice.");
                    break;
            }
        };
    }

    /// <param name="logger">Asked for here, because making one can fail too.</param>
    private static void Warn(Func<ILogger?> logger, string message)
    {
        try
        {
            logger()?.LogWarning("{Warning}", message);
        }
        catch (Exception)
        {
            // A failing log must not stop the app from starting.
        }
    }

    internal static HttpClient NewClient(IServiceProvider provider) => provider.GetService<IHttpClientFactory>()?.CreateClient(HttpClientName) ?? Download.NewClient();
}
