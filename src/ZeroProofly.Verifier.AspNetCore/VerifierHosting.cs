using ZeroProofly.AspNetCore;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Trust;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.Verifier.AspNetCore;

/// <summary>Runs an <see cref="OpenIdVerifier"/> in an ASP.NET Core app.</summary>
public static class VerifierHosting
{
    private const string Section = "ZeroProofly:Site";

    /// <summary>Adds <see cref="BrowserProofs"/>, for your pages to use. Also register an <see cref="ITrustSource"/> and an <see cref="ITransactionStore"/>.</summary>
    /// <param name="keys">The site's request-signing keys. Not shared with an issuer in the same app, which has its own.</param>
    /// <exception cref="InvalidOperationException">This app already has a site.</exception>
    public static IServiceCollection AddZeroProoflyVerifier(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        RequireFirst(services);
        return services.Add(_ => options, keys, provider => provider.GetRequiredService<ITrustSource>(), provider => provider.GetRequiredService<ITransactionStore>());
    }

    /// <summary>
    /// The short way: keys come from the settings <c>ZeroProofly:Site:Key</c> and <c>ZeroProofly:Site:Certificate</c>, and wallets use addresses under
    /// <c>/zeroproofly</c>. Also register an <see cref="ITransactionStore"/>. Then use <see cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>.
    /// </summary>
    /// <param name="address">The site's HTTPS address with no path, such as <c>https://shop.example</c>.</param>
    /// <exception cref="ArgumentException">The address is not allowed.</exception>
    /// <exception cref="InvalidOperationException">This app already has a site.</exception>
    public static IServiceCollection AddZeroProoflyVerifier(this IServiceCollection services, string address, Action<SiteSetup> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(configure);
        if (!TrustList.IsIssuerId(address)) throw new ArgumentException("The address must be like https://shop.example, in lower case, with no path, final slash or final dot.", nameof(address));
        RequireFirst(services);
        var setup = new SiteSetup();
        configure(setup);
        if (setup.IsDevelopment) services.TryAddSingleton(provider => Read(provider).DevelopmentStore());
        if (setup.Trusted.Count > 0) services.AddSingleton<ITrustSource>(provider =>
        {
            Read(provider).RequireAllowedEnvironment();
            return new SettingsTrust(Read(provider), setup, provider.GetService<LocalIssuer>(), provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>());
        });
        if (setup.Authorities is { } authorities) services.AddSingleton(provider =>
        {
            Read(provider).RequireAllowedEnvironment();
            var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>();
            var checks = new AuthorityChecks { Store = Read(provider).Store(), Warn = message => logger.LogWarning("{Warning}", message) };
            var own = provider.GetService<ITrustSource>();
            CombinedTrust.RequireNoAuthorities(own);
            return new CombinedTrust(own, authorities(provider, checks) ?? throw new InvalidOperationException("The issuers with an authority are null."));
        });
        services.AddSingleton<ProofCheck.Marker>();

        var host = new Uri(address).Host;
        return services.Add(
            provider =>
            {
                Read(provider).RequireAllowedEnvironment();
                return new OpenIdVerifierOptions
                {
                    Host = host, RequestUriBase = $"{address}/zeroproofly/request", ResponseUriBase = $"{address}/zeroproofly/response", ReturnUri = address + ProofCheck.ReturnPath, Origin = address,
                    Proofs = setup.Proofs?.Invoke(provider) ?? throw new InvalidOperationException("Nothing can check proofs. In AddZeroProoflyVerifier, call UseLongfellow from ZeroProofly.Longfellow. For development, set Proofs to PretendProofs from ZeroProofly.Testing."),
                };
            },
            provider =>
            {
                Read(provider).RequireAllowedEnvironment();
                return Read(provider).Keys(setup.Keys, host, docType: null, clock => NewKey.ForSiteAsync(host, clock: clock), now => now + provider.GetRequiredService<OpenIdVerifierOptions>().RequestLifetime);
            },
            provider => (ITrustSource?)provider.GetService<CombinedTrust>() ?? provider.GetService<ITrustSource>()
                ?? throw new InvalidOperationException("No issuer is trusted. Call Trust or TrustEuAgeList in AddZeroProoflyVerifier, or register an ITrustSource."),
            provider => Read(provider).Store());

        Settings Read(IServiceProvider provider) => new(provider, Section, setup.IsDevelopment);
    }

    /// <summary>A second one would replace part of the first.</summary>
    private static void RequireFirst(IServiceCollection services)
    {
        if (services.Any(s => s.ServiceType == typeof(OpenIdVerifier))) throw new InvalidOperationException("A site is already added. Each app can have one.");
    }

    private static IServiceCollection Add(this IServiceCollection services, Func<IServiceProvider, OpenIdVerifierOptions> options, Func<IServiceProvider, IKeyRing> keys,
        Func<IServiceProvider, ITrustSource> trust, Func<IServiceProvider, ITransactionStore> store)
    {
        services.AddSingleton(options);
        services.AddSingleton(provider => new OpenIdVerifier(provider.GetRequiredService<OpenIdVerifierOptions>(), keys(provider), trust(provider), store(provider), provider.GetService<TimeProvider>()));
        services.TryAddSingleton<BrowserProofs>();
        return services;
    }

    /// <summary>
    /// Maps the two addresses that wallets use, taken from <see cref="OpenIdVerifierOptions.RequestUriBase"/> and
    /// <see cref="OpenIdVerifierOptions.ResponseUriBase"/>. They must be public and served over HTTPS. Add a rate limit to what it returns, and to your page that starts a proof.
    /// </summary>
    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public static IEndpointConventionBuilder MapZeroProoflyVerifier(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var services = endpoints.ServiceProvider;
        var verifier = services.GetRequiredService<OpenIdVerifier>(); // Now, so that a bad option stops the app from starting.
        var options = services.GetRequiredService<OpenIdVerifierOptions>();
        var environment = services.GetRequiredService<IHostEnvironment>();
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>();
        ReadyCheck.WarnAboutStorage(services.GetRequiredService<ITransactionStore>(), environment, logger);
        if (services.GetService<ITrustSource>() is TrustListSource { History: null } && !environment.IsDevelopment())
            logger.LogWarning("The signed trust list has no History. After a restart, this server could accept an older list that has not expired. Set TrustListSource.History, for example to your RedisTransactionStore.");

        var group = endpoints.MapGroup("");
        group.MapGet(Pattern(options.RequestUriBase), async (HttpContext c, string id) =>
            await HttpReplies.SendAsync(c.Response, await verifier.GetRequestObjectAsync(id, c.RequestAborted)));
        group.MapPost(Pattern(options.ResponseUriBase), async (HttpContext c, string id) =>
        {
            var refusal = await verifier.RefuseUnknownAnswerAsync(id, c.RequestAborted);
            await (refusal is not null ? HttpReplies.SendAsync(c.Response, refusal) : HttpReplies.HandleAsync(c, OpenIdVerifier.MaxBodyBytes, (request, body, ct) =>
                verifier.ReceiveAnswerAsync(id, HttpReplies.ContentType(request), body, ct)));
        });
        if (services.GetService<ProofCheck.Marker>() is not null)
        {
            group.MapGet(ProofCheck.ReturnPath, ProofCheck.ReturnAsync);
            group.MapGet(ProofCheck.ScriptPath, ProofCheck.SendScriptAsync);
        }
        return group.AllowAnonymous().ExcludeFromDescription();
    }

    /// <summary>
    /// A whole check behind one button, for a wallet on the same device. Make the button a form that posts to <paramref name="path"/>. The visitor comes back,
    /// and <paramref name="finish"/> decides what happens next. Add a rate limit to what this returns. For a QR code, use <see cref="BrowserProofs"/>.
    /// If your page has a Content-Security-Policy with form-action, it must allow <c>'self' openid4vp:</c>.
    /// </summary>
    /// <param name="path">On this site, such as <c>/age-check</c>. <c>{path}/finish</c> is used too. It can have parts such as <c>{id}</c>, but not optional ones.</param>
    /// <exception cref="ArgumentException">The path has an optional part.</exception>
    /// <param name="finish">
    /// Called once with a valid result, and with an invalid one if the visitor refused, waited too long or came back without a proof. Keep what you decide
    /// in your own session, then usually redirect.
    /// </param>
    /// <param name="browserApi">
    /// Also ask through the browser's Digital Credentials API, for wallets that need it. Give the form the attribute <c>data-zeroproofly</c>, and add
    /// <c>&lt;script src="/zeroproofly/check.js" defer&gt;&lt;/script&gt;</c> to the page. A browser that cannot do it uses the link. <c>{path}/browser</c> and
    /// <c>{path}/browser/answer</c> are used too. A Content-Security-Policy must allow <c>script-src 'self'; connect-src 'self'</c>.
    /// </param>
    /// <exception cref="InvalidOperationException">The site was not added with <see cref="AddZeroProoflyVerifier(IServiceCollection, string, Action{SiteSetup})"/>.</exception>
    public static IEndpointConventionBuilder MapZeroProoflyCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, IResult> finish, bool browserApi = false) =>
        endpoints.MapZeroProoflyCheck(path, ProofPolicy.Require(fact), finish, browserApi);

    /// <inheritdoc cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>
    public static IEndpointConventionBuilder MapZeroProoflyCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, Task<IResult>> finish, bool browserApi = false) =>
        endpoints.MapZeroProoflyCheck(path, ProofPolicy.Require(fact), finish, browserApi);

    /// <inheritdoc cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>
    public static IEndpointConventionBuilder MapZeroProoflyCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, IResult> finish, bool browserApi = false)
    {
        ArgumentNullException.ThrowIfNull(finish);
        return ProofCheck.Map(endpoints, path, policy, (context, result) => Task.FromResult(finish(context, result)), browserApi);
    }

    /// <inheritdoc cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>
    public static IEndpointConventionBuilder MapZeroProoflyCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, Task<IResult>> finish, bool browserApi = false) =>
        ProofCheck.Map(endpoints, path, policy, finish, browserApi);

    /// <summary>Healthy if proofs can be asked for and their answers read. Does not try what checks the proofs, so watch for <see cref="ProofFailure.CheckUnavailable"/> too.</summary>
    public static IHealthChecksBuilder AddZeroProoflyVerifier(this IHealthChecksBuilder builder, string name = "zeroproofly-verifier") =>
        builder.Add(new HealthCheckRegistration(name, provider => new ReadyCheck(
            provider.GetRequiredService<OpenIdVerifier>().CheckReadyAsync, provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>()), null, null));

    private static string Pattern(string address)
    {
        var path = Uri.UnescapeDataString(new Uri(address).AbsolutePath).TrimEnd('/');
        return path.Replace("{", "{{").Replace("}", "}}") + "/{id}";
    }
}

/// <summary>
/// The site's own issuers, from <see cref="SiteSetup.Trust"/> or a registered <see cref="ITrustSource"/>, and the issuers with an authority beside them.
/// If only the second has no valid list, the site's own issuers still work, and the others are not trusted.
/// The site's own source must have no issuers with an authority: two sets of their checks cannot be merged.
/// </summary>
internal sealed class CombinedTrust(ITrustSource? own, ITrustSource authorities) : ITrustSource, IDisposable
{
    private const string Both = "The site's own ITrustSource has issuers with an authority or AuthorityChecks, and TrustEuAgeList is used too. Use one or the other.";

    /// <summary>When the app starts. A source that has no list yet is checked at each use instead.</summary>
    /// <exception cref="InvalidOperationException"></exception>
    public static void RequireNoAuthorities(ITrustSource? own)
    {
        // These two never have issuers with an authority, and the second would fetch while the app starts.
        if (own is null or SettingsTrust or TrustListSource) return;
        TrustSnapshot snapshot;
        try
        {
            snapshot = own.GetAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (TrustUnavailableException)
        {
            return;
        }
        if (HasAuthorities(snapshot)) throw new InvalidOperationException(Both);
    }

    private static bool HasAuthorities(TrustSnapshot snapshot) => snapshot.AuthorityIssuers is { Count: > 0 } || snapshot.AuthorityChecks is not null;

    public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
    {
        var mine = own is null ? null : await own.GetAsync(ct).ConfigureAwait(false);
        if (mine is not null && HasAuthorities(mine)) throw new TrustUnavailableException(Both);
        TrustSnapshot theirs;
        try
        {
            theirs = await authorities.GetAsync(ct).ConfigureAwait(false);
        }
        catch (TrustUnavailableException) when (mine is not null)
        {
            return mine;
        }
        if (mine is null) return theirs;
        return mine with { AuthorityIssuers = theirs.AuthorityIssuers, AuthorityChecks = theirs.AuthorityChecks };
    }

    public void Dispose() => (authorities as IDisposable)?.Dispose();
}
