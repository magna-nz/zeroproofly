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
    private const string Section = "ZeroProofly:Verifier";

    /// <summary>Adds <see cref="BrowserProofs"/>, for your pages to use. Also register an <see cref="ITrustSource"/> and an <see cref="ITransactionStore"/>.</summary>
    /// <param name="keys">The verifier's request-signing keys. Not shared with an issuer in the same app, which has its own.</param>
    /// <exception cref="InvalidOperationException">This app already has a verifier.</exception>
    public static IServiceCollection AddZeroProoflyVerifier(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        RequireFirst(services);
        return services.Add(_ => options, keys, provider => provider.GetRequiredService<ITrustSource>(), provider => provider.GetRequiredService<ITransactionStore>());
    }

    /// <summary>
    /// The short way: keys come from the settings <c>ZeroProofly:Verifier:Key</c> and <c>ZeroProofly:Verifier:Certificate</c>, and wallets use addresses under
    /// <c>/zeroproofly</c>. Also register an <see cref="ITransactionStore"/>. Then use <see cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>.
    /// </summary>
    /// <param name="address">The verifier's HTTPS address with no path, such as <c>https://shop.example</c>.</param>
    /// <exception cref="ArgumentException">The address is not allowed.</exception>
    /// <exception cref="InvalidOperationException">This app already has a verifier.</exception>
    public static IServiceCollection AddZeroProoflyVerifier(this IServiceCollection services, string address, Action<VerifierSetup> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(configure);
        if (!TrustList.IsIssuerId(address)) throw new ArgumentException("The address must be like https://shop.example, in lower case, with no path, final slash or final dot.", nameof(address));
        RequireFirst(services);
        var setup = new VerifierSetup(services);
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
            // The verifier's own source is checked at each use, not here, so that the app starts without waiting on it.
            return new CombinedTrust(provider.GetService<ITrustSource>(), authorities(provider, checks) ?? throw new InvalidOperationException("The issuers with an authority are null."), setup.AuthorityFacts, logger);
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
                return Read(provider).Keys(setup.Keys, host, docType: null, clock => NewKey.ForVerifierAsync(host, clock: clock), now => now + provider.GetRequiredService<OpenIdVerifierOptions>().RequestLifetime);
            },
            provider => (ITrustSource?)provider.GetService<CombinedTrust>() ?? provider.GetService<ITrustSource>()
                ?? throw new InvalidOperationException("No issuer is trusted. Call Trust or TrustEuAgeList in AddZeroProoflyVerifier, or register an ITrustSource."),
            provider => Read(provider).Store());

        Settings Read(IServiceProvider provider) => new(provider, Section, setup.IsDevelopment);
    }

    /// <summary>A second one would replace part of the first.</summary>
    private static void RequireFirst(IServiceCollection services)
    {
        if (services.Any(s => s.ServiceType == typeof(OpenIdVerifier))) throw new InvalidOperationException("A verifier is already added. Each app can have one.");
    }

    private static IServiceCollection Add(this IServiceCollection services, Func<IServiceProvider, OpenIdVerifierOptions> options, Func<IServiceProvider, IKeyRing> keys,
        Func<IServiceProvider, ITrustSource> trust, Func<IServiceProvider, ITransactionStore> store)
    {
        services.AddSingleton(options);
        services.AddSingleton(provider => new OpenIdVerifier(provider.GetRequiredService<OpenIdVerifierOptions>(), keys(provider), trust(provider), store(provider), provider.GetService<TimeProvider>()));
        services.TryAddSingleton<BrowserProofs>();
        services.TryAddSingleton(provider => new HandOver(provider.GetRequiredService<OpenIdVerifierOptions>().Host, store(provider), provider.GetService<TimeProvider>() ?? TimeProvider.System,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>()));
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
    /// If your page has a Content-Security-Policy with form-action, it must allow <c>'self' openid4vp:</c>, and <c>av:</c> for the EU's issuers.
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
    /// <exception cref="InvalidOperationException">The verifier was not added with <see cref="AddZeroProoflyVerifier(IServiceCollection, string, Action{VerifierSetup})"/>.</exception>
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

    /// <summary>
    /// A whole check for a verifier that runs as a program of its own beside an app, which may be in any language (SPEC.md section 14). It works as
    /// <see cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/> does, but the result goes to
    /// the app: the visitor is sent to <paramref name="returnPath"/> with <c>?code=...</c>, also when the wallet's answer failed, and the app's server gives
    /// that code to the address of <see cref="MapZeroProoflyResult"/>. A visitor with nothing to show, such as a response code that is wrong or was used
    /// before, is sent there with no code. Add a rate limit to what this returns.
    /// </summary>
    /// <param name="path">
    /// On this site, such as <c>/age-check</c>, with no parts such as <c>{id}</c> and no <c>/</c> at its end. Otherwise it follows the rules for
    /// <paramref name="returnPath"/>. The app names the check by exactly this text.
    /// </param>
    /// <param name="returnPath">
    /// A page of the app, such as <c>/age-checked</c>. It starts with <c>/</c>, and has no <c>?</c>, <c>#</c>, <c>\</c>, <c>%</c>, space, control character
    /// or character outside ASCII. No part of it is empty, <c>.</c> or <c>..</c>, as in <c>/a//b</c> or <c>/a/../b</c>. It is not under <c>/zeroproofly</c> or
    /// a check's path. Each check has its own. Set it in your code or settings, and never from a request.
    /// </param>
    /// <param name="browserApi">As for <see cref="MapZeroProoflyCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult}, bool)"/>.</param>
    /// <exception cref="ArgumentException">A path is not allowed.</exception>
    /// <exception cref="InvalidOperationException">The verifier was not added with <see cref="AddZeroProoflyVerifier(IServiceCollection, string, Action{VerifierSetup})"/>.</exception>
    public static IEndpointConventionBuilder MapZeroProoflyHandOver(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, string returnPath, bool browserApi = false) =>
        endpoints.MapZeroProoflyHandOver(path, ProofPolicy.Require(fact), returnPath, browserApi);

    /// <inheritdoc cref="MapZeroProoflyHandOver(IEndpointRouteBuilder, string, MdocClaim, string, bool)"/>
    public static IEndpointConventionBuilder MapZeroProoflyHandOver(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, string returnPath, bool browserApi = false)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        if (endpoints.ServiceProvider.GetService<ProofCheck.Marker>() is null || endpoints.ServiceProvider.GetService<HandOver>() is not { } handOver)
            throw new InvalidOperationException("MapZeroProoflyHandOver needs AddZeroProoflyVerifier(address, setup).");
        ArgumentNullException.ThrowIfNull(policy);
        handOver.Register(path, returnPath);
        return ProofCheck.Map(endpoints, path, policy, (context, result) => handOver.SendBackAsync(context, path, returnPath, result), browserApi);
    }

    /// <summary>
    /// Maps <see cref="HandOverOptions.ResultPath"/>, where the app's server reads the result of a check of <c>MapZeroProoflyHandOver</c> (SPEC.md section
    /// 14). It posts <c>{"check":"/age-check","code":"...","session":"..."}</c> with <c>Authorization: Bearer</c> and a secret. The session is the value of
    /// the visitor's cookie <see cref="BrowserProofs.CookieName"/>. The same call gets the same reply for 60 seconds after the first, in case that reply was
    /// lost. The address answers only on <see cref="HandOverOptions.PrivatePort"/>, and with 404 on any other port. Give that port a listener that the
    /// internet cannot reach.
    /// </summary>
    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    /// <exception cref="InvalidOperationException">No verifier was added.</exception>
    public static IEndpointConventionBuilder MapZeroProoflyResult(this IEndpointRouteBuilder endpoints, HandOverOptions options)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(options);
        if (options.PrivatePort is < 1 or > 65535) throw new ArgumentException("PrivatePort must be the port of the private listener, 1 to 65535.", nameof(options));
        var secrets = HandOver.ReadSecrets(options.Secrets);
        var handOver = endpoints.ServiceProvider.GetService<HandOver>() ?? throw new InvalidOperationException("MapZeroProoflyResult needs AddZeroProoflyVerifier.");
        var port = options.PrivatePort;
        // Every method, so that the public listener answers 404 to them all.
        return endpoints.Map(HandOverOptions.ResultPath, (HttpContext context) => handOver.RedeemAsync(context, port, secrets)).AllowAnonymous().ExcludeFromDescription();
    }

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
/// The verifier's own issuers, from <see cref="VerifierSetup.Trust"/> or a registered <see cref="ITrustSource"/>, and the issuers with an authority beside them.
/// If only the second has no valid list, the verifier's own issuers still work, and the others are not trusted: their proofs of a fact that they would be
/// trusted for fail with <c>TrustUnavailable</c>.
/// The verifier's own source must have no issuers with an authority: two sets of their checks cannot be merged.
/// </summary>
internal sealed class CombinedTrust(ITrustSource? own, ITrustSource authorities, IReadOnlySet<MdocClaim> authorityFacts, ILogger logger) : ITrustSource, IDisposable
{
    private const string Both = "The verifier's own ITrustSource has issuers with an authority or AuthorityChecks, and TrustEuAgeList is used too. Use one or the other.";
    private int _logged;

    private static bool HasAuthorities(TrustSnapshot snapshot) => snapshot.AuthorityIssuers is { Count: > 0 } || snapshot.AuthorityChecks is not null;

    public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
    {
        var mine = own is null ? null : await own.GetAsync(ct).ConfigureAwait(false);
        if (mine is not null && HasAuthorities(mine))
        {
            // Once, as each proof would give it again.
            if (Interlocked.Exchange(ref _logged, 1) == 0) logger.LogError("{Problem}", Both);
            throw new TrustUnavailableException(Both);
        }
        TrustSnapshot theirs;
        try
        {
            theirs = await authorities.GetAsync(ct).ConfigureAwait(false);
        }
        catch (TrustUnavailableException) when (mine is not null)
        {
            return mine with { AuthoritiesUnavailableFor = authorityFacts };
        }
        if (mine is null) return theirs;
        return mine with { AuthorityIssuers = theirs.AuthorityIssuers, AuthorityChecks = theirs.AuthorityChecks };
    }

    public void Dispose() => (authorities as IDisposable)?.Dispose();
}
