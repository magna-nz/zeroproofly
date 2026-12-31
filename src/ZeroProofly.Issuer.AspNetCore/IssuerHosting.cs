using ZeroProofly.AspNetCore;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ZeroProofly.Issuer.AspNetCore;

/// <summary>Runs an <see cref="OpenIdIssuer"/> in an ASP.NET Core app.</summary>
public static class IssuerHosting
{
    private const string Section = "ZeroProofly:Issuer";

    /// <summary>
    /// Adds an <see cref="OpenIdIssuer"/> to inject where you create offers. Also register an <see cref="ISecretSource"/> and an
    /// <see cref="ITransactionStore"/>. Refused requests are logged without personal data.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="keys">The issuer's signing keys. Not shared with a verifier in the same app, which has its own.</param>
    /// <exception cref="InvalidOperationException">This app already has an issuer.</exception>
    public static IServiceCollection AddZeroProoflyIssuer<TAttributes>(this IServiceCollection services, OpenIdIssuerOptions options, Func<IServiceProvider, IKeyRing> keys)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        RequireFirst(services);
        return services.Add<TAttributes>((provider, attributes, clock, log) =>
        {
            RequireNoIgnoredSettings(provider);
            return new OpenIdIssuer(options, keys(provider), provider.GetRequiredService<ISecretSource>(), attributes, provider.GetRequiredService<ITransactionStore>(),
                clock, log);
        });
    }

    /// <summary>
    /// The same for an issuer of the EU's age credentials with a certificate from an authority (SPEC.md section 6). Also register an <see cref="ISecretSource"/>
    /// and an <see cref="ITransactionStore"/>.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="signer">Made when the app starts, which then stops if the certificate is not allowed.</param>
    /// <exception cref="InvalidOperationException">This app already has an issuer.</exception>
    public static IServiceCollection AddZeroProoflyIssuer<TAttributes>(this IServiceCollection services, EuAgeIssuerOptions options, Func<IServiceProvider, DocumentSigner> signer)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(signer);
        RequireFirst(services);
        return services.Add<TAttributes>((provider, attributes, clock, log) =>
        {
            RequireNoIgnoredSettings(provider);
            return new OpenIdIssuer(options, signer(provider), provider.GetRequiredService<ISecretSource>(), attributes, provider.GetRequiredService<ITransactionStore>(),
                clock, log);
        });
    }

    /// <summary>
    /// The short way: keys come from the settings <c>ZeroProofly:Issuer:Key</c>, <c>ZeroProofly:Issuer:Certificate</c> and <c>ZeroProofly:Issuer:NonceKey</c>.
    /// Also register an <see cref="ITransactionStore"/>.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="address">The issuer's HTTPS address with no path, such as <c>https://id.example</c>.</param>
    /// <exception cref="InvalidOperationException">This app already has an issuer.</exception>
    public static IServiceCollection AddZeroProoflyIssuer<TAttributes>(this IServiceCollection services, string address, Action<IssuerSetup> configure)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(configure);
        RequireFirst(services);
        var setup = new IssuerSetup();
        configure(setup);
        if (setup.IsDevelopment) services.TryAddSingleton(provider => Read(provider).DevelopmentStore());
        if (setup.Authority is { } authority)
        {
            return services.Add<TAttributes>((provider, attributes, clock, log) =>
            {
                var settings = Read(provider);
                settings.RequireAllowedEnvironment();
                RequireEuAgeApp(provider, setup);
                var options = new EuAgeIssuerOptions
                {
                    IssuerId = address, Facts = setup.Facts.Count == 0 ? setup.DefaultFacts : [.. setup.Facts], NonceSecretName = $"{Section}:NonceKey",
                    BatchSize = authority.BatchSize, LifetimeMonths = authority.LifetimeMonths, WalletAttestation = setup.WalletAttestation?.Invoke(provider),
                };
                var issuer = new OpenIdIssuer(options, AuthoritySigner(provider, settings, setup, authority), settings.NonceKeys("NonceKey"), attributes, settings.Store(), clock, log);
                // ForEuAgeApp gives its own warning when attestation is turned off there.
                if (setup.WalletAttestation is null && !provider.GetRequiredService<IHostEnvironment>().IsDevelopment())
                    provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>()
                        .LogWarning("This issuer asks for no wallet attestation. The EU's age verification app cannot collect credentials, and any wallet can. For that app, call ForEuAgeApp, from ZeroProofly.EuAge.Issuer, in place of UseAuthorityCertificate.");
                return issuer;
            });
        }
        services.AddSingleton(provider => new LocalIssuer(ct => provider.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync(ct)));

        return services.Add<TAttributes>((provider, attributes, clock, log) =>
        {
            var settings = Read(provider);
            settings.RequireAllowedEnvironment();
            RequireEuAgeApp(provider, setup);
            // Any of them: a leftover one would be ignored, or the same key could be used for both kinds.
            if (SetUnder(provider, "Authority") is { } setting)
                throw new InvalidOperationException($"{setting} is set, but UseAuthorityCertificate is not called. Never use one key for both kinds of certificate.");
            var options = new OpenIdIssuerOptions { IssuerId = address, Facts = [.. setup.Facts], NonceSecretName = $"{Section}:NonceKey" };
            var keys = settings.Keys(setup.Keys, host: null, DocType(), clock => NewKey.ForIssuerAsync("Development", DocType(), clock: clock),
                now => ValidityPeriod.For(now, new OpenIdIssuerOptions { IssuerId = address, Facts = [] }.LifetimeWeeks).ValidUntil);
            return new OpenIdIssuer(options, keys, settings.NonceKeys("NonceKey"), attributes, settings.Store(), clock, log);
        });

        Settings Read(IServiceProvider provider) => new(provider, Section, setup.IsDevelopment);
        string DocType() => (setup.Facts.FirstOrDefault()?.Claim ?? MdocClaim.AgeOver18).DocType; // An issuer with no facts is refused later.
    }

    /// <summary>So that the EU's settings are not ignored by mistake.</summary>
    private static void RequireEuAgeApp(IServiceProvider provider, IssuerSetup setup)
    {
        if (setup.WalletAttestation is null && SetUnder(provider, "EuAge") is { } setting)
            throw new InvalidOperationException($"{setting} is set, but ForEuAgeApp, from ZeroProofly.EuAge.Issuer, is not called.");
    }

    /// <summary>
    /// With options in code, the key and EU settings are not read. So that one left there, such as a key also given by a key service, is not ignored by mistake.
    /// </summary>
    private static void RequireNoIgnoredSettings(IServiceProvider provider)
    {
        foreach (var part in new[] { "Authority", "EuAge" })
            if (SetUnder(provider, part) is { } setting)
                throw new InvalidOperationException($"{setting} is set, but this AddZeroProoflyIssuer takes its options in code and does not read it. Remove it, or use the short way.");
    }

    /// <summary>The name of a setting with a value under <c>ZeroProofly:Issuer:&lt;part&gt;</c>, if there is one.</summary>
    private static string? SetUnder(IServiceProvider provider, string part) =>
        provider.GetService<IConfiguration>()?.GetSection($"{Section}:{part}").AsEnumerable().FirstOrDefault(s => !string.IsNullOrWhiteSpace(s.Value)).Key;

    /// <summary>The document signing key and certificates, checked now, so that a wrong one stops the app from starting.</summary>
    private static DocumentSigner AuthoritySigner(IServiceProvider provider, Settings settings, IssuerSetup setup, AuthoritySetup authority)
    {
        if (setup.Keys is not null || settings["Key"] is not null || settings["Certificate"] is not null)
            throw new InvalidOperationException($"{Section}:Key, {Section}:Certificate and Keys are for weekly self-signed certificates. With UseAuthorityCertificate, use {Section}:Authority:Key and {Section}:Authority:Certificate. Never use one key for both.");
        if (authority.Key is null && settings["Authority:Key"] is null) throw new InvalidOperationException($"{Section}:Authority:Key is not set. It is the document signing key, 32 bytes in base64.");
        if (authority.Key is not null && settings["Authority:Key"] is not null)
            throw new InvalidOperationException($"{Section}:Authority:Key is set, and a key service is given too. Use one of them.");
        if (settings["Authority:Certificate"] is null) throw new InvalidOperationException($"{Section}:Authority:Certificate is not set. It is the document signing certificate from your authority, in base64 DER.");
        try
        {
            var key = authority.Key is { } own ? own(provider) ?? throw new InvalidOperationException("Key returned null in UseAuthorityCertificate.")
                : new SoftwareSigningKey(Convert.FromBase64String(settings["Authority:Key"]!));
            var authorityCertificate = settings["Authority:CaCertificate"] is { } ca ? Convert.FromBase64String(ca) : null;
            return new DocumentSigner(key, Convert.FromBase64String(settings["Authority:Certificate"]!), authorityCertificate, provider.GetService<TimeProvider>());
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            throw new InvalidOperationException($"{Section}:Authority cannot be used. {e.Message}", e);
        }
    }

    /// <summary>A second one would replace part of the first.</summary>
    private static void RequireFirst(IServiceCollection services)
    {
        if (services.Any(s => s.ServiceType == typeof(OpenIdIssuer))) throw new InvalidOperationException("An issuer is already added. Each app can have one.");
    }

    private static IServiceCollection Add<TAttributes>(this IServiceCollection services,
        Func<IServiceProvider, IAttributeSource, TimeProvider?, Action<IssuerRefusal>, OpenIdIssuer> create) where TAttributes : class, IAttributeSource
    {
        services.TryAddScoped<TAttributes>();
        services.AddSingleton(provider =>
        {
            var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>();
            return create(provider, new ScopedAttributes<TAttributes>(provider.GetRequiredService<IServiceScopeFactory>()), provider.GetService<TimeProvider>(),
                refusal => logger.Log(refusal.IsFault ? LogLevel.Warning : LogLevel.Information, "Refused a wallet's request with {Error}. {Detail}", refusal.Error, refusal.Detail));
        });
        return services;
    }

    /// <summary>
    /// Maps the issuer's five addresses. They must be public, at the root of the issuer ID, and served over HTTPS.
    /// Add a rate limit to what it returns.
    /// </summary>
    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public static IEndpointConventionBuilder MapZeroProoflyIssuer(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var services = endpoints.ServiceProvider;
        var issuer = services.GetRequiredService<OpenIdIssuer>(); // Now, so that a bad option stops the app from starting.
        ReadyCheck.WarnAboutStorage(services.GetRequiredService<ITransactionStore>(), services.GetRequiredService<IHostEnvironment>(),
            services.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>());

        var group = endpoints.MapGroup("");
        group.MapGet("/.well-known/openid-credential-issuer", (HttpContext c) => HttpReplies.SendAsync(c.Response, issuer.GetIssuerMetadata()));
        group.MapGet("/.well-known/oauth-authorization-server", (HttpContext c) => HttpReplies.SendAsync(c.Response, issuer.GetServerMetadata()));
        group.MapPost("/nonce", async (HttpContext c) => await HttpReplies.SendAsync(c.Response, await issuer.CreateNonceAsync(c.RequestAborted)));
        group.MapPost("/token", (HttpContext c) => HttpReplies.HandleAsync(c, OpenIdIssuer.MaxFormBytes, Token));
        group.MapPost("/credential", async (HttpContext c) =>
        {
            // Before the body is read, so that strangers cannot fill the memory with large ones.
            var refusal = await issuer.RefuseWithoutTokenAsync(HttpReplies.Header(c.Request, "Authorization"), HttpReplies.Header(c.Request, "DPoP"), c.RequestAborted);
            await (refusal is null ? HttpReplies.HandleAsync(c, OpenIdIssuer.MaxCredentialRequestBytes, Credential) : HttpReplies.SendAsync(c.Response, refusal));
        });
        return group.AllowAnonymous().ExcludeFromDescription();

        Task<ProtocolReply> Token(HttpRequest request, ReadOnlyMemory<byte> body, CancellationToken ct) =>
            issuer.TokenAsync(HttpReplies.ContentType(request), body, HttpReplies.Header(request, "DPoP"), new ClientAttestationHeaders(
                HttpReplies.Header(request, ClientAttestationHeaders.AttestationName), HttpReplies.Header(request, ClientAttestationHeaders.ProofName)), ct);

        Task<ProtocolReply> Credential(HttpRequest request, ReadOnlyMemory<byte> body, CancellationToken ct) =>
            issuer.CredentialAsync(HttpReplies.ContentType(request), body, HttpReplies.Header(request, "Authorization"), HttpReplies.Header(request, "DPoP"), ct);
    }

    /// <summary>Healthy if credentials can be issued now.</summary>
    public static IHealthChecksBuilder AddZeroProoflyIssuer(this IHealthChecksBuilder builder, string name = "zeroproofly-issuer") =>
        builder.Add(new HealthCheckRegistration(name, provider => new ReadyCheck(
            provider.GetRequiredService<OpenIdIssuer>().CheckReadyAsync, provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>()), null, null));

    private sealed class ScopedAttributes<T>(IServiceScopeFactory scopes) : IAttributeSource where T : class, IAttributeSource
    {
        public async Task<Core.Rules.UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
        {
            await using var scope = scopes.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<T>().GetAsync(userId, ct);
        }
    }
}
