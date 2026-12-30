using System.Net;
using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge;
using ZeroProofly.Longfellow;
using ZeroProofly.Redis;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.Service;

/// <summary>What a test or a command needs to be other than it is in a container.</summary>
public sealed record BuildOptions
{
    /// <summary>The address to listen on. Every address if null, as a container needs.</summary>
    public IPAddress? Listen { get; init; }

    /// <summary>True for the command that only checks the settings. Then there is no store, and nothing is fetched, so that it needs no network.</summary>
    public bool SettingsOnly { get; init; }

    /// <summary>For tests: more services, such as a log that can be read.</summary>
    public Action<WebApplicationBuilder>? Change { get; init; }
}

/// <summary>
/// The verifier as a program of its own, beside a site in any language (SPEC.md section 14). It has two listeners: a public one for the site's proxy, and a
/// private one for the site's server.
/// </summary>
public static class ServiceApp
{
    public const string HealthPath = "/health";

    /// <summary>Where the service gives <c>service/openapi.yaml</c>, the description of what a site's server calls.</summary>
    public const string ApiFilePath = "/openapi.yaml";
    private const string Section = ServiceSettings.Section;
    private const string Visitors = "visitors";

    /// <summary>A wallet's answer is at most 1.5 MiB. The site's proxy should have this limit too.</summary>
    private const long MaxBodyBytes = 2 * 1024 * 1024;

    /// <summary>Marks an address that exists on the private port only. Every other address exists on the public port only.</summary>
    /// <param name="Method">The one method that it answers. Null if the address sees to that itself.</param>
    internal sealed record PrivateAddress(string? Method = null);

    /// <summary>The API file as the program was built with it.</summary>
    private static readonly byte[] ApiFile = ReadApiFile();

    private static byte[] ReadApiFile()
    {
        using var file = typeof(ServiceApp).Assembly.GetManifestResourceStream("openapi.yaml")!;
        using var bytes = new MemoryStream();
        file.CopyTo(bytes);
        return bytes.ToArray();
    }

    /// <summary>
    /// Every place that a setting can come from, in the order that the service reads them: <c>appsettings.json</c>, the environment, the command line, and
    /// last the folder of secrets. The command that asks about health reads its port from here too, or it would ask on another port than the service is on.
    /// </summary>
    /// <exception cref="SettingException">The folder of secrets that is named does not exist.</exception>
    internal static WebApplicationBuilder NewBuilder(string[] args)
    {
        var builder = WebApplication.CreateSlimBuilder(args);
        // First, so that any other source can change them. Without these, every request would be logged.
        builder.Configuration.Sources.Insert(0, new MemoryConfigurationSource
        {
            InitialData = new Dictionary<string, string?> { ["Logging:LogLevel:Default"] = "Information", ["Logging:LogLevel:Microsoft.AspNetCore"] = "Warning" },
        });
        // Last, so that a file is used and not an environment variable of the same name.
        if (ServiceSettings.SecretsFolder(builder.Configuration) is { } folder) builder.Configuration.AddKeyPerFile(folder, optional: false);
        return builder;
    }

    /// <summary>Reads the settings and makes the program. It does not listen until it is started.</summary>
    /// <param name="args">More settings, as <c>--Name value</c>.</param>
    /// <exception cref="SettingException">A setting of the service is missing or wrong.</exception>
    /// <exception cref="InvalidOperationException">The library refused a key, a certificate or an issuer's text. The message names the setting.</exception>
    /// <exception cref="PlatformNotSupportedException">Outside development, on anything but Linux x64, where real proofs cannot be checked.</exception>
    public static WebApplication Build(string[] args, BuildOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        options ??= new();
        var builder = NewBuilder(args);
        options.Change?.Invoke(builder);

        var isDevelopment = builder.Environment.IsDevelopment();
        var settings = ServiceSettings.Read(builder.Configuration, isDevelopment);

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = MaxBodyBytes;
            foreach (var port in new[] { settings.PublicPort, settings.PrivatePort })
            {
                if (options.Listen is { } address) kestrel.Listen(address, port);
                else kestrel.ListenAnyIP(port);
            }
        });

        if (options.SettingsOnly) builder.Services.AddSingleton<ITransactionStore>(new NoStore());
        else if (settings.Redis is { } redis)
        {
            builder.Services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(redis));
            builder.Services.AddSingleton<ITransactionStore>(provider => new RedisTransactionStore(provider.GetRequiredService<IConnectionMultiplexer>()));
        }

        Named($"{Section}:Address", () => builder.Services.AddZeroProoflyVerifier(settings.Address, verifier =>
        {
            foreach (var (name, facts) in settings.Trust) Named($"{Section}:Trust:{name}", () => verifier.Trust(name, facts));
            // The EU's list is fetched as soon as it is trusted.
            if (settings.EuAgeList is { } list && !options.SettingsOnly) Named($"{Section}:EuAgeList", () => verifier.TrustEuAgeList(list, ages: [.. settings.EuAges]));
            if (isDevelopment)
            {
                // Only the pretend wallet can make these. The library refuses both outside development.
                verifier.Proofs = _ => new PretendProofs();
                verifier.UseDevelopmentDefaults();
            }
            else
            {
                verifier.UseLongfellow(settings.ChecksAtOnce); // Real proofs. On Linux x64 only.
            }
        }));
        // In place of the EU's list, where that is all that is trusted.
        if (options.SettingsOnly && settings.EuAgeList is not null) builder.Services.TryAddSingleton<ITrustSource>(new StaticTrustSource(new TrustSnapshot([], [])));
        builder.Services.AddHealthChecks().AddZeroProoflyVerifier().AddZeroProoflyLongfellow();

        builder.Services.AddRateLimiter(limits =>
        {
            limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Marks which addresses have the two limits below.
            limits.AddPolicy(Visitors, _ => RateLimitPartition.GetNoLimiter(""));
            // A customer can have thousands of IPv6 /64 networks inside one /48. The smaller limit is first, so that one visitor cannot use up the shared one.
            limits.GlobalLimiter = PartitionedRateLimiter.CreateChained(PerMinute(settings.VisitorLimit, bits: 64), PerMinute(settings.NetworkLimit, bits: 48));
        });

        // ASP.NET Core has a setting of its own, ForwardedHeaders_Enabled, that reads this header in its own way and believes it from any caller. This is
        // after every other set-up of these options, so that it reads nothing. Who a visitor is, is read below, from the named proxies only.
        builder.Services.PostConfigure<ForwardedHeadersOptions>(forwarded =>
        {
            forwarded.ForwardedHeaders = ForwardedHeaders.None;
            forwarded.KnownProxies.Clear();
            forwarded.KnownIPNetworks.Clear();
        });

        var app = builder.Build();
        app.Use((context, next) => AnswerFailuresAsync(context, next, app.Logger));
        // Only who the visitor is. The site's address comes from the settings, so no header is read for it.
        app.Use((context, next) =>
        {
            if (context.Connection.RemoteIpAddress is { } caller) context.Connection.RemoteIpAddress = VisitorAddress.Read(caller, context.Request.Headers[VisitorAddress.Header], settings.Proxies);
            return next(context);
        });
        app.UseRouting();
        // By the port that the connection came in on, never by the Host header, which the caller chooses. On the wrong port an address does not exist.
        app.Use((context, next) =>
        {
            if (context.GetEndpoint() is { } endpoint)
            {
                var address = endpoint.Metadata.GetMetadata<PrivateAddress>();
                if (context.Connection.LocalPort != (address is null ? settings.PublicPort : settings.PrivatePort)) context.SetEndpoint(null);
                // Here and not in the route. A route with a method answers 405 to the others by itself, and it would do that on the public port too.
                else if (address?.Method is { } method && !HttpMethods.Equals(context.Request.Method, method))
                {
                    context.Response.Headers.Allow = method;
                    context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
                    return Task.CompletedTask;
                }
            }
            return next(context);
        });
        app.UseRateLimiter();

        // For browsers and wallets, through the site's proxy.
        app.MapZeroProoflyVerifier().RequireRateLimiting(Visitors);
        foreach (var check in settings.Checks)
        {
            var policy = Named($"{Section}:Checks:{check.Name}:Fact", () => ProofPolicy.Require(check.Fact));
            try
            {
                app.MapZeroProoflyHandOver(check.Path, policy, check.Return, browserApi: true).RequireRateLimiting(Visitors);
            }
            catch (ArgumentException e)
            {
                throw new SettingException($"{Section}:Checks:{check.Name}:{(e.ParamName == "returnPath" ? "Return" : "Path")} is not allowed. {Plain(e)}");
            }
        }

        // For the site's server.
        Named($"{Section}:Secret", () => app.MapZeroProoflyResult(new HandOverOptions { PrivatePort = settings.PrivatePort, Secrets = settings.Secrets })).WithMetadata(new PrivateAddress());
        app.MapHealthChecks(HealthPath, new HealthCheckOptions { ResponseWriter = WriteHealthAsync }).WithMetadata(new PrivateAddress(HttpMethods.Get));
        app.Map(ApiFilePath, context =>
        {
            context.Response.ContentType = "application/yaml";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            return context.Response.Body.WriteAsync(ApiFile).AsTask();
        }).WithMetadata(new PrivateAddress(HttpMethods.Get));

        app.Lifetime.ApplicationStarted.Register(() =>
        {
            var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("ZeroProofly.Service");
            logger.LogInformation("Checking {Checks} for {Address}. Port {PublicPort} is for the site's proxy, and port {PrivatePort} for the site's server only.",
                string.Join(", ", settings.Checks.Select(c => c.Path)), settings.Address, settings.PublicPort, settings.PrivatePort);
            if (isDevelopment) logger.LogWarning("This is development: the proofs are pretend, and only the test wallet can make them. It says nothing about a real person.");
            else if (settings.Proxies.Count == 0)
                logger.LogWarning("{Setting} is not set, so every visitor shares one rate limit: the proxy's. Set it to the address of the site's proxy.", $"{Section}:Proxies");
            if (bool.TryParse(app.Configuration["ForwardedHeaders_Enabled"], out var isSet) && isSet)
                logger.LogWarning("ForwardedHeaders_Enabled is set, and is not used here. Only a proxy that {Setting} names may say who a visitor is.", $"{Section}:Proxies");
        });
        return app;
    }

    /// <summary>
    /// What a caller is told when something fails that nothing else answered for, mostly a store that cannot be reached. A visitor sees no page of errors,
    /// in development either. No failure goes on from here to the server, which would write all of it to the log.
    /// </summary>
    internal static async Task AnswerFailuresAsync(HttpContext context, RequestDelegate next, ILogger logger)
    {
        try
        {
            await next(context);
        }
        catch (Exception e)
        {
            var isGone = context.RequestAborted.IsCancellationRequested;
            // The server could not read the request, such as a chunk with a wrong size, or the caller went away. That is the caller's doing, and anyone can
            // do it as often as they like. So it is no error here, and it fills no log.
            var isCallers = e is BadHttpRequestException || (isGone && e is OperationCanceledException or IOException);
            // Never the message, which another library wrote: it could hold an address or a secret. The type and the place say enough.
            if (isCallers) logger.LogDebug("A request could not be read. {Reason}", e.GetType().FullName);
            else logger.LogError("A call could not be answered. {Reason} {Place}", e.GetType().FullName, e.StackTrace);
            if (isGone) return;
            if (context.Response.HasStarted)
            {
                context.Abort();
                return;
            }
            context.Response.Clear();
            var (status, text) = e switch
            {
                // The status that the server gave it: 400, or 408 or 413 for a body that came too slowly or is too large.
                BadHttpRequestException unread => (unread.StatusCode is >= 400 and < 500 ? unread.StatusCode : StatusCodes.Status400BadRequest, "This request cannot be read."),
                RedisException or TimeoutException => (StatusCodes.Status503ServiceUnavailable, "This cannot be done at the moment. Try again shortly."),
                _ => (StatusCodes.Status500InternalServerError, "Something went wrong here."),
            };
            context.Response.StatusCode = status;
            // Where the body ends is not known, so what follows it on the connection must not be read as a next request.
            if (e is BadHttpRequestException) context.Response.Headers.Connection = "close";
            context.Response.Headers.CacheControl = "no-store";
            context.Response.ContentType = "text/plain; charset=utf-8";
            await context.Response.WriteAsync(text, context.RequestAborted);
        }
    }

    /// <summary>Gives a refusal of the library the name of the setting that caused it.</summary>
    private static T Named<T>(string setting, Func<T> read)
    {
        try
        {
            return read();
        }
        catch (ArgumentException e)
        {
            throw new SettingException($"{setting} is not allowed. {Plain(e)}");
        }
    }

    private static void Named(string setting, Action read) => Named(setting, () =>
    {
        read();
        return true;
    });

    /// <summary>Without the name of the parameter, which says nothing to someone who sets an environment variable.</summary>
    private static string Plain(ArgumentException e) => e.Message.IndexOf(" (Parameter '", StringComparison.Ordinal) is var end and >= 0 ? e.Message[..end] : e.Message;

    /// <summary>The network a visitor is in. One home or phone has at least a whole IPv6 /64, so its addresses must share a limit.</summary>
    private static string Network(HttpContext http, int bits)
    {
        var address = VisitorAddress.Plain(http.Connection.RemoteIpAddress ?? IPAddress.None);
        // All of an IPv4 address, or the start of an IPv6 one.
        return Convert.ToHexString(address.GetAddressBytes().Take(bits / 8).ToArray());
    }

    private static PartitionedRateLimiter<HttpContext> PerMinute(int calls, int bits) => PartitionedRateLimiter.Create<HttpContext, string>(http =>
        http.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>() is null
            ? RateLimitPartition.GetNoLimiter("")
            : RateLimitPartition.GetFixedWindowLimiter(Network(http, bits), _ => new FixedWindowRateLimiterOptions { PermitLimit = calls, Window = TimeSpan.FromMinutes(1) }));

    /// <summary>Only what is healthy and what is not. A reason could hold an address or a name.</summary>
    private static Task WriteHealthAsync(HttpContext context, HealthReport report)
    {
        var checks = new JsonObject();
        foreach (var (name, entry) in report.Entries) checks[name] = entry.Status.ToString();
        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync(new JsonObject { ["status"] = report.Status.ToString(), ["checks"] = checks }.ToJsonString(), context.RequestAborted);
    }

    /// <summary>For the command that only checks the settings. Nothing is asked of it.</summary>
    private sealed class NoStore : ITransactionStore
    {
        private static InvalidOperationException Unused => new("Only the settings are checked, so there is no store.");
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => throw Unused;
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => throw Unused;
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => throw Unused;
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => throw Unused;
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => throw Unused;
    }
}
