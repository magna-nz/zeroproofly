using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using ZeroProofly.Service.Tests.Support;
using ZeroProofly.Verifier.AspNetCore;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// The names that people have written down elsewhere to run the service: in a compose file, in their proxy's rules, and in their site's code. From 1.0,
/// only a new major version may take one away or give it another meaning, as <c>docs/status.html#versions</c> says. So take a line away here only
/// then. A new name gets a line here, and is kept from then on.
/// </summary>
public class StableNamesTests
{
    /// <summary>Every setting of the service's own, as an environment variable. The words between are a check's name and an issuer's name, which the owner of the site chooses.</summary>
    private static Dictionary<string, string?> Settings => new()
    {
        ["ZeroProofly__Verifier__Key"] = World.ShopKey.Key,
        ["ZeroProofly__Verifier__Certificate"] = World.ShopKey.Certificate,
        ["ZeroProofly__Verifier__Issuers__Roads"] = "the road office's text",
        ["ZeroProofly__Service__Address"] = "https://shop.example",
        ["ZeroProofly__Service__Secret"] = World.NewSecret(),
        ["ZeroProofly__Service__SecretsFolder"] = Path.GetTempPath(),
        ["ZeroProofly__Service__Redis"] = "redis:6379",
        ["ZeroProofly__Service__Proxies"] = "10.0.0.5",
        ["ZeroProofly__Service__Checks__age__Path"] = "/age-check",
        ["ZeroProofly__Service__Checks__age__Return"] = "/age-checked",
        ["ZeroProofly__Service__Checks__age__Fact"] = "age_over_18",
        ["ZeroProofly__Service__Checks__age__DocType"] = "eu.europa.ec.av.1",
        ["ZeroProofly__Service__Checks__age__Namespace"] = "eu.europa.ec.av.1",
        ["ZeroProofly__Service__Trust__Roads"] = "age_over_18",
        ["ZeroProofly__Service__EuAgeList"] = "live",
        ["ZeroProofly__Service__ChecksAtOnce"] = "4",
        ["ZeroProofly__Service__Limits__Visitor"] = "30",
        ["ZeroProofly__Service__Limits__Network"] = "300",
        ["ZeroProofly__Service__PublicPort"] = "9000",
        ["ZeroProofly__Service__PrivatePort"] = "9001",
    };

    /// <summary>Remembers which settings were asked for, whether they are set or not.</summary>
    private sealed class Watched() : MemoryConfigurationProvider(new MemoryConfigurationSource { InitialData = Settings.ToDictionary(s => s.Key.Replace("__", ":"), s => s.Value) }), IConfigurationSource
    {
        public HashSet<string> Asked { get; } = [];
        public IConfigurationProvider Build(IConfigurationBuilder builder) => this;

        public override bool TryGet(string key, out string? value)
        {
            Asked.Add(key.Replace(":", "__"));
            return base.TryGet(key, out value);
        }
    }

    /// <summary>Each setting above is known to the service and is read, and it reads no other. What each one does is in <see cref="SettingsTests"/>.</summary>
    [Fact]
    public void Every_setting_keeps_its_name()
    {
        var watched = new Watched();
        var configuration = new ConfigurationBuilder().Add(watched).Build();
        ServiceSettings.Read(configuration, isDevelopment: false);
        ServiceSettings.SecretsFolder(configuration);
        // It also asks whether a check itself has a value, such as Checks__age, only to refuse one.
        var asked = watched.Asked.Where(name => !Settings.Keys.Any(setting => setting.StartsWith(name + "__", StringComparison.Ordinal)));
        Assert.Equal(Settings.Keys.Order(StringComparer.Ordinal), asked.Order(StringComparer.Ordinal));
    }

    /// <summary>
    /// Every address, with the check at /age-check standing for any check. <see cref="ApiFileTests"/> shows that each answers on its own port only, and
    /// that the private ones answer the methods that <c>service/openapi.yaml</c> has.
    /// </summary>
    [Fact]
    public async Task Every_address_keeps_its_path_and_method()
    {
        await using var world = await World.StartAsync(s =>
        {
            foreach (var name in s.Keys.Where(k => k.StartsWith("ZeroProofly:Service:Checks:discount", StringComparison.Ordinal)).ToList()) s.Remove(name);
            s["ZeroProofly:Service:Trust:Bank"] = "age_over_18";
        });
        var open = world.Service.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Where(e => e.Metadata.GetMetadata<ServiceApp.PrivateAddress>() is null)
            .SelectMany(e => e.Metadata.GetRequiredMetadata<HttpMethodMetadata>().HttpMethods.Select(method => $"{method} {e.RoutePattern.RawText}"));
        Assert.Equal(
        [
            "GET /zeroproofly/check.js", // In the site's page. The rest are called by that script, by the wallet, and by the browser on its way back.
            "GET /zeroproofly/request/{id}",
            "GET /zeroproofly/return",
            "POST /age-check", // In the site's form.
            "POST /age-check/browser",
            "POST /age-check/browser/answer",
            "POST /age-check/finish",
            "POST /zeroproofly/response/{id}",
        ], open.Order(StringComparer.Ordinal));

        var onPrivatePort = ApiFile.Read()["paths"]!.AsObject().SelectMany(path => path.Value!.AsObject().Select(method => $"{method.Key.ToUpperInvariant()} {path.Key}"));
        Assert.Equal(["GET /health", "GET /openapi.yaml", "POST /zeroproofly/result"], onPrivatePort.Order(StringComparer.Ordinal));
    }

    /// <summary>What a site's code sends and reads by name. <see cref="ApiFileTests"/> shows that real calls and replies are as the file says.</summary>
    [Fact]
    public void The_result_call_keeps_its_names()
    {
        var schemas = ApiFile.Read()["components"]!["schemas"]!;
        string[] NamesIn(string schema) => [.. schemas[schema]!["properties"]!.AsObject().Select(name => name.Key)];
        string?[] TextsOf(JsonNode schema) => [.. schema["enum"]!.AsArray().Select(text => text?.GetValue<string>())];
        Assert.Equal(["check", "code", "session"], NamesIn("ResultRequest"));
        Assert.Equal(["valid", "failure", "relay_protected", "facts"], NamesIn("Result"));
        Assert.Equal(["doctype", "namespace", "element", "issuer_id"], NamesIn("Fact"));
        Assert.Equal(["error"], NamesIn("Error"));
        Assert.Equal(
        [
            null, "NotAnswered", "Declined", "Malformed", "ProfileViolation", "WrongClaim", "TrustUnavailable", "UntrustedIssuer", "NotValidNow", "InvalidProof",
            "CheckUnavailable", "AlreadyUsed", "SeveralCredentials",
        ], TextsOf(schemas["Result"]!["properties"]!["failure"]!));
        Assert.Equal(["invalid_request", "invalid_token", "temporarily_unavailable"], TextsOf(schemas["Error"]!["properties"]!["error"]!));
        Assert.Equal(["status", "checks"], NamesIn("Health"));
        Assert.Equal(["zeroproofly-verifier", "zeroproofly-longfellow"], schemas["Health"]!["properties"]!["checks"]!["properties"]!.AsObject().Select(part => part.Key));
        Assert.Equal(["Healthy", "Degraded", "Unhealthy"], TextsOf(schemas["HealthStatus"]!));
        // The site's server reads this cookie, and the check of packages cannot see that a constant has another value.
        Assert.Equal("__Host-zeroproofly", BrowserProofs.CookieName);
    }
}
