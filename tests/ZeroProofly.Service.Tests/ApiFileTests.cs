using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using ZeroProofly.Service.Tests.Support;
using ZeroProofly.Verifier.OpenId;
using static ZeroProofly.Service.Tests.Support.Ports;
using static ZeroProofly.Service.Tests.Support.World;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// <c>service/openapi.yaml</c> against the service itself. Real replies are as the file says, every reply in the file is one that a test here gets for
/// real, and the private port has the file's addresses and no others.
/// </summary>
public class ApiFileTests
{
    private static readonly string[] Methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    private static readonly JsonObject File = ApiFile.Read();
    private static JsonObject Paths => File["paths"]!.AsObject();

    private static HttpRequestMessage Call(string method, string path, string? body = null, string? secret = null)
    {
        var request = new HttpRequestMessage(new(method), path);
        if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        if (secret is not null) request.Headers.Authorization = new("Bearer", secret);
        return request;
    }

    /// <summary>A reply without what differs from call to call.</summary>
    private static async Task<string> ShapeAsync(HttpResponseMessage reply) =>
        $"{(int)reply.StatusCode} [{string.Join(",", reply.Headers.Concat(reply.Content.Headers).Select(h => h.Key).Where(h => h != "Date").Order())}] {await reply.Content.ReadAsStringAsync()}";

    [Fact]
    public void The_file_is_OpenAPI_3_1_and_whole()
    {
        Assert.StartsWith("3.1.", File["openapi"]!.GetValue<string>());
        foreach (var name in new[] { "title", "summary", "description", "version" }) Assert.False(string.IsNullOrWhiteSpace(File["info"]![name]?.GetValue<string>()), name);
        // Every reference leads somewhere.
        Assert.NotEmpty(ApiFile.References(File));
        foreach (var reference in ApiFile.References(File)) ApiFile.Resolve(File, reference);

        var operations = Paths.SelectMany(path => path.Value!.AsObject().Select(method => (Path: path.Key, Method: method.Key, About: method.Value!.AsObject()))).ToList();
        Assert.Equal(operations.Count, operations.Select(o => o.About["operationId"]!.GetValue<string>()).Distinct().Count());
        foreach (var (path, method, about) in operations)
        {
            Assert.Contains(method.ToUpperInvariant(), Methods);
            Assert.False(string.IsNullOrWhiteSpace(about["summary"]?.GetValue<string>()), $"{method} {path} has no summary.");
            foreach (var (status, reply) in about["responses"]!.AsObject())
            {
                Assert.False(string.IsNullOrWhiteSpace(reply!["description"]?.GetValue<string>()), $"{method} {path} {status} has no description.");
                var (_, content) = Assert.Single(reply["content"]!.AsObject());
                Assert.NotNull(content!["schema"]);
                // What the file shows as a reply is one that its own schema allows.
                foreach (var example in Examples(content)) ApiFile.Check(File, content["schema"]!, example, $"the example of {method} {path} {status}", exact: true);
            }
        }

        // Only the result needs the secret. Health and this file hold nothing that is one.
        var secret = File["components"]!["securitySchemes"]!["secret"]!;
        Assert.Equal(("http", "bearer"), (secret["type"]!.GetValue<string>(), secret["scheme"]!.GetValue<string>()));
        Assert.Equal("""[{"secret":[]}]""", File["security"]!.ToJsonString());
        Assert.Equal(["/health", "/openapi.yaml"], operations.Where(o => o.About["security"] is JsonArray { Count: 0 }).Select(o => o.Path));
        Assert.Null(Paths["/zeroproofly/result"]!["post"]!["security"]);
        // The private port, as the service has it when the settings say nothing.
        Assert.Equal($"http://verifier:{ServiceSettings.DefaultPrivatePort}", Assert.Single(File["servers"]!.AsArray())!["url"]!.GetValue<string>());
    }

    private static IEnumerable<JsonNode?> Examples(JsonNode content) =>
        (content["example"] is { } one ? [one] : Enumerable.Empty<JsonNode?>()).Concat(content["examples"]?.AsObject().Select(e => e.Value!["value"]) ?? []);

    /// <summary>The names that the file lists are the ones that the library and ASP.NET Core have. A new one must be added to the file.</summary>
    [Fact]
    public void The_names_in_the_file_are_the_services_own()
    {
        var schemas = File["components"]!["schemas"]!;
        var failures = schemas["Result"]!["properties"]!["failure"]!["enum"]!.AsArray().Select(name => name?.GetValue<string>());
        Assert.Equal([null, .. Enum.GetNames<ProofFailure>().Where(name => name != nameof(ProofFailure.None))], failures);
        Assert.Equal(Enum.GetNames<HealthStatus>().Order(), schemas["HealthStatus"]!["enum"]!.AsArray().Select(name => name!.GetValue<string>()).Order());
        Assert.Equal(["check", "code", "session"], schemas["ResultRequest"]!["required"]!.AsArray().Select(name => name!.GetValue<string>()));
    }

    [Fact]
    public async Task Real_replies_are_as_the_file_says_and_the_file_has_no_reply_that_is_not_real()
    {
        await using var world = await StartAsync();
        // The same, with a store that nothing answers for.
        await using var storeless = await StartAsync(s => s["ZeroProofly:Service:Redis"] = $"127.0.0.1:{FreePort()},connectTimeout=300,asyncTimeout=300,syncTimeout=300", world.Bank);
        var wallet = await world.WalletAsync(2);
        using var browser = world.Browser();
        using HttpClient site = world.SiteServer(), other = storeless.SiteServer();
        const string Result = "/zeroproofly/result";
        string Ask(string location) => new JsonObject { ["check"] = Check, ["code"] = CodeIn(location), ["session"] = browser.Session }.ToJsonString();

        var seen = new HashSet<string>();
        async Task<JsonNode?> SeeAsync(HttpClient from, string method, string path, string? body = null, string? secret = null, string? expected = null)
        {
            using var reply = await from.SendAsync(Call(method, path, body, secret));
            var status = $"{(int)reply.StatusCode}";
            var where = $"{method} {path} {status}";
            if (expected is not null) Assert.Equal(expected, status);
            var said = Paths[path]?[method.ToLowerInvariant()]?["responses"]?[status];
            Assert.True(said is not null, $"The file does not have {where}.");
            seen.Add(where);

            var (type, content) = Assert.Single(said["content"]!.AsObject());
            Assert.Equal(type, reply.Content.Headers.ContentType?.MediaType);
            foreach (var (name, header) in said["headers"]?.AsObject() ?? [])
            {
                Assert.True(reply.Headers.TryGetValues(name, out var values), $"{where} has no {name}.");
                ApiFile.Check(File, header!["schema"]!, JsonValue.Create(string.Join(", ", values!)), $"{name} of {where}", exact: true);
            }
            var text = await reply.Content.ReadAsStringAsync();
            var value = type == "application/json" ? JsonNode.Parse(text) : JsonValue.Create(text);
            ApiFile.Check(File, content!["schema"]!, value, where, exact: true);
            // Where the file shows one reply, it is this one, to the letter.
            if (content["example"] is { } example) Assert.True(JsonNode.DeepEquals(example, value), $"{where} is {text}, and the file shows {example.ToJsonString()}.");
            return value;
        }

        // A yes, a no, and nothing. The file shows each, with a bank of its own.
        var examples = Paths[Result]!["post"]!["responses"]!["200"]!["content"]!["application/json"]!["examples"]!;
        var yes = await SeeAsync(site, "POST", Result, Ask(await VisitAsync(browser, wallet)), world.Secret);
        Assert.Equal(examples["yes"]!["value"]!.ToJsonString().Replace("https://bank.example", world.Bank.Address), yes!.ToJsonString());
        var no = await SeeAsync(site, "POST", Result, Ask(await VisitAsync(browser, wallet, agree: false)), world.Secret);
        Assert.True(JsonNode.DeepEquals(examples["no"]!["value"], no), no!.ToJsonString());
        // The request that the file shows, as it is. Nobody made that code.
        var shown = Paths[Result]!["post"]!["requestBody"]!["content"]!["application/json"]!;
        ApiFile.Check(File, shown["schema"]!, shown["example"], "the request that the file shows", exact: true);
        var nothing = await SeeAsync(site, "POST", Result, shown["example"]!.ToJsonString(), world.Secret);
        Assert.True(JsonNode.DeepEquals(examples["nothing"]!["value"], nothing), nothing!.ToJsonString());

        // Each of the three names is needed, and any other is ignored.
        foreach (var name in new[] { "check", "code", "session" })
        {
            var without = shown["example"]!.DeepClone().AsObject();
            without.Remove(name);
            await SeeAsync(site, "POST", Result, without.ToJsonString(), world.Secret, expected: "400");
        }
        var more = shown["example"]!.DeepClone().AsObject();
        more["other"] = "ignored";
        Assert.True(JsonNode.DeepEquals(examples["nothing"]!["value"], await SeeAsync(site, "POST", Result, more.ToJsonString(), world.Secret, expected: "200")));

        // No secret, and a wrong one. Then the right one, where the store is away.
        await SeeAsync(site, "POST", Result, shown["example"]!.ToJsonString(), expected: "401");
        await SeeAsync(site, "POST", Result, shown["example"]!.ToJsonString(), NewSecret(), expected: "401");
        await SeeAsync(other, "POST", Result, shown["example"]!.ToJsonString(), storeless.Secret, expected: "503");
        // Health needs no secret, and neither does the file.
        await SeeAsync(site, "GET", "/health", expected: "200");
        await SeeAsync(other, "GET", "/health", expected: "503");
        var file = await SeeAsync(site, "GET", "/openapi.yaml", expected: "200");
        Assert.Equal(await System.IO.File.ReadAllTextAsync(ApiFile.Path), file!.GetValue<string>());

        // And the other way round: every reply that the file has is one that was seen here.
        var written = Paths.SelectMany(path => path.Value!.AsObject().SelectMany(method => method.Value!["responses"]!.AsObject().Select(reply => $"{method.Key.ToUpperInvariant()} {path.Key} {reply.Key}")));
        Assert.Equal(written.Order(), seen.Order());
    }

    [Fact]
    public async Task The_service_gives_the_file_byte_for_byte_on_the_private_port_only()
    {
        await using var world = await StartAsync();
        using HttpClient site = world.SiteServer(), proxy = world.Proxy();
        using var reply = await site.GetAsync(ServiceApp.ApiFilePath);
        Assert.Equal((HttpStatusCode.OK, "application/yaml"), (reply.StatusCode, reply.Content.Headers.ContentType?.ToString()));
        Assert.Equal("nosniff", Assert.Single(reply.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal(await System.IO.File.ReadAllBytesAsync(ApiFile.Path), await reply.Content.ReadAsByteArrayAsync());

        using var outside = await proxy.GetAsync(ServiceApp.ApiFilePath);
        using var unknown = await proxy.GetAsync("/no-such-address");
        Assert.Equal(HttpStatusCode.NotFound, outside.StatusCode);
        Assert.Equal(await ShapeAsync(unknown), await ShapeAsync(outside));
    }

    /// <summary>
    /// Asked of the service's own list of addresses, so that one added later is found here. An address in the file answers its method on the private
    /// port, and <c>405</c> to every other. Nothing else exists there, and nothing of the file exists on the public port.
    /// </summary>
    [Fact]
    public async Task The_private_port_has_the_files_addresses_and_no_others()
    {
        await using var world = await StartAsync();
        using HttpClient site = world.SiteServer(), proxy = world.Proxy();
        var endpoints = world.Service.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();
        var marked = endpoints.Where(e => e.Metadata.GetMetadata<ServiceApp.PrivateAddress>() is not null).Select(e => e.RoutePattern.RawText).ToList();

        Assert.Equal(Paths.Select(path => path.Key).Order(), marked.Order());

        async Task<string> NotThereAsync(HttpClient port, string method)
        {
            using var reply = await port.SendAsync(Call(method, "/no-such-address", method == "POST" ? "{}" : null));
            var shape = await ShapeAsync(reply);
            Assert.StartsWith("404 ", shape);
            return shape;
        }
        foreach (var (path, about) in Paths)
        {
            var allowed = about!.AsObject().Select(method => method.Key.ToUpperInvariant()).ToList();
            foreach (var method in Methods)
            {
                using var reply = await site.SendAsync(Call(method, path));
                if (allowed.Contains(method)) Assert.DoesNotContain(reply.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
                else Assert.Equal((HttpStatusCode.MethodNotAllowed, string.Join(", ", allowed), ""), (reply.StatusCode, reply.Content.Headers.Allow.ToString(), await reply.Content.ReadAsStringAsync()));
                // On the public port it is not there, whatever the method.
                using var outside = await proxy.SendAsync(Call(method, path));
                Assert.Equal(await NotThereAsync(proxy, method), await ShapeAsync(outside));
            }
        }

        // Every other address of the service is for browsers and wallets. None of them is on the private port.
        var open = endpoints.Where(e => e.Metadata.GetMetadata<ServiceApp.PrivateAddress>() is null).ToList();
        // 4 of the verifier's own, and 4 for each of the two checks. One more needs a look at what the site's proxy is told.
        Assert.Equal(12, open.Count);
        foreach (var endpoint in open)
        {
            var path = Regex.Replace(endpoint.RoutePattern.RawText!, @"\{[^}]*\}", "x");
            foreach (var method in endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? ["GET", "POST"])
            {
                using var reply = await site.SendAsync(Call(method, path, method == "POST" ? "{}" : null));
                Assert.Equal(await NotThereAsync(site, method), await ShapeAsync(reply));
                // The control: it is there on the public port.
                using var there = await proxy.SendAsync(Call(method, path, method == "POST" ? "{}" : null));
                Assert.NotEqual(await NotThereAsync(proxy, method), await ShapeAsync(there));
            }
            // And it is where the site's proxy is told to look: under /zeroproofly, or a check's path with what is under it.
            Assert.True(path.StartsWith("/zeroproofly/", StringComparison.Ordinal) || new[] { Check, Discount }.Any(check => path == check || path.StartsWith(check + "/", StringComparison.Ordinal)), path);
        }
    }
}
