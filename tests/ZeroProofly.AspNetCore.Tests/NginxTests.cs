using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.AspNetCore.Tests.Support;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace ZeroProofly.AspNetCore.Tests;

/// <summary>A site behind a real nginx, which answers HTTPS and passes requests on. Needs Docker, and the name of an nginx image in ZEROPROOFLY_NGINX.</summary>
public class NginxTests
{
    /// <summary>What our documents tell people to set.</summary>
    private const string Raised = "client_max_body_size 2m;";
    private const int MaxBody = 1536 * 1024;
    private static readonly MdocClaim Over21 = Fact.AgeAtLeast(21).Claim;
    private static readonly ProofPolicy One = ProofPolicy.Require(MdocClaim.AgeOver18), Two = ProofPolicy.AllOf(MdocClaim.AgeOver18, Over21);

    /// <summary>Proofs as big as real ones. Each part of one depends on the request, so a lost or changed byte makes it fail.</summary>
    private sealed class BigProofs : IZeroKnowledgeProofs
    {
        private const int Size = 353_000; // Makes an answer of about 628 KB, as Multipaz's do.
        public IReadOnlyList<string> SystemIds { get; } = new PretendProofs().SystemIds;
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => Task.FromResult(proof.Proof.AsSpan().SequenceEqual(Prove(proof.Claim, proof.SessionTranscript)));

        public static byte[] Prove(MdocClaim claim, byte[] transcript) =>
            Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(claim.Element), SHA256.HashData(transcript), 1, HashAlgorithmName.SHA256, Size);
    }

    [Fact]
    public async Task Two_facts_need_a_larger_body_than_nginx_allows_by_default()
    {
        var shared = await Shared.CreateAsync();
        shared.Trust = new StaticTrustSource(Shared.Trusting(shared.Issuer, MdocClaim.AgeOver18, Over21));
        await using var app = await StartVerifierAsync(shared);
        await using var nginx = await Nginx.StartAsync(app.Port, "", Raised);
        using NginxClient normal = nginx.Browser(0), raised = nginx.Browser(1);

        // One fact fits.
        var (path, body, bytes) = await AnswerAsync(shared, normal, "one");
        Assert.InRange(bytes, 600_000, 660_000);
        Assert.Equal("None", await FinishAsync(normal, "one", await normal.PostAsync(path, body())));

        // Two do not. The site never sees them, so the visitor waits for nothing.
        (path, body, bytes) = await AnswerAsync(shared, raised, "two");
        Assert.InRange(bytes, 1_200_000, 1_300_000);
        using (var refused = await normal.PostAsync(path, body()))
        {
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, refused.StatusCode);
            Assert.Contains("nginx", await refused.Content.ReadAsStringAsync());
        }

        // The very same answer works with the documented setting.
        Assert.Equal("None", await FinishAsync(raised, "two", await raised.PostAsync(path, body())));
    }

    /// <summary>So that the site decides what is too large, and nginx never does.</summary>
    [Fact]
    public async Task The_documented_setting_lets_through_all_that_a_site_accepts()
    {
        var shared = await Shared.CreateAsync();
        await using var app = await StartVerifierAsync(shared);
        await using var nginx = await Nginx.StartAsync(app.Port, Raised);
        using var http = nginx.Browser(0);
        var (path, _, _) = await AnswerAsync(shared, http, "two");
        foreach (var (size, status) in new[] { (MaxBody, HttpStatusCode.BadRequest), (MaxBody + 1, HttpStatusCode.RequestEntityTooLarge) })
        {
            using var reply = await http.PostAsync(path, new ByteArrayContent(new byte[size]) { Headers = { ContentType = new("application/x-www-form-urlencoded") } });
            Assert.Equal((status, """{"error":"invalid_request"}"""), (reply.StatusCode, await reply.Content.ReadAsStringAsync()));
        }
    }

    /// <summary>Plain HTTP on this computer, because nginx has the certificate.</summary>
    private static async Task<LiveApp> StartVerifierAsync(Shared shared)
    {
        var (builder, logs) = LiveApp.CreateBuilder("Production", isBehindProxy: true);
        builder.Services.AddSingleton(shared.Store);
        builder.Services.AddSingleton(shared.Trust);
        builder.Services.AddZeroProoflyVerifier(LiveApp.Site with { Proofs = new BigProofs() }, _ => new Core.Keys.StaticKeyRing(shared.Site));
        var web = builder.Build();
        web.MapZeroProoflyVerifier();
        web.MapPost("/{facts}/ask", async (HttpContext c, BrowserProofs proofs, string facts) => (await proofs.StartAsync(c, Policy(facts), ProofFlow.SameDevice)).Link);
        web.MapPost("/{facts}/finish", async (HttpContext c, BrowserProofs proofs, string facts, string code) => (await proofs.FinishAsync(c, Policy(facts), code)).Failure.ToString());
        return await LiveApp.ServeAsync(web, logs, shared.Trust);
    }

    private static ProofPolicy Policy(string facts) => facts == "two" ? Two : One;

    /// <summary>Asks as a browser, and makes the encrypted answer as a wallet. Everything goes through nginx.</summary>
    private static async Task<(string Path, Func<HttpContent> Body, long Bytes)> AnswerAsync(Shared shared, NginxClient http, string facts)
    {
        var link = await LiveApp.PostAsync(http, $"/{facts}/ask");
        var request = await VerifierRequest.FetchAsync(new WalletHttp(http.Handler), link, TimeProvider.System, default);
        var token = new JsonObject();
        foreach (var fact in request.Groups.Single())
            token[fact.Id] = new JsonArray(System.Buffers.Text.Base64Url.EncodeToString(PretendProofs.Write(BigProofs.Prove(fact.Claim, request.SessionTranscript()), fact.Claim, shared.Issuer.CertificateDer, DateTimeOffset.UtcNow)));
        var content = new JsonObject { ["vp_token"] = token, ["state"] = request.Reply!.State };
        var answer = AnswerEncryption.Encrypt(request.EncryptionKey!.Value, Encoding.UTF8.GetBytes(content.ToJsonString()));
        HttpContent Body() => new FormUrlEncodedContent([new("response", answer)]);
        return (new Uri(request.Reply!.Uri).AbsolutePath, Body, Body().Headers.ContentLength!.Value);
    }

    private static async Task<string> FinishAsync(HttpClient browser, string facts, HttpResponseMessage reply)
    {
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        var next = JsonElement.Parse(await reply.Content.ReadAsStringAsync()).GetProperty("redirect_uri").GetString()!;
        return await LiveApp.PostAsync(browser, $"/{facts}/finish?code={next.Split("#response_code=")[1]}");
    }

    private sealed class NginxClient(SocketsHttpHandler handler) : HttpClient(handler)
    {
        public SocketsHttpHandler Handler => handler;
    }

    /// <summary>One nginx in Docker, with a port for each set of settings.</summary>
    private sealed class Nginx(string container, int[] ports) : IAsyncDisposable
    {
        public NginxClient Browser(int index) => new(LiveApp.Handler(() => ports[index])) { BaseAddress = new("https://shop.example") };

        public static async Task<Nginx> StartAsync(int sitePort, params string[] settings)
        {
            var image = Environment.GetEnvironmentVariable("ZEROPROOFLY_NGINX");
            Assert.SkipWhen(string.IsNullOrEmpty(image), "Set ZEROPROOFLY_NGINX to the name of an nginx image, such as nginx:stable-alpine. Needs Docker.");
            // On Linux a container can share this computer's network. Elsewhere Docker runs in a virtual machine, which has a name for this computer.
            var isLinux = OperatingSystem.IsLinux();
            var (site, address) = isLinux ? ("127.0.0.1", "127.0.0.1") : ("host.docker.internal", "0.0.0.0");
            var ports = FreePorts(settings.Length);
            var config = string.Concat(settings.Zip(ports, (setting, port) => $$"""
                server {
                    listen {{address}}:{{port}} ssl;
                    server_name shop.example;
                    ssl_certificate /tmp/tls.pem;
                    ssl_certificate_key /tmp/tls.pem;
                    {{setting}}
                    location / {
                        proxy_pass http://{{site}}:{{sitePort}};
                        proxy_set_header Host $host;
                        proxy_set_header X-Forwarded-Proto $scheme;
                    }
                }

                """));
            string[] network = isLinux ? ["--network", "host"] : [.. ports.SelectMany(p => new[] { "-p", $"127.0.0.1:{p}:{p}" })];
            // Given in variables, so that Docker needs no access to a folder. Stops by itself after 5 minutes, in case this test is killed.
            var id = await DockerAsync(["run", "--rm", "-d", .. network, "-e", "CONFIG", "-e", "TLS", image!, "sh", "-c",
                "printf %s \"$TLS\" > /tmp/tls.pem && printf %s \"$CONFIG\" > /etc/nginx/conf.d/default.conf && exec timeout 300 nginx -g 'daemon off;'"], ("CONFIG", config), ("TLS", LiveApp.TlsPem));
            var nginx = new Nginx(id, ports);
            try
            {
                await nginx.WaitAsync();
                return nginx;
            }
            catch
            {
                await nginx.DisposeAsync();
                throw;
            }
        }

        private async Task WaitAsync()
        {
            for (var i = 0; i < ports.Length; i++)
            {
                using var http = Browser(i);
                for (var attempt = 0; ; attempt++)
                {
                    try
                    {
                        using var reply = await http.GetAsync("/zeroproofly/request/x");
                        if (reply.StatusCode == HttpStatusCode.NotFound) break;
                        Assert.True(attempt < 60, $"nginx replies {reply.StatusCode}.");
                    }
                    catch (HttpRequestException) when (attempt < 60)
                    {
                        // Not started yet.
                    }
                    await Task.Delay(500);
                }
            }
        }

        /// <summary>Free ports that all differ. Each listener is kept until all are found, because the system can give a port again once it is free.</summary>
        private static int[] FreePorts(int count)
        {
            var listeners = new List<TcpListener>();
            try
            {
                for (var i = 0; i < count; i++)
                {
                    var listener = new TcpListener(IPAddress.Loopback, 0);
                    listeners.Add(listener);
                    listener.Start();
                }
                return [.. listeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port)];
            }
            finally
            {
                foreach (var listener in listeners) listener.Dispose();
            }
        }

        private static async Task<string> DockerAsync(string[] arguments, params (string Name, string Value)[] variables)
        {
            var start = new ProcessStartInfo("docker", arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var (name, value) in variables) start.Environment[name] = value;
            using var docker = Process.Start(start)!;
            var (output, errors) = (docker.StandardOutput.ReadToEndAsync(), docker.StandardError.ReadToEndAsync());
            await docker.WaitForExitAsync();
            Assert.True(docker.ExitCode == 0, await errors);
            return (await output).Trim();
        }

        public async ValueTask DisposeAsync() => await DockerAsync(["rm", "-f", container]);
    }
}
