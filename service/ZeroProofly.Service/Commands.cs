using ZeroProofly.Core.Keys;

namespace ZeroProofly.Service;

/// <summary>What the program does: with no command it runs the service, and three commands help to set it up and to watch it.</summary>
public static class Commands
{
    public const string Usage = """
        zeroproofly-verifier                      Runs the service.
        zeroproofly-verifier check                Reads the settings, says which one is wrong, and ends.
        zeroproofly-verifier health               Asks the running service whether it is healthy. Ends with 0 for yes, and 1 for no.
        zeroproofly-verifier new-key <host>       Prints a new key and its certificate for the site's host, such as shop.example.
                                                  With --replacement after the host, for a key that takes over from one in use.

        The settings are environment variables, such as ZeroProofly__Service__Address. In a message, each colon stands for two underscores.
        """;

    private const string Hint = "As an environment variable, write each colon in a setting's name as two underscores.";
    private static readonly TimeSpan HealthTimeout = TimeSpan.FromSeconds(20);

    /// <returns>0 if it went well. 1 if the service cannot start or is not healthy, or a setting is wrong. 2 if the command was not understood.</returns>
    /// <param name="options">For tests.</param>
    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, BuildOptions? options = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        switch (args.FirstOrDefault())
        {
            case "check":
                return await CheckAsync(args[1..], output, error, options);
            case "health":
                return await HealthAsync(args[1..], output, error, ct);
            case "new-key":
                return await NewKeyAsync(args[1..], output, error);
            case "help" or "--help" or "-h":
                output.WriteLine(Usage);
                return 0;
            case { } other when !other.StartsWith('-'):
                error.WriteLine($"{other} is not a command.");
                error.WriteLine(Usage);
                return 2;
            default:
                return await ServeAsync(args, error, options, ct);
        }
    }

    /// <summary>
    /// The library's refusals name a setting too, so only the message is shown. The last three are a file of settings or of secrets that cannot be read:
    /// their messages name the file, and show nothing that is in it.
    /// </summary>
    private static bool IsAboutSettings(Exception e) => e is SettingException or InvalidOperationException or ArgumentException or PlatformNotSupportedException or FormatException
        or InvalidDataException or IOException or UnauthorizedAccessException;

    private static async Task<int> ServeAsync(string[] args, TextWriter error, BuildOptions? options, CancellationToken ct)
    {
        WebApplication app;
        try
        {
            app = ServiceApp.Build(args, options);
        }
        catch (Exception e) when (IsAboutSettings(e))
        {
            error.WriteLine($"The service cannot start. {e.Message}");
            error.WriteLine(Hint);
            return 1;
        }
        await using (app)
        {
            try
            {
                await app.StartAsync(ct);
            }
            catch (IOException e)
            {
                // Mostly a port that something else uses.
                error.WriteLine($"The service cannot start. {e.Message}");
                return 1;
            }
            await app.WaitForShutdownAsync(ct);
        }
        return 0;
    }

    private static async Task<int> CheckAsync(string[] args, TextWriter output, TextWriter error, BuildOptions? options)
    {
        try
        {
            // Everything but listening and the store: the keys, the certificates and the issuers' texts are read too.
            await using var app = ServiceApp.Build(args, (options ?? new()) with { SettingsOnly = true });
        }
        catch (Exception e) when (IsAboutSettings(e))
        {
            error.WriteLine($"A setting is wrong. {e.Message}");
            error.WriteLine(Hint);
            return 1;
        }
        output.WriteLine("The settings can be used. This did not try the store or the network.");
        return 0;
    }

    private static async Task<int> HealthAsync(string[] args, TextWriter output, TextWriter error, CancellationToken ct)
    {
        int port;
        try
        {
            // As the service reads them, so that a port that is set in a file is the port that is asked, and what is no port is refused as the service refuses it.
            using var configuration = ServiceApp.NewBuilder(args).Configuration;
            port = ServiceSettings.ReadPrivatePort(configuration);
        }
        catch (Exception e) when (IsAboutSettings(e))
        {
            error.WriteLine($"The settings cannot be read. {e.Message}");
            return 1;
        }
        // Straight to this computer. A proxy that the environment names could answer in the service's place, or not at all, and only the service's own
        // 200 is healthy, so no redirect is followed.
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }) { Timeout = HealthTimeout };
        try
        {
            using var reply = await http.GetAsync($"http://127.0.0.1:{port}{ServiceApp.HealthPath}", ct);
            var isHealthy = reply.StatusCode == System.Net.HttpStatusCode.OK;
            (isHealthy ? output : error).WriteLine(await reply.Content.ReadAsStringAsync(ct));
            return isHealthy ? 0 : 1;
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            error.WriteLine($"The service did not answer on port {port}. {e.GetType().Name}.");
            return 1;
        }
    }

    private static async Task<int> NewKeyAsync(string[] args, TextWriter output, TextWriter error)
    {
        if (args.Length is < 1 or > 2 || args[0].StartsWith('-') || (args.Length == 2 && args[1] != "--replacement"))
        {
            error.WriteLine("Give the site's host, such as: new-key shop.example");
            return 2;
        }
        NewKey key;
        try
        {
            key = await NewKey.ForVerifierAsync(args[0], isReplacement: args.Length == 2);
        }
        catch (ArgumentException)
        {
            error.WriteLine($"{args[0]} is not a host. Give only the name, such as shop.example, with no https:// and no path.");
            return 2;
        }
        output.WriteLine($"# For {args[0]}. The certificate starts on {key.StartsOn:yyyy-MM-dd} and lasts a year.");
        output.WriteLine("# The key is secret: keep it out of source control and logs. The certificate is public.");
        if (args.Length == 2) output.WriteLine("# A replacement: put each text after the one in use, with a space between them.");
        output.WriteLine($"ZeroProofly__Verifier__Key={key.Key}");
        output.WriteLine($"ZeroProofly__Verifier__Certificate={key.Certificate}");
        return 0;
    }
}
