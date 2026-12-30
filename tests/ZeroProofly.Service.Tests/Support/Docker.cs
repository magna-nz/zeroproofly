using System.Diagnostics;

namespace ZeroProofly.Service.Tests.Support;

/// <summary>Runs the <c>docker</c> command, for the tests that need a real proxy, a real store or the built image.</summary>
internal static class Docker
{
    /// <summary>On every container and network that the image's tests make, so that what a stopped run left behind can be found.</summary>
    public const string Label = "zeroproofly-test";

    /// <summary>The same images as the example in service/examples uses. The shop's one has curl.</summary>
    public const string Redis = "redis:7.4-alpine", Php = "php:8.4-cli-alpine";

    /// <summary>The name of the built image. A test that asks for it is skipped where there is none.</summary>
    public static string Image()
    {
        var image = Environment.GetEnvironmentVariable("ZEROPROOFLY_IMAGE");
        Assert.SkipWhen(string.IsNullOrEmpty(image),
            "Set ZEROPROOFLY_IMAGE to the name of the built image. To build it: docker build --platform linux/amd64 -f service/Dockerfile -t zeroproofly-verifier:test . Needs Docker.");
        return image!;
    }

    /// <summary>What the command printed. Fails the test if the command failed.</summary>
    /// <param name="variables">Given in the environment, so that a secret or a file's text is never on a command line.</param>
    public static async Task<string> RunAsync(string[] arguments, params (string Name, string Value)[] variables)
    {
        var (exit, output, errors) = await TryAsync(arguments, variables);
        Assert.True(exit == 0, $"docker {string.Join(' ', arguments.Take(3))} ended with {exit}. {errors}");
        return output;
    }

    public static async Task<(int Exit, string Output, string Errors)> TryAsync(string[] arguments, params (string Name, string Value)[] variables)
    {
        var start = new ProcessStartInfo("docker", arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var (name, value) in variables) start.Environment[name] = value;
        using var docker = Process.Start(start)!;
        var (output, errors) = (docker.StandardOutput.ReadToEndAsync(), docker.StandardError.ReadToEndAsync());
        await docker.WaitForExitAsync();
        return (docker.ExitCode, (await output).Trim(), (await errors).Trim());
    }

    /// <summary>Removes the containers and networks that an earlier run of the image's tests left behind, if it was stopped halfway.</summary>
    public static async Task RemoveLeftoversAsync()
    {
        var containers = (await RunAsync(["ps", "-aq", "--filter", $"label={Label}"])).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (containers.Length > 0) await RunAsync(["rm", "-f", .. containers]);
        var networks = (await RunAsync(["network", "ls", "-q", "--filter", $"label={Label}"])).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (networks.Length > 0) await RunAsync(["network", "rm", .. networks]);
    }

    /// <summary>The port on this computer that Docker gave to a container's port.</summary>
    public static async Task<int> PortAsync(string container, int port)
    {
        var published = (await RunAsync(["port", container, $"{port}/tcp"])).Split('\n')[0];
        return int.Parse(published[(published.LastIndexOf(':') + 1)..]);
    }
}
