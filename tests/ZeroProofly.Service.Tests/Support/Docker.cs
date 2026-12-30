using System.Diagnostics;

namespace ZeroProofly.Service.Tests.Support;

/// <summary>Runs the <c>docker</c> command, for the tests that need a real proxy, a real store or the built image.</summary>
internal static class Docker
{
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
}
