using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace ZeroProofly.Interop.Android;

/// <summary>Uses the test app as its owner would: reads the screen, types and taps. Everything goes through adb.</summary>
internal sealed class Phone(string adb, string serial, string? pictures)
{
    public const string App = "zeroproofly.wallet.test";

    /// <param name="Middle">Where to tap it.</param>
    private sealed record Node(string Text, string Kind, (int X, int Y) Middle);

    private IReadOnlyList<Node> _screen = [];
    private int _seen;
    private int _picture;
    private readonly SemaphoreSlim _one = new(1);
    private readonly List<int> _ports = [];
    private bool _installed;
    private Task<bool>? _removing;

    public string Text => string.Join('\n', _screen.Select(n => n.Text));

    public async Task InstallAsync(string apk, IEnumerable<int> ports)
    {
        await RunAsync("uninstall", App); // One that an earlier test left. Fails if there is none, which is fine.
        _installed = true;
        var installed = await RunAsync("install", apk);
        if (!installed.Contains("Success")) throw new InvalidOperationException($"The app was not installed: {installed}");
        foreach (var port in ports)
        {
            await RunAsync(["reverse", "--no-rebind", $"tcp:{port}", $"tcp:{port}"], answer =>
            {
                if (answer.Contains("error")) throw new InvalidOperationException($"Port {port} was not connected: {answer}"); // Something else may use it.
                _ports.Add(port);
            });
        }
    }

    /// <summary>Takes away what <see cref="InstallAsync"/> added. Nothing else can start after this. Returns whether everything is gone.</summary>
    public Task<bool> RemoveAsync()
    {
        lock (_one) return _removing ??= Task.Run(RemoveOnceAsync);
    }

    public bool IsRemoving => _removing is not null;

    private async Task<bool> RemoveOnceAsync()
    {
        await _one.WaitAsync(); // What runs now can still add something. Kept, so that nothing starts after it.
        async Task<string?> TryAsync(params string[] arguments)
        {
            try
            {
                return await RunNowAsync(arguments);
            }
            catch (Exception e) when (e is InvalidOperationException or TimeoutException)
            {
                Console.Error.WriteLine(e.Message);
                return null;
            }
        }
        if (_installed) await TryAsync("uninstall", App);
        foreach (var port in _ports) await TryAsync("reverse", "--remove", $"tcp:{port}");
        var (ports, apps) = (await TryAsync("reverse", "--list"), await TryAsync("shell", $"pm list packages {App}")); // The second fails if the phone is gone.
        if (ports is not null && apps is not null && !(_installed && apps.Contains(App)) && !_ports.Any(port => ports.Contains($"tcp:{port} "))) return true;
        Console.Error.WriteLine($"Something may be left on the phone: {apps}{ports}");
        return false;
    }

    /// <summary>What a tap on a link in a browser does.</summary>
    public Task OpenAsync(string link) => ShellAsync($"am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d '{link}' -p {App}");

    public Task StartAsync() => ShellAsync($"am start -W -n {App}/zeroproofly.wallet.MainActivity");

    /// <summary>As when Android or the owner closes it.</summary>
    public async Task CloseAsync()
    {
        await ShellAsync($"am force-stop {App}");
        if (await ProcessAsync() is { Length: > 0 } id) throw new InvalidOperationException($"The app is still running, as process {id}.");
    }

    public async Task<string> ProcessAsync() => (await ShellAsync($"pidof {App} || true")).Trim();
    public async Task<string> PropertyAsync(string name) => (await ShellAsync($"getprop {name}")).Trim();

    /// <summary>Waits until the app shows a screen with this title, and reads it. Fails at once if the app says that something went wrong instead.</summary>
    public async Task<string> SeeAsync(string title, string? picture = null)
    {
        await NextAsync("screen", e => e.GetProperty("title").GetString() == title, title);
        for (var tries = 0; tries < 5; tries++)
        {
            _screen = await ReadScreenAsync();
            if (_screen.Any(n => n.Text == title)) break;
        }
        if (_screen.All(n => n.Text != title)) throw new InvalidOperationException($"The screen should say '{title}', but says: {Text}");
        if (pictures is not null && picture is not null) await PictureAsync(picture);
        return Text;
    }

    public async Task TapAsync(string text)
    {
        var (x, y) = _screen.Single(n => n.Text == text).Middle;
        await ShellAsync($"input tap {x} {y}");
    }

    public async Task TypeAsync(string text)
    {
        var (x, y) = _screen.Single(n => n.Kind == "android.widget.EditText").Middle;
        await ShellAsync($"input tap {x} {y} && input text {text}");
        for (var tries = 0; tries < 5; tries++) // The keyboard can move the buttons.
        {
            _screen = await ReadScreenAsync();
            if (_screen.Any(n => n.Text == text)) return;
        }
        throw new InvalidOperationException("The text was not typed.");
    }

    /// <summary>Everything that the app wrote in its test log.</summary>
    public async Task<IReadOnlyList<JsonElement>> LogAsync() =>
        [.. (await ShellAsync($"run-as {App} cat files/test.jsonl 2>/dev/null || true")).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonElement.Parse(line))];

    /// <summary>The next line of this kind that no one has waited for yet.</summary>
    public async Task<JsonElement> NextAsync(string kind, Func<JsonElement, bool>? which = null, string? name = null)
    {
        for (var began = Stopwatch.GetTimestamp(); Stopwatch.GetElapsedTime(began) < TimeSpan.FromSeconds(60); await Task.Delay(100))
        {
            var log = await LogAsync();
            for (var i = _seen; i < log.Count; i++)
            {
                if (Kind(log[i]) == kind && which?.Invoke(log[i]) != false)
                {
                    _seen = i + 1;
                    return log[i];
                }
                if (Kind(log[i]) == "failed")
                {
                    _seen = i + 1;
                    throw new InvalidOperationException($"The app failed: {log[i].GetProperty("error").GetString()}");
                }
            }
        }
        throw new TimeoutException($"The app did not get to: {name ?? kind}");
    }

    public static string Kind(JsonElement line) => line.GetProperty("event").GetString()!;

    private async Task<IReadOnlyList<Node>> ReadScreenAsync()
    {
        var text = await RunAsync("exec-out", "uiautomator dump /dev/tty");
        var end = text.LastIndexOf("</hierarchy>", StringComparison.Ordinal);
        if (end < 0) return []; // The screen was still moving.
        return [.. XDocument.Parse(text[..(end + "</hierarchy>".Length)]).Descendants("node").Where(n => (string?)n.Attribute("package") == App).Select(n =>
        {
            var edges = ((string)n.Attribute("bounds")!).Split(['[', ']', ','], StringSplitOptions.RemoveEmptyEntries).Select(e => int.Parse(e, CultureInfo.InvariantCulture)).ToArray();
            return new Node((string)n.Attribute("text")!, (string)n.Attribute("class")!, ((edges[0] + edges[2]) / 2, (edges[1] + edges[3]) / 2));
        })];
    }

    private async Task PictureAsync(string name)
    {
        using var process = Start("exec-out", "screencap", "-p");
        await using var file = File.Create(Path.Combine(pictures!, $"{++_picture:00}-{name}.png"));
        await process.StandardOutput.BaseStream.CopyToAsync(file);
        await process.WaitForExitAsync();
    }

    public Task<string> ShellAsync(string command) => RunAsync("shell", command);

    /// <exception cref="OperationCanceledException">The test is being stopped.</exception>
    private Task<string> RunAsync(params string[] arguments) => RunAsync(arguments, _ => { });

    /// <param name="then">Runs before a stop can begin to clean up.</param>
    private async Task<string> RunAsync(string[] arguments, Action<string> then)
    {
        while (!await _one.WaitAsync(100)) if (IsRemoving) throw new OperationCanceledException("The test is being stopped.");
        try
        {
            if (IsRemoving) throw new OperationCanceledException("The test is being stopped.");
            var answer = await RunNowAsync(arguments);
            then(answer);
            return answer;
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<string> RunNowAsync(params string[] arguments)
    {
        using var process = Start(arguments);
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw new TimeoutException($"adb {arguments[0]} did not finish.");
        }
        if (process.ExitCode != 0 && arguments[0] is "shell" or "exec-out") throw new InvalidOperationException($"adb {string.Join(' ', arguments)} failed: {await errors}{await output}");
        return await output + await errors;
    }

    private Process Start(params string[] arguments)
    {
        var start = new ProcessStartInfo(adb) { RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var argument in new[] { "-s", serial }.Concat(arguments)) start.ArgumentList.Add(argument);
        return Process.Start(start)!;
    }
}
