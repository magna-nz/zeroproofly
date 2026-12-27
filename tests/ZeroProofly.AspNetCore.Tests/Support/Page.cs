using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using ZeroProofly.Testing;
using Jint;
using Jint.Native;

namespace ZeroProofly.AspNetCore.Tests.Support;

/// <summary>
/// A pretend page in a browser, which runs the real check.js against the real server. It has only the parts of a browser that the script uses. Real browsers
/// are checked by hand.
/// </summary>
internal sealed class Page
{
    /// <summary>What was sent as a form, by the browser itself or by the script.</summary>
    public sealed record Sent(bool ByBrowser, string Method, string Action, IReadOnlyDictionary<string, string> Fields);

    private const string Browser = """
        const listeners = [], early = [], late = [], returns = [], sent = [];
        let now = 0, firing = false;
        const Date = { now: () => now };
        const setTimeout = later => Promise.resolve().then(later);
        class AbortController { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }
        const window = { addEventListener: (name, listener, isFirst) => (name === "pageshow" ? returns : isFirst ? early : late).push(listener), removeEventListener: (name, listener) => early.splice(early.indexOf(listener), 1) };
        class HTMLFormElement {
          constructor(attributes) { this.attributes = attributes ?? {}; this.children = []; this.help = { hidden: true }; }
          hasAttribute(name) { return name in this.attributes; }
          getAttribute(name) { return this.attributes[name] ?? null; }
          querySelectorAll(selector) { return selector === "[data-zeroproofly-retry]" ? [this.help] : []; }
          append(child) { this.children.push(child); }
          submit() { send(this, false); }
          requestSubmit(button) {
            if (button && button.form !== this) throw new Error("NotFoundError");
            press(this, button ?? null, false);
          }
        }
        const send = (form, byBrowser, button) => sent.push({ byBrowser, method: form.method ?? "post", action: button?.getAttribute("formaction") ?? form.action ?? form.getAttribute("action"),
          fields: Object.fromEntries([...form.children, ...(button?.name ? [button] : [])].map(c => [c.name, c.value])) });
        const newButton = (name, value, formaction) => ({ name, value, getAttribute: attribute => attribute === "formaction" ? formaction ?? null : null });
        const AbortSignal = { timeout: ms => ({ ms }) };
        class URL {
          constructor(address, base) { const [origin, pathname] = host.Resolve(address, base); this.origin = origin; this.pathname = pathname; }
        }
        const location = { origin: "https://shop.example" };
        const document = {
          baseURI: "https://shop.example/wine?page=1",
          URL: "https://shop.example/wine?page=1",
          body: { append() {} },
          addEventListener: (name, listener) => { if (name === "submit") listeners.push(listener); },
          createElement: name => name === "form" ? new HTMLFormElement() : {},
        };
        const fetch = async (url, options) => {
          if (host.Stalls(url)) {
            if (host.GivesUp(url, options.signal?.ms ?? 0)) throw new Error("TimeoutError");
            return new Promise(() => {});
          }
          const reply = host.Fetch(options.method, url, options.headers["Content-Type"], options.body);
          return { ok: reply.Status >= 200 && reply.Status < 300, status: reply.Status, json: async () => JSON.parse(reply.Body) };
        };
        const navigator = { userActivation: { isActive: true }, credentials: { get: async options => {
          if (options.mediation !== "required") throw new Error("mediation");
          if (navigator.userActivation?.isActive === false) throw new Error("NotAllowedError");
          return { type: "digital", ...JSON.parse(host.Ask(JSON.stringify(options.digital))) };
        } } };
        class DigitalCredential { static userAgentAllowsProtocol(name) { return host.Allows(name); } }
        const press = (form, submitter = null, byBrowser = true) => {
          if (submitter) submitter.form ??= form;
          if (firing) return; // A form cannot be sent again from its own event.
          const event = { target: form, submitter, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopImmediatePropagation() { this.stopped = true; } };
          firing = true;
          for (const listener of [...early, ...listeners, ...late]) if (!event.stopped) listener(event);
          firing = false;
          if (!event.defaultPrevented) send(form, byBrowser, submitter);
        };
        """;

    private readonly Engine _engine = new(o => o.CatchClrExceptions(e => e is InvalidOperationException or WalletRefusedException));
    private readonly HttpClient _client;

    /// <summary>Stands in for the browser's own window and the wallet: gets what the page asked, and gives the answer. Throw to refuse.</summary>
    public Func<string, string> Wallet { get; set; } = _ => throw new InvalidOperationException("No wallet.");
    public string[] Protocols { get; set; } = ["org-iso-mdoc", "openid4vp-v1-signed", "openid4vp-v1-unsigned"];
    public List<string> Fetched { get; } = [];
    /// <summary>Set to change what the server receives or replies.</summary>
    public Func<string, (int Status, string Body)?>? Intercept { get; set; }

    /// <summary>The end of an address that never answers.</summary>
    public string? Stalled { get; set; }
    /// <summary>The time limit is not over yet.</summary>
    public bool IsStillWaiting { get; set; }
    /// <summary>How many milliseconds the script waited for it. 0 is for ever.</summary>
    public double Waited { get; private set; }
    public int Asked { get; private set; }

    /// <param name="change">Runs before the page's script, to take something away from the browser.</param>
    private Page(HttpClient client, string script, string change)
    {
        _client = client;
        _engine.SetValue("host", new Host(this));
        _engine.Execute(Browser).Execute(change).Execute(script);
    }

    public static async Task<Page> OpenAsync(HttpClient client, string change = "", bool twice = false)
    {
        var script = await client.GetStringAsync("/zeroproofly/check.js");
        return new(client, twice ? script + "\n" + script : script, change);
    }

    public JsValue NewForm(string attributes) => _engine.Evaluate($"new HTMLFormElement({attributes})");

    /// <summary>Sends the form, and waits for the script.</summary>
    /// <param name="button">The arguments of <c>newButton</c>: its name, its value, and its own address if it has one.</param>
    public void Press(JsValue form, string? button = null)
    {
        _engine.Invoke(_engine.Evaluate("press"), form, _engine.Evaluate(button is null ? "null" : $"newButton({button})"));
        _engine.Advanced.ProcessTasks();
    }

    public void Wait(int milliseconds) => Run($"now += {milliseconds};");

    /// <summary>The visitor left, and comes back to the page as it was.</summary>
    public void Return(bool isSamePage = true) => Run($"for (const listener of returns) listener({{ persisted: {(isSamePage ? "true" : "false")} }});");

    public bool ShowsHelp(JsValue form) => !form.Get("help").Get("hidden").AsBoolean();

    public void Run(string script)
    {
        _engine.Execute(script);
        _engine.Advanced.ProcessTasks();
    }

    public IReadOnlyList<Sent> Forms => [.. JsonDocument.Parse(_engine.Evaluate("JSON.stringify(sent)").AsString()).RootElement.EnumerateArray().Select(f => new Sent(
        f.GetProperty("byBrowser").GetBoolean(), f.GetProperty("method").GetString()!, f.GetProperty("action").GetString()!,
        f.GetProperty("fields").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!)))];

    /// <summary>Follows the last form that was sent.</summary>
    public async Task<string> FollowAsync()
    {
        using var reply = await _client.PostAsync(Forms[^1].Action, new FormUrlEncodedContent(Forms[^1].Fields));
        return await reply.Content.ReadAsStringAsync();
    }

    public sealed record Reply(int Status, string Body);

    private sealed class Host(Page page)
    {
        public string[] Resolve(string address, string basis)
        {
            var uri = new Uri(new Uri(basis), address);
            return [uri.GetLeftPart(UriPartial.Authority), uri.AbsolutePath];
        }

        public bool Allows(string protocol) => page.Protocols.Contains(protocol);

        public bool Stalls(string url)
        {
            if (page.Stalled is not { } end || !url.EndsWith(end)) return false;
            page.Fetched.Add(new Uri(url).AbsolutePath);
            return true;
        }

        public bool GivesUp(string url, double time) => (page.Waited = time) > 0 && !page.IsStillWaiting;

        public string Ask(string digital)
        {
            page.Asked++;
            return page.Wallet(digital);
        }

        public Reply Fetch(string method, string url, string type, string body)
        {
            page.Fetched.Add(new Uri(url).AbsolutePath);
            if (page.Intercept?.Invoke(new Uri(url).AbsolutePath) is { } instead) return new(instead.Status, instead.Body);
            using var request = new HttpRequestMessage(new(method), url) { Content = new StringContent(body, Encoding.UTF8, new MediaTypeHeaderValue(type)), Headers = { { "Sec-Fetch-Site", "same-origin" } } };
            using var reply = page._client.Send(request);
            using var reader = new StreamReader(reply.Content.ReadAsStream());
            return new((int)reply.StatusCode, reader.ReadToEnd());
        }
    }
}
