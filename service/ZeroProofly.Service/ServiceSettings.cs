using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text.RegularExpressions;
using StackExchange.Redis;
using ZeroProofly.Core;
using ZeroProofly.EuAge;

namespace ZeroProofly.Service;

/// <summary>A setting is missing or wrong. The message names the setting, and never holds a secret.</summary>
public sealed class SettingException(string message) : Exception(message);

/// <summary>One check: where it starts, what it asks for, and the page of the site that the visitor goes back to.</summary>
public sealed record CheckSetting(string Name, string Path, string Return, MdocClaim Fact);

/// <summary>
/// The service's own settings, under <c>ZeroProofly:Service</c>. As an environment variable, each colon is two underscores. Not a record, so that nothing
/// prints a secret by accident.
/// </summary>
public sealed partial class ServiceSettings
{
    public const string Section = "ZeroProofly:Service";
    public const int DefaultPublicPort = 8080, DefaultPrivatePort = 8081;
    private const string Verifier = "ZeroProofly:Verifier";
    private const string AgeDocType = "eu.europa.ec.av.1";
    private const int MaxNameLength = 128;

    /// <summary>The widest network that can be named as proxies: all private addresses of IPv4 are in 10.0.0.0/8 and narrower ones, and all of IPv6 in fc00::/7.</summary>
    private const int WidestIPv4 = 8, WidestIPv6 = 7;

    /// <summary>All named networks of one kind together hold at most one in this many of all addresses of that kind.</summary>
    private const int LargestShare = 16;

    /// <summary>An IPv4 address that is written as IPv6 has these bits before it: <c>::ffff:</c>.</summary>
    private const int MappedBits = 96;
    private static readonly char[] Separators = [' ', ',', '\t', '\r', '\n'];
    private static readonly string[] Names = ["Address", "Secret", "SecretsFolder", "Redis", "Proxies", "Checks", "Trust", "EuAgeList", "ChecksAtOnce", "Limits", "PublicPort", "PrivatePort"];
    private static readonly string[] CheckNames = ["Path", "Return", "Fact", "DocType", "Namespace"];
    private static readonly string[] LimitNames = ["Visitor", "Network"];
    private static readonly string[] VerifierNames = ["Key", "Certificate", "Issuers"];

    /// <summary>The site's public address, such as <c>https://shop.example</c>.</summary>
    public required string Address { get; init; }

    /// <summary>Secret. What the site's server sends to the private port. One, or two while one is replaced.</summary>
    public required IReadOnlyList<string> Secrets { get; init; }

    /// <summary>Secret, as it may hold a password. Where the store is. Null only in development, for storage in memory.</summary>
    public ConfigurationOptions? Redis { get; init; }

    /// <summary>
    /// The proxies that may say who a visitor is, with <c>X-Forwarded-For</c>. Nobody if empty. An IPv4 network is always given as IPv4 here, also if it
    /// was written as IPv6.
    /// </summary>
    public required IReadOnlyList<IPNetwork> Proxies { get; init; }

    public required IReadOnlyList<CheckSetting> Checks { get; init; }

    /// <summary>For each issuer whose text is in <c>ZeroProofly:Verifier:Issuers</c>, the facts that it is trusted for.</summary>
    public required IReadOnlyDictionary<string, MdocClaim[]> Trust { get; init; }

    /// <summary>Null if the EU's list is not trusted.</summary>
    public EuAgeList? EuAgeList { get; init; }

    /// <summary>The ages that the checks ask for, which are all that the EU's issuers are trusted for.</summary>
    public required IReadOnlyList<int> EuAges { get; init; }

    /// <summary>How many proofs are checked at the same time. Null to let the proof checker work it out.</summary>
    public int? ChecksAtOnce { get; init; }

    /// <summary>Calls a minute for one visitor: an IPv4 address, or an IPv6 /64.</summary>
    public int VisitorLimit { get; init; } = 60;

    /// <summary>Calls a minute for one network: an IPv6 /48.</summary>
    public int NetworkLimit { get; init; } = 600;

    /// <summary>For the site's proxy.</summary>
    public int PublicPort { get; init; } = DefaultPublicPort;

    /// <summary>For the site's server only. The internet must not reach it.</summary>
    public int PrivatePort { get; init; } = DefaultPrivatePort;

    [GeneratedRegex("^age_over_[0-9]{2}$")]
    private static partial Regex AgeFact();

    /// <summary>Reads and checks every setting of the service's own. The library checks the keys and the issuers' texts when the verifier is made.</summary>
    /// <exception cref="SettingException">A setting is missing or wrong.</exception>
    public static ServiceSettings Read(IConfiguration configuration, bool isDevelopment)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection(Section);
        // A name that is spelled wrong would otherwise be left out without a word.
        RequireKnown(section, Names);
        RequireKnown(section.GetSection("Limits"), LimitNames);
        RequireKnown(configuration.GetSection(Verifier), VerifierNames);
        var address = Text(section, "Address") ?? throw new SettingException($"{Section}:Address is not set. It is the site's public address, such as https://shop.example.");
        var secrets = (Text(section, "Secret") ?? throw new SettingException($"{Section}:Secret is not set. It is what the site's server sends to the private port: 32 random bytes or more, in base64. "
            + "For example from: openssl rand -base64 32")).Split(Separators, StringSplitOptions.RemoveEmptyEntries);

        var checks = ReadChecks(section.GetSection("Checks"));
        var list = (Text(section, "EuAgeList") ?? "off").ToLowerInvariant() switch
        {
            "off" => null,
            "live" => EuAge.EuAgeList.Live,
            "test" => EuAge.EuAgeList.Test,
            _ => throw new SettingException($"{Section}:EuAgeList must be off, live or test."),
        };
        var ages = checks.Where(c => IsAge(c.Fact)).Select(c => int.Parse(c.Fact.Element[^2..], CultureInfo.InvariantCulture)).Distinct().Order().ToArray();
        if (list is not null && ages.Length == 0)
            throw new SettingException($"{Section}:EuAgeList is set, but no check asks for an age, such as age_over_18. The EU's issuers state nothing else.");
        var trust = ReadTrust(section.GetSection("Trust"), checks);
        foreach (var issuer in configuration.GetSection($"{Verifier}:Issuers").GetChildren().Where(i => !string.IsNullOrWhiteSpace(i.Value) && !trust.ContainsKey(i.Key)))
            throw new SettingException($"{Verifier}:Issuers:{issuer.Key} is set, but {Section}:Trust:{issuer.Key} does not say which facts this issuer is trusted for.");
        // The library asks for these too, but with words for a .NET app.
        foreach (var name in trust.Keys.Where(name => string.IsNullOrWhiteSpace(configuration[$"{Verifier}:Issuers:{name}"])))
            throw new SettingException($"{Verifier}:Issuers:{name} is not set. It is the one line of text that the issuer gives to those who check its proofs.");
        foreach (var check in checks.Where(c => !trust.Values.Any(facts => facts.Contains(c.Fact)) && !(list is not null && IsAge(c.Fact))))
            throw new SettingException($"No issuer is trusted for {check.Fact.Element}, which the check {check.Name} asks for. Name the fact in {Section}:Trust:<an issuer's name>"
                + (IsAge(check.Fact) ? $", or set {Section}:EuAgeList." : "."));

        var (publicPort, privatePort) = (Number(section, "PublicPort", DefaultPublicPort, 65535), Number(section, "PrivatePort", DefaultPrivatePort, 65535));
        if (publicPort == privatePort) throw new SettingException($"{Section}:PublicPort and {Section}:PrivatePort are both {publicPort}. The private one must be a port of its own, which the internet cannot reach.");
        var (visitor, network) = (Number(section, "Limits:Visitor", 60, 1_000_000), Number(section, "Limits:Network", 600, 1_000_000));
        if (network < visitor) throw new SettingException($"{Section}:Limits:Network is {network}, less than {Section}:Limits:Visitor, which is {visitor}. A network holds many visitors.");

        // In development both may be left out, for a throwaway key. One without the other is a mistake anywhere.
        string[] keyNames = ["Key", "Certificate"];
        if (!isDevelopment || keyNames.Any(name => !string.IsNullOrWhiteSpace(configuration[$"{Verifier}:{name}"])))
        {
            foreach (var name in keyNames.Where(name => string.IsNullOrWhiteSpace(configuration[$"{Verifier}:{name}"])))
                throw new SettingException($"{Verifier}:{name} is not set. The command new-key makes a key and its certificate: new-key shop.example");
        }

        return new ServiceSettings
        {
            Address = address,
            Secrets = secrets,
            Redis = ReadRedis(section, isDevelopment),
            Proxies = ReadProxies(section),
            Checks = checks,
            Trust = trust,
            EuAgeList = list,
            EuAges = ages,
            ChecksAtOnce = Text(section, "ChecksAtOnce") is null ? null : Number(section, "ChecksAtOnce", 1, 1024),
            VisitorLimit = visitor,
            NetworkLimit = network,
            PublicPort = publicPort,
            PrivatePort = privatePort,
        };
    }

    /// <summary>The private port alone, by the rule that <see cref="Read"/> has for it. The command that asks about health needs no more.</summary>
    /// <exception cref="SettingException">It is not a port.</exception>
    public static int ReadPrivatePort(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return Number(configuration.GetSection(Section), "PrivatePort", DefaultPrivatePort, 65535);
    }

    /// <summary>The folder with one file for each secret setting, named like the environment variable. Null if there is none.</summary>
    /// <exception cref="SettingException">The folder that is named does not exist.</exception>
    public static string? SecretsFolder(IConfiguration configuration)
    {
        const string Usual = "/run/secrets";
        if (Text(configuration.GetSection(Section), "SecretsFolder") is not { } folder) return Directory.Exists(Usual) ? Usual : null;
        return Directory.Exists(folder) ? folder : throw new SettingException($"{Section}:SecretsFolder is {Shown(folder)}, which is not a folder that this program can see.");
    }

    private static string? Text(IConfiguration section, string name) => section[name] is { } text && !string.IsNullOrWhiteSpace(text) ? text.Trim() : null;

    private static void RequireKnown(IConfigurationSection section, string[] names)
    {
        foreach (var child in section.GetChildren().Where(c => !names.Contains(c.Key, StringComparer.OrdinalIgnoreCase)))
            throw new SettingException($"{section.Path}:{child.Key} is not a setting. The settings here are: {string.Join(", ", names)}.");
    }

    private static int Number(IConfiguration section, string name, int otherwise, int most)
    {
        if (Text(section, name) is not { } text) return otherwise;
        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number >= 1 && number <= most ? number
            : throw new SettingException($"{Section}:{name} must be a whole number from 1 to {most}.");
    }

    private static CheckSetting[] ReadChecks(IConfigurationSection section)
    {
        var checks = new List<CheckSetting>();
        foreach (var check in section.GetChildren())
        {
            var at = $"{Section}:Checks:{check.Key}";
            if (check.Value is not null) throw new SettingException($"{at} is not a setting. A check has {at}:Path, {at}:Return and {at}:Fact.");
            RequireKnown(check, CheckNames);
            string Need(string name, string what) => Text(check, name) ?? throw new SettingException($"{at}:{name} is not set. It is {what}.");
            // The library checks both paths when the check is mapped, and its refusal is given this setting's name.
            var (path, back, element) = (Need("Path", "where the check starts, such as /age-check"), Need("Return", "the page of the site that the visitor goes back to, such as /age-checked"),
                Need("Fact", "what the check asks for, such as age_over_18"));
            // The private port has these two for itself, and answers 405 there to any method but GET. A check at one of them, in any case of letters, would
            // take that answer away.
            if (path.Equals(ServiceApp.HealthPath, StringComparison.OrdinalIgnoreCase) || path.Equals(ServiceApp.ApiFilePath, StringComparison.OrdinalIgnoreCase))
                throw new SettingException($"{at}:Path is {path}, which the service's private port has for itself. Give the check another path.");
            var (docType, space) = (Text(check, "DocType"), Text(check, "Namespace"));
            if (docType is null != space is null)
                throw new SettingException($"{at}:{(docType is null ? "DocType" : "Namespace")} is not set. A fact of your own needs both its document type and its namespace.");
            if (docType is null && (!AgeFact().IsMatch(element) || element.EndsWith("_00", StringComparison.Ordinal)))
                throw new SettingException($"{at}:Fact is {Shown(element)}. Without a document type it must be an age, age_over_01 to age_over_99. A fact of your own needs {at}:DocType and {at}:Namespace too.");
            foreach (var (name, value) in new[] { ("Fact", element), ("DocType", docType), ("Namespace", space) })
                if (value is not null && (value.Length > MaxNameLength || !value.All(c => c is > ' ' and <= '~')))
                    throw new SettingException($"{at}:{name} must be 1 to {MaxNameLength} letters, digits or signs, with no space.");
            var fact = new MdocClaim(docType ?? AgeDocType, space ?? AgeDocType, element);
            // With its document type written out it is the same fact, and the EU's list has no age of zero either.
            if (IsAge(fact) && element.EndsWith("_00", StringComparison.Ordinal)) throw new SettingException($"{at}:Fact is {Shown(element)}. An age is age_over_01 to age_over_99.");
            checks.Add(new CheckSetting(check.Key, path, back, fact));
        }
        return checks.Count > 0 ? [.. checks] : throw new SettingException($"No check is set. Each one has {Section}:Checks:<a name>:Path, such as /age-check, "
            + $"{Section}:Checks:<a name>:Return, such as /age-checked, and {Section}:Checks:<a name>:Fact, such as age_over_18.");
    }

    private static bool IsAge(MdocClaim fact) => fact.DocType == AgeDocType && fact.Namespace == AgeDocType && AgeFact().IsMatch(fact.Element);

    /// <summary>A fact in full: its kind of document, its namespace and its last part. <c>Trust</c> can name a fact so, and a message does.</summary>
    private static string InFull(MdocClaim fact) => $"{fact.DocType}/{fact.Namespace}/{fact.Element}";

    /// <summary>
    /// An issuer is trusted for facts that a check asks for. Each is named by its last part, such as <c>age_over_18</c>, or in full. A name that fits
    /// two facts names neither of them: otherwise an issuer that is trusted for one would be trusted for the other without a word.
    /// </summary>
    private static Dictionary<string, MdocClaim[]> ReadTrust(IConfigurationSection section, CheckSetting[] checks)
    {
        var asked = checks.Select(c => c.Fact).Distinct().ToArray();
        var trust = new Dictionary<string, MdocClaim[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var issuer in section.GetChildren())
        {
            var at = $"{Section}:Trust:{issuer.Key}";
            var names = (issuer.Value ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries);
            if (names.Length == 0) throw new SettingException($"{at} names no fact. It lists the facts that this issuer is trusted for, such as age_over_18.");
            var facts = new List<MdocClaim>();
            foreach (var name in names)
            {
                // Every fact that the name could mean. Names can be chosen so that one fact's full name is another one's too, or its last part.
                var named = asked.Where(f => f.Element == name || InFull(f) == name).ToArray();
                if (named.Length == 0)
                    throw new SettingException($"{at} names {Shown(name)}, which no check asks for. The checks ask for: {string.Join(", ", asked.Select(f => f.Element).Distinct())}. "
                        + $"In full: {string.Join(", ", asked.Select(InFull))}.");
                if (named.Length > 1)
                    throw new SettingException($"{at} names {Shown(name)}, which fits more than one fact that the checks ask for: {string.Join(" and ", named.Select(InFull))}. "
                        + "Write in full each one that this issuer is trusted for.");
                facts.Add(named[0]);
            }
            trust[issuer.Key] = [.. facts.Distinct()];
        }
        return trust;
    }

    private static ConfigurationOptions? ReadRedis(IConfiguration section, bool isDevelopment)
    {
        if (Text(section, "Redis") is not { } text)
        {
            return isDevelopment ? null
                : throw new SettingException($"{Section}:Redis is not set. It is where the store is, such as redis:6379. Only in development can the service keep everything in its own memory.");
        }
        ConfigurationOptions options;
        try
        {
            options = ConfigurationOptions.Parse(text);
        }
        catch (Exception)
        {
            // Not the text or the reason, either of which could hold the password.
            throw new SettingException($"{Section}:Redis cannot be read. It is an address such as redis:6379, with options after commas, as StackExchange.Redis reads them.");
        }
        if (options.EndPoints.Count == 0) throw new SettingException($"{Section}:Redis names no server. It is an address such as redis:6379.");
        // So that the service starts while Redis is still starting. Until Redis answers, the health check says so.
        options.AbortOnConnectFail = false;
        return options;
    }

    private static IPNetwork[] ReadProxies(IConfiguration section)
    {
        var proxies = new List<IPNetwork>();
        foreach (var part in (Text(section, "Proxies") ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            IPNetwork network;
            if (IPAddress.TryParse(part, out var address) && !part.Contains('/')) network = new IPNetwork(address, address.GetAddressBytes().Length * 8);
            else if (!IPNetwork.TryParse(part, out network))
                throw new SettingException($"{Section}:Proxies has {Shown(part)}, which is not an address such as 10.0.0.5, or a network such as 10.0.0.0/8. A host name cannot be used.");
            // 10.0.0.5/8 would be read as all of 10.0.0.0/8, which is likely not what was meant.
            if (!IPAddress.TryParse(part.Split('/')[0], out var start) || !start.Equals(network.BaseAddress))
                throw new SettingException($"{Section}:Proxies has {Shown(part)}, which is not the start of a network: that is {network}. For one address, leave out the slash and what follows it.");

            // An IPv4 address that is written as IPv6, ::ffff:10.0.0.5, is that IPv4 address. A caller is compared in its plain form, so a network is too.
            var isWrittenAsIPv6 = network.BaseAddress.IsIPv4MappedToIPv6 && network.PrefixLength >= MappedBits;
            if (isWrittenAsIPv6) network = new IPNetwork(network.BaseAddress.MapToIPv4(), network.PrefixLength - MappedBits);
            if (network.PrefixLength == 0)
                throw new SettingException($"{Section}:Proxies has {Shown(part)}, which is every {(isWrittenAsIPv6 ? "IPv4 " : "")}address. Then anyone could say who a visitor is.");
            var widest = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? WidestIPv4 : WidestIPv6;
            if (network.PrefixLength < widest)
                throw new SettingException($"{Section}:Proxies has {Shown(part)}, which is wider than /{widest}{(isWrittenAsIPv6 ? $": it is {network}" : "")}. "
                    + "No proxy's network is that large, and every address in it could say who a visitor is.");
            proxies.Add(network);
        }
        RequireSmallShare(proxies, AddressFamily.InterNetwork, "IPv4");
        RequireSmallShare(proxies, AddressFamily.InterNetworkV6, "IPv6");
        return [.. proxies];
    }

    /// <summary>
    /// Many networks that are each allowed can still add up to every address, or to nearly all. So all of one kind together may hold at most one address
    /// in 16 of that kind, which is far above all private networks together.
    /// </summary>
    private static void RequireSmallShare(List<IPNetwork> proxies, AddressFamily kind, string name)
    {
        var bits = kind == AddressFamily.InterNetwork ? 32 : 128;
        var (held, end) = (BigInteger.Zero, BigInteger.Zero);
        // A network starts where its size says, so two of them lie apart, or one is inside the other. In this order, one that is inside comes after the
        // one that holds it, and starts before that one ends. It is not counted again.
        foreach (var (start, size) in proxies.Where(p => p.BaseAddress.AddressFamily == kind)
            .Select(p => (Start: new BigInteger(p.BaseAddress.GetAddressBytes(), isUnsigned: true, isBigEndian: true), Size: BigInteger.One << (bits - p.PrefixLength)))
            .OrderBy(n => n.Start).ThenByDescending(n => n.Size))
        {
            if (start < end) continue;
            (held, end) = (held + size, start + size);
        }
        if (held * LargestShare > BigInteger.One << bits)
            throw new SettingException($"{Section}:Proxies names more than a sixteenth of all {name} addresses. Then nearly anyone could say who a visitor is. "
                + "Name only the networks that the site's proxies are in.");
    }

    /// <summary>A value that is not secret, on one line and cut short, for a message.</summary>
    private static string Shown(string value)
    {
        var line = string.Concat(value.Select(c => char.IsControl(c) ? ' ' : c));
        return line.Length <= 40 ? line : line[..40] + "…";
    }
}
