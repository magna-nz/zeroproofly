using System.Net;
using ZeroProofly.Core;
using ZeroProofly.EuAge;
using ZeroProofly.Service.Tests.Support;
using Microsoft.Extensions.Configuration;

namespace ZeroProofly.Service.Tests;

/// <summary>How the settings are read, and each reason that the service refuses to start. No web server runs here.</summary>
public class SettingsTests
{
    private const string S = "ZeroProofly:Service:", V = "ZeroProofly:Verifier:";
    private const string RedisPassword = "hunter2-redis-password";
    private static readonly string Secret = World.NewSecret();

    /// <summary>The least that a real service needs.</summary>
    private static Dictionary<string, string?> Least() => new()
    {
        [V + "Key"] = World.ShopKey.Key, [V + "Certificate"] = World.ShopKey.Certificate, [V + "Issuers:Bank"] = "the bank's text",
        [S + "Address"] = "https://shop.example", [S + "Secret"] = Secret, [S + "Redis"] = $"redis:6379,password={RedisPassword}", [S + "Trust:Bank"] = "age_over_18",
        [S + "Checks:age:Path"] = "/age-check", [S + "Checks:age:Return"] = "/age-checked", [S + "Checks:age:Fact"] = "age_over_18",
    };

    private static ServiceSettings Read(Action<Dictionary<string, string?>>? change = null, bool isDevelopment = false)
    {
        var settings = Least();
        change?.Invoke(settings);
        return ServiceSettings.Read(new ConfigurationBuilder().AddInMemoryCollection(settings.Where(s => s.Value is not null)).Build(), isDevelopment);
    }

    /// <summary>The refusal's message. It must never hold a secret, whatever was wrong.</summary>
    private static string Refusal(Action<Dictionary<string, string?>> change, bool isDevelopment = false)
    {
        var message = Assert.Throws<SettingException>(() => Read(change, isDevelopment)).Message;
        foreach (var secret in new[] { Secret, RedisPassword, World.ShopKey.Key }) Assert.DoesNotContain(secret, message);
        return message;
    }

    // What is read.

    [Fact]
    public void The_least_settings_and_what_the_rest_are_then()
    {
        var settings = Read();
        Assert.Equal("https://shop.example", settings.Address);
        Assert.Equal([Secret], settings.Secrets);
        Assert.Equal(new CheckSetting("age", "/age-check", "/age-checked", MdocClaim.AgeOver18), Assert.Single(settings.Checks));
        Assert.Equal([MdocClaim.AgeOver18], Assert.Single(settings.Trust).Value);
        Assert.Equal((8080, 8081, 60, 600), (settings.PublicPort, settings.PrivatePort, settings.VisitorLimit, settings.NetworkLimit));
        Assert.Empty(settings.Proxies); // Nobody may say who a visitor is.
        Assert.Null(settings.EuAgeList);
        Assert.Null(settings.ChecksAtOnce);
        Assert.Equal("redis:6379", Assert.Single(settings.Redis!.EndPoints).ToString()?.Replace("Unspecified/", ""));
        Assert.Equal(RedisPassword, settings.Redis.Password);
        // The service starts while Redis is still starting. Until Redis answers, the health check says so.
        Assert.False(settings.Redis.AbortOnConnectFail);
    }

    [Fact]
    public void Every_setting_can_be_given()
    {
        var other = World.NewSecret();
        var settings = Read(s =>
        {
            s[S + "Address"] = "  https://shop.example\n"; // As a file often ends.
            s[S + "Secret"] = $"{Secret}\n{other}\n";
            s[S + "Proxies"] = "10.0.0.5, 10.1.0.0/16\t2001:db8::/32 ::1";
            s[S + "Checks:discount:Path"] = "/discount";
            s[S + "Checks:discount:Return"] = "/discount-checked";
            s[S + "Checks:discount:Fact"] = "age_over_65";
            s[S + "Checks:licence:Path"] = "/licence";
            s[S + "Checks:licence:Return"] = "/licence-checked";
            s[S + "Checks:licence:Fact"] = "may_drive";
            s[S + "Checks:licence:DocType"] = "org.example.licence.1";
            s[S + "Checks:licence:Namespace"] = "org.example.licence";
            s[S + "Trust:Bank"] = "age_over_18,age_over_65";
            s[S + "Trust:Roads"] = "may_drive";
            s[V + "Issuers:Roads"] = "the road office's text";
            s[S + "EuAgeList"] = "Live";
            s[S + "ChecksAtOnce"] = "4";
            s[S + "Limits:Visitor"] = "30";
            s[S + "Limits:Network"] = "300";
            s[S + "PublicPort"] = " 9000 ";
            s[S + "PrivatePort"] = "9001";
        });
        Assert.Equal("https://shop.example", settings.Address);
        Assert.Equal([Secret, other], settings.Secrets);
        Assert.Equal(["10.0.0.5/32", "10.1.0.0/16", "2001:db8::/32", "::1/128"], settings.Proxies.Select(p => p.ToString()));
        var licence = new MdocClaim("org.example.licence.1", "org.example.licence", "may_drive");
        Assert.Equal(["age:/age-check", "discount:/discount", "licence:/licence"], settings.Checks.Select(c => $"{c.Name}:{c.Path}"));
        Assert.Equal(licence, settings.Checks[2].Fact);
        Assert.Equal([MdocClaim.AgeOver18, MdocClaim.AgeOver18 with { Element = "age_over_65" }], settings.Trust["Bank"]);
        Assert.Equal([licence], settings.Trust["roads"]); // A setting's name has no letter case.
        Assert.Same(EuAgeList.Live, settings.EuAgeList);
        Assert.Equal([18, 65], settings.EuAges); // Only the ages that a check asks for. The licence is not one.
        Assert.Equal((4, 30, 300, 9000, 9001), (settings.ChecksAtOnce, settings.VisitorLimit, settings.NetworkLimit, settings.PublicPort, settings.PrivatePort));
    }

    [Theory]
    [InlineData("off", null)]
    [InlineData("OFF", null)]
    [InlineData(" ", null)]
    [InlineData("live", false)]
    [InlineData("test", true)]
    [InlineData("Test", true)]
    public void The_EUs_list_is_off_live_or_test(string text, bool? isTest) =>
        Assert.Same(isTest switch { null => null, true => EuAgeList.Test, false => EuAgeList.Live }, Read(s => s[S + "EuAgeList"] = text).EuAgeList);

    [Fact]
    public void The_EUs_list_alone_can_be_what_is_trusted()
    {
        var settings = Read(s => (s[S + "EuAgeList"], s[S + "Trust:Bank"], s[V + "Issuers:Bank"]) = ("live", null, null));
        Assert.Empty(settings.Trust);
        Assert.Equal([18], settings.EuAges);
    }

    /// <summary>In development the store may be this program's own memory, and the key a throwaway one. Everything else is asked for as it is for real.</summary>
    [Fact]
    public void Development_needs_no_store_and_no_key()
    {
        var settings = Read(s => (s[S + "Redis"], s[V + "Key"], s[V + "Certificate"]) = (null, null, null), isDevelopment: true);
        Assert.Null(settings.Redis);
        Assert.NotNull(Read(isDevelopment: true).Redis); // But it is used if it is set.

        Assert.StartsWith("ZeroProofly:Service:Secret is not set.", Refusal(s => s[S + "Secret"] = null, isDevelopment: true));
        Assert.StartsWith("ZeroProofly:Service:Address is not set.", Refusal(s => s[S + "Address"] = null, isDevelopment: true));
        Assert.StartsWith("No check is set.", Refusal(s => { foreach (var name in s.Keys.Where(k => k.StartsWith(S + "Checks")).ToList()) s.Remove(name); }, isDevelopment: true));
        Assert.StartsWith("No issuer is trusted for age_over_18", Refusal(s => (s[S + "Trust:Bank"], s[V + "Issuers:Bank"]) = (null, null), isDevelopment: true));
        // One half of a key is a mistake anywhere.
        Assert.StartsWith("ZeroProofly:Verifier:Certificate is not set.", Refusal(s => s[V + "Certificate"] = null, isDevelopment: true));
        Assert.StartsWith("ZeroProofly:Verifier:Key is not set.", Refusal(s => s[V + "Key"] = "", isDevelopment: true));
    }

    // Each refusal to start. The message names the setting, as someone who writes environment variables knows it.

    public static TheoryData<string, string?, string> Refusals => new()
    {
        // What must be there.
        { S + "Address", null, "ZeroProofly:Service:Address is not set. It is the site's public address, such as https://shop.example." },
        { S + "Address", "  ", "ZeroProofly:Service:Address is not set." },
        { S + "Secret", null, "ZeroProofly:Service:Secret is not set. It is what the site's server sends to the private port: 32 random bytes or more, in base64. For example from: openssl rand -base64 32" },
        { S + "Redis", null, "ZeroProofly:Service:Redis is not set. It is where the store is, such as redis:6379. Only in development can the service keep everything in its own memory." },
        { V + "Key", null, "ZeroProofly:Verifier:Key is not set. The command new-key makes a key and its certificate: new-key shop.example" },
        { V + "Certificate", null, "ZeroProofly:Verifier:Certificate is not set. The command new-key makes a key and its certificate: new-key shop.example" },
        { V + "Certificate", " ", "ZeroProofly:Verifier:Certificate is not set." },
        // A name that is spelled wrong, beside the right one.
        { V + "Certficate", "MIIB", "ZeroProofly:Verifier:Certficate is not a setting. The settings here are: Key, Certificate, Issuers." },
        { V + "Issuer:Bank", "text", "ZeroProofly:Verifier:Issuer is not a setting. The settings here are: Key, Certificate, Issuers." },
        { S + "Checks:age:Path", null, "ZeroProofly:Service:Checks:age:Path is not set. It is where the check starts, such as /age-check." },
        { S + "Checks:age:Return", null, "ZeroProofly:Service:Checks:age:Return is not set. It is the page of the site that the visitor goes back to, such as /age-checked." },
        { S + "Checks:age:Fact", null, "ZeroProofly:Service:Checks:age:Fact is not set. It is what the check asks for, such as age_over_18." },
        { V + "Issuers:Bank", null, "ZeroProofly:Verifier:Issuers:Bank is not set. It is the one line of text that the issuer gives to those who check its proofs." },

        // A name that is spelled wrong is not left out without a word.
        { S + "Adress", "https://shop.example", "ZeroProofly:Service:Adress is not a setting. The settings here are: Address, Secret, SecretsFolder, Redis, Proxies, Checks, Trust, EuAgeList, ChecksAtOnce, Limits, PublicPort, PrivatePort." },
        { S + "Secrets", "x", "ZeroProofly:Service:Secrets is not a setting." },
        { S + "Proxy", "10.0.0.5", "ZeroProofly:Service:Proxy is not a setting." },
        { S + "Limits:Visitors", "5", "ZeroProofly:Service:Limits:Visitors is not a setting. The settings here are: Visitor, Network." },
        { S + "Checks:age:Retrun", "/x", "ZeroProofly:Service:Checks:age:Retrun is not a setting. The settings here are: Path, Return, Fact, DocType, Namespace." },
        { S + "Checks:age:BrowserApi", "false", "ZeroProofly:Service:Checks:age:BrowserApi is not a setting." },
        { S + "Checks:other", "/other", "ZeroProofly:Service:Checks:other is not a setting. A check has ZeroProofly:Service:Checks:other:Path, ZeroProofly:Service:Checks:other:Return and ZeroProofly:Service:Checks:other:Fact." },

        // What a check asks for.
        { S + "Checks:age:Fact", "over_18", "ZeroProofly:Service:Checks:age:Fact is over_18. Without a document type it must be an age, age_over_01 to age_over_99." },
        { S + "Checks:age:Fact", "age_over_00", "Without a document type it must be an age" },
        { S + "Checks:age:Fact", "age_over_100", "Without a document type it must be an age" },
        { S + "Checks:age:Fact", "age_over_8", "Without a document type it must be an age" },
        { S + "Checks:age:Fact", "AGE_OVER_18", "Without a document type it must be an age" },
        { S + "Checks:age:Fact", "age_over_1８", "Without a document type it must be an age" }, // A digit of another script.
        { S + "Checks:age:Fact", "age_over_18,age_over_21", "Without a document type it must be an age" },
        { S + "Checks:age:Fact", "age_in_years", "A fact of your own needs ZeroProofly:Service:Checks:age:DocType and ZeroProofly:Service:Checks:age:Namespace too." },
        { S + "Checks:age:DocType", "org.example.1", "ZeroProofly:Service:Checks:age:Namespace is not set. A fact of your own needs both its document type and its namespace." },
        { S + "Checks:age:Namespace", "org.example", "ZeroProofly:Service:Checks:age:DocType is not set. A fact of your own needs both its document type and its namespace." },

        // What is trusted.
        { S + "Trust:Bank", null, "ZeroProofly:Verifier:Issuers:Bank is set, but ZeroProofly:Service:Trust:Bank does not say which facts this issuer is trusted for." },
        { S + "Trust:Bank", " ", "ZeroProofly:Service:Trust:Bank names no fact. It lists the facts that this issuer is trusted for, such as age_over_18." },
        { S + "Trust:Bank", "age_over_18 age_over_21", "ZeroProofly:Service:Trust:Bank names age_over_21, which no check asks for. The checks ask for: age_over_18." },
        { S + "Trust:Bank", "*", "ZeroProofly:Service:Trust:Bank names *, which no check asks for." },
        { S + "Trust:Bank", "eu.europa.ec.av.1/age_over_18", "which no check asks for" },
        { V + "Issuers:Other", "another issuer's text", "ZeroProofly:Verifier:Issuers:Other is set, but ZeroProofly:Service:Trust:Other does not say which facts this issuer is trusted for." },
        { S + "EuAgeList", "yes", "ZeroProofly:Service:EuAgeList must be off, live or test." },
        { S + "EuAgeList", "https://lists.example/eu", "ZeroProofly:Service:EuAgeList must be off, live or test." },

        // Numbers.
        { S + "PublicPort", "0", "ZeroProofly:Service:PublicPort must be a whole number from 1 to 65535." },
        { S + "PublicPort", "65536", "ZeroProofly:Service:PublicPort must be a whole number from 1 to 65535." },
        { S + "PrivatePort", "-1", "ZeroProofly:Service:PrivatePort must be a whole number from 1 to 65535." },
        { S + "PrivatePort", "80.5", "ZeroProofly:Service:PrivatePort must be a whole number from 1 to 65535." },
        { S + "PrivatePort", "0x50", "ZeroProofly:Service:PrivatePort must be a whole number from 1 to 65535." },
        { S + "PrivatePort", "8080", "ZeroProofly:Service:PublicPort and ZeroProofly:Service:PrivatePort are both 8080. The private one must be a port of its own, which the internet cannot reach." },
        { S + "PublicPort", "8081", "are both 8081" },
        { S + "Limits:Visitor", "0", "ZeroProofly:Service:Limits:Visitor must be a whole number from 1 to 1000000." },
        { S + "Limits:Visitor", "none", "ZeroProofly:Service:Limits:Visitor must be a whole number from 1 to 1000000." },
        { S + "Limits:Network", "1000001", "ZeroProofly:Service:Limits:Network must be a whole number from 1 to 1000000." },
        { S + "Limits:Network", "59", "ZeroProofly:Service:Limits:Network is 59, less than ZeroProofly:Service:Limits:Visitor, which is 60. A network holds many visitors." },
        { S + "Limits:Visitor", "601", "ZeroProofly:Service:Limits:Network is 600, less than ZeroProofly:Service:Limits:Visitor, which is 601." },
        { S + "ChecksAtOnce", "0", "ZeroProofly:Service:ChecksAtOnce must be a whole number from 1 to 1024." },
        { S + "ChecksAtOnce", "1025", "ZeroProofly:Service:ChecksAtOnce must be a whole number from 1 to 1024." },

        // The store. Neither the text nor the library's reason is shown, as either could hold the password.
        { S + "Redis", $"redis:6379,password={RedisPassword},abortConnect=perhaps", "ZeroProofly:Service:Redis cannot be read. It is an address such as redis:6379, with options after commas, as StackExchange.Redis reads them." },
        { S + "Redis", $"redis:6379,password={RedisPassword},no-such-option=1", "ZeroProofly:Service:Redis cannot be read." },
        { S + "Redis", $"password={RedisPassword}", "ZeroProofly:Service:Redis names no server. It is an address such as redis:6379." },

        // Who may say who a visitor is.
        { S + "Proxies", "caddy", "ZeroProofly:Service:Proxies has caddy, which is not an address such as 10.0.0.5, or a network such as 10.0.0.0/8. A host name cannot be used." },
        { S + "Proxies", "10.0.0.5 proxy.internal", "ZeroProofly:Service:Proxies has proxy.internal, which is not an address" },
        { S + "Proxies", "10.0.0.0/33", "ZeroProofly:Service:Proxies has 10.0.0.0/33, which is not an address" },
        // Read as it stands, this would trust sixteen million addresses.
        { S + "Proxies", "10.0.0.5/8", "ZeroProofly:Service:Proxies has 10.0.0.5/8, which is not the start of a network: that is 10.0.0.0/8. For one address, leave out the slash and what follows it." },
        { S + "Proxies", "2001:db8::1/32", "ZeroProofly:Service:Proxies has 2001:db8::1/32, which is not the start of a network: that is 2001:db8::/32." },
        { S + "Proxies", "10.0.0.0/8/8", "which is not an address" },
        { S + "Proxies", "*", "which is not an address" },
        { S + "Proxies", "true", "which is not an address" },
        { S + "Proxies", "0.0.0.0/0", "ZeroProofly:Service:Proxies has 0.0.0.0/0, which is every address. Then anyone could say who a visitor is." },
        { S + "Proxies", "10.0.0.5, ::/0", "ZeroProofly:Service:Proxies has ::/0, which is every address." },
        // Every address in two halves, and a network far wider than any that a proxy is in.
        { S + "Proxies", "0.0.0.0/1 128.0.0.0/1", "ZeroProofly:Service:Proxies has 0.0.0.0/1, which is wider than /8. No proxy's network is that large, and every address in it could say who a visitor is." },
        { S + "Proxies", "10.0.0.5 128.0.0.0/1", "ZeroProofly:Service:Proxies has 128.0.0.0/1, which is wider than /8." },
        { S + "Proxies", "0.0.0.0/7", "ZeroProofly:Service:Proxies has 0.0.0.0/7, which is wider than /8." },
        { S + "Proxies", "::/1", "ZeroProofly:Service:Proxies has ::/1, which is wider than /7." },
        { S + "Proxies", "::/1 8000::/1", "ZeroProofly:Service:Proxies has ::/1, which is wider than /7." },
        { S + "Proxies", "2000::/3", "ZeroProofly:Service:Proxies has 2000::/3, which is wider than /7." }, // Every address on the internet's IPv6.
        { S + "Proxies", "fc00::/6", "ZeroProofly:Service:Proxies has fc00::/6, which is wider than /7." },
        // An IPv4 address can be written as IPv6. It is read as the IPv4 address that it is, so these are every IPv4 address, and half of them.
        { S + "Proxies", "::ffff:0:0/96", "ZeroProofly:Service:Proxies has ::ffff:0:0/96, which is every IPv4 address. Then anyone could say who a visitor is." },
        { S + "Proxies", "::ffff:0.0.0.0/96", "ZeroProofly:Service:Proxies has ::ffff:0.0.0.0/96, which is every IPv4 address." },
        { S + "Proxies", "::ffff:0.0.0.0/97", "ZeroProofly:Service:Proxies has ::ffff:0.0.0.0/97, which is wider than /8: it is 0.0.0.0/1." },
        { S + "Proxies", "::ffff:128.0.0.0/100", "ZeroProofly:Service:Proxies has ::ffff:128.0.0.0/100, which is wider than /8: it is 128.0.0.0/4." },
        // Many networks that are each allowed, and add up to everything, or to far too much.
        { S + "Proxies", string.Join(' ', Enumerable.Range(0, 256).Select(i => $"{i}.0.0.0/8")), TooMuch + "IPv4 addresses." },
        { S + "Proxies", string.Join(' ', Enumerable.Range(0, 128).Select(i => $"{2 * i:x}00::/7")), TooMuch + "IPv6 addresses." },
        { S + "Proxies", string.Join(' ', Enumerable.Range(0, 65536).Select(i => $"{i >> 8}.{i & 255}.0.0/16")), TooMuch + "IPv4 addresses." },
        { S + "Proxies", string.Join(' ', Enumerable.Range(1, 17).Select(i => $"{i}.0.0.0/8")), TooMuch + "IPv4 addresses." }, // One more than a sixteenth.
        { S + "Proxies", string.Join(' ', Enumerable.Range(16, 9).Select(i => $"{2 * i:x}00::/7")), TooMuch + "IPv6 addresses." },
        { S + "Proxies", "fc00::/7 " + string.Join(' ', Enumerable.Range(1, 17).Select(i => $"::ffff:{i}.0.0.0/104")), TooMuch + "IPv4 addresses." },
    };

    private const string TooMuch = "ZeroProofly:Service:Proxies names more than a sixteenth of all ";

    [Theory]
    [MemberData(nameof(Refusals))]
    public void A_setting_that_is_missing_or_wrong_stops_the_service_from_starting(string name, string? value, string message) =>
        Assert.Contains(message, Refusal(s => s[name] = value));

    /// <summary>The widest networks that a real proxy is in, and all of them together, are far below what is refused.</summary>
    [Theory]
    [InlineData("10.0.0.0/8", "10.0.0.0/8")]
    [InlineData("fc00::/7", "fc00::/7")]
    [InlineData("10.0.0.0/8 172.16.0.0/12, 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 fc00::/7 fe80::/10 ::1",
        "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 fc00::/7 fe80::/10 ::1/128")]
    // Exactly a sixteenth of each. A network inside another one is not counted again.
    [InlineData("1.0.0.0/8 2.0.0.0/8 3.0.0.0/8 4.0.0.0/8 5.0.0.0/8 6.0.0.0/8 7.0.0.0/8 8.0.0.0/8 9.0.0.0/8 10.0.0.0/8 11.0.0.0/8 12.0.0.0/8 13.0.0.0/8 14.0.0.0/8 15.0.0.0/8 16.0.0.0/8 "
        + "10.1.0.0/16 10.1.2.3 10.0.0.0/8 2000::/7 2200::/7 2400::/7 2600::/7 2800::/7 2a00::/7 2c00::/7 fc00::/7 fd00::/8 fd00::1", null)]
    // An IPv4 address that is written as IPv6 is that IPv4 address.
    [InlineData("::ffff:10.0.0.5 ::ffff:10.0.0.0/104 ::FFFF:192.168.0.0/112 ::ffff:a00:7", "10.0.0.5/32 10.0.0.0/8 192.168.0.0/16 10.0.0.7/32")]
    public void A_wide_network_of_proxies_can_still_be_named(string proxies, string? read)
    {
        var settings = Read(s => s[S + "Proxies"] = proxies);
        if (read is null) Assert.Equal(proxies.Split(' ').Length, settings.Proxies.Count);
        else Assert.Equal(read, string.Join(' ', settings.Proxies.Select(p => p.ToString())));
    }

    /// <summary>Leaving out both halves of the key is what development allows, and nothing else does.</summary>
    [Fact]
    public void With_no_key_at_all_the_service_starts_only_in_development()
    {
        static void NoKey(Dictionary<string, string?> s) => (s[V + "Key"], s[V + "Certificate"]) = (null, null);
        Assert.Equal("ZeroProofly:Verifier:Key is not set. The command new-key makes a key and its certificate: new-key shop.example", Refusal(NoKey));
        Assert.NotNull(Read(NoKey, isDevelopment: true));
    }

    /// <summary>
    /// The EU's list has no age of zero, and the service with the list refuses to start for one. So the settings refuse it too, however the fact is
    /// named: otherwise the command that checks the settings would pass what the service then refuses.
    /// </summary>
    [Theory]
    [InlineData("live")]
    [InlineData(null)]
    public void An_age_of_zero_is_refused_with_its_document_type_written_out_too(string? list)
    {
        const string Age = "eu.europa.ec.av.1";
        Assert.Equal("ZeroProofly:Service:Checks:age:Fact is age_over_00. An age is age_over_01 to age_over_99.", Refusal(s =>
            (s[S + "Checks:age:Fact"], s[S + "Checks:age:DocType"], s[S + "Checks:age:Namespace"], s[S + "Trust:Bank"], s[S + "EuAgeList"]) = ("age_over_00", Age, Age, "age_over_00", list)));
        // On a document of one's own it is no age, and any name will do.
        Assert.Equal("age_over_00", Read(s =>
            (s[S + "Checks:age:Fact"], s[S + "Checks:age:DocType"], s[S + "Checks:age:Namespace"], s[S + "Trust:Bank"]) = ("age_over_00", "club.example.card", "club.example.card", "age_over_00")).Checks[0].Fact.Element);
    }

    [Fact]
    public void A_check_whose_fact_no_issuer_is_trusted_for_is_refused()
    {
        Assert.Equal("No issuer is trusted for age_over_18, which the check age asks for. Name the fact in ZeroProofly:Service:Trust:<an issuer's name>, or set ZeroProofly:Service:EuAgeList.",
            Refusal(s => (s[S + "Trust:Bank"], s[V + "Issuers:Bank"]) = (null, null)));
        // One check of two.
        Assert.StartsWith("No issuer is trusted for age_over_65, which the check discount asks for.",
            Refusal(s => (s[S + "Checks:discount:Path"], s[S + "Checks:discount:Return"], s[S + "Checks:discount:Fact"]) = ("/discount", "/discount-checked", "age_over_65")));
    }

    /// <summary>
    /// Two checks can ask for facts with the same last part: the EU's age_over_18, and a club's own age_over_18 on its own kind of document. An issuer
    /// that is trusted for one is not trusted for the other, unless the settings say so for each.
    /// </summary>
    [Fact]
    public void A_fact_name_that_fits_two_facts_is_refused_until_each_is_named_in_full()
    {
        const string Eu = "eu.europa.ec.av.1/eu.europa.ec.av.1/age_over_18", Clubs = "org.club.1/org.club/age_over_18";
        var clubsFact = new MdocClaim("org.club.1", "org.club", "age_over_18");
        static void Club(Dictionary<string, string?> s)
        {
            (s[S + "Checks:club:Path"], s[S + "Checks:club:Return"], s[S + "Checks:club:Fact"]) = ("/club", "/club-checked", "age_over_18");
            (s[S + "Checks:club:DocType"], s[S + "Checks:club:Namespace"]) = ("org.club.1", "org.club");
        }

        // The bank is named for age_over_18, as before the club's check was added.
        Assert.Equal($"ZeroProofly:Service:Trust:Bank names age_over_18, which fits more than one fact that the checks ask for: {Eu} and {Clubs}. "
            + "Write in full each one that this issuer is trusted for.", Refusal(Club));
        // With the EU's list for the one, the bank would have been trusted for both.
        Assert.StartsWith("ZeroProofly:Service:Trust:Bank names age_over_18, which fits more than one fact", Refusal(s => { Club(s); s[S + "EuAgeList"] = "live"; }));

        // In full, the bank is trusted for the one that is named, and for no other.
        var settings = Read(s =>
        {
            Club(s);
            (s[S + "Trust:Bank"], s[V + "Issuers:Club"], s[S + "Trust:Club"]) = (Eu, "the club's text", Clubs);
        });
        Assert.Equal([MdocClaim.AgeOver18], settings.Trust["Bank"]);
        Assert.Equal([clubsFact], settings.Trust["Club"]);
        Assert.StartsWith("No issuer is trusted for age_over_18, which the check club asks for.", Refusal(s => { Club(s); s[S + "Trust:Bank"] = Eu; }));
        Assert.StartsWith("No issuer is trusted for age_over_18, which the check age asks for.", Refusal(s => { Club(s); s[S + "Trust:Bank"] = Clubs; }));

        // Both, when that is what is meant. Naming one twice changes nothing.
        settings = Read(s => { Club(s); s[S + "Trust:Bank"] = $"{Eu}, {Clubs} {Eu}"; });
        Assert.Equal([MdocClaim.AgeOver18, clubsFact], settings.Trust["Bank"]);

        // The full name works where the last part would do too. One that no check asks for is refused, as a last part is.
        Assert.Equal([MdocClaim.AgeOver18], Read(s => s[S + "Trust:Bank"] = Eu).Trust["Bank"]);
        foreach (var wrong in new[] { Clubs, "eu.europa.ec.av.1/age_over_18", "/eu.europa.ec.av.1/age_over_18", Eu.ToUpperInvariant(), Eu + "/", "eu.europa.ec.av.1/eu.europa.ec.av.1/age_over_65" })
        {
            // A long value is cut short in a message.
            var shown = wrong.Length <= 40 ? wrong : wrong[..40] + "…";
            Assert.Equal($"ZeroProofly:Service:Trust:Bank names {shown}, which no check asks for. The checks ask for: age_over_18. In full: {Eu}.", Refusal(s => s[S + "Trust:Bank"] = wrong));
        }
    }

    /// <summary>
    /// The parts of a fact's name may hold a slash, so names can be chosen whose full form is that of another fact, or another fact's last part. Such a
    /// name is refused too. It is never read as one of the two.
    /// </summary>
    [Theory]
    // One fact's full name is the other's last part.
    [InlineData("a", "b", "c", "x", "y", "a/b/c", "a/b/c", "a/b/c and x/y/a/b/c")]
    // The two have the same full name.
    [InlineData("a/b", "c", "x", "a", "b/c", "x", "a/b/c/x", "a/b/c/x and a/b/c/x")]
    public void A_full_name_that_fits_two_facts_is_refused_too(string docType, string space, string fact, string otherDocType, string otherSpace, string otherFact, string name, string both)
    {
        void Two(Dictionary<string, string?> s)
        {
            (s[S + "Checks:one:Path"], s[S + "Checks:one:Return"], s[S + "Checks:one:Fact"], s[S + "Checks:one:DocType"], s[S + "Checks:one:Namespace"]) = ("/one", "/one-checked", fact, docType, space);
            (s[S + "Checks:two:Path"], s[S + "Checks:two:Return"], s[S + "Checks:two:Fact"], s[S + "Checks:two:DocType"], s[S + "Checks:two:Namespace"]) = ("/two", "/two-checked", otherFact, otherDocType, otherSpace);
            s[S + "Trust:Bank"] = $"age_over_18 {name}";
        }
        Assert.Equal($"ZeroProofly:Service:Trust:Bank names {name}, which fits more than one fact that the checks ask for: {both}. Write in full each one that this issuer is trusted for.", Refusal(Two));
    }

    [Fact]
    public void No_check_at_all_is_refused()
    {
        var message = Refusal(s => { foreach (var name in s.Keys.Where(k => k.StartsWith(S + "Checks")).ToList()) s.Remove(name); });
        Assert.Equal("No check is set. Each one has ZeroProofly:Service:Checks:<a name>:Path, such as /age-check, ZeroProofly:Service:Checks:<a name>:Return, such as /age-checked, "
            + "and ZeroProofly:Service:Checks:<a name>:Fact, such as age_over_18.", message);
    }

    [Fact]
    public void A_fact_of_ones_own_has_names_without_spaces()
    {
        void Own(Dictionary<string, string?> s) => (s[S + "Checks:age:DocType"], s[S + "Checks:age:Namespace"], s[S + "Checks:age:Fact"], s[S + "Trust:Bank"]) = ("org.example.1", "org.example", "member", "member");
        Assert.Equal(new MdocClaim("org.example.1", "org.example", "member"), Read(Own).Checks[0].Fact);
        Assert.Equal(128, Read(s => { Own(s); s[S + "Checks:age:DocType"] = new string('d', 128); }).Checks[0].Fact.DocType.Length);

        foreach (var (name, value) in new[] { ("Fact", "a member"), ("DocType", "org.exämple.1"), ("Namespace", "org\texample"), ("DocType", new string('d', 129)), ("Fact", "member\u0000") })
        {
            Assert.Equal($"ZeroProofly:Service:Checks:age:{name} must be 1 to 128 letters, digits or signs, with no space.", Refusal(s => { Own(s); s[S + "Checks:age:" + name] = value; }));
        }
        // Nothing but ages comes from the EU's list.
        Assert.Equal("ZeroProofly:Service:EuAgeList is set, but no check asks for an age, such as age_over_18. The EU's issuers state nothing else.", Refusal(s => { Own(s); s[S + "EuAgeList"] = "live"; }));
        // An age under another document type is a fact of one's own, which the EU's list is not trusted for.
        Assert.StartsWith("No issuer is trusted for age_over_18, which the check age asks for. Name the fact in ZeroProofly:Service:Trust:<an issuer's name>.",
            Refusal(s => (s[S + "Checks:age:DocType"], s[S + "Checks:age:Namespace"], s[S + "Trust:Bank"], s[V + "Issuers:Bank"]) = ("org.example.1", "org.example", null, null)));
    }

    [Fact]
    public void A_value_in_a_message_is_cut_short()
    {
        var message = Refusal(s => s[S + "Proxies"] = new string('9', 500));
        Assert.Contains(new string('9', 40) + "…", message);
        Assert.DoesNotContain(new string('9', 41), message);
    }

    // The folder of secrets.

    [Fact]
    public void A_secrets_folder_that_is_named_must_be_there()
    {
        var folder = Directory.CreateTempSubdirectory("zeroproofly-secrets").FullName;
        try
        {
            IConfiguration With(string? path) => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [S + "SecretsFolder"] = path }).Build();
            Assert.Equal(folder, ServiceSettings.SecretsFolder(With(folder)));
            // A short name is shown whole. A long one is cut short, like any value in a message, and a name of several lines is shown on one.
            Assert.Equal("ZeroProofly:Service:SecretsFolder is /no/such/folder, which is not a folder that this program can see.",
                Assert.Throws<SettingException>(() => ServiceSettings.SecretsFolder(With("/no/such/folder"))).Message);
            var missing = Path.Combine(folder, new string('x', 60)); // Longer than what is shown, wherever this computer keeps its temporary folders.
            Assert.Equal($"ZeroProofly:Service:SecretsFolder is {missing[..40]}…, which is not a folder that this program can see.",
                Assert.Throws<SettingException>(() => ServiceSettings.SecretsFolder(With(missing))).Message);
            Assert.Equal("ZeroProofly:Service:SecretsFolder is no such  folder, which is not a folder that this program can see.",
                Assert.Throws<SettingException>(() => ServiceSettings.SecretsFolder(With("no such\r\nfolder"))).Message);
            // With none named, the usual one is used where it is there.
            Assert.Equal(Directory.Exists("/run/secrets") ? "/run/secrets" : null, ServiceSettings.SecretsFolder(With(null)));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    // What only the library can check. It runs in development here, so that no real proof checker is needed. The settings are the real ones.

    private static async Task<string> BuildRefusalAsync(Action<Dictionary<string, string?>> change)
    {
        var settings = World.Settings(await World.BankText.Value);
        change(settings);
        var refusal = Assert.ThrowsAny<Exception>(() => ServiceApp.Build(World.Args(settings), new BuildOptions { Listen = IPAddress.Loopback, SettingsOnly = true }));
        Assert.True(refusal is SettingException or InvalidOperationException, refusal.ToString());
        foreach (var secret in new[] { settings[S + "Secret"]!, World.ShopKey.Key }) Assert.DoesNotContain(secret, refusal.Message);
        return refusal.Message;
    }

    [Theory]
    [InlineData("http://shop.example")]
    [InlineData("https://shop.example/")]
    [InlineData("https://shop.example/shop")]
    [InlineData("https://Shop.example")]
    [InlineData("shop.example")]
    [InlineData("https://shop.example?x=1")]
    [InlineData("https://user@shop.example")]
    public async Task An_address_that_is_not_the_sites_own_is_refused(string address) =>
        Assert.Equal("ZeroProofly:Service:Address is not allowed. The address must be like https://shop.example, in lower case, with no path, final slash or final dot.", await BuildRefusalAsync(s => s[S + "Address"] = address));

    /// <summary>The return path comes from the settings only. One that leaves the site stops the service, as section 14 says.</summary>
    [Theory]
    [InlineData("Return", "https://evil.example/")]
    [InlineData("Return", "//evil.example")]
    [InlineData("Return", "/\\evil.example")]
    [InlineData("Return", "age-checked")]
    [InlineData("Return", "/age-checked?next=/")]
    [InlineData("Return", "/age-checked#top")]
    [InlineData("Return", "/age checked")]
    [InlineData("Return", "/zeroproofly/return")]
    [InlineData("Return", "/age-check")] // The check itself.
    [InlineData("Return", "/age-check/done")]
    [InlineData("Path", "age-check")]
    [InlineData("Path", "/age-check/")]
    [InlineData("Path", "/zeroproofly/check")]
    [InlineData("Path", "/checks/{id}")]
    // What a browser, a proxy or the service's own routing reads as another path than the one that is written, or cannot read at all.
    [InlineData("Path", "/a//b")]
    [InlineData("Path", "/a%20b")]
    [InlineData("Path", "/x/../age")]
    [InlineData("Path", "/./age-check")]
    [InlineData("Return", "/x/../age-check")]
    [InlineData("Return", "/./zeroproofly/return")]
    [InlineData("Return", "/%61ge-check")]
    [InlineData("Return", "/%7aeroproofly/return")]
    [InlineData("Return", "/.//evil.example")]
    [InlineData("Return", "/a/..//evil.example")]
    public async Task A_path_that_is_not_allowed_is_refused_by_the_name_of_its_setting(string name, string path) =>
        Assert.StartsWith($"ZeroProofly:Service:Checks:age:{name} is not allowed. ", await BuildRefusalAsync(s => s[S + "Checks:age:" + name] = path));

    /// <summary>The private port has two addresses of its own, and answers 405 there to any method but GET. A check at one of them would take that answer away.</summary>
    [Theory]
    [InlineData("/health")]
    [InlineData("/Health")]
    [InlineData("/openapi.yaml")]
    [InlineData("/OpenAPI.yaml")]
    public void A_check_cannot_be_at_an_address_that_the_private_port_has(string path) =>
        Assert.Equal($"ZeroProofly:Service:Checks:age:Path is {path}, which the service's private port has for itself. Give the check another path.", Refusal(s => s[S + "Checks:age:Path"] = path));

    /// <summary>Two checks that get in each other's way. The refusal names the later of the two.</summary>
    [Theory]
    [InlineData("Return", "/discount-checked", "discount:Return")] // The other check's page.
    [InlineData("Path", "/discount", "discount:Path")] // The other check.
    [InlineData("Path", "/discount/age", "discount:Path")]
    [InlineData("Path", "/DISCOUNT", "discount:Path")]
    [InlineData("Path", "/discount-checked", "discount:Return")] // A check where the other check's page is.
    [InlineData("Return", "/discount/done", "discount:Path")]
    public async Task Two_checks_cannot_share_a_path_or_a_page(string name, string path, string refused)
    {
        var message = await BuildRefusalAsync(s => s[S + "Checks:age:" + name] = path);
        Assert.StartsWith($"ZeroProofly:Service:Checks:{refused} is not allowed. ", message);
        Assert.DoesNotContain("Parameter", message);
    }

    [Theory]
    [InlineData("c2hvcnQ=", "A secret is too short")]
    [InlineData("not base64 at all, but long enough to be a secret!!", "Give 1 or 2 secrets.")] // Each word would be a secret.
    [InlineData("not-base64-at-all-but-long-enough-to-be-a-secret!!", "A secret is not base64.")]
    public async Task A_secret_that_is_not_allowed_is_refused(string secret, string reason) =>
        Assert.StartsWith($"ZeroProofly:Service:Secret is not allowed. {reason}", await BuildRefusalAsync(s => s[S + "Secret"] = secret));

    [Fact]
    public async Task Three_secrets_or_the_same_one_twice_are_refused()
    {
        var secret = World.NewSecret();
        Assert.Equal("ZeroProofly:Service:Secret is not allowed. Give 1 or 2 secrets.", await BuildRefusalAsync(s => s[S + "Secret"] = $"{secret} {World.NewSecret()} {World.NewSecret()}"));
        Assert.Equal("ZeroProofly:Service:Secret is not allowed. The two secrets are the same.", await BuildRefusalAsync(s => s[S + "Secret"] = $"{secret} {secret}"));
    }

    [Fact]
    public async Task A_key_a_certificate_or_an_issuers_text_that_cannot_be_used_is_refused_by_the_name_of_its_setting()
    {
        const string Keys = "ZeroProofly:Verifier:Key and ZeroProofly:Verifier:Certificate cannot be used. ";
        var other = await Core.Keys.NewKey.ForVerifierAsync("other.example");
        Assert.StartsWith(Keys, await BuildRefusalAsync(s => s[V + "Certificate"] = other.Certificate)); // Not this key's certificate.
        Assert.Equal(Keys + "A certificate is for other.example, not shop.example.", await BuildRefusalAsync(s => (s[V + "Key"], s[V + "Certificate"]) = (other.Key, other.Certificate)));
        Assert.StartsWith(Keys, await BuildRefusalAsync(s => s[V + "Key"] = other.Key));
        Assert.StartsWith(Keys, await BuildRefusalAsync(s => s[V + "Key"] = World.ShopKey.Key[..^8]));
        Assert.StartsWith(Keys, await BuildRefusalAsync(s => s[V + "Certificate"] = "damaged"));

        Assert.StartsWith("ZeroProofly:Verifier:Issuers:Bank cannot be used. ", await BuildRefusalAsync(s => s[V + "Issuers:Bank"] = "not what an issuer gives"));
        var text = await World.BankText.Value;
        Assert.StartsWith("ZeroProofly:Verifier:Issuers:Bank cannot be used. ", await BuildRefusalAsync(s => s[V + "Issuers:Bank"] = text[..^12]));
        // Two names for one issuer would let it pass as another.
        Assert.Contains("Two of the trusted issuers have the same address.", await BuildRefusalAsync(s => (s[V + "Issuers:Twin"], s[S + "Trust:Twin"]) = (text, "age_over_18")));
    }

    /// <summary>The library allows pretend proofs and throwaway keys in development only. The service asks for the real things before it gets that far.</summary>
    [Fact]
    public void Outside_development_nothing_is_pretend()
    {
        var settings = World.Settings("the bank's text"); // Not read before the refusal.
        foreach (var missing in new[] { V + "Key", V + "Certificate", S + "Redis" })
        {
            var without = new Dictionary<string, string?>(settings) { [S + "Redis"] = "127.0.0.1:1" };
            without[missing] = null;
            foreach (var environment in new[] { "Production", "Staging", "development-like", "" })
            {
                var refusal = Assert.Throws<SettingException>(() => ServiceApp.Build(World.Args(without, environment), new BuildOptions { Listen = IPAddress.Loopback, SettingsOnly = true }));
                Assert.StartsWith($"{missing} is not set.", refusal.Message);
            }
        }
    }
}
