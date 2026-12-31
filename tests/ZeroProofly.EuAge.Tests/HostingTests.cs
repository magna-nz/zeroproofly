using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.AspNetCore;
using ZeroProofly.Verifier.OpenId;

namespace ZeroProofly.EuAge.Tests;

/// <summary><c>TrustEuAgeList</c> in an app, beside the verifier's own issuers. The list comes from a pretend web.</summary>
public class HostingTests
{
    private static readonly NewKey Bank = NewKey.ForIssuerAsync("Bank", MdocClaim.AgeOver18.DocType).Result, Shop = NewKey.ForVerifierAsync("shop.example").Result;

    internal sealed class Logs : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _lines = [];
        /// <summary>The lines until now. The list is fetched in the background, which may log more at any moment.</summary>
        public string[] Lines => [.. _lines];
        public ILogger CreateLogger(string categoryName) => new Logger(this);
        public void Dispose() { }

        private sealed class Logger(Logs logs) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                logs._lines.Enqueue($"{logLevel}: {formatter(state, exception)}");
        }
    }

    /// <summary>A store that also keeps the list's history, as RedisTransactionStore does.</summary>
    private sealed class StoreWithHistory(ITransactionStore store, MemoryHistory history) : ITransactionStore, ITrustListHistory
    {
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) =>
            store.TryAddAsync(owner, key, value, expiresAt, ownerLimit, ct);
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => store.RemoveOwnerAsync(owner, ct);
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => store.GetAsync(key, ct);
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => store.TakeAsync(key, ct);
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => store.TryMarkUsedAsync(key, expiresAt, ct);
        public Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default) => history.KeepNewestAsync(listId, seen, ct);
    }

    private static (WebApplication App, Logs Logs, FakeWeb Web) Build(Action<VerifierSetup> verifier, bool ownIssuer = true, HttpStatusCode status = HttpStatusCode.OK, ITransactionStore? store = null,
        ITrustSource? ownSource = null, string environment = "Production")
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        var logs = new Logs();
        builder.Logging.ClearProviders().AddProvider(logs);
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ZeroProofly:Verifier:Key"] = Shop.Key, ["ZeroProofly:Verifier:Certificate"] = Shop.Certificate,
            ["ZeroProofly:Verifier:Issuers:Bank"] = new IssuerDescription("https://id.example", 2, [Convert.FromBase64String(Bank.Certificate)]).ToText(),
        });
        builder.Services.AddSingleton(store ?? new InMemoryTransactionStore());
        builder.Services.AddSingleton<TimeProvider>(new Clock(Lists.ReadAt));
        if (ownSource is not null) builder.Services.AddSingleton(ownSource);
        var web = new FakeWeb();
        web.Serve(EuAgeList.Test.Address.AbsoluteUri, Lists.Test, status);
        builder.Services.AddHttpClient(EuAgeSetup.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => web);
        builder.Services.AddZeroProoflyVerifier("https://shop.example", setup =>
        {
            if (ownIssuer) setup.Trust("Bank", MdocClaim.AgeOver18);
            setup.Proofs = _ => new PretendProofs();
            verifier(setup);
        });
        return (builder.Build(), logs, web);
    }

    /// <summary>The list is read in the background, so a test waits for it.</summary>
    private static async Task<TrustSnapshot> LoadedAsync(ITrustSource trust)
    {
        for (var i = 0; i < 200; i++)
        {
            try
            {
                var snapshot = await trust.GetAsync(TestContext.Current.CancellationToken);
                if (snapshot.AuthorityIssuers.Count > 0) return snapshot;
            }
            catch (TrustUnavailableException)
            {
                // Not read yet.
            }
            await Task.Delay(25, TestContext.Current.CancellationToken);
        }
        throw new TimeoutException("The list was not read.");
    }

    [Fact]
    public async Task The_eus_issuers_are_trusted_beside_the_sites_own_with_its_store_and_log()
    {
        var (app, logs, web) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, only: ["IS", "DK"], ages: [18, 21], refuseUnknownRevocation: true, blockAboveLimit: true));
        await using var _ = app;
        Assert.NotNull(app.Services.GetRequiredService<OpenIdVerifier>());
        var snapshot = await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());

        Assert.Equal("https://id.example", Assert.Single(snapshot.Issuers).Issuer.IssuerId);
        Assert.Equal(4, snapshot.AuthorityIssuers.Count);
        Assert.Contains(snapshot.AuthorityIssuers, i => i.IssuerId == "eu-av:IS:edacf96827f6dfc2");
        Assert.All(snapshot.AuthorityIssuers, i => Assert.Equal(2, i.AllowedClaims.Count));
        var checks = snapshot.AuthorityChecks!;
        Assert.Same(app.Services.GetRequiredService<ITransactionStore>(), checks.Store);
        Assert.IsType<CrlRevocationCheck>(checks.Revocation);
        Assert.Equal((true, true), (checks.RefuseUnknownRevocation, checks.BlockAboveLimit));
        checks.Warn("A test warning.");
        Assert.Contains("Warning: A test warning.", logs.Lines);
        Assert.Contains(EuAgeList.Test.Address.AbsoluteUri, web.Asked);
    }

    [Fact]
    public async Task By_default_it_follows_the_eus_defaults_and_warns_about_a_missing_history()
    {
        var (app, logs, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), ownIssuer: false);
        await using var _ = app;
        var snapshot = await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());
        Assert.Empty(snapshot.Issuers);
        Assert.Equal(11, snapshot.AuthorityIssuers.Count);
        Assert.All(snapshot.AuthorityIssuers, i => Assert.Equal(MdocClaim.AgeOver18, Assert.Single(i.AllowedClaims)));
        Assert.Equal((false, false), (snapshot.AuthorityChecks!.RefuseUnknownRevocation, snapshot.AuthorityChecks.BlockAboveLimit));
        Assert.Contains(logs.Lines, l => l.StartsWith("Warning:", StringComparison.Ordinal) && l.Contains("no history"));
    }

    public static TheoryData<string, string, bool> WhichLists => new()
    {
        { "test", "Production", true }, { "test", "Staging", true }, { "test", "Development", false },
        { "test with other signers", "Production", true }, { "test from another address", "Production", true },
        { "test from another address with other signers", "Production", true },
        { "live", "Production", false }, { "live with the test signer too", "Production", false },
    };

    /// <summary>The test list's issuers give credentials to anyone, so a site that uses it for real visitors must be told.</summary>
    [Theory]
    [MemberData(nameof(WhichLists))]
    public async Task The_test_list_gives_a_warning_outside_development(string which, string environment, bool warns)
    {
        var list = which switch
        {
            "test" => EuAgeList.Test,
            "test with other signers" => EuAgeList.Test with { Signers = EuAgeList.Live.Signers },
            "test from another address" => EuAgeList.Test with { Address = new Uri("https://mirror.example/av-tl.xml") },
            "test from another address with other signers" => EuAgeList.Test with { Address = new Uri("https://mirror.example/av-tl.xml"), Signers = EuAgeList.Live.Signers },
            "live" => EuAgeList.Live,
            "live with the test signer too" => EuAgeList.Live with { Signers = [.. EuAgeList.Live.Signers, .. EuAgeList.Test.Signers] },
            _ => throw new ArgumentOutOfRangeException(nameof(which)),
        };
        var (app, logs, _) = Build(verifier => verifier.TrustEuAgeList(list), environment: environment);
        await using var _ = app;
        Assert.NotNull(app.Services.GetRequiredService<OpenIdVerifier>());
        Assert.Equal(warns ? 1 : 0, logs.Lines.Count(l => l.StartsWith("Warning:", StringComparison.Ordinal) && l.Contains("anyone can pass the age check", StringComparison.Ordinal)));
    }

    /// <summary>A log that fails, as one that sends its lines elsewhere can.</summary>
    /// <param name="noLogger">Fails already when a logger is made for <see cref="EuAgeSetup"/>.</param>
    private sealed class FailingLog(bool noLogger) : ILoggerProvider, ILogger
    {
        private readonly ConcurrentQueue<string> _lines = [];
        public string[] Lines => [.. _lines];
        public ILogger CreateLogger(string categoryName) => noLogger && categoryName == typeof(EuAgeSetup).FullName ? throw new InvalidOperationException("No logger.") : this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            _lines.Enqueue(formatter(state, exception));
            throw new InvalidOperationException("The log failed.");
        }
        public void Dispose() { }
    }

    /// <summary>With every warning that is given at the start: no history, the test list, and a handler that may follow redirects.</summary>
    [Theory]
    [InlineData("works", false)]
    [InlineData("works", true)] // With a history, so that nothing else asks for the environment.
    [InlineData("fails", false)]
    [InlineData("no logger", false)]
    public async Task Neither_a_failing_log_nor_a_missing_environment_stops_the_app(string log, bool history)
    {
        var (failing, logs) = (new FailingLog(noLogger: log == "no logger"), new Logs());
        var services = new ServiceCollection();
        services.AddLogging(l => l.AddProvider(log == "works" ? logs : failing)).AddSingleton<IConfiguration>(new ConfigurationBuilder().Build()).AddSingleton<TimeProvider>(new Clock(Lists.ReadAt));
        var store = new InMemoryTransactionStore();
        services.AddSingleton<ITransactionStore>(history ? new StoreWithHistory(store, new MemoryHistory()) : store);
        services.AddHttpClient(EuAgeSetup.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new FakeWeb());
        services.AddZeroProoflyVerifier("https://shop.example", verifier => verifier.TrustEuAgeList(EuAgeList.Test));
        await using var app = services.BuildServiceProvider();

        Assert.NotNull(app.GetRequiredService<CombinedTrust>());
        var lines = log == "works" ? logs.Lines : failing.Lines;
        Assert.Equal(!history, lines.Any(l => l.Contains("has no history", StringComparison.Ordinal)));
        Assert.Contains(lines, l => l.Contains("anyone can pass the age check", StringComparison.Ordinal));
        Assert.Equal(log != "no logger", lines.Any(l => l.Contains("redirects cannot be turned off", StringComparison.Ordinal)));
    }

    /// <summary>A test may read the log while the app still writes to it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_log_can_be_read_while_it_is_written_to(bool fails)
    {
        var (logs, failing) = (new Logs(), new FailingLog(noLogger: false));
        void Write()
        {
            if (fails) Assert.Throws<InvalidOperationException>(() => failing.LogWarning("A line."));
            else logs.CreateLogger("test").LogWarning("A line.");
        }
        IEnumerable<string> Lines() => fails ? failing.Lines : logs.Lines;
        for (var i = 0; i < 3; i++) Write();
        foreach (var _ in Lines()) Write();
        Assert.Equal(6, Lines().Count());
    }

    [Fact]
    public async Task A_store_that_keeps_history_keeps_the_lists_sequence()
    {
        var history = new MemoryHistory();
        var (app, logs, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), store: new StoreWithHistory(new InMemoryTransactionStore(), history));
        await using var _ = app;
        await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());
        Assert.Equal(19, Assert.Single(history.Saved).Value.Sequence);
        Assert.DoesNotContain(logs.Lines, l => l.Contains("no history"));
    }

    [Fact]
    public async Task Without_the_list_the_sites_own_issuers_still_work_and_without_them_nothing_is_trusted()
    {
        var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), status: HttpStatusCode.InternalServerError);
        await using (app)
        {
            var snapshot = await app.Services.GetRequiredService<CombinedTrust>().GetAsync(TestContext.Current.CancellationToken);
            Assert.Single(snapshot.Issuers);
            Assert.Empty(snapshot.AuthorityIssuers);
        }

        var (alone, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), ownIssuer: false, status: HttpStatusCode.InternalServerError);
        await using (alone)
            await Assert.ThrowsAsync<TrustUnavailableException>(async () => await alone.Services.GetRequiredService<CombinedTrust>().GetAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public void It_can_be_called_once_with_countries_and_ages_that_are_allowed()
    {
        Assert.Throws<InvalidOperationException>(() => Build(verifier =>
        {
            verifier.TrustEuAgeList(EuAgeList.Test);
            verifier.TrustEuAgeList(EuAgeList.Live);
        }));
        Assert.Throws<ArgumentException>(() => Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, only: ["dk"])));
        Assert.Throws<ArgumentException>(() => Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, ages: [])));
        Assert.ThrowsAny<ArgumentException>(() => Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, maxAge: TimeSpan.FromMinutes(30))));
    }

    /// <summary>The shortest, which needs a shorter refresh than the usual hour.</summary>
    [Fact]
    public async Task A_maximum_age_of_one_hour_is_allowed()
    {
        var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, maxAge: TimeSpan.FromHours(1)));
        await using var _ = app;
        Assert.Equal(11, (await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>())).AuthorityIssuers.Count);
    }

    [Fact]
    public async Task Once_the_list_held_is_older_than_its_maximum_age_only_the_sites_own_issuers_work()
    {
        var (app, logs, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, maxAge: TimeSpan.FromHours(2)));
        await using var _ = app;
        var trust = app.Services.GetRequiredService<CombinedTrust>();
        Assert.Equal(11, (await LoadedAsync(trust)).AuthorityIssuers.Count);

        var clock = (Clock)app.Services.GetRequiredService<TimeProvider>();
        clock.Now = clock.Now.AddHours(3);
        var snapshot = await trust.GetAsync(TestContext.Current.CancellationToken);
        Assert.Single(snapshot.Issuers);
        Assert.Empty(snapshot.AuthorityIssuers);
        Assert.Contains(logs.Lines, l => l.StartsWith("Warning:", StringComparison.Ordinal) && l.Contains("until a fetch works", StringComparison.Ordinal));
    }

    /// <summary>The EU age app's real answer, from an issuer on the list. A stand-in says that the mathematics holds.</summary>
    private static Task<ProofResult> EuProofAsync(WebApplication app) =>
        new AnswerChecker(app.Services.GetRequiredService<CombinedTrust>(), new Clock(EuApp.AnsweredAt), new EuAppTests.Circuits())
            .CheckIsoAsync(ProofPolicy.Require(MdocClaim.AgeOver18), EuApp.Transcript, EuApp.Response, relayProtected: true, TestContext.Current.CancellationToken);

    /// <summary>Beside issuers of the site's own, an EU proof says that the list is the problem, and not that its issuer is not trusted.</summary>
    [Fact]
    public async Task An_eu_proof_is_refused_as_trust_unavailable_while_the_list_is_missing_or_too_old()
    {
        var (without, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), status: HttpStatusCode.InternalServerError);
        await using (without)
            Assert.Equal(ProofFailure.TrustUnavailable, (await EuProofAsync(without)).Failure);

        var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, maxAge: TimeSpan.FromHours(2)));
        await using var _ = app;
        await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());
        Assert.Equal(ProofFailure.None, (await EuProofAsync(app)).Failure); // (control)
        var clock = (Clock)app.Services.GetRequiredService<TimeProvider>();
        clock.Now = clock.Now.AddHours(3);
        var result = await EuProofAsync(app);
        Assert.Equal((ProofFailure.TrustUnavailable, 0), (result.Failure, result.Facts.Count));
    }

    /// <summary>The site takes only over 21 from the EU's issuers. So no list could make it trust one of them for over 18, and a later try would not help.</summary>
    [Fact]
    public async Task An_eu_proof_of_an_age_that_the_site_left_out_is_untrusted_with_and_without_the_list()
    {
        foreach (var status in new[] { HttpStatusCode.OK, HttpStatusCode.InternalServerError })
        {
            var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, ages: [21]), status: status);
            await using var _ = app;
            if (status == HttpStatusCode.OK) await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());
            Assert.Equal(ProofFailure.UntrustedIssuer, (await EuProofAsync(app)).Failure);
        }
    }

    /// <summary>(control) With the list, one that is not on it is still not trusted.</summary>
    [Fact]
    public async Task An_eu_proof_from_an_issuer_that_the_site_did_not_choose_is_untrusted()
    {
        var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test, only: ["DK"]));
        await using var _ = app;
        await LoadedAsync(app.Services.GetRequiredService<CombinedTrust>());
        Assert.Equal(ProofFailure.UntrustedIssuer, (await EuProofAsync(app)).Failure);
    }

    [Fact]
    public async Task A_site_without_it_is_unchanged()
    {
        var (app, _, web) = Build(_ => { });
        await using var _ = app;
        Assert.Null(app.Services.GetService<CombinedTrust>());
        Assert.NotNull(app.Services.GetRequiredService<OpenIdVerifier>());
        Assert.Empty(web.Asked);
    }

    /// <summary>Gives nothing until told to, as a list that is not read yet. Then issuers with an authority of its own.</summary>
    private sealed class LaterSource(TrustSnapshot later, bool ready = false) : ITrustSource
    {
        public int Asked;
        public bool Ready { get; set; } = ready;
        public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref Asked);
            return Ready ? ValueTask.FromResult(later) : throw new TrustUnavailableException("Not yet.");
        }
    }

    /// <summary>Not through StaticTrustSource, which would refuse issuers with an authority but no checks.</summary>
    private static TrustSnapshot WithAuthorities(bool issuers = true, bool checks = true) => new TrustSnapshot([], [])
    {
        AuthorityIssuers = issuers ? [new AuthorityIssuer("own-authority", new HashSet<MdocClaim> { MdocClaim.AgeOver18 }, [Certs.Authority().RawData])] : [],
        AuthorityChecks = checks ? new AuthorityChecks { Store = new InMemoryTransactionStore(), Warn = _ => { } } : null,
    };

    /// <summary>
    /// Two sets of checks for issuers with an authority cannot be merged, so the verifier must use one or the other. The app starts without waiting on the
    /// verifier's own source, and refuses at use, with a log that says why.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)] // AuthorityChecks only.
    [InlineData(true, false)] // Issuers with an authority, but no checks.
    public async Task A_site_whose_own_source_has_issuers_with_an_authority_starts_and_is_refused_at_use(bool issuers, bool checks)
    {
        var own = new LaterSource(WithAuthorities(issuers, checks), ready: true);
        var (app, logs, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), ownIssuer: false, ownSource: own);
        await using var _ = app;
        Assert.NotNull(app.Services.GetRequiredService<OpenIdVerifier>());
        Assert.Equal(0, own.Asked); // Not while the app starts.
        var trust = app.Services.GetRequiredService<CombinedTrust>();
        for (var i = 0; i < 2; i++)
        {
            var e = await Assert.ThrowsAsync<TrustUnavailableException>(async () => await trust.GetAsync(TestContext.Current.CancellationToken));
            Assert.Contains("TrustEuAgeList", e.Message);
        }
        Assert.Single(logs.Lines, l => l.StartsWith("Error:", StringComparison.Ordinal) && l.Contains("TrustEuAgeList", StringComparison.Ordinal));
    }

    [Fact]
    public async Task One_that_has_them_only_later_is_refused_then()
    {
        var own = new LaterSource(WithAuthorities());
        var (app, _, _) = Build(verifier => verifier.TrustEuAgeList(EuAgeList.Test), ownIssuer: false, ownSource: own);
        await using var _ = app;
        var trust = app.Services.GetRequiredService<CombinedTrust>();
        own.Ready = true;
        var e = await Assert.ThrowsAsync<TrustUnavailableException>(async () => await trust.GetAsync(TestContext.Current.CancellationToken));
        Assert.Contains("TrustEuAgeList", e.Message);
    }
}
