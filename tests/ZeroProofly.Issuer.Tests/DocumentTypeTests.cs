using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.Tests.Support;

namespace ZeroProofly.Issuer.Tests;

/// <summary>A proof does not say which document type it came from. So a key must only ever sign one, and an issuer has only one.</summary>
public class DocumentTypeTests
{
    private static readonly string AgeType = World.Over18.Claim.DocType, MemberType = World.Member.Claim.DocType;

    private static async Task<int> IssueAsync(World world, Fact? fact = null)
    {
        fact ??= world.Options.Facts[0];
        var wallet = await Wallet.ReadyAsync(world, fact);
        return (await wallet.SendCredentialAsync(await wallet.BodyAsync(1, fact))).Status;
    }

    [Fact]
    public void Two_document_types_do_not_start()
    {
        var world = new World();
        world.Options = world.Options with { Facts = [World.Over18, World.Member] };
        Assert.Contains("one document type", Assert.Throws<ArgumentException>(() => world.Issuer).Message);
        _ = new World().Issuer; // One type, two facts.
    }

    [Fact]
    public void A_name_too_long_for_the_circuits_does_not_start()
    {
        static World With(string id, string type) => World.For(Wallet.NewKey(), [Fact.Define(id, 1, type, "Test", Rule.IsTrue("member"))]);
        static string Type(int length) => "example." + new string('b', length - 10) + ".1";
        var fits = With(new string('a', 27), Type(64));
        Assert.Equal((64, 30), (fits.Options.Facts[0].Claim.Namespace.Length, fits.Options.Facts[0].Claim.Element.Length));
        _ = fits.Issuer;
        Assert.Contains("30 characters", Assert.Throws<ArgumentException>(() => With(new string('a', 28), Type(20)).Issuer).Message);
        Assert.Contains("64 characters", Assert.Throws<ArgumentException>(() => With("a", Type(65)).Issuer).Message);
    }

    /// <summary>Otherwise an operator could change the document type and keep the key, and everyone's old credentials would count as the new type.</summary>
    [Fact]
    public async Task Does_not_sign_a_type_that_a_certificate_does_not_name()
    {
        var world = new World();
        await world.Issuer.CheckReadyAsync(); // The control.
        var good = world.Keys.Keys[0];
        foreach (var keys in new KeySet[]
        {
            new([World.Certify(World.IssuerKey, MemberType)], []), new([good, World.Certify(Wallet.NewKey(), MemberType, 1)], []),
            new([good], [World.Certify(Wallet.NewKey(), MemberType, 1).CertificateDer]),
        })
        {
            world.Keys = keys;
            Assert.Contains("document type", (await Assert.ThrowsAsync<SigningKeyException>(() => world.Issuer.CheckReadyAsync())).Message);
            Assert.Equal(503, await IssueAsync(world));
        }
    }

    [Fact]
    public async Task A_health_check_names_a_key_of_a_strange_size()
    {
        var world = new World();
        world.Keys = new([new CertifiedKey(new StrangeKey(), World.Certificate)], []);
        await Assert.ThrowsAsync<SigningKeyException>(() => world.Issuer.CheckReadyAsync());
    }

    private sealed class StrangeKey : ISigningKey
    {
        public byte[] PublicKey => new byte[97];
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Task.FromResult(new byte[96]);
    }

    private readonly TestClock _storeClock = new(World.Start);
    private readonly InMemoryTransactionStore _store;
    private readonly SoftwareSigningKey _key = Wallet.NewKey();

    public DocumentTypeTests() => _store = new(_storeClock);

    /// <summary>A server that has just started, with the store that every server of this test shares.</summary>
    private World Started(Fact fact, ISigningKey? key = null, DateTimeOffset? at = null, int years = 1)
    {
        var world = World.For(key ?? _key, [fact], _store);
        world.Keys = new([World.Certify(key ?? _key, fact.Claim.DocType, years: years)], []);
        world.Clock.Now = at ?? World.Start;
        if (world.Clock.Now > _storeClock.Now) _storeClock.Now = world.Clock.Now;
        return world;
    }

    /// <summary>The certificates cannot show this once the old one is gone. Everyone's old credentials would then count as the new type.</summary>
    [Fact]
    public async Task Remembers_the_type_that_a_key_signed_across_restarts()
    {
        // A wrong setting that is noticed before anything is signed does not use up the key.
        await Started(World.Member).Issuer.CheckReadyAsync();
        var first = Started(World.Over18);
        Assert.Equal(200, await IssueAsync(first));
        Assert.Equal(200, await IssueAsync(first));
        await Started(World.Over18).Issuer.CheckReadyAsync();

        foreach (var id in new[] { World.IssuerId, "https://other.example" })
        {
            var other = Started(World.Member);
            other.Options = other.Options with { IssuerId = id };
            Assert.Contains($"has signed credentials of {AgeType}", (await Assert.ThrowsAsync<SigningKeyException>(() => other.Issuer.CheckReadyAsync())).Message);
        }
        Assert.Equal(503, await IssueAsync(Started(World.Member)));
        Assert.Equal(200, await IssueAsync(Started(World.Member, Wallet.NewKey()))); // The control.
    }

    /// <summary>Credentials last at most 12 weeks, so this must hold for at least that long after the last one.</summary>
    [Theory]
    [InlineData("2027-01-01T00:00:00Z")]
    [InlineData("2027-06-15T12:00:00Z")]
    [InlineData("2027-12-31T23:59:59Z")]
    public async Task Remembers_for_a_year_after_the_last_signature_whenever_that_was(string last)
    {
        var at = DateTimeOffset.Parse(last, System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(200, await IssueAsync(Started(World.Over18, years: 9)));
        Assert.Equal(200, await IssueAsync(Started(World.Over18, at: at, years: 9)));
        foreach (var later in new[] { at.AddDays(1), at.AddDays(12 * 7), at.AddDays(364) })
        {
            var other = Started(World.Member, at: later, years: 9);
            await Assert.ThrowsAsync<SigningKeyException>(() => other.Issuer.CheckReadyAsync());
            Assert.Equal(503, await IssueAsync(other));
        }
        Assert.Equal(200, await IssueAsync(Started(World.Member, at: at.AddYears(3), years: 9))); // The control: every credential ended long ago.
    }

    /// <summary>The store allows one owner five entries, and forgets a stopped user's. Neither may touch what is remembered about a key.</summary>
    [Fact]
    public async Task Many_years_of_one_key_and_a_stopped_user_change_nothing()
    {
        for (var year = 0; year < 12; year++)
        {
            var world = Started(World.Over18, at: World.Start.AddYears(year), years: 20);
            Assert.Equal(200, await IssueAsync(world));
            await world.Issuer.StopUserAsync(World.User);
            Assert.Equal(503, await IssueAsync(Started(World.Member, at: World.Start.AddYears(year), years: 20)));
        }
    }

    /// <summary>The first signature of a year adds an entry for the next. A server that is refused must not add one.</summary>
    [Fact]
    public async Task A_server_with_a_wrong_setting_does_not_stop_the_right_one()
    {
        Assert.Equal(200, await IssueAsync(Started(World.Over18, years: 9)));
        var newYear = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(503, await IssueAsync(Started(World.Member, at: newYear, years: 9)));
        Assert.Equal(200, await IssueAsync(Started(World.Over18, at: newYear, years: 9)));
        Assert.Equal(200, await IssueAsync(Started(World.Over18, at: newYear.AddYears(1), years: 9)));
    }

    /// <summary>One server issues its whole batch before each store call of the other in turn. The two must never both sign, even with clocks on different sides of New Year.</summary>
    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 10)]
    [InlineData(10, 0)]
    [InlineData(10, 10)]
    public async Task Two_servers_that_start_together_never_sign_two_types(int secondsA, int secondsB)
    {
        var beforeNewYear = new DateTimeOffset(2026, 12, 31, 23, 59, 55, TimeSpan.Zero);
        var (aWon, bWon) = (0, 0);
        for (var at = 1; ; at++)
        {
            var key = Wallet.NewKey();
            var (a, b) = (Started(World.Over18, key, beforeNewYear.AddSeconds(secondsA)), Started(World.Member, key, beforeNewYear.AddSeconds(secondsB)));
            // Each round is another user, because of the daily limit.
            foreach (var world in new[] { a, b }) world.Options = world.Options with { IssuerId = $"https://round{at}.example" };
            var walletA = await ReadyAsync(a);
            var walletB = await ReadyAsync(b);
            int? statusB = null;
            a.Store.Reset();
            a.Store.Before = async call => { if (call == at) statusB = await SendAsync(walletB, b); };
            var statusA = await SendAsync(walletA, a);
            if (statusB is null) break;
            Assert.Equal([200, 503], new[] { statusA, statusB.Value }.Order());
            if (statusA == 200) aWon++;
            else bWon++;
        }
        Assert.True(aWon > 0 && bWon > 0, $"{aWon} {bWon}"); // The rounds reached both sides of the claim.
    }

    [Fact]
    public async Task Many_servers_at_once_never_sign_two_types()
    {
        for (var round = 0; round < 15; round++)
        {
            var key = Wallet.NewKey();
            var servers = Enumerable.Range(0, 6).Select(i => Started(i % 2 == 0 ? World.Over18 : World.Member, key)).ToArray();
            foreach (var (server, i) in servers.Select((s, i) => (s, i))) server.Options = server.Options with { IssuerId = $"https://r{round}s{i}.example" };
            var wallets = new List<Wallet>();
            foreach (var server in servers) wallets.Add(await ReadyAsync(server));
            var statuses = await Task.WhenAll(servers.Select((s, i) => Task.Run(() => SendAsync(wallets[i], s))));
            var types = statuses.Select((status, i) => (status, i)).Where(r => r.status == 200).Select(r => r.i % 2).Distinct();
            Assert.Single(types);
        }
    }

    private static async Task<Wallet> ReadyAsync(World world) => await Wallet.ReadyAsync(world, world.Options.Facts[0]);
    private static async Task<int> SendAsync(Wallet wallet, World world) => (await wallet.SendCredentialAsync(await wallet.BodyAsync(1, world.Options.Facts[0]))).Status;
}
