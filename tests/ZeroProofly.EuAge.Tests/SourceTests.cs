using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;

namespace ZeroProofly.EuAge.Tests;

public class SourceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static (FakeWeb Web, Clock Clock) Serving(EuAgeList list, byte[] xml)
    {
        var web = new FakeWeb();
        web.Serve(list.Address.AbsoluteUri, xml);
        return (web, new Clock(Lists.ReadAt));
    }

    [Fact]
    public async Task The_live_list_gives_one_issuer_for_denmarks_altid()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        var checks = Lists.Checks();
        using var source = Lists.Source(web, EuAgeList.Live, clock, checks);
        Assert.True(await source.RefreshAsync(Ct));
        var snapshot = await source.GetAsync(Ct);
        var issuer = Assert.Single(snapshot.AuthorityIssuers);
        Assert.Equal(("eu-av:DK:1dc89e870cddac99", MdocClaim.AgeOver18), (issuer.IssuerId, Assert.Single(issuer.AllowedClaims)));
        Assert.Empty(snapshot.Issuers);
        Assert.Same(checks, snapshot.AuthorityChecks);
    }

    [Fact]
    public async Task The_test_list_gives_its_issuers_and_leaves_out_none_that_could_sign()
    {
        var (web, clock) = Serving(EuAgeList.Test, Lists.Test);
        var warnings = new List<string>();
        using var source = Lists.Source(web, EuAgeList.Test, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        var ids = (await source.GetAsync(Ct)).AuthorityIssuers.Select(i => i.IssuerId).ToArray();
        // Ireland's two services hold a certificate and its renewal, with one key, so they are one issuer.
        Assert.Equal(11, ids.Length);
        Assert.Contains("eu-av:IE:072fc42e3480effb", ids);
        Assert.Contains("eu-av:IS:edacf96827f6dfc2", ids);
        Assert.Contains("eu-av:DK:1dc89e870cddac99", ids);
        Assert.All(ids, id => Assert.Matches("^eu-av:[A-Z]{2}:[0-9a-f]{16}$", id));
        Assert.Empty(warnings);
    }

    [Fact]
    public async Task Countries_and_ages_are_the_sites_choice()
    {
        var (web, clock) = Serving(EuAgeList.Test, Lists.Test);
        using var source = Lists.Source(web, EuAgeList.Test, clock, options: new EuAgeTrustOptions { Countries = ["DK", "FR"], Ages = [18, 21] });
        await source.RefreshAsync(Ct);
        var issuers = (await source.GetAsync(Ct)).AuthorityIssuers;
        Assert.Equal(5, issuers.Count);
        Assert.All(issuers, i => Assert.Matches("^eu-av:(DK|FR):", i.IssuerId));
        Assert.All(issuers, i => Assert.Equal(["age_over_18", "age_over_21"], i.AllowedClaims.Select(c => c.Element).Order()));
    }

    [Theory]
    [InlineData("dk")]
    [InlineData("DNK")]
    public void A_country_must_be_two_capital_letters(string country) =>
        Assert.Throws<ArgumentException>(() => new EuAgeTrustOptions { Countries = [country] });

    private sealed class OneWay(byte[] data) : MemoryStream(data)
    {
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    }

    /// <summary>Beyond what a timer can wait for, so it would never refresh.</summary>
    [Fact]
    public void The_refresh_is_one_minute_to_seven_days()
    {
        Assert.Equal(TimeSpan.FromDays(7), new EuAgeTrustOptions { RefreshAfter = TimeSpan.FromDays(7) }.RefreshAfter);
        Assert.Equal(TimeSpan.FromMinutes(1), new EuAgeTrustOptions { RefreshAfter = TimeSpan.FromMinutes(1) }.RefreshAfter);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EuAgeTrustOptions { RefreshAfter = TimeSpan.FromDays(7.01) });
        Assert.Throws<ArgumentOutOfRangeException>(() => new EuAgeTrustOptions { RefreshAfter = TimeSpan.FromSeconds(59) });
    }

    /// <summary>The list did not change, but a service on it is recognised from a time that has now come.</summary>
    [Fact]
    public async Task A_service_recognised_from_a_later_time_is_trusted_from_the_next_read_after_it()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList { Providers = [new("DK", "DK", new TestList.Service("Later", [anchor], Since: Lists.ReadAt.AddHours(1)))] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock);
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
        clock.Now = Lists.ReadAt.AddHours(2);
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Equal(anchor, Assert.Single(Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers).Anchors));
    }

    /// <summary>New signers, from the site or a new version of the package, must not let an older list back in.</summary>
    [Fact]
    public async Task The_history_is_kept_by_the_list_not_its_signers()
    {
        var history = new MemoryHistory();
        var list = new TestList { Sequence = 8 };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using (var first = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { History = history })) Assert.True(await first.RefreshAsync(Ct));

        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 7 }).Signed());
        var moreSigners = TestList.Ours with { Signers = [.. TestList.Ours.Signers, TestList.NewSigner("Another").RawData] };
        using var restarted = Lists.Source(web, moreSigners, clock, options: new EuAgeTrustOptions { History = history });
        Assert.False(await restarted.RefreshAsync(Ct));
        Assert.Single(history.Saved);

        // Another address, or another type, is another list, with its own history.
        var elsewhere = TestList.Ours with { Address = new Uri("https://elsewhere.example/av-tl.xml") };
        web.Serve(elsewhere.Address.AbsoluteUri, (list with { Sequence = 7 }).Signed());
        using (var other = Lists.Source(web, elsewhere, clock, options: new EuAgeTrustOptions { History = history })) Assert.True(await other.RefreshAsync(Ct));
        var otherType = TestList.Ours with { ListType = "https://list.example/another-type" };
        web.Serve(otherType.Address.AbsoluteUri, (list with { Sequence = 7, ListType = otherType.ListType }).Signed());
        using (var other = Lists.Source(web, otherType, clock, options: new EuAgeTrustOptions { History = history })) Assert.True(await other.RefreshAsync(Ct));
        Assert.Equal(3, history.Saved.Count);
    }

    /// <summary>A list that is refused while it is built is not recorded, in the history or in memory, as the newest seen.</summary>
    [Fact]
    public async Task A_list_that_cannot_be_built_is_not_recorded_as_the_newest()
    {
        var history = new MemoryHistory();
        var list = new TestList { Sequence = 8 };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { History = history });
        source.Building = _ => throw new MalformedEuAgeListException("Cannot be built.");
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Empty(history.Saved);

        source.Building = null;
        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 7 }).Signed());
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Equal(7, Assert.Single(history.Saved).Value.Sequence);
    }

    /// <summary>Two providers that list the same certificate first share its key, even one that cannot sign proofs. Both are left out.</summary>
    [Fact]
    public async Task Two_providers_that_list_the_same_unusable_certificate_first_are_left_out()
    {
        var rsa = Certs.SelfSigned("RSA", RSA.Create(2048)).RawData;
        var (one, two) = (Certs.Authority("One").RawData, Certs.Authority("Two").RawData);
        var list = new TestList { Providers = [TestList.One("DK", "First", rsa, one), TestList.One("DK", "Second", rsa, two), TestList.One("DK", "Third", Certs.Authority("Three").RawData)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock);
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task A_service_that_cannot_be_read_is_left_out_with_a_warning()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList { Providers = [new("DK", "DK", new TestList.Service("Good", [anchor]), new TestList.Service("Bad", [anchor]) { SinceText = "soon" })] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        var warnings = new List<string>();
        using var source = Lists.Source(web, TestList.Ours, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
        Assert.Contains(warnings, w => w.Contains("Service 2 of provider 1") && w.Contains("left out"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    public void An_age_must_be_1_to_99(int age) => Assert.Throws<ArgumentException>(() => new EuAgeTrustOptions { Ages = [age] });

    [Fact]
    public void A_list_needs_an_https_address_and_signers()
    {
        var web = new FakeWeb();
        var clock = new Clock(Lists.ReadAt);
        Assert.Throws<ArgumentException>(() => Lists.Source(web, EuAgeList.Live with { Address = new Uri("http://trust.tech.ec.europa.eu/av-tl.xml") }, clock));
        Assert.Throws<ArgumentException>(() => Lists.Source(web, EuAgeList.Live with { Signers = [] }, clock));
        Assert.Throws<ArgumentException>(() => Lists.Source(web, EuAgeList.Live with { Signers = [[1, 2, 3]] }, clock));
    }

    [Fact]
    public async Task Nothing_is_trusted_before_the_list_is_read()
    {
        var web = new FakeWeb();
        using var source = Lists.Source(web, EuAgeList.Live, new Clock(Lists.ReadAt));
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
        Assert.Empty(web.Asked); // Asking never fetches.
    }

    [Fact]
    public async Task The_last_good_list_is_kept_until_its_next_update_and_then_nothing_is_trusted()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        var warnings = new List<string>();
        using var source = Lists.Source(web, EuAgeList.Live, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, [], HttpStatusCode.ServiceUnavailable);
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Contains(warnings, w => w.Contains("503") && w.Contains("kept"));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);

        clock.Now = Lists.Time("2027-04-28T13:00:00Z");
        var e = await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
        Assert.Contains("2027-04-28", e.Message);
    }

    [Fact]
    public async Task A_redirect_is_refused()
    {
        var web = new FakeWeb();
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, _ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://attacker.example/av-tl.xml") } });
        using var source = Lists.Source(web, EuAgeList.Live, new Clock(Lists.ReadAt));
        Assert.False(await source.RefreshAsync(Ct));

        // A client that follows it reports the other address.
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, request => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(Lists.Live),
            RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://attacker.example/av-tl.xml"),
        });
        Assert.False(await source.RefreshAsync(Ct));
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    [Fact]
    public async Task A_list_that_is_too_large_is_refused_while_it_is_read()
    {
        var web = new FakeWeb();
        // A stream that cannot seek, so that there is no length header, and the limit is found only while reading.
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, _ =>
        {
            var content = new StreamContent(new OneWay(new byte[EuAgeListReader.MaxSize + 1]));
            Assert.Null(content.Headers.ContentLength);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        var warnings = new List<string>();
        using var source = Lists.Source(web, EuAgeList.Live, new Clock(Lists.ReadAt), Lists.Checks(warnings));
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Contains(warnings, w => w.Contains("larger"));
    }

    [Fact]
    public async Task An_older_list_or_another_with_the_same_sequence_is_refused()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList { Sequence = 8, Providers = [TestList.One("DK", "Kept", anchor)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        var warnings = new List<string>();
        using var source = Lists.Source(web, TestList.Ours, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));

        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 7, Providers = [TestList.One("DK", "Older", Certs.Authority().RawData)] }).Signed());
        Assert.False(await source.RefreshAsync(Ct));
        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Providers = [] }).Signed());
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Contains(warnings, w => w.Contains("older"));
        Assert.Contains(warnings, w => w.Contains("same sequence"));
        Assert.Equal(anchor, Assert.Single(Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers).Anchors));

        // (control) The same one signed again, and a newer one.
        web.Serve(TestList.Ours.Address.AbsoluteUri, list.Signed());
        Assert.True(await source.RefreshAsync(Ct));
        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 9, Providers = [] }).Signed());
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task The_history_keeps_the_sequence_through_a_restart()
    {
        var history = new MemoryHistory();
        var options = new EuAgeTrustOptions { History = history };
        var list = new TestList { Sequence = 8 };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using (var first = Lists.Source(web, TestList.Ours, clock, options: options)) Assert.True(await first.RefreshAsync(Ct));
        Assert.Equal(8, Assert.Single(history.Saved).Value.Sequence);

        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 7 }).Signed());
        using var restarted = Lists.Source(web, TestList.Ours, clock, options: options);
        Assert.False(await restarted.RefreshAsync(Ct));

        // A history that fails keeps a new list out.
        history.Failure = new IOException("down");
        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with { Sequence = 9 }).Signed());
        Assert.False(await restarted.RefreshAsync(Ct));
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await restarted.GetAsync(Ct));
    }

    [Fact]
    public async Task Entries_that_cannot_sign_proofs_are_left_out_with_a_warning()
    {
        var good = Certs.Authority("Good").RawData;
        var rsa = Certs.SelfSigned("RSA", RSA.Create(2048)).RawData;
        var shared = Certs.Authority("Shared");
        var sameKey = Certs.SelfSigned("Same key", shared.GetECDsaPrivateKey()).RawData;
        var list = new TestList
        {
            Providers =
            [
                TestList.One("DK", "Good", good),
                TestList.One("IT", "RSA only", rsa),
                TestList.One("FR", "Good and RSA", Certs.Authority("Also good").RawData, Certs.SelfSigned("Its own RSA", RSA.Create(2048)).RawData),
                TestList.One("ES", "Not a certificate", [1, 2, 3]),
                TestList.One("AT", "Shares a key", shared.RawData),
                TestList.One("IE", "With the same key", sameKey),
            ],
        };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        var warnings = new List<string>();
        using var source = Lists.Source(web, TestList.Ours, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        var issuers = (await source.GetAsync(Ct)).AuthorityIssuers;
        Assert.Equal(["DK", "FR"], issuers.Select(i => i.IssuerId.Split(':')[1]).Order());
        Assert.Single(issuers.Single(i => i.IssuerId.StartsWith("eu-av:FR:", StringComparison.Ordinal)).Anchors);
        Assert.Contains(warnings, w => w.Contains("\"RSA only\"") && w.Contains("none of its certificates"));
        Assert.Contains(warnings, w => w.Contains("\"Good and RSA\"") && w.Contains("P-256"));
        Assert.Contains(warnings, w => w.Contains("\"Not a certificate\""));
        Assert.Equal(2, warnings.Count(w => w.Contains("another provider on it has the same key")));

        // The same list again gives no new warnings.
        var count = warnings.Count;
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Equal(count, warnings.Count);
    }

    [Fact]
    public async Task Providers_that_share_a_key_are_left_out_whichever_countries_are_chosen()
    {
        var shared = Certs.Authority("Shared");
        var sameKey = Certs.SelfSigned("Same key", shared.GetECDsaPrivateKey()).RawData;
        var other = Certs.Authority("Other").RawData;
        var list = new TestList { Providers = [TestList.One("DK", "Shares a key", shared.RawData), TestList.One("FR", "With the same key", sameKey), TestList.One("DK", "Other", other)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        var warnings = new List<string>();
        using var source = Lists.Source(web, TestList.Ours, clock, Lists.Checks(warnings), new EuAgeTrustOptions { Countries = ["DK"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Equal(other, Assert.Single(Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers).Anchors));
        var warning = Assert.Single(warnings, w => w.Contains("another provider on it has the same key"));
        Assert.Contains("\"Shares a key\" of DK", warning);
    }

    /// <summary>All of a provider is left out, also its services with keys of their own.</summary>
    [Fact]
    public async Task A_provider_that_shares_one_key_is_left_out_whole()
    {
        var (a, b) = (Certs.Authority("A"), Certs.Authority("B").RawData);
        var sameAsA = Certs.SelfSigned("Same as A", a.GetECDsaPrivateKey()).RawData;
        var list = new TestList
        {
            Providers = [new("DK", "DK", new TestList.Service("On A", [a.RawData]), new TestList.Service("On B", [b])), TestList.One("FR", "Also on A", sameAsA)],
        };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { Countries = ["DK"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    /// <summary>A shared key counts even when the service's first certificate cannot be read.</summary>
    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 1, 2, 3 })]
    public async Task A_shared_key_after_a_first_certificate_that_cannot_be_read_counts(byte[] first)
    {
        var shared = Certs.Authority("Shared");
        var sameKey = Certs.SelfSigned("Same key", shared.GetECDsaPrivateKey()).RawData;
        var list = new TestList { Providers = [TestList.One("DK", "Unreadable first", first, shared.RawData), TestList.One("FR", "Same key", sameKey)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { Countries = ["FR"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    /// <summary>The first certificates are compared as listed, here one that cannot be read, before keys that differ.</summary>
    [Fact]
    public async Task Providers_that_list_the_same_first_certificate_are_left_out_even_with_other_keys()
    {
        byte[] first = [1, 2, 3];
        var list = new TestList { Providers = [TestList.One("DK", "First", first, Certs.Authority("One").RawData), TestList.One("FR", "Second", first, Certs.Authority("Two").RawData)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { Countries = ["FR"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task The_list_held_is_refused_once_it_was_last_fetched_longer_ago_than_its_maximum_age()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        var warnings = new List<string>();
        using var source = Lists.Source(web, EuAgeList.Live, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, [], HttpStatusCode.ServiceUnavailable);
        clock.Now = Lists.ReadAt.AddDays(7);
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);

        clock.Now = Lists.ReadAt.AddDays(7).AddMinutes(1);
        var e = await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
        Assert.Contains("last fetched", e.Message);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
        Assert.Single(warnings, w => w.Contains("until a fetch works")); // Once.

        // A fetch that works trusts it again.
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, Lists.Live);
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task The_same_list_fetched_again_counts_as_fetched_and_the_maximum_age_can_be_set()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        using var source = Lists.Source(web, EuAgeList.Live, clock, options: new EuAgeTrustOptions { MaxAge = TimeSpan.FromHours(2) });
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = Lists.ReadAt.AddHours(1.5);
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = Lists.ReadAt.AddHours(3);
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
        clock.Now = Lists.ReadAt.AddHours(3.6);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    [Fact]
    public async Task A_maximum_age_of_one_hour_holds_to_the_hour()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        using var source = Lists.Source(web, EuAgeList.Live, clock, options: new EuAgeTrustOptions { MaxAge = TimeSpan.FromHours(1), RefreshAfter = TimeSpan.FromMinutes(30) });
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = Lists.ReadAt.AddHours(1);
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
        clock.Now = Lists.ReadAt.AddHours(1).AddSeconds(1);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    /// <summary>The age is measured by the clock's timestamp, so setting the wall clock back does not make the list new again.</summary>
    [Fact]
    public async Task Setting_the_clock_back_does_not_make_an_old_list_new()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        using var source = Lists.Source(web, EuAgeList.Live, clock);
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = Lists.ReadAt.AddDays(8);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
        clock.Now = Lists.ReadAt;
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    [Fact]
    public async Task The_limit_is_reported_by_the_background_fetch_without_visitors()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        var warnings = new List<string>();
        using var source = Lists.Source(web, EuAgeList.Live, clock, Lists.Checks(warnings));
        Assert.True(await source.RefreshAsync(Ct));
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, [], HttpStatusCode.ServiceUnavailable);
        clock.Now = Lists.ReadAt.AddDays(7).AddMinutes(1);
        Assert.False(await source.RefreshAsync(Ct));
        Assert.False(await source.RefreshAsync(Ct));
        Assert.Single(warnings, w => w.Contains("until a fetch works"));
    }

    /// <summary>A history that is slow to answer does not make the list look newer than when it was fetched.</summary>
    [Fact]
    public async Task The_age_counts_from_when_the_download_finished()
    {
        var (web, clock) = Serving(EuAgeList.Live, Lists.Live);
        var history = new SlowHistory(clock, TimeSpan.FromMinutes(50));
        using var source = Lists.Source(web, EuAgeList.Live, clock, options: new EuAgeTrustOptions { MaxAge = TimeSpan.FromHours(1), RefreshAfter = TimeSpan.FromMinutes(30), History = history });
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = clock.Now.AddMinutes(15);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    private sealed class SlowHistory(Clock clock, TimeSpan takes) : ITrustListHistory
    {
        private readonly MemoryHistory _history = new();
        public Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default)
        {
            clock.Now = clock.Now.Add(takes);
            return _history.KeepNewestAsync(listId, seen, ct);
        }
    }

    [Fact]
    public void The_maximum_age_is_one_hour_to_thirty_days_and_longer_than_the_refresh()
    {
        Assert.Equal(TimeSpan.FromDays(7), new EuAgeTrustOptions().MaxAge);
        Assert.Equal(TimeSpan.FromHours(1), new EuAgeTrustOptions { MaxAge = TimeSpan.FromHours(1) }.MaxAge);
        Assert.Equal(TimeSpan.FromDays(30), new EuAgeTrustOptions { MaxAge = TimeSpan.FromDays(30) }.MaxAge);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EuAgeTrustOptions { MaxAge = TimeSpan.FromMinutes(59) });
        Assert.Throws<ArgumentOutOfRangeException>(() => new EuAgeTrustOptions { MaxAge = TimeSpan.FromDays(30.01) });
        var options = new EuAgeTrustOptions { RefreshAfter = TimeSpan.FromDays(7) };
        Assert.Throws<ArgumentException>(() => Lists.Source(new FakeWeb(), EuAgeList.Live, new Clock(Lists.ReadAt), options: options));
        using var _ = Lists.Source(new FakeWeb(), EuAgeList.Live, new Clock(Lists.ReadAt), options: options with { MaxAge = TimeSpan.FromDays(8) });
    }

    /// <summary>A key is the same however the certificate that holds it limits its use.</summary>
    [Fact]
    public async Task A_key_in_a_certificate_for_key_agreement_only_counts_as_shared()
    {
        var shared = Certs.Authority("Shared");
        var agreement = Certs.KeyAgreementOnly(shared.GetECDsaPrivateKey()!).RawData;
        var list = new TestList { Providers = [TestList.One("DK", "Signs", shared.RawData), TestList.One("FR", "Agrees", agreement, Certs.Authority("Own").RawData)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { Countries = ["DK"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task Two_rsa_certificates_with_one_key_count_as_shared()
    {
        using var rsa = RSA.Create(2048);
        var (one, two) = (Certs.SelfSigned("RSA one", rsa).RawData, Certs.SelfSigned("RSA two", rsa).RawData);
        Assert.NotEqual(one, two);
        var list = new TestList { Providers = [TestList.One("DK", "First", Certs.Authority("A").RawData, one), TestList.One("FR", "Second", Certs.Authority("B").RawData, two)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock, options: new EuAgeTrustOptions { Countries = ["DK"] });
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public void A_short_maximum_age_fetches_every_half_of_it()
    {
        Assert.Equal(TimeSpan.FromMinutes(30), EuAgeSetup.Options(null, null, TimeSpan.FromHours(1)).RefreshAfter);
        Assert.Equal(TimeSpan.FromMinutes(45), EuAgeSetup.Options(null, null, TimeSpan.FromMinutes(90)).RefreshAfter);
        Assert.Equal(TimeSpan.FromHours(1), EuAgeSetup.Options(null, null, null).RefreshAfter);
        Assert.Equal(TimeSpan.FromHours(1), EuAgeSetup.Options(null, null, TimeSpan.FromDays(30)).RefreshAfter);
    }

    /// <summary>A download that takes long does not make the list look older than it is.</summary>
    [Fact]
    public async Task The_age_counts_from_when_a_slow_download_finished()
    {
        var web = new FakeWeb();
        var clock = new Clock(Lists.ReadAt);
        web.Serve(EuAgeList.Live.Address.AbsoluteUri, _ =>
        {
            clock.Now = clock.Now.AddMinutes(50);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Lists.Live) };
        });
        using var source = Lists.Source(web, EuAgeList.Live, clock, options: new EuAgeTrustOptions { MaxAge = TimeSpan.FromHours(1), RefreshAfter = TimeSpan.FromMinutes(30) });
        Assert.True(await source.RefreshAsync(Ct));
        clock.Now = clock.Now.AddMinutes(15);
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
        clock.Now = clock.Now.AddMinutes(46);
        await Assert.ThrowsAsync<TrustUnavailableException>(async () => await source.GetAsync(Ct));
    }

    [Fact]
    public async Task Services_of_one_provider_with_the_same_certificate_or_key_are_one_issuer()
    {
        var (first, second, third) = (Certs.Authority("First"), Certs.Authority("Second"), Certs.Authority("Third"));
        var renewed = Certs.SelfSigned("Third renewed", third.GetECDsaPrivateKey()).RawData;
        var list = new TestList
        {
            Providers =
            [
                new("DK", "DK", new TestList.Service("One", [first.RawData]), new TestList.Service("Two", [first.RawData, second.RawData])),
                new("FR", "FR", new TestList.Service("Three", [third.RawData]), new TestList.Service("Three, renewed", [renewed])),
            ],
        };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock);
        Assert.True(await source.RefreshAsync(Ct));
        var issuers = (await source.GetAsync(Ct)).AuthorityIssuers;
        Assert.Equal([2, 2], issuers.Select(i => i.Anchors.Count));
    }

    [Fact]
    public async Task A_list_with_a_withdrawn_issuer_stops_trusting_it_at_the_next_read()
    {
        var anchor = Certs.Authority().RawData;
        var list = new TestList { Sequence = 8, Providers = [TestList.One("DK", "AltID", anchor)] };
        var (web, clock) = Serving(TestList.Ours, list.Signed());
        using var source = Lists.Source(web, TestList.Ours, clock);
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Single((await source.GetAsync(Ct)).AuthorityIssuers);
        web.Serve(TestList.Ours.Address.AbsoluteUri, (list with
        {
            Sequence = 9,
            Providers = [new("DK", "DK", new TestList.Service("AltID", [anchor], Status: "http://trust.tech.ec.europa.eu/lists/age-verification/service-status/withdrawn"))],
        }).Signed());
        Assert.True(await source.RefreshAsync(Ct));
        Assert.Empty((await source.GetAsync(Ct)).AuthorityIssuers);
    }

    [Fact]
    public async Task The_anchors_revocation_lists_are_fetched_after_the_list_is_read()
    {
        var authority = Certs.Authority(crl: "http://crl.example/ca.crl");
        var (web, clock) = Serving(TestList.Ours, new TestList { Providers = [TestList.One("DK", "AltID", authority.RawData)] }.Signed());
        web.Serve("http://crl.example/ca.crl", Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        using var revocation = new CrlRevocationCheck(web.Client(), clock, null, null, background: false);
        using var source = Lists.Source(web, TestList.Ours, clock, Lists.Checks(revocation: revocation));
        Assert.True(await source.RefreshAsync(Ct));
        Assert.DoesNotContain("http://crl.example/ca.crl", web.Asked);
        await revocation.RefreshAsync(Ct);
        Assert.Contains("http://crl.example/ca.crl", web.Asked);
        var signer = Certs.Signer(authority, crl: "http://crl.example/ca.crl");
        Assert.Equal(RevocationStatus.NotRevoked, await revocation.CheckAsync(signer.RawData, authority.RawData, Ct));
    }
}
