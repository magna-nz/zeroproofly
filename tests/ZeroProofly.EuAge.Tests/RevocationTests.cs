using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ZeroProofly.Core.Trust;
using ZeroProofly.EuAge.Tests.Support;

namespace ZeroProofly.EuAge.Tests;

/// <summary>Revocation lists of our own authorities. Nothing is fetched while a proof is checked.</summary>
public class RevocationTests
{
    private const string Address = "http://crl.example/ca.crl";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class World
    {
        public FakeWeb Web { get; } = new();
        public Clock Clock { get; } = new(Lists.ReadAt);
        public List<string> Warnings { get; } = [];
        public X509Certificate2 Authority { get; } = Certs.Authority(crl: Address);
        public CrlRevocationCheck Check { get; }

        public World() => Check = new CrlRevocationCheck(Web.Client(), Clock, null, m => { lock (Warnings) Warnings.Add(m); }, background: false);

        public X509Certificate2 Signer(string? crl = Address) => Certs.Signer(Authority, crl: crl);

        public void Serve(params X509Certificate2[] revoked) => Serve(TimeSpan.FromDays(7), revoked);

        /// <summary>A list issued an hour ago, current for <paramref name="valid"/> from now.</summary>
        public void Serve(TimeSpan valid, params X509Certificate2[] revoked) => Web.Serve(Address, Certs.Crl(Authority, Clock.Now.AddHours(-1), Clock.Now.Add(valid), revoked));

        public Task<RevocationStatus> StatusAsync(X509Certificate2 signer, X509Certificate2? issuer = null) => Check.CheckAsync(signer.RawData, (issuer ?? Authority).RawData, Ct);

        /// <summary>Asks once, which wants the list, then fetches, then asks again.</summary>
        public async Task<(RevocationStatus First, RevocationStatus Then)> CheckTwiceAsync(X509Certificate2 signer, X509Certificate2? issuer = null)
        {
            var asked = Web.Asked.Length;
            var first = await Check.CheckAsync(signer.RawData, (issuer ?? Authority).RawData, Ct);
            Assert.Equal(asked, Web.Asked.Length); // Not while a visitor waits.
            await Check.RefreshAsync(Ct);
            return (first, await Check.CheckAsync(signer.RawData, (issuer ?? Authority).RawData, Ct));
        }
    }

    [Fact]
    public async Task A_certificate_seen_first_is_unknown_and_its_list_is_fetched_after()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve();
        var status = await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct);
        Assert.Equal(RevocationStatus.Unknown, status);
        Assert.Empty(world.Web.Asked); // Not while a visitor waits.
        await world.Check.RefreshAsync(Ct);
        Assert.Equal([Address], world.Web.Asked);
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
        Assert.Empty(world.Warnings);
    }

    [Fact]
    public async Task A_revoked_certificate_is_revoked()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(world.Signer().RawData, world.Authority.RawData, Ct)); // (control)
    }

    [Fact]
    public async Task A_list_signed_by_another_key_is_not_used()
    {
        var world = new World();
        var signer = world.Signer();
        var impostor = Certs.Authority("Test CA");
        world.Web.Serve(Address, Certs.Crl(impostor, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Unknown), await world.CheckTwiceAsync(signer));
        Assert.Contains(world.Warnings, w => w.Contains(Address) && w.Contains("signature"));
    }

    [Fact]
    public async Task A_list_past_its_next_update_or_from_the_future_is_not_used()
    {
        var world = new World();
        var signer = world.Signer();
        world.Web.Serve(Address, Certs.Crl(world.Authority, Lists.ReadAt.AddDays(-8), Lists.ReadAt.AddDays(-1), signer));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Unknown), await world.CheckTwiceAsync(signer));
        Assert.Contains(world.Warnings, w => w.Contains("next update"));

        world.Clock.Now = world.Clock.Now.AddMinutes(10); // Tried again after a failure.
        world.Web.Serve(Address, Certs.Crl(world.Authority, world.Clock.Now.AddHours(1), world.Clock.Now.AddDays(7), signer));
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
        Assert.Contains(world.Warnings, w => w.Contains("future"));
    }

    [Fact]
    public async Task A_held_list_is_used_until_its_next_update_and_then_the_status_is_unknown()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve();
        Assert.Equal(RevocationStatus.NotRevoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Clock.Now = world.Clock.Now.AddHours(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
        Assert.Contains(world.Warnings, w => w.Contains("kept"));
        world.Clock.Now = Lists.ReadAt.AddDays(7);
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
    }

    /// <summary>Before the entry would be forgotten for want of use, so that the failing fetches are the ones tried.</summary>
    [Fact]
    public async Task A_list_past_its_next_update_can_still_say_revoked_but_not_not_revoked()
    {
        var world = new World();
        var (signer, other) = (world.Signer(), world.Signer());
        world.Serve(TimeSpan.FromDays(1), signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(other));
        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Clock.Now = Lists.ReadAt.AddDays(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("503") && w.Contains("kept"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(other));
    }

    [Fact]
    public async Task Any_list_held_from_the_issuer_that_names_a_certificate_makes_it_revoked()
    {
        const string other = "http://crl2.example/ca.crl";
        var world = new World();
        var (signer, elsewhere) = (world.Signer(), world.Signer(crl: other));
        world.Serve();
        world.Web.Serve(other, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), signer));
        await world.CheckTwiceAsync(elsewhere);
        // Even before its own list is fetched.
        Assert.Equal((RevocationStatus.Revoked, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(world.Signer())); // (control)
    }

    [Fact]
    public async Task A_certificate_on_hold_is_released_only_by_a_newer_current_list_from_its_own_address()
    {
        const string other = "http://crl2.example/ca.crl";
        var world = new World();
        var start = Lists.ReadAt;
        var signer = world.Signer(crl: $"{Address} {other}");
        world.Web.Serve(Address, Certs.HoldCrl(world.Authority, start.AddHours(-1), start.AddDays(1), signer));
        world.Web.Serve(other, Certs.Crl(world.Authority, start.AddHours(-1), start.AddDays(1)));
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);

        // A newer list from another address, and one from the same time at its own, leave it out.
        world.Clock.Now = start.AddHours(2);
        world.Web.Serve(Address, Certs.Crl(world.Authority, start.AddHours(-1), start.AddDays(1)));
        world.Web.Serve(other, Certs.Crl(world.Authority, start.AddHours(1), start.AddDays(1)));
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // A newer list for authorities only.
        world.Clock.Now = start.AddHours(4);
        world.Web.Serve(Address, Certs.LimitedCrl(world.Authority, start.AddHours(3), start.AddDays(1), onlyAuthorities: true));
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("covers fewer"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // A newer list that is past its next update once it has come.
        world.Clock.Now = start.AddHours(6);
        var late = Certs.Crl(world.Authority, start.AddHours(5), start.AddHours(6.5));
        world.Web.Serve(Address, _ =>
        {
            world.Clock.Now = start.AddHours(7);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(late) };
        });
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("next update was due"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // Fetches that fail, after the list held is past its next update.
        world.Clock.Now = start.AddDays(1).AddHours(2);
        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Web.Serve(other, [], HttpStatusCode.ServiceUnavailable);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // A newer current list from its own address releases it.
        world.Clock.Now = start.AddDays(1).AddHours(3);
        world.Serve();
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task A_certificate_that_names_no_list_is_revoked_if_a_list_held_from_its_issuer_names_it()
    {
        var world = new World();
        var (none, ldap) = (world.Signer(crl: null), world.Signer(crl: "ldap://crl.example/ca"));
        world.Serve(none, ldap);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(none));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(ldap));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(world.Signer(crl: null))); // (control)
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(world.Signer(crl: "ldap://crl.example/ca"))); // (control)
    }

    [Fact]
    public async Task The_lists_of_watched_certificates_are_kept_while_they_are_watched()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(TimeSpan.FromDays(1), signer);
        world.Check.Watch([world.Authority.RawData]);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Clock.Now = Lists.ReadAt.AddDays(10);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        world.Check.Watch([]);
        world.Clock.Now = Lists.ReadAt.AddDays(18);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task A_certificate_that_ends_in_the_year_9999_is_checked()
    {
        var world = new World();
        var signer = Certs.Signer(world.Authority, crl: Address, notAfter: new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero));
        world.Serve(signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
    }

    /// <summary>A refresh during an answer cannot mix the list held before with the one after.</summary>
    [Fact]
    public async Task One_answer_reads_the_lists_held_once()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(TimeSpan.FromDays(1));
        Assert.Equal(RevocationStatus.NotRevoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Clock.Now = Lists.ReadAt.AddDays(2);
        world.Serve(signer);
        var refreshed = false;
        world.Check.Answering = () =>
        {
            if (refreshed) return;
            refreshed = true;
            world.Check.RefreshAsync(Ct).Wait(Ct);
        };
        // The list held before says nothing current, and the one after says revoked. Neither says not revoked.
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(signer));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task A_certificate_without_its_issuers_address_finds_a_list_fetched_for_another()
    {
        var world = new World();
        var (listed, alone, fine) = (world.Signer(), world.Signer(crl: null), world.Signer(crl: null));
        world.Serve(alone);
        await world.CheckTwiceAsync(listed);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(alone.RawData, null, Ct));
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(fine.RawData, null, Ct)); // (control)
    }

    [Fact]
    public async Task A_list_held_for_another_distribution_point_does_not_say_not_revoked()
    {
        var world = new World();
        var signer = world.Signer();
        world.Web.Serve(Address, Certs.LimitedCrl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), point: "http://crl.example/other.crl"));
        Assert.Equal(RevocationStatus.Unknown, (await world.CheckTwiceAsync(signer)).Then);

        // (control) One for its own distribution point.
        var own = new World();
        var covered = own.Signer();
        own.Web.Serve(Address, Certs.LimitedCrl(own.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), point: Address));
        Assert.Equal(RevocationStatus.NotRevoked, (await own.CheckTwiceAsync(covered)).Then);
    }

    [Fact]
    public async Task A_list_limited_to_one_distribution_point_does_not_replace_one_for_all()
    {
        var world = new World();
        var signer = world.Signer();
        world.Web.Serve(Address, Certs.HoldCrl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), signer));
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Web.Serve(Address, Certs.LimitedCrl(world.Authority, Lists.ReadAt.AddHours(1), Lists.ReadAt.AddDays(7), point: Address));
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("covers fewer"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task At_most_four_versions_of_an_issuers_certificate_are_kept()
    {
        const string issuerAddress = "http://ca.example/issuer.cer";
        var world = new World();
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, world.Authority.RawData);
        world.Serve(listed);
        world.Check.Watch([listed.RawData]);
        await world.Check.RefreshAsync(Ct);
        for (var i = 1; i <= 6; i++)
        {
            world.Clock.Now = Lists.ReadAt.AddHours(2 * i);
            world.Web.Serve(issuerAddress, Certs.Renewed(world.Authority, crl: Address).RawData);
            await world.Check.RefreshAsync(Ct);
        }
        Assert.Equal(4, world.Check.IssuerVersions(issuerAddress));
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));
    }

    /// <summary>A list that becomes needed after the cleanup found it old, but before it is removed, is kept.</summary>
    [Fact]
    public async Task A_list_that_becomes_needed_while_the_cleanup_runs_is_kept()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        await world.CheckTwiceAsync(signer);
        world.Clock.Now = Lists.ReadAt.AddDays(8);
        world.Serve(signer);
        var watched = false;
        world.Check.Forgetting = () =>
        {
            if (watched) return;
            watched = true;
            world.Check.Watch([world.Signer(crl: null).RawData]); // Signed by the list's issuer.
        };
        await world.Check.RefreshAsync(Ct);
        world.Check.Forgetting = null;
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task A_list_that_is_past_its_next_update_when_it_would_be_stored_is_not_stored()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(TimeSpan.FromDays(1), signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Serve(TimeSpan.FromHours(1));
        var moved = false;
        world.Check.Storing = () =>
        {
            if (moved) return;
            moved = true;
            world.Clock.Now = world.Clock.Now.AddHours(2);
        };
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("next update was due"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    /// <summary>Asks for as many lists as the table holds, from as few other issuers as can.</summary>
    private static async Task<X509Certificate2[]> FillAsync(World world)
    {
        var authorities = Enumerable.Range(0, CrlRevocationCheck.MaxEntries / CrlRevocationCheck.MaxListsPerIssuer).Select(a => Certs.Authority($"Other {a}")).ToArray();
        foreach (var (a, authority) in authorities.Index())
            await world.Check.CheckAsync(Certs.Signer(authority, crl: Many(CrlRevocationCheck.MaxListsPerIssuer, $"other{a}")).RawData, authority.RawData, Ct);
        return authorities;
    }

    private static string Many(int count, string name) => string.Join(' ', Enumerable.Range(0, count).Select(i => $"http://crl.example/{name}-{i}.crl"));

    /// <summary>A certificate can name any number of addresses, and its issuer can serve a good list at each.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task One_issuer_cannot_fill_the_table_and_hide_that_anothers_certificate_is_revoked(bool severalNames)
    {
        var world = new World();
        var other = Certs.Authority("Other CA");
        // The same key, with its name written in another way each time.
        var others = severalNames ? new[] { other, Certs.Renewed(other, name: "OTHER CA"), Certs.Renewed(other, name: "other ca"), Certs.Renewed(other, name: "Other ca") } : [other];
        world.Check.Watch([world.Authority.RawData, .. others.Select(a => a.RawData)]);
        foreach (var (a, authority) in others.Index())
        {
            var addresses = Many(CrlRevocationCheck.MaxEntries, $"full{a}");
            var list = Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7));
            foreach (var address in addresses.Split(' ')) world.Web.Serve(address, list);
            await world.Check.CheckAsync(Certs.Signer(authority, crl: addresses).RawData, authority.RawData, Ct);
        }
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(CrlRevocationCheck.MaxListsPerIssuer, world.Web.Asked.Count(a => a.Contains("/full")));

        const string newAddress = "http://crl.example/new.crl";
        var signer = world.Signer(crl: newAddress);
        world.Web.Serve(newAddress, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), signer));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));
    }

    /// <summary>As SPEC.md section 4 says.</summary>
    [Fact]
    public void One_issuer_has_at_most_a_quarter_of_the_table() => Assert.Equal((50, 200), (CrlRevocationCheck.MaxListsPerIssuer, CrlRevocationCheck.MaxEntries));

    /// <summary>
    /// Four watched keys, each with as many lists as it may have, all of which gave a list, fill the table, and a watched key's lists are all needed.
    /// The key that holds the most then gives up a list beyond the ten of its that are kept, so a certificate of another issuer still gets its list.
    /// A key that holds one list fewer than another takes none of its, and a key that holds no more than the one asking keeps its lists.
    /// </summary>
    [Fact]
    public async Task Several_issuers_cannot_fill_the_table_together_and_hide_that_anothers_certificate_is_revoked()
    {
        var world = new World();
        var fillers = Enumerable.Range(0, CrlRevocationCheck.MaxEntries / CrlRevocationCheck.MaxListsPerIssuer).Select(a => Certs.Authority($"Filler {a}")).ToArray();
        var fillerSigners = new List<X509Certificate2>();
        foreach (var (a, authority) in fillers.Index())
        {
            var addresses = Many(CrlRevocationCheck.MaxListsPerIssuer, $"full{a}");
            var list = Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7));
            foreach (var address in addresses.Split(' ')) world.Web.Serve(address, list);
            fillerSigners.Add(Certs.Signer(authority, crl: addresses));
            await world.Check.CheckAsync(fillerSigners[a].RawData, authority.RawData, Ct);
        }
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(CrlRevocationCheck.MaxEntries, world.Web.Asked.Count(a => a.Contains("/full"))); // Every one gave a list.
        world.Check.Watch([world.Authority.RawData, .. fillers.Select(a => a.RawData)]); // As a verifier watches every anchor on the EU's list.

        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));

        // The filler that gave up a list holds one fewer than the others, and takes none of theirs back.
        var asked = world.Web.Asked.Length;
        foreach (var (a, authority) in fillers.Index())
            Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(fillerSigners[a].RawData, authority.RawData, Ct));
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(asked, world.Web.Asked.Length);

        // Another newcomer, with three lists, takes three more from the fillers, and not the one list that the authority above holds.
        var newcomer = Certs.Authority("Newcomer");
        var addressesOfNewcomer = Many(3, "newcomer");
        foreach (var address in addressesOfNewcomer.Split(' ')) world.Web.Serve(address, Certs.Crl(newcomer, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        var newcomerSigner = Certs.Signer(newcomer, crl: addressesOfNewcomer);
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.NotRevoked), await world.CheckTwiceAsync(newcomerSigner, newcomer));
        Assert.Equal(asked + 3, world.Web.Asked.Length); // Each of the three got a list of its own, not one of the other two's places.
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // Each filler now holds one list fewer. Asking again gets it no more, as no key holds two more than it does, and its other lists still answer.
        asked = world.Web.Asked.Length;
        foreach (var (a, authority) in fillers.Index())
            Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(fillerSigners[a].RawData, authority.RawData, Ct));
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(asked, world.Web.Asked.Length); // Nothing was pushed out, so nothing is fetched again.
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(newcomerSigner, newcomer));
    }

    /// <summary>A list that names a certificate is evidence, so one that names none is given up first, even if it was asked for more recently.</summary>
    [Fact]
    public async Task A_list_that_names_a_certificate_is_given_up_after_those_that_name_none()
    {
        const string empty = "http://crl.example/empty.crl";
        var world = new World();
        var signer = Certs.Signer(world.Authority, crl: $"{Address} {empty}");
        world.Serve(signer); // Names it at Address.
        world.Web.Serve(empty, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7))); // Names nothing.
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));

        // The rest of the table: keys with two lists each, like ours, that name nothing, all asked for later than ours.
        world.Clock.Now = Lists.ReadAt.AddMinutes(1);
        for (var k = 0; k < (CrlRevocationCheck.MaxEntries - 2) / 2; k++)
        {
            var other = Certs.Authority($"Other {k}");
            var addresses = Many(2, $"other{k}");
            foreach (var address in addresses.Split(' ')) world.Web.Serve(address, Certs.Crl(other, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
            await world.Check.CheckAsync(Certs.Signer(other, crl: addresses).RawData, other.RawData, Ct);
        }
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(CrlRevocationCheck.MaxEntries, world.Web.Asked.Length);

        // A newcomer takes a list from a key with two. Ours is asked for least recently, but the list that names the certificate is not the one given up.
        world.Clock.Now = Lists.ReadAt.AddMinutes(2);
        var newcomer = Certs.Authority("Newcomer");
        world.Web.Serve("http://crl.example/newcomer.crl", Certs.Crl(newcomer, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.NotRevoked), await world.CheckTwiceAsync(Certs.Signer(newcomer, crl: "http://crl.example/newcomer.crl"), newcomer));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
        Assert.Contains(world.Web.Asked, a => a == "http://crl.example/newcomer.crl");
        Assert.Equal(1, world.Web.Asked.Count(a => a == Address)); // Still held, never fetched again.
    }

    /// <summary>One key counts once, also if its point is written compressed in one certificate and not in another.</summary>
    [Fact]
    public async Task An_issuer_whose_key_is_written_in_two_ways_has_no_more_lists()
    {
        var world = new World();
        var (plain, compressed) = Certs.TwoEncodings();
        foreach (var (i, issuer) in new[] { plain, compressed }.Index())
        {
            var at = $"http://ca.example/{i}.cer";
            world.Web.Serve(at, issuer.RawData);
            var addresses = Many(CrlRevocationCheck.MaxListsPerIssuer, $"key{i}");
            foreach (var address in addresses.Split(' ')) world.Web.Serve(address, Certs.LimitedCrl(plain, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
            await world.Check.CheckAsync(Certs.Signer(plain, crl: addresses, issuerAt: at).RawData, null, Ct);
        }
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(2, world.Web.Asked.Count(a => a.EndsWith(".cer")));
        Assert.Equal(CrlRevocationCheck.MaxListsPerIssuer, world.Web.Asked.Count(a => a.EndsWith(".crl")));
    }

    [Fact]
    public async Task A_needed_list_that_gave_nothing_yet_stays_when_its_issuer_has_as_many_as_it_may()
    {
        var world = new World();
        world.Check.Watch([world.Authority.RawData]);
        await world.Check.RefreshAsync(Ct); // Its list is not there yet.
        world.Clock.Now = Lists.ReadAt.AddMinutes(1);
        var signer = world.Signer(crl: Many(CrlRevocationCheck.MaxListsPerIssuer, "missing"));
        await world.CheckTwiceAsync(signer);
        var asked = world.Web.Asked.Length;
        Assert.Equal(1 + CrlRevocationCheck.MaxListsPerIssuer - 1, asked); // The authority's own, and all but one of the others.

        // The one without room takes no other's place, which would then be fetched again at each answer.
        world.Clock.Now = Lists.ReadAt.AddMinutes(2);
        await world.CheckTwiceAsync(signer);
        Assert.Equal(asked, world.Web.Asked.Length);

        world.Clock.Now = Lists.ReadAt.AddMinutes(10);
        world.Serve(signer);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task A_list_that_is_about_to_be_stored_stays_when_its_issuer_asks_for_more()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        await world.StatusAsync(signer);
        await world.StatusAsync(world.Signer(crl: Many(CrlRevocationCheck.MaxListsPerIssuer - 1, "missing")));
        world.Clock.Now = Lists.ReadAt.AddSeconds(1);
        var asked = false;
        world.Check.Storing = () =>
        {
            asked = true;
            world.StatusAsync(world.Signer(crl: Many(CrlRevocationCheck.MaxListsPerIssuer, "more"))).Wait(Ct);
        };
        await world.Check.RefreshAsync(Ct);
        Assert.True(asked);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    /// <summary>Such as a server whose clock was wrong when it started, and was then corrected.</summary>
    [Theory]
    [InlineData(3)] // The list is still current then, so it is fetched.
    [InlineData(365)] // The list has ended then, so the fetch fails.
    public async Task A_clock_that_was_ahead_and_is_set_back_does_not_stop_the_fetches(int daysAhead)
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve();
        world.Check.Watch([world.Authority.RawData]); // So that it is not forgotten.
        Assert.Equal(RevocationStatus.NotRevoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Clock.Now = Lists.ReadAt.AddDays(daysAhead);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(2, world.Web.Asked.Length);

        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Serve(signer);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
        // And as often as before, not at every refresh.
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(3, world.Web.Asked.Length);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(365)]
    public async Task Nor_does_it_stop_the_fetches_of_an_issuers_certificate(int daysAhead)
    {
        const string at = "http://ca.example/ca.cer";
        var world = new World();
        var signer = Certs.Signer(world.Authority, crl: Address, issuerAt: at);
        world.Check.Watch([signer.RawData]); // So that it is not forgotten.
        world.Clock.Now = Lists.ReadAt.AddDays(daysAhead);
        await world.Check.RefreshAsync(Ct); // Not there yet.
        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Web.Serve(at, world.Authority.RawData);
        world.Serve(signer);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, null, Ct));
        Assert.Equal(2, world.Web.Asked.Count(a => a == at));
    }

    [Fact]
    public async Task What_is_fetched_after_the_clock_is_set_right_during_a_refresh_is_not_fetched_again_at_once()
    {
        const string at = "http://ca.example/ca.cer";
        var world = new World();
        var signer = Certs.Signer(world.Authority, crl: Address, issuerAt: at);
        world.Serve();
        world.Web.Serve(at, _ =>
        {
            world.Clock.Now = Lists.ReadAt.AddMinutes(1);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(world.Authority.RawData) };
        });
        await world.Check.CheckAsync(signer.RawData, null, Ct);
        world.Clock.Now = Lists.ReadAt.AddDays(3);
        await world.Check.RefreshAsync(Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(1, world.Web.Asked.Count(a => a == Address));
    }

    [Fact]
    public async Task A_list_first_asked_for_after_a_slow_clock_is_set_right_during_a_refresh_is_fetched()
    {
        const string at = "http://ca.example/ca.cer";
        var world = new World();
        var signer = Certs.Signer(world.Authority, crl: Address, issuerAt: at);
        world.Serve(signer);
        world.Web.Serve(at, _ =>
        {
            world.Clock.Now = Lists.ReadAt;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(world.Authority.RawData) };
        });
        world.Clock.Now = Lists.ReadAt.AddDays(-10);
        await world.Check.CheckAsync(signer.RawData, null, Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(Address, world.Web.Asked);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, null, Ct));
    }

    private const string ListsExtension = "2.5.29.31", IssuersExtension = "1.3.6.1.5.5.7.1.1";

    private static X509Extension Unreadable(string oid) => new(oid, [0x30, 0x03, 0x02, 0x01, 0x01], false);

    /// <summary>The verifier accepts such an authority, as the extension is not critical. The EU's own test authority has one that cannot be read.</summary>
    [Theory]
    [InlineData(ListsExtension)]
    [InlineData(IssuersExtension)]
    public async Task An_authority_that_cannot_be_checked_does_not_hide_that_its_certificate_is_revoked(string unreadable)
    {
        var world = new World();
        var authority = Certs.Authority("Middle", crl: unreadable == ListsExtension ? null : "http://crl.example/root.crl", signedBy: Certs.Authority("Root"), extra: Unreadable(unreadable));
        var (revoked, fine) = (Certs.Signer(authority, crl: Address), Certs.Signer(authority, crl: Address));
        world.Web.Serve(Address, Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), revoked));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(revoked, authority));
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(fine.RawData, authority.RawData, Ct)); // Nobody knows whether the authority is.
    }

    [Fact]
    public async Task A_damaged_list_is_refused_and_the_one_held_is_kept()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Web.Serve(Address, Certs.DamagedCrl(world.Authority, Lists.ReadAt.AddHours(1), Lists.ReadAt.AddDays(7)));
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Warnings, w => w.Contains("the one held is kept"));
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    [Fact]
    public async Task What_is_not_a_certificate_does_not_hide_that_its_authority_is_revoked()
    {
        var world = new World();
        var authority = Certs.Authority("Middle", crl: Address, signedBy: world.Authority);
        world.Serve(authority);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync([1, 2, 3], authority.RawData, Ct));
    }

    [Fact]
    public async Task A_certificate_whose_lists_addresses_cannot_be_read_is_revoked_if_a_list_held_from_its_issuer_names_it()
    {
        var world = new World();
        var (named, other) = (Certs.Signer(world.Authority, extra: Unreadable(ListsExtension)), Certs.Signer(world.Authority, extra: Unreadable(ListsExtension)));
        world.Serve(named);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(named));
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(other));
    }

    [Fact]
    public async Task What_is_not_an_authority_does_not_hide_that_its_certificate_is_revoked()
    {
        var world = new World();
        var (named, other) = (world.Signer(), world.Signer());
        world.Serve(named);
        await world.CheckTwiceAsync(other);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, [1, 2, 3], Ct));
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(other.RawData, [1, 2, 3], Ct));
    }

    /// <summary>Such as after a renewal. BouncyCastle compares names without their case, and so does the check of a list's issuer.</summary>
    [Fact]
    public async Task A_list_held_from_an_issuer_counts_when_its_name_is_written_in_another_way()
    {
        var world = new World();
        var renewed = Certs.Renewed(world.Authority, name: "TEST CA");
        var (named, other) = (Certs.Signer(renewed), Certs.Signer(renewed));
        world.Serve(named);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(named, renewed));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(other, renewed)); // (control)
        // Another name with the same key is another issuer, whose serials are its own.
        var stranger = Certs.Renewed(world.Authority, name: "Another CA");
        var same = Certs.Signer(stranger, serial: named.SerialNumberBytes.ToArray());
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(same, stranger));
    }

    /// <summary>
    /// Anyone can make a key with another's point, by choosing the curve's generator (as in CVE-2020-0601). A listed certificate can name such an issuer
    /// by its address. It is another issuer, so it neither revokes the real one's certificates, nor takes the places of its lists.
    /// </summary>
    [Theory]
    [InlineData(false)] // Its own list names the real one's certificate.
    [InlineData(true)] // It asks for the real one's list first, and for as many others as an issuer may have.
    public async Task An_issuer_with_anothers_name_and_point_on_another_curve_is_another_issuer(bool takesPlaces)
    {
        const string at = "http://ca.example/copy.cer", list = "http://crl.example/copy.crl";
        var world = new World();
        var copy = new Certs.SamePoint(world.Authority);
        var (revoked, fine) = (world.Signer(), world.Signer());
        world.Web.Serve(at, copy.Certificate());
        world.Web.Serve(list, copy.Crl(Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), fine));
        world.Serve(revoked);
        var listed = copy.Signer(takesPlaces ? $"{Address} {Many(CrlRevocationCheck.MaxListsPerIssuer, "copy")}" : list, at);
        await world.Check.CheckAsync(listed, null, Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(takesPlaces ? Address : list, world.Web.Asked); // The copy's certificate was accepted as the issuer of what it signed.
        Assert.Equal(takesPlaces ? RevocationStatus.Unknown : RevocationStatus.NotRevoked, await world.Check.CheckAsync(listed, null, Ct));

        await world.CheckTwiceAsync(revoked);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(revoked));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(fine));
    }

    /// <summary>With as many lists as it may have, so that none is fetched for the other way of writing its key.</summary>
    [Fact]
    public async Task A_list_held_from_an_issuer_counts_when_its_key_is_written_in_another_way()
    {
        const string at = "http://ca.example/ca.cer";
        var world = new World();
        var (plain, compressed) = Certs.TwoEncodings();
        var addresses = Many(CrlRevocationCheck.MaxListsPerIssuer, "key");
        var (named, other) = (Certs.Signer(plain, crl: addresses, issuerAt: at), Certs.Signer(plain, crl: addresses, issuerAt: at));
        foreach (var address in addresses.Split(' ')) world.Web.Serve(address, Certs.LimitedCrl(plain, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), revoked: named));
        await world.CheckTwiceAsync(Certs.Signer(plain, crl: addresses), plain);
        world.Web.Serve(at, compressed.RawData);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, null, Ct));
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(at, world.Web.Asked);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, null, Ct));
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(other.RawData, null, Ct));
    }

    [Theory]
    [InlineData("1.2.3.4")] // A key of an unknown kind.
    [InlineData("1.2.840.10045.2.1")] // An elliptic curve key whose point is not one.
    public async Task A_watched_certificate_whose_key_cannot_be_read_does_not_stop_the_others(string kind)
    {
        var world = new World();
        var known = new PublicKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var request = new CertificateRequest(new X500DistinguishedName("CN=Odd key"), new PublicKey(new Oid(kind), known.EncodedParameters, new AsnEncodedData(new Oid(kind), new byte[] { 4, 1, 2, 3 })), HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        var odd = request.Create(world.Authority.SubjectName, X509SignatureGenerator.CreateForECDsa(world.Authority.GetECDsaPrivateKey()!), Certs.NotBefore, Certs.NotAfter, [1, 2, 3]);
        var signer = world.Signer();
        world.Serve(signer);
        world.Check.Watch([odd.RawData, world.Authority.RawData]);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    /// <summary>BouncyCastle throws when it compares this name with another: after the space is left out, # says that an encoding follows, which this is not.</summary>
    private const string OddName = " #zz";

    /// <summary>One such certificate on the EU's list must not stop the lists of every other issuer from being fetched.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_watched_certificate_whose_issuers_name_cannot_be_compared_does_not_stop_the_fetches(bool first)
    {
        const string at = "http://ca.example/ca.cer";
        var world = new World();
        var odd = Certs.Signer(Certs.Authority(OddName));
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: at);
        byte[][] watched = first ? [odd.RawData, listed.RawData] : [listed.RawData, odd.RawData];
        world.Web.Serve(at, world.Authority.RawData);
        world.Serve();
        world.Check.Watch(watched);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(listed.RawData, null, Ct));

        world.Clock.Now = Lists.ReadAt.AddHours(2);
        world.Serve(listed);
        world.Check.Watch(watched); // As each read of the EU's list does.
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));
    }

    [Fact]
    public async Task An_issuer_whose_name_cannot_be_compared_does_not_hide_a_revocation_and_its_own_lists_are_used()
    {
        const string oddList = "http://crl.example/odd.crl";
        var world = new World();
        var odd = Certs.Authority(OddName);
        var (revoked, fine) = (Certs.Signer(odd, crl: oddList), Certs.Signer(odd, crl: oddList));
        world.Web.Serve(oddList, Certs.Crl(odd, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), revoked));
        var named = world.Signer(crl: null);
        world.Serve(named);
        await world.StatusAsync(revoked, odd);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, null, Ct)); // Its issuer is looked for among those held.
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(revoked, odd));
        Assert.Equal(RevocationStatus.NotRevoked, await world.StatusAsync(fine, odd));
    }

    /// <summary>Two issuers with one key are told apart by their names, so the lists of both are looked at.</summary>
    [Fact]
    public async Task An_issuer_whose_name_cannot_be_compared_does_not_stop_the_answers_for_another_with_its_key()
    {
        const string oddList = "http://crl.example/odd.crl";
        var world = new World();
        var odd = Certs.Authority(OddName);
        var other = Certs.Renewed(odd, name: "Other CA");
        world.Web.Serve(oddList, Certs.Crl(odd, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        await world.CheckTwiceAsync(Certs.Signer(odd, crl: oddList), odd);
        world.Web.Serve(Address, Certs.Crl(other, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.NotRevoked), await world.CheckTwiceAsync(Certs.Signer(other, crl: Address), other));
    }

    [Fact]
    public async Task The_lists_of_an_issuer_with_an_rsa_key_are_used()
    {
        var world = new World();
        var request = new CertificateRequest("CN=RSA CA", RSA.Create(2048), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var authority = request.CreateSelfSigned(Certs.NotBefore, Certs.NotAfter);
        var signer = Certs.Signer(authority, crl: Address);
        world.Web.Serve(Address, Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), signer));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer, authority));
    }

    /// <summary>A listed certificate that is not an authority, so its issuer is looked for.</summary>
    [Fact]
    public async Task A_certificate_whose_issuers_address_cannot_be_read_is_revoked_if_a_list_held_from_its_issuer_names_it()
    {
        var world = new World();
        var named = Certs.Signer(world.Authority, crl: Address, extra: Unreadable(IssuersExtension));
        world.Serve(named);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, null, Ct));
    }

    [Fact]
    public async Task Lists_that_never_gave_anything_make_room_when_the_cache_is_full()
    {
        var world = new World();
        await FillAsync(world);
        await world.Check.RefreshAsync(Ct); // None of them is there.
        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));
    }

    [Fact]
    public async Task A_certificate_whose_issuers_address_cannot_be_read_is_left_unwatched_alone()
    {
        var world = new World();
        var bad = Certs.Signer(world.Authority, crl: Address, extra: new X509Extension("1.3.6.1.5.5.7.1.1", [0x30, 0x03, 0x02, 0x01, 0x01], false));
        var signer = world.Signer();
        world.Serve(TimeSpan.FromDays(1), signer);
        world.Check.Watch([bad.RawData, world.Authority.RawData]);
        Assert.Contains(world.Warnings, w => w.Contains("not watched"));
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));

        // The authority is still watched, so its list is kept.
        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Clock.Now = Lists.ReadAt.AddDays(10);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.StatusAsync(signer));
    }

    /// <summary>Its issuer's address gives nothing yet, but a list held from its issuer, found by name and key, names it.</summary>
    [Fact]
    public async Task A_certificate_whose_issuer_is_not_fetched_yet_finds_a_list_held_from_its_issuer()
    {
        var world = new World();
        var named = Certs.Signer(world.Authority, crl: Address, issuerAt: "http://ca.example/missing.cer");
        world.Serve(named);
        await world.CheckTwiceAsync(world.Signer());
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(named.RawData, null, Ct));
        var fine = Certs.Signer(world.Authority, crl: Address);
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(fine.RawData, null, Ct)); // (control)
    }

    [Fact]
    public void The_tables_hold_about_a_gigabyte_at_most() =>
        Assert.True((long)CrlRevocationCheck.MaxEntries * CrlRevocationCheck.MaxListSize <= 1L << 30);

    /// <summary>A full table makes room by what the background found needed, without checking signatures while a visitor waits.</summary>
    [Fact]
    public async Task Making_room_in_a_full_table_checks_no_signatures()
    {
        var world = new World();
        var others = await FillAsync(world);
        world.Check.Watch(others.Select(a => a.RawData)); // All of them are then needed.
        CrlRevocationCheck.Verified = 0;
        Assert.Equal(RevocationStatus.Unknown, await world.StatusAsync(world.Signer(crl: "http://crl.example/new.crl")));
        Assert.True(CrlRevocationCheck.Verified < 5, $"{CrlRevocationCheck.Verified} signatures were checked.");
    }

    [Fact]
    public async Task An_older_list_does_not_replace_a_newer_one()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Web.Serve(Address, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-5), Lists.ReadAt.AddDays(7)));
        world.Clock.Now = world.Clock.Now.AddHours(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
        Assert.Contains(world.Warnings, w => w.Contains("older"));
    }

    [Fact]
    public async Task A_list_that_is_too_large_is_not_used()
    {
        var world = new World();
        var signer = world.Signer();
        world.Web.Serve(Address, new byte[CrlRevocationCheck.MaxListSize + 1]);
        Assert.Equal(RevocationStatus.Unknown, (await world.CheckTwiceAsync(signer)).Then);
        Assert.Contains(world.Warnings, w => w.Contains("larger"));
    }

    [Fact]
    public async Task A_certificate_that_names_no_list_is_not_revoked_and_one_that_names_only_another_kind_is_unknown()
    {
        var world = new World();
        Assert.Equal(RevocationStatus.NotRevoked, await world.Check.CheckAsync(world.Signer(crl: null).RawData, world.Authority.RawData, Ct));
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(world.Signer(crl: "ldap://crl.example/ca").RawData, world.Authority.RawData, Ct));
        await world.Check.RefreshAsync(Ct);
        Assert.DoesNotContain(world.Web.Asked, a => a.StartsWith("ldap", StringComparison.Ordinal));
    }

    [Fact]
    public async Task What_is_not_a_certificate_is_unknown()
    {
        var world = new World();
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync([1, 2, 3], null, Ct));
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(world.Signer().RawData, [1, 2, 3], Ct));
    }

    /// <summary>As Denmark's: the listed certificate is not an authority, and its list comes from the authority that issued it.</summary>
    [Fact]
    public async Task A_listed_certificate_that_is_not_an_authority_is_checked_with_its_issuers_list()
    {
        const string issuerAddress = "http://ca.example/issuer.cer";
        var world = new World();
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, world.Authority.RawData);
        world.Serve(listed);
        world.Check.Watch([listed.RawData]);
        await world.Check.RefreshAsync(Ct); // The issuer.
        await world.Check.RefreshAsync(Ct); // Its list.
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));
        Assert.Equal([issuerAddress, Address], world.Web.Asked);
    }

    [Fact]
    public async Task An_issuer_from_its_address_that_did_not_sign_the_certificate_is_not_used()
    {
        const string issuerAddress = "http://ca.example/issuer.cer";
        var world = new World();
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, Certs.Authority("Test CA", crl: Address).RawData); // Same name, other key.
        world.Serve(listed);
        world.Check.Watch([listed.RawData]);
        await world.Check.RefreshAsync(Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(listed.RawData, null, Ct));
        Assert.Equal([issuerAddress], world.Web.Asked);
    }

    [Fact]
    public async Task An_authority_that_its_own_issuer_revoked_is_revoked()
    {
        const string rootList = "http://crl.example/root.crl", rootAddress = "http://ca.example/root.cer";
        var world = new World();
        var root = Certs.Authority("Root");
        // The root publishes the list that covers this authority. The authority publishes the one that covers its signers.
        var authority = Certs.Authority("Middle", crl: rootList, signedBy: root, issuerAt: rootAddress);
        world.Web.Serve(rootAddress, root.RawData);
        world.Web.Serve(rootList, Certs.Crl(root, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), authority));
        world.Web.Serve(Address, Certs.Crl(authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7)));
        var signer = Certs.Signer(authority, crl: Address);
        world.Check.Watch([authority.RawData]);
        await world.Check.RefreshAsync(Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, authority.RawData, Ct));
        Assert.Equal([rootAddress, rootList], world.Web.Asked);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, authority.RawData, Ct));
        Assert.Contains(Address, world.Web.Asked);
    }

    [Fact]
    public async Task A_redirect_is_refused()
    {
        var world = new World();
        var signer = world.Signer();
        world.Web.Serve(Address, _ => new HttpResponseMessage(HttpStatusCode.MovedPermanently) { Headers = { Location = new Uri("http://attacker.example/ca.crl") } });
        Assert.Equal(RevocationStatus.Unknown, (await world.CheckTwiceAsync(signer)).Then);
        Assert.Contains(world.Warnings, w => w.Contains("301"));
    }

    [Fact]
    public void The_refresh_must_be_at_least_a_minute() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new CrlRevocationCheck(new HttpClient(), refreshAfter: TimeSpan.FromSeconds(1)));

    /// <summary>The EU reference issuer's certificate, from the EU app's answer, names a list. It is unknown until that list is fetched.</summary>
    [Fact]
    public async Task The_eu_reference_issuers_certificate_names_its_list()
    {
        var world = new World();
        var signer = EuApp.SignerCertificate();
        var authority = EuAgeListReader.Read(Lists.Test, EuAgeList.Test, Lists.ReadAt).Services.Single(s => s.Name == "Age Verification Reference Implementation").Certificates[0];
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(signer, authority, Ct));
        Assert.Empty(world.Web.Asked);
        await world.Check.RefreshAsync(Ct);
        Assert.Contains(world.Web.Asked, a => a.StartsWith("https://issuer.ageverification.dev/", StringComparison.Ordinal));
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(signer, authority, Ct)); // Our pretend web has no such page.
    }

    /// <summary>Each list that is current counts, whichever address comes first.</summary>
    [Fact]
    public async Task With_several_lists_any_that_says_revoked_wins_and_one_current_list_is_enough()
    {
        const string other = "http://crl2.example/ca.crl";
        var world = new World();
        var signer = world.Signer(crl: $"{Address} {other}");
        world.Serve();
        world.Web.Serve(other, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), signer));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));

        // The list that says revoked comes first.
        var first = new World();
        var revoked = first.Signer(crl: $"{other} {Address}");
        first.Serve();
        first.Web.Serve(other, Certs.Crl(first.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), revoked));
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await first.CheckTwiceAsync(revoked));

        // Only one list can be fetched, and it does not name the certificate.
        var second = new World();
        var fine = second.Signer(crl: $"{other} {Address}");
        second.Serve();
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.NotRevoked), await second.CheckTwiceAsync(fine));
    }

    /// <summary>A visitor asks for an entry after the cleanup found it old, but before it is removed. It is kept, and fetched.</summary>
    [Fact]
    public async Task An_entry_asked_for_while_the_cleanup_runs_is_kept()
    {
        var world = new World();
        world.Serve();
        var signer = world.Signer();
        await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(1, world.Web.Asked.Count(a => a == Address));

        world.Clock.Now = world.Clock.Now.AddDays(8);
        world.Web.Serve(Address, Certs.Crl(world.Authority, world.Clock.Now.AddHours(-1), world.Clock.Now.AddDays(7), signer));
        var asked = 0;
        world.Check.Forgetting = () =>
        {
            if (asked++ == 0) _ = world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct).Result;
        };
        await world.Check.RefreshAsync(Ct);
        world.Check.Forgetting = null;
        // Kept, so fetched again in the same refresh, without being asked for again.
        Assert.Equal(2, world.Web.Asked.Count(a => a == Address));
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
    }

    /// <summary>A certificate that starts waiting for its issuer while that issuer's waiting ones are done is not lost.</summary>
    [Fact]
    public async Task One_that_waits_while_the_waiting_are_done_is_done_too()
    {
        const string issuerAddress = "http://ca.example/issuer.cer", later = "http://crl.example/later.crl";
        var world = new World();
        var first = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        var second = Certs.Signer(world.Authority, crl: later, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, world.Authority.RawData);
        world.Serve();
        world.Web.Serve(later, Certs.Crl(world.Authority, Lists.ReadAt.AddHours(-1), Lists.ReadAt.AddDays(7), second));
        world.Check.Watch([first.RawData]);
        var added = false;
        world.Check.TakingWaiting = () =>
        {
            if (added) return;
            added = true;
            world.Check.Wait(issuerAddress, second.RawData);
        };
        await world.Check.RefreshAsync(Ct);
        world.Check.TakingWaiting = null;
        await world.Check.RefreshAsync(Ct); // The lists wanted during the first.
        Assert.Contains(later, world.Web.Asked);
        Assert.Equal(1, world.Web.Asked.Count(a => a == issuerAddress));
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(second.RawData, null, Ct));
    }

    /// <summary>A renewed authority certificate, with the same name and key, finds the lists already fetched under the old one.</summary>
    [Fact]
    public async Task A_renewed_authority_certificate_uses_the_lists_of_the_old_one()
    {
        var world = new World();
        var signer = world.Signer();
        world.Serve(signer);
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.Revoked), await world.CheckTwiceAsync(signer));
        var renewed = Certs.Renewed(world.Authority, crl: Address);
        Assert.NotEqual(world.Authority.RawData, renewed.RawData);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, renewed.RawData, Ct));
    }

    /// <summary>The issuer's address gives a renewed certificate. The list held under the old one still counts.</summary>
    [Fact]
    public async Task A_renewed_issuer_certificate_at_its_address_uses_the_lists_of_the_old_one()
    {
        const string issuerAddress = "http://ca.example/issuer.cer";
        var world = new World();
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, world.Authority.RawData);
        world.Serve(listed);
        world.Check.Watch([listed.RawData]);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));

        world.Web.Serve(issuerAddress, Certs.Renewed(world.Authority, crl: Address).RawData);
        world.Clock.Now = world.Clock.Now.AddHours(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(2, world.Web.Asked.Count(a => a == issuerAddress));
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));
    }

    /// <summary>The issuer's address may later give a new certificate, which did not sign the listed one. The old one is still used for it.</summary>
    [Fact]
    public async Task An_issuer_that_changed_at_its_address_does_not_replace_the_one_that_signed()
    {
        const string issuerAddress = "http://ca.example/issuer.cer";
        var world = new World();
        var listed = Certs.Signer(world.Authority, crl: Address, issuerAt: issuerAddress);
        world.Web.Serve(issuerAddress, world.Authority.RawData);
        world.Serve(listed);
        world.Check.Watch([listed.RawData]);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));

        world.Web.Serve(issuerAddress, Certs.Authority("Test CA").RawData); // Same name, another key.
        world.Clock.Now = world.Clock.Now.AddHours(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(2, world.Web.Asked.Count(a => a == issuerAddress));
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(listed.RawData, null, Ct));
    }
}
