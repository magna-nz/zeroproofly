using System.Net;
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

        public void Serve(params X509Certificate2[] revoked) => Web.Serve(Address, Certs.Crl(Authority, Clock.Now.AddHours(-1), Clock.Now.AddDays(7), revoked));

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
        world.Serve(signer);
        Assert.Equal(RevocationStatus.Revoked, (await world.CheckTwiceAsync(signer)).Then);
        world.Web.Serve(Address, [], HttpStatusCode.ServiceUnavailable);
        world.Clock.Now = world.Clock.Now.AddHours(2);
        await world.Check.RefreshAsync(Ct);
        Assert.Equal(RevocationStatus.Revoked, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
        Assert.Contains(world.Warnings, w => w.Contains("kept"));
        world.Clock.Now = Lists.ReadAt.AddDays(7);
        Assert.Equal(RevocationStatus.Unknown, await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct));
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

        // Only one list can be fetched, and it does not name the certificate.
        var second = new World();
        var fine = second.Signer(crl: $"{other} {Address}");
        second.Serve();
        Assert.Equal((RevocationStatus.Unknown, RevocationStatus.NotRevoked), await second.CheckTwiceAsync(fine));
    }

    /// <summary>The cleanup runs while visitors ask for new lists. Each must still be fetched.</summary>
    [Fact]
    public async Task A_new_list_is_not_lost_to_the_cleanup()
    {
        var world = new World();
        world.Serve();
        var signers = Enumerable.Range(0, 50).Select(_ => world.Signer(crl: $"http://crl.example/{Guid.NewGuid():N}.crl")).ToArray();
        using var stop = new CancellationTokenSource();
        var cleaning = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await world.Check.RefreshAsync(Ct);
                await Task.Yield();
            }
        }, Ct);
        foreach (var signer in signers) await world.Check.CheckAsync(signer.RawData, world.Authority.RawData, Ct);
        await stop.CancelAsync();
        await cleaning;
        await world.Check.RefreshAsync(Ct);
        foreach (var signer in signers)
            Assert.Contains(Certs.Crls(signer).Single(), world.Web.Asked);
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
