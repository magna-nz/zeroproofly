using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Verifier.OpenId;
using ZeroProofly.Verifier.Tests.Support;

namespace ZeroProofly.Verifier.Tests;

/// <summary>
/// A proof hides when its credential was signed. So a site accepts a certificate only while a credential could still be valid that the issuer, by its own
/// published schedule, made with it.
/// </summary>
public class PublishedTermsTests
{
    private static readonly TimeSpan Week = TimeSpan.FromDays(7);
    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);
    private static readonly DateTimeOffset Start = TestKeys.NotBefore;
    /// <summary>The Monday when New takes over from Old.</summary>
    private static readonly DateTimeOffset Replacement = Start + (4 * Week);
    private static readonly CertifiedKey Old = TestKeys.CertifiedIssuer;
    private static readonly CertifiedKey New = Make(41, Replacement);

    private readonly TestVerifier _site = new() { Trust = Trust(2, Old, New) };

    private static CertifiedKey Make(byte seed, DateTimeOffset start, DateTimeOffset? end = null)
    {
        var key = new SoftwareSigningKey(TestKeys.Seed(seed));
        return new(key, Certificates.CreateIssuerAsync(key, "Test issuer", MdocClaim.AgeOver18.DocType, start, end ?? start.AddYears(1)).Result);
    }

    private static Core.Trust.TrustSnapshot Trust(int weeks, params CertifiedKey[] keys) =>
        new([TestVerifier.Issuer(TestVerifier.IssuerId, weeks, [.. keys.Select(k => k.CertificateDer)], MdocClaim.AgeOver18)], []);

    private async Task<ProofFailure> TryAsync(DateTimeOffset now, CertifiedKey issuer, DateTimeOffset signed, int weeks = 2)
    {
        _site.Clock.Now = now;
        var asked = await _site.AskAsync();
        var response = await asked.ProveAsync(issuer: issuer, dates: ValidityPeriod.For(signed, weeks));
        var result = await _site.CompleteAsync(Asked.Code(await asked.SendAsync(response)));
        Assert.Equal(result.IsValid ? 1 : 0, result.Facts.Count);
        return result.Failure;
    }

    /// <summary>Old's last credentials are signed in the week before Replacement, and last until two weeks after it.</summary>
    [Fact]
    public async Task The_old_key_works_until_its_last_credential_ends()
    {
        var signed = Replacement - Week;
        var end = Replacement + (2 * Week);
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement, Old, signed));
        Assert.Equal(ProofFailure.None, await TryAsync(end - Tick, Old, signed));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(end, Old, signed));
    }

    /// <summary>Someone who has stolen the old key can still sign for those two weeks, because the date is hidden, but not after them.</summary>
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(8, false)]
    [InlineData(40, false)]
    public async Task A_stolen_old_key_stops_working(int weeksLater, bool stillWorks)
    {
        var now = Replacement + (weeksLater * Week) + TimeSpan.FromHours(1);
        Assert.Equal(stillWorks ? ProofFailure.None : ProofFailure.UntrustedIssuer, await TryAsync(now, Old, signed: now));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement + (2 * Week), Old, signed: Replacement, weeks: 12)); // Nor does a longer lifetime help.
        Assert.Equal(ProofFailure.None, await TryAsync(now, New, signed: now));
    }

    [Fact]
    public async Task A_replacement_starts_at_the_exact_start_of_its_Monday()
    {
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement - Tick, New, signed: Replacement - Week));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement, New, signed: Replacement));
    }

    [Fact]
    public async Task A_replacement_that_starts_midweek_takes_over_on_the_next_Monday()
    {
        var midweek = Make(42, Replacement + TimeSpan.FromDays(2));
        _site.Trust = Trust(2, midweek, Old);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement + TimeSpan.FromDays(3), midweek, signed: Replacement));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement + TimeSpan.FromDays(3), Old, signed: Replacement));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement + Week, midweek, signed: Replacement + Week));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement + (3 * Week) - Tick, Old, signed: Replacement));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement + (3 * Week), Old, signed: Replacement));
    }

    /// <summary>Three certificates, each for one week, and credentials that last from 1 to 2 weeks. In any order.</summary>
    [Fact]
    public async Task Each_of_three_certificates_is_accepted_for_exactly_its_own_weeks()
    {
        CertifiedKey[] keys = [Old, Make(43, Start + Week), Make(44, Start + (2 * Week))];
        foreach (var order in new[] { keys, [keys[2], keys[0], keys[1]] })
        {
            _site.Trust = Trust(1, order);
            for (var week = 0; week < 6; week++)
            {
                for (var key = 0; key < 3; key++)
                {
                    var isUsed = key <= week && (key == 2 || week <= key + 1);
                    var signed = Start + (Math.Min(week, key == 2 ? week : key) * Week);
                    var expected = isUsed ? ProofFailure.None : ProofFailure.UntrustedIssuer;
                    Assert.Equal(expected, await TryAsync(Start + (week * Week), keys[key], isUsed ? signed : Start + (week * Week), weeks: 1));
                }
            }
        }
    }

    [Fact]
    public async Task An_older_key_does_not_come_back_when_the_current_certificate_ends()
    {
        _site.Trust = Trust(2, Old, Make(45, Start + Week, Start + (2 * Week)));
        var now = Start + (5 * Week);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(now, Old, signed: now));
    }

    /// <summary>An issuer does not sign what would outlive its certificate, so nor may anyone else with its key.</summary>
    [Theory]
    [InlineData(3 * 7 * 86400 - 1, false)] // Seconds from the week it was signed to the certificate's end.
    [InlineData(3 * 7 * 86400, true)]
    public async Task A_certificate_must_last_as_long_as_the_credentials_made_with_it(int end, bool isAccepted)
    {
        var issuer = Make(50, Start, Start.AddSeconds(end));
        _site.Trust = Trust(2, issuer);
        Assert.Equal(isAccepted ? ProofFailure.None : ProofFailure.UntrustedIssuer, await TryAsync(TestKeys.Now, issuer, signed: TestKeys.Now));
    }

    [Fact]
    public async Task A_new_certificate_for_the_same_key_does_not_extend_the_old_one()
    {
        var renewed = new CertifiedKey(Old.Key, await Certificates.CreateIssuerAsync(Old.Key, "Test issuer", MdocClaim.AgeOver18.DocType, Replacement, Replacement.AddYears(1)));
        _site.Trust = Trust(2, Old, renewed);
        var later = Replacement + (2 * Week);
        Assert.Equal(ProofFailure.None, await TryAsync(later, renewed, signed: later));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(later, Old, signed: later));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(12)]
    public async Task The_published_lifetime_decides_how_long_an_old_certificate_is_accepted(int weeks)
    {
        _site.Trust = Trust(weeks, Old, New);
        var end = Replacement + (weeks * Week);
        Assert.Equal(ProofFailure.None, await TryAsync(end - Tick, Old, Replacement - Week, weeks));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(end, Old, end, weeks));
    }

    [Fact]
    public async Task Each_fact_is_checked_against_its_own_issuer()
    {
        // The club replaced its key at the same time as the age issuer, but its credentials last twice as long.
        var clubNew = new CertifiedKey(new SoftwareSigningKey(TestKeys.Seed(47)), await Certificates.CreateIssuerAsync(new SoftwareSigningKey(TestKeys.Seed(47)), "x", TestVerifier.Member.DocType, Replacement, Replacement.AddYears(1)));
        _site.Trust = new([Trust(2, Old, New).Issuers[0], TestVerifier.Issuer(TestVerifier.ClubId, 4, [TestVerifier.Club.CertificateDer, clubNew.CertificateDer], TestVerifier.Member)], []);
        _site.Clock.Now = Replacement + (3 * Week);
        var policy = ProofPolicy.AllOf(MdocClaim.AgeOver18, TestVerifier.Member);

        async Task<ProofResult> SendAsync(CertifiedKey age, CertifiedKey club)
        {
            var asked = await _site.AskAsync(policy);
            var now = _site.Clock.Now;
            var token = Asked.Token(
                ("f0", await asked.ProveAsync(issuer: age, dates: ValidityPeriod.For(now, 2))),
                ("f1", await asked.ProveAsync(TestVerifier.Member, issuer: club, dates: ValidityPeriod.For(now, 4))));
            return await _site.CompleteAsync(Asked.Code(await asked.SendAsync(token)), policy);
        }

        foreach (var club in new[] { TestVerifier.Club, clubNew })
        {
            Assert.Equal([new(MdocClaim.AgeOver18, TestVerifier.IssuerId), new(TestVerifier.Member, TestVerifier.ClubId)], (await SendAsync(New, club)).Facts);
            Assert.Equal(ProofFailure.UntrustedIssuer, (await SendAsync(Old, club)).Failure);
        }
    }

    public static TheoryData<string> BadDescriptions => ["same start", "same certificate", "not a certificate", "a site's", "lifetime 0", "lifetime 13"];

    /// <summary>A trust list or an issuer's text cannot hold these, but an app's own trust source can.</summary>
    [Theory, MemberData(nameof(BadDescriptions))]
    public async Task An_issuer_described_wrongly_proves_nothing(string problem)
    {
        var good = Old.CertificateDer;
        Core.TrustedIssuer Described(int weeks, params byte[][] certificates) => TestVerifier.Issuer(TestVerifier.IssuerId, weeks, certificates, MdocClaim.AgeOver18);
        _site.Trust = new([problem switch
        {
            "same start" => Described(2, good, Make(48, Start).CertificateDer),
            "same certificate" => Described(2, good, good),
            "not a certificate" => Described(2, good, [1, 2, 3]),
            "a site's" => Described(2, good, await Certificates.CreateVerifierAsync(TestKeys.Site, "shop.example", Replacement, Replacement.AddYears(1))),
            "lifetime 0" => Described(0, good),
            "lifetime 13" => Described(13, good),
            _ => throw new ArgumentException(problem),
        }], []);
        Assert.Equal(ProofFailure.TrustUnavailable, await TryAsync(TestKeys.Now, Old, TestKeys.Now));
    }

    [Fact]
    public async Task An_issuer_in_two_entries_proves_nothing_but_others_still_do()
    {
        var other = Make(49, Start);
        var now = Replacement + TimeSpan.FromDays(1);
        foreach (var oldFirst in new[] { true, false })
        {
            Core.TrustedIssuer[] split = [Trust(2, Old).Issuers[0], Trust(2, New).Issuers[0]];
            if (!oldFirst) Array.Reverse(split);
            _site.Trust = new([.. split, TestVerifier.Issuer("https://other.example", [other.CertificateDer], MdocClaim.AgeOver18)], []);
            Assert.Equal(ProofFailure.TrustUnavailable, await TryAsync(now, Old, signed: now));
            Assert.Equal(ProofFailure.None, await TryAsync(now, other, signed: now));
        }
    }
}
