using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using ZeroProofly.Core.Trust;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ZeroProofly.EuAge;

/// <summary>
/// Answers from certificate revocation lists (CRLs) that it fetched in the background, never while a visitor waits. A certificate seen for the first time
/// is Unknown, and its list is fetched soon after. Each list's signature is checked with the key of the authority that issued the certificate.
/// </summary>
/// <remarks>
/// <para>A certificate that names no list is NotRevoked: there is nothing to check, and the EU does not require revocation. One that names only lists of
/// another kind, such as LDAP, is Unknown. Otherwise Revoked if any current list says so, NotRevoked if at least one is current, and Unknown if none is.</para>
/// <para>A revocation is kept. Once a list of the issuer has named a certificate, it stays Revoked until a day after it ends, even when that list is past its
/// next update or a later list leaves it out. Only a certificate on hold is released, by a newer list from the same address that leaves it out.</para>
/// <para>For a listed certificate that is not an authority, such as Denmark's, the list comes from the certificate's own issuer. That issuer's certificate
/// is fetched from the address in the certificate, and used only because it signed the certificate.</para>
/// <para>The <see cref="HttpClient"/> must not follow redirects. A redirect is refused.</para>
/// </remarks>
public sealed class CrlRevocationCheck : IRevocationCheck, IDisposable
{
    internal const int MaxListSize = 10 * 1024 * 1024;
    internal const int MaxCertificateSize = 64 * 1024;
    private const int MaxEntries = 1000;
    /// <summary>Serials kept for an issuer even if its lists are shorter, so that a small list that leaves some out does not lose them.</summary>
    private const int MinKept = 1000;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CheckEvery = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan ForgetAfter = TimeSpan.FromDays(7);
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    private readonly HttpClient _http;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _refreshAfter;
    private readonly Action<string>? _warn;
    private readonly ITimer? _timer;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _oneAtATime = new(1, 1);
    private int _added;
    /// <summary>Held while an entry is asked for, and while the cleanup removes one, so that it never removes one just asked for.</summary>
    private readonly Lock _gate = new();

    /// <summary>
    /// By address and the issuer's name and key, not its certificate, so that a renewed certificate of the same issuer finds the same lists.
    /// A list is checked against both the name and the key.
    /// </summary>
    private readonly ConcurrentDictionary<(string Address, string Issuer), ListEntry> _lists = new();
    /// <summary>Issuers' certificates, by address.</summary>
    private readonly ConcurrentDictionary<string, IssuerEntry> _issuers = new();
    /// <summary>
    /// The serials that each issuer's lists have named, by the issuer's name and key. Not forgotten with a list. Only the one refresh at a time
    /// writes it, by swapping in a new set.
    /// </summary>
    private readonly ConcurrentDictionary<string, KeptRevocations> _kept = new();

    /// <param name="refreshAfter">How often a list is fetched again, if its next update is not sooner. One hour if not given.</param>
    /// <param name="warn">Gets a line for each list that cannot be fetched or used.</param>
    public CrlRevocationCheck(HttpClient http, TimeProvider? clock = null, TimeSpan? refreshAfter = null, Action<string>? warn = null)
        : this(http, clock, refreshAfter, warn, background: true) { }

    internal CrlRevocationCheck(HttpClient http, TimeProvider? clock, TimeSpan? refreshAfter, Action<string>? warn, bool background)
    {
        ArgumentNullException.ThrowIfNull(http);
        var refresh = refreshAfter ?? TimeSpan.FromHours(1);
        ArgumentOutOfRangeException.ThrowIfLessThan(refresh, TimeSpan.FromMinutes(1), nameof(refreshAfter));
        (_http, _clock, _refreshAfter, _warn) = (http, clock ?? TimeProvider.System, refresh, warn);
        if (background) _timer = _clock.CreateTimer(_ => _ = RunAsync(), null, CheckEvery, CheckEvery);
    }

    /// <summary>Starts fetching the lists for these certificates, such as a trust list's anchors, before any proof needs them.</summary>
    public void Watch(IEnumerable<byte[]> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        foreach (var der in certificates)
        {
            try
            {
                var certificate = Parse(der);
                var now = _clock.GetUtcNow();
                // A root's own list is for the certificates that it signs.
                if (IsRoot(certificate) && certificate.GetBasicConstraints() >= 0) WantLists(certificate, certificate, now);
                else StatusOf(certificate, given: null, now);
            }
            catch (Exception)
            {
                // Not a certificate: nothing to watch.
            }
        }
        Interlocked.Exchange(ref _added, 0);
        Kick();
    }

    public Task<RevocationStatus> CheckAsync(byte[] certificate, byte[]? issuer, CancellationToken ct = default)
    {
        try
        {
            var now = _clock.GetUtcNow();
            var signer = Parse(certificate);
            var authority = issuer is null ? null : Parse(issuer);
            var status = StatusOf(signer, authority, now);
            // The authority that signed it, if it has an issuer of its own.
            if (authority is not null) status = Worst(status, StatusOf(authority, given: null, now));
            // Soon, rather than at the next minute, for what was not asked for before.
            if (Interlocked.Exchange(ref _added, 0) == 1) Kick();
            return Task.FromResult(status);
        }
        catch (Exception)
        {
            return Task.FromResult(RevocationStatus.Unknown);
        }
    }

    private static RevocationStatus Worst(RevocationStatus a, RevocationStatus b) =>
        a == RevocationStatus.Revoked || b == RevocationStatus.Revoked ? RevocationStatus.Revoked
        : a == RevocationStatus.Unknown || b == RevocationStatus.Unknown ? RevocationStatus.Unknown : RevocationStatus.NotRevoked;

    /// <summary>From what is held. Asks for what is missing, to be fetched later.</summary>
    /// <param name="given">Who signed it, if known.</param>
    private RevocationStatus StatusOf(BcCertificate certificate, BcCertificate? given, DateTimeOffset now)
    {
        // Nothing above a root can revoke it. The list names it, so the list's next read does.
        if (given is null && IsRoot(certificate)) return RevocationStatus.NotRevoked;
        var (addresses, other) = ListAddresses(certificate);
        if (addresses.Count == 0) return other ? RevocationStatus.Unknown : RevocationStatus.NotRevoked;

        // Every certificate of the issuer that signed it, as a renewed one may sit beside the old.
        var issuers = given is not null ? (Signed(given, certificate) ? [given] : []) : FetchedIssuers(certificate, now);
        if (issuers.Count == 0) return RevocationStatus.Unknown;

        // Asked for first, so that they are still fetched for a certificate that is kept as revoked.
        var entries = issuers.SelectMany(issuer => WantLists(certificate, issuer, now)).Distinct().ToArray();
        // A revocation that a list once named, whatever has happened to the lists since.
        if (issuers.Any(issuer => IsKept(IssuerId(issuer), certificate, now))) return RevocationStatus.Revoked;

        // Every current list counts, under any of them: revoked if any says so, and not revoked only if at least one is current.
        var isAuthority = certificate.GetBasicConstraints() >= 0;
        var status = RevocationStatus.Unknown;
        foreach (var entry in entries)
        {
            if (entry.Current(now, isAuthority) is not { } list) continue;
            if (list.GetRevokedCertificate(certificate.SerialNumber) is not null) return RevocationStatus.Revoked;
            status = RevocationStatus.NotRevoked;
        }
        return status;
    }

    /// <summary>Whether a list of this issuer named the certificate, and the certificate has not been over for a day.</summary>
    private bool IsKept(string issuerId, BcCertificate certificate, DateTimeOffset now) =>
        now <= new DateTimeOffset(DateTime.SpecifyKind(certificate.NotAfter, DateTimeKind.Utc)).AddDays(1)
        && _kept.TryGetValue(issuerId, out var kept) && kept.Serials.ContainsKey(Serial(certificate.SerialNumber));

    private static string Serial(Org.BouncyCastle.Math.BigInteger serial) => serial.ToString(16);

    /// <summary>
    /// Keeps the serials that a new list names. A serial on hold is released only by a newer list from the same address that leaves it out. At most as
    /// many serials are kept for an issuer as one of its lists has held, or <see cref="MinKept"/>: those left out longest ago go first.
    /// </summary>
    private void Keep(ListEntry entry, HeldList list, DateTimeOffset now)
    {
        var issuerId = IssuerId(entry.Issuer);
        var named = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var revoked in list.Crl.GetRevokedCertificates() ?? new HashSet<X509CrlEntry>())
        {
            var serial = Serial(revoked.SerialNumber);
            named[serial] = named.GetValueOrDefault(serial, true) && IsHold(revoked);
        }
        var old = _kept.GetValueOrDefault(issuerId);
        if (old is null && (named.Count == 0 || _kept.Count >= MaxEntries)) return; // The current list still answers.

        var serials = old is null ? new Dictionary<string, Revocation>(StringComparer.Ordinal) : new Dictionary<string, Revocation>(old.Serials, StringComparer.Ordinal);
        foreach (var (serial, hold) in named)
        {
            var since = (entry.Address, list.ThisUpdate);
            serials[serial] = serials.TryGetValue(serial, out var kept)
                ? new Revocation(now, kept.Holds.Length == 0 || !hold ? [] : [.. kept.Holds.Where(h => h.Address != entry.Address), since])
                : new Revocation(now, hold ? [since] : []);
        }
        foreach (var (serial, kept) in old?.Serials ?? FrozenDictionary<string, Revocation>.Empty)
        {
            if (named.ContainsKey(serial) || kept.Holds.Length == 0) continue;
            var holds = kept.Holds.Where(h => !(h.Address == entry.Address && list.ThisUpdate > h.Since)).ToArray();
            if (holds.Length == 0) serials.Remove(serial);
            else serials[serial] = kept with { Holds = holds };
        }
        var most = Math.Max(old?.MostHeld ?? 0, named.Count);
        var over = serials.Count - Math.Max(most, MinKept);
        foreach (var serial in serials.Where(s => !named.ContainsKey(s.Key)).OrderBy(s => s.Value.LastNamed).Take(Math.Max(over, 0)).Select(s => s.Key).ToArray())
            serials.Remove(serial);

        if (serials.Count == 0) _kept.TryRemove(issuerId, out _);
        else _kept[issuerId] = new KeptRevocations(serials.ToFrozenDictionary(StringComparer.Ordinal), most);
    }

    /// <summary>For tests: how many serials are kept, for all issuers.</summary>
    internal int KeptSerials => _kept.Values.Sum(k => k.Serials.Count);

    private static bool IsHold(X509CrlEntry revoked)
    {
        if (revoked.GetExtensionValue(X509Extensions.ReasonCode) is not { } value) return false;
        try
        {
            return DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).IntValueExact == CrlReason.CertificateHold;
        }
        catch (Exception)
        {
            return false; // A reason that cannot be read: kept as revoked.
        }
    }

    /// <summary>The issuer's name and key, which its lists are checked against.</summary>
    private static string IssuerId(BcCertificate issuer) =>
        Convert.ToHexString(SHA256.HashData([.. issuer.SubjectDN.GetDerEncoded(), .. issuer.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded()]));

    /// <summary>The entries for the certificate's lists, from this issuer. Each is added if it is new.</summary>
    private List<ListEntry> WantLists(BcCertificate certificate, BcCertificate issuer, DateTimeOffset now)
    {
        var issuerId = IssuerId(issuer);
        var entries = new List<ListEntry>();
        foreach (var address in ListAddresses(certificate).Addresses)
            if (Want(_lists, (address, issuerId), () => new ListEntry(address, issuer), now) is { } entry) entries.Add(entry);
        return entries;
    }

    private static bool IsRoot(BcCertificate certificate) => Signed(certificate, certificate);

    /// <summary>The issuers from the certificate's Authority Information Access that were fetched and really signed it.</summary>
    private List<BcCertificate> FetchedIssuers(BcCertificate certificate, DateTimeOffset now)
    {
        var signers = new List<BcCertificate>();
        foreach (var address in IssuerAddresses(certificate))
        {
            var entry = Want(_issuers, address, () => new IssuerEntry(address), now);
            if (entry is null) continue;
            var found = entry.Certificates.Where(issuer => Signed(issuer, certificate)).ToArray();
            if (found.Length == 0)
            {
                entry.Waiting(certificate);
                // Fetched just now, after the look above but before it was waiting, and so not taken by that fetch.
                found = entry.Certificates.Where(issuer => Signed(issuer, certificate)).ToArray();
            }
            signers.AddRange(found);
        }
        return signers;
    }

    private T? Want<TKey, T>(ConcurrentDictionary<TKey, T> entries, TKey key, Func<T> create, DateTimeOffset now) where TKey : notnull where T : Entry
    {
        lock (_gate)
        {
            if (!entries.TryGetValue(key, out var entry))
            {
                if (entries.Count >= MaxEntries) return null; // Unknown, rather than growing without end.
                entry = entries.GetOrAdd(key, create());
                Volatile.Write(ref _added, 1);
            }
            entry.LastAsked = now;
            return entry;
        }
    }

    /// <summary>Called between finding an entry old and removing it. Tests use it to ask for the entry in between.</summary>
    internal Action? Forgetting { get; set; }

    /// <summary>Removes the entry only if it is still old, and still the one held.</summary>
    /// <returns>Whether it was removed.</returns>
    private bool Forget<TKey, T>(ConcurrentDictionary<TKey, T> entries, TKey key, T entry, DateTimeOffset now) where TKey : notnull where T : Entry
    {
        Forgetting?.Invoke();
        lock (_gate)
        {
            return now - entry.LastAsked > ForgetAfter && entries.TryRemove(KeyValuePair.Create(key, entry));
        }
    }

    /// <summary>Whether this issuer signed this certificate.</summary>
    private static bool Signed(BcCertificate issuer, BcCertificate certificate)
    {
        if (!certificate.IssuerDN.Equivalent(issuer.SubjectDN, true)) return false;
        try
        {
            certificate.Verify(issuer.GetPublicKey());
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void Kick()
    {
        try
        {
            _timer?.Change(TimeSpan.Zero, CheckEvery);
        }
        catch (ObjectDisposedException)
        {
            // Stopped.
        }
    }

    private async Task RunAsync()
    {
        try
        {
            await RefreshAsync(_stop.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Stopped. Each fetch reports its own failure.
        }
    }

    /// <summary>Fetches every list and issuer that is due. Tests call it directly.</summary>
    internal async Task RefreshAsync(CancellationToken ct)
    {
        if (!await _oneAtATime.WaitAsync(0, ct).ConfigureAwait(false)) return; // One is running already.
        try
        {
            var now = _clock.GetUtcNow();
            foreach (var (key, entry) in _issuers)
            {
                if (now - entry.LastAsked > ForgetAfter && Forget(_issuers, key, entry, now)) continue;
                if (entry.IsDue(now, _refreshAfter)) await FetchAsync(entry, now, ct).ConfigureAwait(false);
            }
            foreach (var (key, entry) in _lists)
            {
                if (now - entry.LastAsked > ForgetAfter && Forget(_lists, key, entry, now)) continue;
                if (entry.IsDue(now, _refreshAfter)) await FetchAsync(entry, now, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    private async Task FetchAsync(IssuerEntry entry, DateTimeOffset now, CancellationToken ct)
    {
        entry.LastTried = now;
        try
        {
            var der = await Download.GetAsync(_http, new Uri(entry.Address), MaxCertificateSize, Timeout, ct).ConfigureAwait(false);
            entry.Add(Parse(der));
            entry.FetchedAt = now;
            // So that their lists are fetched in this same refresh. Again for any that waited while these were done. One that this issuer did not
            // sign waits again, and is left for the next fetch.
            var done = new HashSet<string>(StringComparer.Ordinal);
            while (entry.TakeWaiting() is { Count: > 0 } waiting && waiting.Keys.Any(done.Add))
            {
                TakingWaiting?.Invoke();
                foreach (var certificate in waiting.Values) StatusOf(certificate, given: null, now);
            }
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            Warn($"The issuer's certificate at {entry.Address} could not be fetched, so revocation is unknown for what it signed: {e.Message}");
        }
    }

    /// <summary>Called after the waiting certificates are taken, before they are done. Tests use it to add one in between.</summary>
    internal Action? TakingWaiting { get; set; }

    /// <summary>For tests: a certificate waits for the issuer at this address, as one would if that issuer were not fetched yet.</summary>
    internal void Wait(string issuerAddress, byte[] certificate) => _issuers[issuerAddress].Waiting(Parse(certificate));

    private async Task FetchAsync(ListEntry entry, DateTimeOffset now, CancellationToken ct)
    {
        entry.LastTried = now;
        try
        {
            var der = await Download.GetAsync(_http, new Uri(entry.Address), MaxListSize, Timeout, ct).ConfigureAwait(false);
            var list = ReadList(der, entry.Issuer, now);
            // Never back to an older list.
            if (entry.List is { } held && list.ThisUpdate < held.ThisUpdate) throw new FormatException("it is older than the one held");
            Keep(entry, list, now);
            entry.List = list;
            entry.FetchedAt = now;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            Warn($"The revocation list at {entry.Address} could not be used{(entry.List is null ? "" : ", so the one held is kept until its next update")}: {e.Message}");
        }
    }

    /// <exception cref="FormatException"></exception>
    internal static HeldList ReadList(byte[] der, BcCertificate issuer, DateTimeOffset now)
    {
        X509Crl crl;
        try
        {
            crl = new X509CrlParser().ReadCrl(der) ?? throw new FormatException("it is empty");
            if (!crl.CertificateList.GetDerEncoded().AsSpan().SequenceEqual(der)) throw new FormatException("it is not DER");
            if (!crl.IssuerDN.Equivalent(issuer.SubjectDN, true)) throw new FormatException("it is from another issuer");
            crl.Verify(issuer.GetPublicKey());
        }
        catch (Exception e) when (e is not FormatException)
        {
            throw new FormatException("its signature does not hold, or it is not a revocation list", e);
        }

        var thisUpdate = new DateTimeOffset(DateTime.SpecifyKind(crl.ThisUpdate, DateTimeKind.Utc));
        if (crl.NextUpdate is not { } next) throw new FormatException("it has no next update");
        var nextUpdate = new DateTimeOffset(DateTime.SpecifyKind(next, DateTimeKind.Utc));
        if (thisUpdate > now + ClockAllowance) throw new FormatException("it was issued in the future");
        if (nextUpdate <= now) throw new FormatException($"its next update was due on {nextUpdate:u}");

        var (onlyAuthorities, onlyOthers) = (false, false);
        foreach (var oid in crl.GetCriticalExtensionOids() ?? new HashSet<string>())
        {
            if (oid != X509Extensions.IssuingDistributionPoint.Id) throw new FormatException($"it has a critical extension {oid} that is not known here");
        }
        if (crl.GetExtensionValue(X509Extensions.DeltaCrlIndicator) is not null) throw new FormatException("it is a delta list");
        if (crl.GetExtensionValue(X509Extensions.IssuingDistributionPoint) is { } value)
        {
            var point = IssuingDistributionPoint.GetInstance(X509ExtensionUtilities.FromExtensionValue(value));
            if (point.IsIndirectCrl || point.OnlySomeReasons is not null || point.OnlyContainsAttributeCerts) throw new FormatException("it covers only part of the issuer's certificates, or those of others");
            (onlyAuthorities, onlyOthers) = (point.OnlyContainsCACerts, point.OnlyContainsUserCerts);
        }
        return new HeldList(crl, thisUpdate, nextUpdate, onlyAuthorities, onlyOthers);
    }

    /// <summary>Its CRL addresses over HTTP or HTTPS, and whether it names any other kind, which cannot be fetched here.</summary>
    private static (List<string> Addresses, bool Other) ListAddresses(BcCertificate certificate)
    {
        var (addresses, other) = (new List<string>(), false);
        if (certificate.GetExtensionValue(X509Extensions.CrlDistributionPoints) is not { } value) return (addresses, other);
        foreach (var point in CrlDistPoint.GetInstance(X509ExtensionUtilities.FromExtensionValue(value)).GetDistributionPoints())
        {
            // A list from someone else, or for some reasons only, would not cover every revocation.
            if (point.CrlIssuer is not null || point.Reasons is not null || point.DistributionPointName is not { Type: DistributionPointName.FullName } name)
            {
                other = true;
                continue;
            }
            foreach (var address in Addresses(GeneralNames.GetInstance(name.Name)))
            {
                if (address is null) other = true;
                else addresses.Add(address);
            }
        }
        return (addresses, other);
    }

    private static IEnumerable<string> IssuerAddresses(BcCertificate certificate)
    {
        if (certificate.GetExtensionValue(X509Extensions.AuthorityInfoAccess) is not { } value) return [];
        var access = AuthorityInformationAccess.GetInstance(X509ExtensionUtilities.FromExtensionValue(value));
        return access.GetAccessDescriptions().Where(d => d.AccessMethod.Equals(AccessDescription.IdADCAIssuers))
            .SelectMany(d => Addresses(new GeneralNames(d.AccessLocation))).OfType<string>();
    }

    /// <summary>Each URI that is HTTP or HTTPS, or null for any other name.</summary>
    private static IEnumerable<string?> Addresses(GeneralNames names) => names.GetNames().Select(n =>
        n.TagNo == GeneralName.UniformResourceIdentifier && Uri.TryCreate(DerIA5String.GetInstance(n.Name).GetString(), UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) && uri.UserInfo.Length == 0 ? uri.AbsoluteUri : null);

    /// <exception cref="FormatException"></exception>
    private static BcCertificate Parse(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        try
        {
            return new X509CertificateParser().ReadCertificate(der) ?? throw new FormatException("Not a certificate.");
        }
        catch (Exception e) when (e is not FormatException)
        {
            throw new FormatException("Not a certificate.", e);
        }
    }

    private void Warn(string message)
    {
        try
        {
            _warn?.Invoke(message);
        }
        catch (Exception)
        {
            // A failing log must not stop the checks.
        }
    }

    public void Dispose()
    {
        _timer?.Dispose();
        _stop.Cancel();
        _stop.Dispose();
    }

    internal abstract class Entry
    {
        private long _lastAsked;

        /// <summary>Set by visitors' checks.</summary>
        public DateTimeOffset LastAsked
        {
            get => new(Volatile.Read(ref _lastAsked), TimeSpan.Zero);
            set => Volatile.Write(ref _lastAsked, value.UtcTicks);
        }

        // Only the one refresh at a time touches these.
        public DateTimeOffset? LastTried;
        public DateTimeOffset? FetchedAt;

        protected abstract bool IsHeld(DateTimeOffset now);

        public bool IsDue(DateTimeOffset now, TimeSpan refreshAfter) =>
            (LastTried is not { } tried || now - tried >= RetryAfter) && (!IsHeld(now) || FetchedAt is not { } fetched || now - fetched >= refreshAfter);
    }

    private sealed class IssuerEntry(string address) : Entry
    {
        private const int MaxWaiting = 100;
        private ConcurrentDictionary<string, BcCertificate> _waiting = new();

        private const int MaxKept = 4;

        public string Address { get; } = address;

        /// <summary>
        /// Newest first. An older one is kept, because a new one at the same address may not have signed the certificates that the old one did.
        /// Each is used only for a certificate that it signed.
        /// </summary>
        public volatile BcCertificate[] Certificates = [];

        protected override bool IsHeld(DateTimeOffset now) => Certificates.Length > 0;

        public void Add(BcCertificate certificate)
        {
            var encoded = certificate.GetEncoded();
            Certificates = [certificate, .. Certificates.Where(c => !c.GetEncoded().AsSpan().SequenceEqual(encoded)).Take(MaxKept - 1)];
        }

        /// <summary>A certificate whose list can be fetched once this issuer is.</summary>
        public void Waiting(BcCertificate certificate)
        {
            var waiting = Volatile.Read(ref _waiting);
            if (waiting.Count < MaxWaiting) waiting.TryAdd(Convert.ToHexString(SHA256.HashData(certificate.GetEncoded())), certificate);
        }

        /// <summary>Swapped for an empty set, so that one added meanwhile goes to the new set, and is taken next time.</summary>
        public ConcurrentDictionary<string, BcCertificate> TakeWaiting() => Interlocked.Exchange(ref _waiting, new());
    }

    private sealed class ListEntry(string address, BcCertificate issuer) : Entry
    {
        public string Address { get; } = address;
        public BcCertificate Issuer { get; } = issuer;
        public volatile HeldList? List;

        /// <summary>The list, if it is current and covers a certificate of this kind.</summary>
        public X509Crl? Current(DateTimeOffset now, bool isAuthority) =>
            List is { } held && now < held.NextUpdate && !(held.OnlyAuthorities && !isAuthority) && !(held.OnlyOthers && isAuthority) ? held.Crl : null;

        protected override bool IsHeld(DateTimeOffset now) => List is { } held && now < held.NextUpdate;
    }

    /// <param name="Holds">Empty for a revocation, which stays. For a certificate on hold, each address whose list named it, and that list's time.</param>
    private sealed record Revocation(DateTimeOffset LastNamed, (string Address, DateTimeOffset Since)[] Holds);

    /// <param name="MostHeld">The most serials that one list of the issuer has named.</param>
    private sealed record KeptRevocations(FrozenDictionary<string, Revocation> Serials, int MostHeld);

    internal sealed record HeldList(X509Crl Crl, DateTimeOffset ThisUpdate, DateTimeOffset NextUpdate, bool OnlyAuthorities, bool OnlyOthers);
}
