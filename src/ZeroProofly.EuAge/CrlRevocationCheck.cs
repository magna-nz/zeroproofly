using System.Collections.Concurrent;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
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
/// <para>The last good list from each address is held, also after its next update. Revoked if any list held from the certificate's issuer names it,
/// even one past its next update, and also when it is on hold. NotRevoked only if one of the certificate's own lists is current and does not name it.
/// Otherwise Unknown. A list replaces the one held only if it is newer, covers the same certificates, and is current when it is stored.</para>
/// <para>A certificate that names no list is NotRevoked, unless a list held from its issuer names it: there is nothing to fetch for it, and the EU does
/// not require revocation. One that names only lists of another kind, such as LDAP, is Unknown, unless a list held names it.</para>
/// <para>The lists and issuers' certificates that the certificates given to <see cref="Watch"/> need are not forgotten for want of use while they are
/// watched. When the table is full, a list that names no certificate can still give up its place to another issuer's list (<see cref="MaxEntries"/>).
/// A list that names a certificate is never given up to make room: only one asked for by no one for seven days, and needed by no watched
/// certificate, is forgotten.</para>
/// <para>For a listed certificate that is not an authority, such as Denmark's, the list comes from the certificate's own issuer. That issuer's certificate
/// is fetched from the address in the certificate, and used only because it signed the certificate.</para>
/// <para>The <see cref="HttpClient"/> must not follow redirects. A redirect is refused.</para>
/// </remarks>
public sealed class CrlRevocationCheck : IRevocationCheck, IDisposable
{
    internal const int MaxListSize = 5 * 1024 * 1024;
    internal const int MaxCertificateSize = 64 * 1024;
    /// <summary>
    /// Lists, and issuers' certificates, held at most. When full, one whose fetch ended without ever giving anything usable, and that no watched
    /// certificate needs, makes room: it holds nothing, so any key may take its place. If there is none, a list that names no certificate is given up,
    /// from the keys that hold at least two more lists than the key that asks: first one that no watched certificate needs, then from the key that
    /// holds the most (<see cref="MostHeld"/>). A list that names a certificate is never given up, so a full table can refuse a new list, but making
    /// room never forgets that a certificate is revoked.
    /// </summary>
    internal const int MaxEntries = 200; // With lists of up to 5 MB, about 1 GB at most.
    /// <summary>Lists held at most for one issuer's key, so that one issuer, whose certificates can name any number of addresses, cannot fill the table.</summary>
    internal const int MaxListsPerIssuer = 50;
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
    private int _disposed;
    private readonly SemaphoreSlim _oneAtATime = new(1, 1);
    private int _added;
    /// <summary>
    /// Held while an entry is asked for, while the cleanup removes one, and while a refresh takes one to fetch (<see cref="Claim"/>), so that none is
    /// removed just as it is asked for or fetched.
    /// </summary>
    private readonly Lock _gate = new();
    /// <summary>One marking of <see cref="ListEntry.Needed"/> at a time, so that an older one cannot overwrite what a newer one found.</summary>
    private readonly Lock _marking = new();

    /// <summary>
    /// By address and the issuer's name and key, not its certificate, so that a renewed certificate of the same issuer finds the same lists.
    /// A list is checked against both the name and the key.
    /// </summary>
    private readonly ConcurrentDictionary<(string Address, string Issuer), ListEntry> _lists = new();
    /// <summary>Issuers' certificates, by address.</summary>
    private readonly ConcurrentDictionary<string, IssuerEntry> _issuers = new();
    /// <summary>What was last given to <see cref="Watch"/>. Their lists, and the issuers' certificates that they need, are not forgotten.</summary>
    private volatile Watched _watched = new([], [], []);

    private sealed record Watched(BcCertificate[] Certificates, HashSet<string> IssuerIds, HashSet<string> IssuerAddresses);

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

    /// <summary>
    /// Starts fetching the lists for these certificates, such as a trust list's anchors, before any proof needs them. Their lists, and the lists of
    /// the certificates that they sign, are not forgotten for want of use while they are watched, though one that names no certificate can give up
    /// its place when the table is full (<see cref="MaxEntries"/>). Each call replaces the certificates watched before.
    /// </summary>
    public void Watch(IEnumerable<byte[]> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var watched = new List<BcCertificate>();
        foreach (var der in certificates)
        {
            try
            {
                watched.Add(Parse(der));
            }
            catch (Exception)
            {
                // Not a certificate: nothing to watch.
            }
        }
        // Each certificate alone, so that one whose issuer's address cannot be read leaves only that one unwatched.
        var addresses = new List<string>();
        foreach (var certificate in watched.ToArray())
        {
            try
            {
                addresses.AddRange(IssuerAddresses(certificate).ToArray());
            }
            catch (Exception)
            {
                watched.Remove(certificate);
                Warn($"The certificate {certificate.SubjectDN} is not watched for revocation, because its issuer's address cannot be read.");
            }
        }
        _watched = new Watched([.. watched], [.. watched.Select(IssuerId)], [.. addresses]);
        // Before any list is asked for below, so that making room for it does not push out a list that is needed only now.
        MarkNeeded();
        foreach (var certificate in watched)
        {
            try
            {
                var now = _clock.GetUtcNow();
                // A root's own list is for the certificates that it signs.
                if (IsRoot(certificate) && certificate.GetBasicConstraints() >= 0) WantLists(certificate, certificate, now);
                else StatusOf(certificate, given: null, now, Held());
            }
            catch (Exception)
            {
                // Cannot be read: nothing to watch.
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
            // One look at the lists held, so that a refresh meanwhile cannot mix two versions in one answer.
            var held = Held();
            Answering?.Invoke();
            var (authority, status) = (default(BcCertificate), RevocationStatus.NotRevoked);
            try
            {
                if (issuer is not null) authority = Parse(issuer);
            }
            catch (FormatException)
            {
                status = RevocationStatus.Unknown; // Or Revoked, if a list held from another certificate of its issuer names it.
            }
            // The certificate, and the authority that signed it, if it has an issuer of its own.
            (byte[] Certificate, BcCertificate? Given)[] both = authority is null ? [(certificate, null)] : [(certificate, authority), (issuer!, null)];
            foreach (var (one, given) in both) status = Worst(status, StatusOrUnknown(one, given, now, held));
            // Soon, rather than at the next minute, for what was not asked for before.
            if (Interlocked.Exchange(ref _added, 0) == 1) Kick();
            return Task.FromResult(status);
        }
        catch (Exception)
        {
            return Task.FromResult(RevocationStatus.Unknown);
        }
    }

    /// <summary>Unknown if this certificate cannot be checked. Each alone, so that one that cannot be never hides that the other is revoked.</summary>
    private RevocationStatus StatusOrUnknown(byte[] certificate, BcCertificate? given, DateTimeOffset now, Dictionary<ListEntry, HeldList> held)
    {
        try
        {
            return StatusOf(Parse(certificate), given, now, held);
        }
        catch (Exception)
        {
            return RevocationStatus.Unknown;
        }
    }

    private static RevocationStatus Worst(RevocationStatus a, RevocationStatus b) =>
        a == RevocationStatus.Revoked || b == RevocationStatus.Revoked ? RevocationStatus.Revoked
        : a == RevocationStatus.Unknown || b == RevocationStatus.Unknown ? RevocationStatus.Unknown : RevocationStatus.NotRevoked;

    /// <summary>Called in an answer, after the lists held are read. Tests use it to refresh in between.</summary>
    internal Action? Answering { get; set; }

    /// <summary>The lists held now, each read once.</summary>
    private Dictionary<ListEntry, HeldList> Held()
    {
        var held = new Dictionary<ListEntry, HeldList>(ReferenceEqualityComparer.Instance);
        foreach (var entry in _lists.Values)
            if (entry.List is { } list) held[entry] = list;
        return held;
    }

    /// <summary>From what is held. Asks for what is missing, to be fetched later.</summary>
    /// <param name="given">Who signed it, if known.</param>
    /// <param name="held">The lists held, read once for the whole answer.</param>
    private RevocationStatus StatusOf(BcCertificate certificate, BcCertificate? given, DateTimeOffset now, Dictionary<ListEntry, HeldList> held)
    {
        // Nothing above a root can revoke it. The list names it, so the list's next read does.
        if (given is null && IsRoot(certificate)) return RevocationStatus.NotRevoked;
        var isAuthority = certificate.GetBasicConstraints() >= 0;
        var (addresses, other) = ListAddresses(certificate);
        if (addresses.Count == 0)
        {
            // Nothing to fetch for it, but a list held for others of its issuer may still name it.
            var known = given is not null ? (Signed(given, certificate) ? [given] : []) : KnownIssuers(certificate, held);
            if (known.Any(issuer => NamedByHeld(issuer, certificate, isAuthority, held))) return RevocationStatus.Revoked;
            return other ? RevocationStatus.Unknown : RevocationStatus.NotRevoked;
        }

        // Every certificate of the issuer that signed it, as a renewed one may sit beside the old.
        var issuers = given is not null ? (Signed(given, certificate) ? [given] : []) : FetchedIssuers(certificate, now);
        // No issuer from its address yet, or none at all: one held for others of its issuer, found by name and key, still counts.
        if (issuers.Count == 0 && given is null) issuers = KnownIssuers(certificate, held);
        if (issuers.Count == 0) return RevocationStatus.Unknown;

        // Asked for first, so that they are fetched whatever the answer.
        var entries = issuers.SelectMany(issuer => WantLists(certificate, issuer, now)).Distinct().ToArray();
        // Any list held from the issuer, even one past its next update, and from any address: a serial names one certificate of an issuer.
        if (issuers.Any(issuer => NamedByHeld(issuer, certificate, isAuthority, held))) return RevocationStatus.Revoked;
        // Not revoked only if at least one of its own lists is current, and covers it.
        return entries.Any(e => held.TryGetValue(e, out var list) && Covers(list, isAuthority) && CoversPoint(list, addresses) && now < list.NextUpdate)
            ? RevocationStatus.NotRevoked : RevocationStatus.Unknown;
    }

    /// <summary>
    /// Whether a list held from this issuer, current or not, that covers a certificate of this kind names it. By the issuer's key and equivalent name,
    /// as a renewed certificate may write either in another way.
    /// </summary>
    private static bool NamedByHeld(BcCertificate issuer, BcCertificate certificate, bool isAuthority, Dictionary<ListEntry, HeldList> held)
    {
        var key = IssuerKey(issuer);
        return held.Any(l => l.Key.IssuerKey == key && SameName(l.Key.Issuer.SubjectDN, issuer.SubjectDN) && Covers(l.Value, isAuthority)
            && l.Value.Crl.GetRevokedCertificate(certificate.SerialNumber) is not null);
    }

    private static bool Covers(HeldList list, bool isAuthority) => !(list.OnlyAuthorities && !isAuthority) && !(list.OnlyOthers && isAuthority);

    /// <summary>Whether a list limited to some distribution points covers a certificate with these addresses (RFC 5280, 6.3.3).</summary>
    private static bool CoversPoint(HeldList list, List<string> addresses) => list.Points is not { } points || addresses.Any(points.Contains);

    /// <summary>
    /// The issuers held, from any address or list, that have the certificate's issuer name and a key that verifies it. Nothing new is fetched, so a
    /// certificate without an issuer's address still finds the lists that were fetched for others of its issuer.
    /// </summary>
    private List<BcCertificate> KnownIssuers(BcCertificate certificate, Dictionary<ListEntry, HeldList> held)
    {
        var found = new Dictionary<string, BcCertificate>(StringComparer.Ordinal);
        foreach (var issuer in held.Keys.Select(e => e.Issuer).Concat(_issuers.Values.SelectMany(e => e.Certificates)))
        {
            if (!SameName(certificate.IssuerDN, issuer.SubjectDN)) continue;
            var id = IssuerId(issuer);
            if (!found.ContainsKey(id) && Signed(issuer, certificate)) found[id] = issuer;
        }
        return [.. found.Values];
    }

    /// <summary>The issuer's name, as it is written, and key, which its lists are checked against.</summary>
    private static string IssuerId(BcCertificate issuer) => Convert.ToHexString(SHA256.HashData([.. issuer.SubjectDN.GetDerEncoded(), .. KeyBytes(issuer)]));

    /// <summary>The issuer's key alone, so that one issuer cannot count as several by writing its name, or a key on a prime-field curve such as P-256, in several ways.</summary>
    private static string IssuerKey(BcCertificate issuer) => Convert.ToHexString(SHA256.HashData(KeyBytes(issuer)));

    /// <summary>
    /// What a signature is checked with, so that two issuers are the same only if the same private key signs for both. A key on a prime-field curve is the same
    /// however its point and curve are written, but never by its point alone: anyone can make a curve on which they have a private key for another's
    /// point. Any other key is taken as it is written, with its algorithm and parameters.
    /// </summary>
    private static byte[] KeyBytes(BcCertificate issuer)
    {
        try
        {
            if (issuer.GetPublicKey() is ECPublicKeyParameters { Parameters: { } on } key && ECAlgorithms.IsFpCurve(on.Curve))
                return new DerSequence(new DerInteger(on.Curve.Field.Characteristic), new DerInteger(on.Curve.A.ToBigInteger()), new DerInteger(on.Curve.B.ToBigInteger()),
                    new DerOctetString(on.G.GetEncoded(compressed: false)), new DerInteger(on.N), new DerOctetString(key.Q.GetEncoded(compressed: false))).GetDerEncoded();
        }
        catch (Exception)
        {
            // It cannot be read, so it verifies nothing. One such certificate must not stop others from being watched.
        }
        return issuer.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded();
    }

    /// <summary>The entries for the certificate's lists, from this issuer. Each is added if it is new and there is room.</summary>
    private List<ListEntry> WantLists(BcCertificate certificate, BcCertificate issuer, DateTimeOffset now)
    {
        var (issuerId, issuerKey) = (IssuerId(issuer), IssuerKey(issuer));
        var entries = new List<ListEntry>();
        foreach (var address in ListAddresses(certificate).Addresses)
            if (Want(_lists, (address, issuerId), () => new ListEntry(address, issuer), now, l => l.IssuerKey == issuerKey) is { } entry) entries.Add(entry);
        return entries;
    }

    private static bool IsRoot(BcCertificate certificate) => Signed(certificate, certificate);

    /// <summary>
    /// Sets <see cref="ListEntry.Needed"/> for every list, so that making room in a full table checks no signatures while a visitor waits. Called by
    /// <see cref="Watch"/>, once the watched certificates are set, and by each refresh before it fetches anything. One at a time, each by the
    /// certificates watched when it began, so that the marks are from the newest watched set.
    /// </summary>
    private void MarkNeeded()
    {
        lock (_marking)
        {
            var watched = _watched;
            foreach (var entry in _lists.Values) entry.Needed = IsNeeded(entry, watched);
        }
    }

    /// <summary>Whether a watched certificate needs this list: the list's issuer is watched, or signed a watched certificate.</summary>
    private bool IsNeeded(ListEntry entry) => IsNeeded(entry, _watched);

    private static bool IsNeeded(ListEntry entry, Watched watched) =>
        watched.IssuerIds.Contains(entry.IssuerId) || watched.Certificates.Any(c => Signed(entry.Issuer, c));

    /// <summary>Whether a watched certificate's issuer is fetched from this address.</summary>
    private bool IsNeeded(IssuerEntry entry) => _watched.IssuerAddresses.Contains(entry.Address);

    /// <summary>Whether this issuer's certificate signed a watched certificate, and so is kept.</summary>
    private bool SignedWatched(BcCertificate issuer) => _watched.Certificates.Any(c => Signed(issuer, c));

    /// <summary>The issuers from the certificate's Authority Information Access that were fetched and really signed it.</summary>
    private List<BcCertificate> FetchedIssuers(BcCertificate certificate, DateTimeOffset now)
    {
        var signers = new List<BcCertificate>();
        string[] addresses;
        try
        {
            addresses = [.. IssuerAddresses(certificate)];
        }
        catch (Exception)
        {
            return signers; // They cannot be read. Its issuer may still be known from a list held.
        }
        foreach (var address in addresses)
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

    /// <param name="sameIssuer">Whether an entry is of the same issuer, which may have at most <see cref="MaxListsPerIssuer"/>. Null for no such limit.</param>
    private T? Want<TKey, T>(ConcurrentDictionary<TKey, T> entries, TKey key, Func<T> create, DateTimeOffset now, Func<T, bool>? sameIssuer = null)
        where TKey : notnull where T : Entry
    {
        lock (_gate)
        {
            if (!entries.TryGetValue(key, out var entry))
            {
                // An issuer with as many as it may have gets no more. None of its own makes room: one may be needed, or be fetched just now.
                var mine = sameIssuer is null ? 0 : entries.Values.Count(sameIssuer);
                if (sameIssuer is not null && mine >= MaxListsPerIssuer) return null;
                // When full, one whose fetch ended without ever giving anything usable, and that no watched certificate needs, makes room. One not
                // yet tried, or being fetched now, is not pushed out: it may give a list any moment. Otherwise Unknown, rather than growing without end.
                if (entries.Count >= MaxEntries)
                {
                    // By the marks of the last refresh or Watch, so that no signature is checked here. Such an entry holds nothing, so any key may take
                    // its place, whatever it holds itself.
                    var room = entries.Where(e => e.Value.Tried && !e.Value.HasGiven && IsFree(e.Value)).OrderBy(e => e.Value.LastAsked).FirstOrDefault();
                    // Every one gave something, or is needed: a list that names no certificate is given up, from the keys that hold at least two more
                    // lists than the key that asks, one that no watched certificate needs first, then from the key with the most. So several keys
                    // cannot fill the table together with lists that name nothing, two keys do not pass one list back and forth, and no revocation
                    // is forgotten.
                    if (room.Value is null && sameIssuer is not null) room = MostHeld(entries, mine);
                    if (room.Value is null || !entries.TryRemove(room)) return null;
                }
                entry = entries.GetOrAdd(key, create());
                Volatile.Write(ref _added, 1);
            }
            entry.LastAsked = now;
            return entry;
        }
    }

    /// <summary>
    /// Whether no watched certificate needs it. For a list, by the marks of the last refresh or Watch; one made since then counts as needed until a
    /// marking looks at it.
    /// </summary>
    private bool IsFree(Entry entry) => entry switch
    {
        ListEntry list => !list.Needed,
        IssuerEntry issuer => !IsNeeded(issuer),
        _ => false,
    };

    /// <summary>
    /// The list to give up when the table is full and none is free. A list that names a certificate is never given up, as it may be the only one that
    /// shows a certificate revoked, and neither is one not yet fetched or being fetched now. Of the rest, from the keys that hold at least two more
    /// lists than the key that asks (<paramref name="asking"/> lists), so that two keys one apart do not pass a list back and forth: first one that no
    /// watched certificate needs, then from the key that holds the most lists, then one that gave no list, then the one asked for least recently. By
    /// the marks of the last refresh or Watch, so no signature is checked here. Default if there is none: the one asking then gets no list.
    /// </summary>
    private static KeyValuePair<TKey, T> MostHeld<TKey, T>(ConcurrentDictionary<TKey, T> entries, int asking) where TKey : notnull where T : Entry
    {
        var lists = entries.Where(e => e.Value is ListEntry).ToArray();
        // Every list of the key, as the key that asks is counted, so that a key one list ahead cannot refuse while one is still to be fetched.
        var held = lists.GroupBy(e => List(e).IssuerKey).ToDictionary(g => g.Key, g => g.Count());
        return lists
            .Where(e => e.Value.Tried && held[List(e).IssuerKey] >= asking + 2 && List(e).List is not { Names: > 0 })
            .OrderBy(e => List(e).Needed)
            .ThenByDescending(e => held[List(e).IssuerKey])
            .ThenBy(e => List(e).List is not null)
            .ThenBy(e => e.Value.LastAsked)
            .FirstOrDefault();

        static ListEntry List(KeyValuePair<TKey, T> e) => (ListEntry)(Entry)e.Value;
    }

    /// <summary>For tests: signatures checked on this thread.</summary>
    [ThreadStatic] internal static int Verified;

    /// <summary>Called between finding an entry old and removing it. Tests use it to ask for the entry in between.</summary>
    internal Action? Forgetting { get; set; }

    /// <summary>Removes the entry only if it is still old, still not needed, and still the one held.</summary>
    /// <returns>Whether it was removed.</returns>
    private bool Forget<TKey, T>(ConcurrentDictionary<TKey, T> entries, TKey key, T entry, DateTimeOffset now) where TKey : notnull where T : Entry
    {
        Forgetting?.Invoke();
        lock (_gate)
        {
            return now - entry.LastAsked > ForgetAfter && !IsNeeded(entry) && entries.TryRemove(KeyValuePair.Create(key, entry));
        }
    }

    private bool IsNeeded(Entry entry) => entry switch
    {
        ListEntry list => IsNeeded(list),
        IssuerEntry issuer => IsNeeded(issuer),
        _ => false,
    };

    /// <summary>
    /// Whether two names are equivalent. BouncyCastle throws for some values, such as a space and then # with no encoding after it. Such a name is the
    /// same only byte for byte, and must not stop the checks of others.
    /// </summary>
    private static bool SameName(X509Name a, X509Name b)
    {
        try
        {
            return a.Equivalent(b, true);
        }
        catch (Exception)
        {
            return a.GetDerEncoded().AsSpan().SequenceEqual(b.GetDerEncoded());
        }
    }

    /// <summary>Whether this issuer signed this certificate.</summary>
    private static bool Signed(BcCertificate issuer, BcCertificate certificate)
    {
        if (!SameName(certificate.IssuerDN, issuer.SubjectDN)) return false;
        Verified++;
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
            MarkNeeded();
            // The time is read for each, as a refresh can take long, and the clock can be set right meanwhile.
            foreach (var (key, entry) in _issuers)
            {
                var now = _clock.GetUtcNow();
                if (now - entry.LastAsked > ForgetAfter && !IsNeeded(entry) && Forget(_issuers, key, entry, now)) continue;
                if (entry.IsDue(now, _refreshAfter) && Claim(_issuers, key, entry)) await FetchAsync(entry, now, ct).ConfigureAwait(false);
            }
            foreach (var (key, entry) in _lists)
            {
                var now = _clock.GetUtcNow();
                if (now - entry.LastAsked > ForgetAfter && !IsNeeded(entry) && Forget(_lists, key, entry, now)) continue;
                if (entry.IsDue(now, _refreshAfter) && Claim(_lists, key, entry)) await FetchAsync(entry, now, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <summary>
    /// Takes an entry for a fetch, under the same gate as making room, so that <see cref="Want"/> never gives up an entry that is being fetched, and
    /// no fetch starts on one that was given up since the refresh came upon it. False if it is no longer held.
    /// </summary>
    private bool Claim<TKey, T>(ConcurrentDictionary<TKey, T> entries, TKey key, T entry) where TKey : notnull where T : Entry
    {
        Fetching?.Invoke();
        lock (_gate)
        {
            if (!entries.TryGetValue(key, out var held) || !ReferenceEquals(held, entry)) return false;
            entry.Tried = false;
            return true;
        }
    }

    /// <summary>Called by the refresh just before it takes an entry to fetch. Tests use it to give up that entry in between.</summary>
    internal Action? Fetching { get; set; }

    private async Task FetchAsync(IssuerEntry entry, DateTimeOffset now, CancellationToken ct)
    {
        entry.LastTried = now;
        try
        {
            var der = await Download.GetAsync(_http, new Uri(entry.Address), MaxCertificateSize, Timeout, ct).ConfigureAwait(false);
            entry.Add(Parse(der), SignedWatched);
            entry.HasGiven = true;
            entry.FetchedAt = now;
            // So that their lists are fetched in this same refresh. Again for any that waited while these were done. One that this issuer did not
            // sign waits again, and is left for the next fetch.
            var done = new HashSet<string>(StringComparer.Ordinal);
            while (entry.TakeWaiting() is { Count: > 0 } waiting && waiting.Keys.Any(done.Add))
            {
                TakingWaiting?.Invoke();
                // By the time now, as the clock may have been set right since the fetch began, and their lists would then look long forgotten.
                foreach (var certificate in waiting.Values) StatusOf(certificate, given: null, _clock.GetUtcNow(), Held());
            }
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            Warn($"The issuer's certificate at {entry.Address} could not be fetched, so revocation is unknown for what it signed: {e.Message}");
        }
        finally
        {
            entry.Tried = true;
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
            // Current when it is stored, not only when the fetch began.
            var list = ReadList(der, entry.Issuer, _clock.GetUtcNow());
            if (entry.List is { } held)
            {
                // Never back to an older list, or to one that covers fewer certificates, as it could leave out one that the held list names.
                if (list.ThisUpdate < held.ThisUpdate) throw new FormatException("it is older than the one held");
                if ((list.OnlyAuthorities && !held.OnlyAuthorities) || (list.OnlyOthers && !held.OnlyOthers) || (list.Points is { } points && (held.Points is not { } before || !before.IsSubsetOf(points))))
                    throw new FormatException("it covers fewer certificates than the one held");
                // Only a newer list replaces it, so that one of the same time cannot release a certificate.
                if (list.ThisUpdate == held.ThisUpdate)
                {
                    entry.FetchedAt = now;
                    return;
                }
            }
            Storing?.Invoke();
            // Again just before it is stored.
            if (list.NextUpdate <= _clock.GetUtcNow()) throw new FormatException($"its next update was due on {list.NextUpdate:u}");
            entry.List = list;
            entry.HasGiven = true;
            entry.FetchedAt = now;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            Warn($"The revocation list at {entry.Address} could not be used{(entry.List is null ? "" : ", so the one held is kept")}: {e.Message}");
        }
        finally
        {
            entry.Tried = true;
        }
    }

    /// <summary>Called just before a list is stored. Tests use it to move the clock.</summary>
    internal Action? Storing { get; set; }

    /// <exception cref="FormatException"></exception>
    internal static HeldList ReadList(byte[] der, BcCertificate issuer, DateTimeOffset now)
    {
        X509Crl crl;
        var names = 0;
        try
        {
            crl = new X509CrlParser().ReadCrl(der) ?? throw new FormatException("it is empty");
            if (!crl.CertificateList.GetDerEncoded().AsSpan().SequenceEqual(der)) throw new FormatException("it is not DER");
            if (!SameName(crl.IssuerDN, issuer.SubjectDN)) throw new FormatException("it is from another issuer");
            crl.Verify(issuer.GetPublicKey());
            // BouncyCastle reads each entry only when a certificate is looked for. A damaged one would then hide what this list and others say.
            foreach (var entry in crl.CertificateList.GetRevokedCertificateEnumeration())
            {
                _ = entry.UserCertificate;
                names++;
            }
        }
        catch (Exception e) when (e is not FormatException)
        {
            throw new FormatException("its signature does not hold, or it is not a revocation list", e);
        }

        var thisUpdate = new DateTimeOffset(DateTime.SpecifyKind(crl.ThisUpdate, DateTimeKind.Utc));
        if (crl.NextUpdate is not { } next) throw new FormatException("it has no next update");
        var nextUpdate = new DateTimeOffset(DateTime.SpecifyKind(next, DateTimeKind.Utc));
        if (thisUpdate - now > ClockAllowance) throw new FormatException("it was issued in the future");
        if (nextUpdate <= now) throw new FormatException($"its next update was due on {nextUpdate:u}");

        var (onlyAuthorities, onlyOthers) = (false, false);
        HashSet<string>? points = null;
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
            // Limited to some distribution points. A name of another kind covers none that can be matched here.
            if (point.DistributionPoint is { } name)
                points = name.Type == DistributionPointName.FullName ? [.. Addresses(GeneralNames.GetInstance(name.Name)).OfType<string>()] : [];
        }
        return new HeldList(crl, thisUpdate, nextUpdate, onlyAuthorities, onlyOthers, points, names);
    }

    /// <summary>
    /// Its CRL addresses over HTTP or HTTPS, and whether it names any other kind, which cannot be fetched here. Addresses that cannot be read count as
    /// another kind, so that a list held from its issuer can still say that it is revoked.
    /// </summary>
    private static (List<string> Addresses, bool Other) ListAddresses(BcCertificate certificate)
    {
        try
        {
            return ReadListAddresses(certificate);
        }
        catch (Exception)
        {
            return ([], true); // BouncyCastle reports bad input with many exception types.
        }
    }

    private static (List<string> Addresses, bool Other) ReadListAddresses(BcCertificate certificate)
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

    /// <summary>Stops fetching. Calling it again does nothing.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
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
        /// <summary>
        /// Whether a fetch was tried and has ended. One not yet tried has not shown that it gives nothing, and one being fetched now may give a list
        /// any moment, so neither makes room for another. Cleared under the gate when a fetch takes the entry (<see cref="Claim"/>), and set after what
        /// the fetch gave, so one that sees it sees that too.
        /// </summary>
        public volatile bool Tried;
        /// <summary>Whether it ever gave a usable list or certificate.</summary>
        public volatile bool HasGiven;

        protected abstract bool IsHeld(DateTimeOffset now);

        public bool IsDue(DateTimeOffset now, TimeSpan refreshAfter) =>
            HasPassed(LastTried, RetryAfter, now) && (!IsHeld(now) || HasPassed(FetchedAt, refreshAfter, now));

        /// <summary>
        /// Whether this long has passed since then. Also if then is still to come: the clock was ahead and was set back, and waiting for it to come
        /// again could stop every fetch for as long as the clock was ahead.
        /// </summary>
        private static bool HasPassed(DateTimeOffset? then, TimeSpan wait, DateTimeOffset now) => then is not { } time || time > now || now - time >= wait;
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

        /// <summary>At most <see cref="MaxKept"/>, newest first. Older ones that signed a watched certificate are kept before the others.</summary>
        /// <param name="keep">Whether an older one signed a watched certificate.</param>
        public void Add(BcCertificate certificate, Func<BcCertificate, bool> keep)
        {
            var encoded = certificate.GetEncoded();
            var older = Certificates.Where(c => !c.GetEncoded().AsSpan().SequenceEqual(encoded)).ToArray();
            var kept = older.Where(keep).Concat(older.Where(c => !keep(c))).Take(MaxKept - 1).ToHashSet();
            Certificates = [certificate, .. older.Where(kept.Contains)];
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
        public string IssuerId { get; } = CrlRevocationCheck.IssuerId(issuer);
        public string IssuerKey { get; } = CrlRevocationCheck.IssuerKey(issuer);
        /// <summary>The last good list, kept after its next update until a newer one replaces it.</summary>
        public volatile HeldList? List;
        /// <summary>
        /// Whether a watched certificate needs it, as last marked by a refresh or by <see cref="Watch"/>, both of which mark every list. Needed until
        /// one has looked at it, so that a list made during a refresh, and tried in that same refresh, does not make room before it is marked.
        /// </summary>
        public volatile bool Needed = true;

        protected override bool IsHeld(DateTimeOffset now) => List is { } held && now < held.NextUpdate;
    }

    /// <param name="Points">The distribution points that it is limited to, or null for all.</param>
    /// <param name="Names">How many certificates it names. Only one that names none can give up its place when the table is full.</param>
    internal sealed record HeldList(X509Crl Crl, DateTimeOffset ThisUpdate, DateTimeOffset NextUpdate, bool OnlyAuthorities, bool OnlyOthers, HashSet<string>? Points, int Names);

    /// <summary>For tests: how many certificates are kept from this issuer's address.</summary>
    internal int IssuerVersions(string address) => _issuers.TryGetValue(address, out var entry) ? entry.Certificates.Length : 0;
}
