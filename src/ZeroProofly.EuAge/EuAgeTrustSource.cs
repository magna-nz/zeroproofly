using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ZeroProofly.Core;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.EuAge;

/// <summary>What a verifier takes from the EU's list.</summary>
public sealed record EuAgeTrustOptions
{
    /// <summary>Only providers from these countries, as two capital letters such as <c>DK</c>. Null for all of them.</summary>
    public IReadOnlyCollection<string>? Countries
    {
        get;
        init
        {
            if (value is not null && (value.Count == 0 || value.Any(c => c is not [>= 'A' and <= 'Z', >= 'A' and <= 'Z'])))
                throw new ArgumentException("Name the countries as two capital letters, such as DK, or leave them out for all.", nameof(Countries));
            field = value is null ? null : value.ToFrozenSet(StringComparer.Ordinal);
        }
    }

    /// <summary>The ages that a verifier accepts proofs of, such as 18 for <c>age_over_18</c>. 1 to 99. Only 18 if not set.</summary>
    public IReadOnlyCollection<int> Ages
    {
        get;
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            if (value.Count == 0 || value.Any(a => a is < 1 or > 99)) throw new ArgumentException("Name the ages as 1 to 99, such as 18.", nameof(Ages));
            field = value.ToFrozenSet();
        }
    } = FrozenSet.Create(18);

    /// <summary>What <see cref="Ages"/> are called in a credential.</summary>
    internal FrozenSet<MdocClaim> Facts => Ages.Select(age => MdocClaim.AgeOver18 with { Element = $"age_over_{age:00}" }).ToFrozenSet();

    /// <summary>How often the list is fetched. The Commission serves it with a 5-minute cache. One hour if not set. One minute to 7 days.</summary>
    public TimeSpan RefreshAfter
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.FromMinutes(1));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromDays(7));
            field = value;
        }
    } = TimeSpan.FromHours(1);

    /// <summary>
    /// How long the list held is used after it was last fetched, if later fetches fail. Then none of its issuers is trusted until a fetch works again.
    /// The same list fetched again counts as fetched. 7 days if not set. One hour to 30 days, and longer than <see cref="RefreshAfter"/>.
    /// </summary>
    public TimeSpan MaxAge
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.FromHours(1));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromDays(30));
            field = value;
        }
    } = TimeSpan.FromDays(7);

    /// <summary>
    /// Keeps the highest sequence through a restart, for example <c>RedisTransactionStore</c>. Without it, a server that restarts could accept an older
    /// list that has not reached its next update. If it fails, a new list is not accepted, and the one in use stays until its next update or its
    /// <see cref="MaxAge"/>.
    /// </summary>
    public ITrustListHistory? History { get; init; }
}

/// <summary>
/// Trusts the issuers on the EU's age verification list, for proofs of age only. Fetches the list over HTTPS in the background, never while a visitor waits,
/// and keeps the last good one. Once that one is past its next update, or was last fetched longer ago than <see cref="EuAgeTrustOptions.MaxAge"/>,
/// none of its issuers is trusted.
/// </summary>
/// <remarks>
/// <para>Each recognised proof of age service becomes one <see cref="AuthorityIssuer"/>, with the ID <c>eu-av:&lt;country&gt;:&lt;16 hex digits&gt;</c>, the
/// start of the SHA-256 of its first certificate with a P-256 key. Its certificates are the anchors. Those without a P-256 key are left out, with a warning.</para>
/// <para>A provider that shares any key or first certificate with another is left out whole, with a warning. This is judged over the whole list, before
/// the countries are chosen.</para>
/// <para>The <see cref="HttpClient"/> must not follow redirects. A redirect is refused. Keep one instance for the life of the app.</para>
/// </remarks>
public sealed class EuAgeTrustSource : ITrustSource, IDisposable
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private readonly HttpClient _http;
    private readonly EuAgeList _list;
    private readonly AuthorityChecks _checks;
    private readonly EuAgeTrustOptions _options;
    private readonly TimeProvider _clock;
    private readonly string _listId;
    private readonly FrozenSet<MdocClaim> _claims;
    private readonly ITimer? _timer;
    private readonly CancellationTokenSource _stop = new();
    private int _disposed;
    private readonly SemaphoreSlim _oneAtATime = new(1, 1);
    private readonly IDisposable[] _owned;

    /// <param name="FetchedAt">When this list was last fetched and then accepted, by the clock's timestamp, which does not go back.</param>
    /// <param name="FetchedOn">The same time by the wall clock, for messages only.</param>
    private sealed record Loaded(EuAgeListContent Content, TrustSnapshot Snapshot, long FetchedAt, DateTimeOffset FetchedOn)
    {
        /// <summary>1 once the warning for <see cref="EuAgeTrustOptions.MaxAge"/> is given.</summary>
        public int WarnedTooOld;
    }
    private volatile Loaded? _loaded;
    private volatile Exception? _failure;
    /// <summary>The warnings given for the list held. Only the one refresh at a time touches it.</summary>
    private readonly HashSet<string> _warned = [];

    // Kept even after the list expires. Only the one refresh at a time touches them.
    private long _highestSequence = -1;
    private byte[] _highestHash = [];

    /// <param name="checks">How proofs from these issuers are checked. Its <see cref="AuthorityChecks.Revocation"/> may be a <see cref="CrlRevocationCheck"/>, which is then told the anchors.</param>
    /// <exception cref="ArgumentException">The list's address is not HTTPS, or it has no signers, or a signer is not a certificate.</exception>
    public EuAgeTrustSource(HttpClient http, EuAgeList list, AuthorityChecks checks, EuAgeTrustOptions? options = null, TimeProvider? clock = null)
        : this(http, list, checks, options, clock, background: true, owned: []) { }

    internal EuAgeTrustSource(HttpClient http, EuAgeList list, AuthorityChecks checks, EuAgeTrustOptions? options, TimeProvider? clock, bool background, IDisposable[] owned)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(list);
        ArgumentNullException.ThrowIfNull(checks);
        var url = list.Address ?? throw new ArgumentException("The list needs an address.", nameof(list));
        if (!url.IsAbsoluteUri || url.Scheme != Uri.UriSchemeHttps || url.UserInfo.Length > 0 || url.Fragment.Length > 0)
            throw new ArgumentException("The list's address must be HTTPS, without a user name or fragment.", nameof(list));
        if (string.IsNullOrWhiteSpace(list.ListType)) throw new ArgumentException("The list needs its type.", nameof(list));
        if (list.Signers is not { Count: > 0 } || list.Signers.Any(s => s is null)) throw new ArgumentException("The list needs at least one signer.", nameof(list));
        foreach (var signer in list.Signers)
        {
            try
            {
                X509CertificateLoader.LoadCertificate(signer).Dispose();
            }
            catch (CryptographicException e)
            {
                throw new ArgumentException("A signer is not a certificate.", nameof(list), e);
            }
        }
        list = list with { Signers = Array.AsReadOnly(list.Signers.Select(s => (byte[])[.. s]).ToArray()) };
        if (options is not null && options.MaxAge <= options.RefreshAfter)
            throw new ArgumentException("The list's MaxAge must be longer than its RefreshAfter.", nameof(options));

        (_http, _list, _checks, _options, _clock, _owned) = (http, list, checks, options ?? new EuAgeTrustOptions(), clock ?? TimeProvider.System, owned);
        _claims = _options.Facts;
        // By the list alone, so that new signers, given by the verifier or a new version of this package, cannot let an older list back in.
        _listId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"zeroproofly-eu-age-list\n{list.Address.AbsoluteUri}\n{list.ListType}")));
        if (background)
        {
            // Started only once it is kept, so that the first run can set the next.
            _timer = _clock.CreateTimer(_ => _ = RunAsync(), null, System.Threading.Timeout.InfiniteTimeSpan, System.Threading.Timeout.InfiniteTimeSpan);
            _timer.Change(TimeSpan.Zero, System.Threading.Timeout.InfiniteTimeSpan);
        }
    }

    public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
    {
        var loaded = _loaded;
        if (loaded is null) throw new TrustUnavailableException("The EU's age verification list has not been read yet, so none of its issuers is trusted.", _failure);
        if (_clock.GetUtcNow() >= loaded.Content.NextUpdate)
            throw new TrustUnavailableException($"The EU's age verification list was due for an update on {loaded.Content.NextUpdate:u}, so none of its issuers is trusted.", _failure);
        // Judged on the list read above, with the time it was fetched, even if a refresh replaces it meanwhile.
        if (IsTooOld(loaded)) throw new TrustUnavailableException(WarnTooOld(loaded), _failure);
        return ValueTask.FromResult(loaded.Snapshot);
    }

    private bool IsTooOld(Loaded loaded) => _clock.GetElapsedTime(loaded.FetchedAt) > _options.MaxAge;

    /// <summary>Warns once for each list held.</summary>
    /// <returns>The message.</returns>
    private string WarnTooOld(Loaded loaded)
    {
        var message = $"The EU's age verification list was last fetched on {loaded.FetchedOn:u}, more than {_options.MaxAge} ago, so none of its issuers is trusted until a fetch works.";
        if (Interlocked.Exchange(ref loaded.WarnedTooOld, 1) == 0) Warn(message, once: false);
        return message;
    }

    private async Task RunAsync()
    {
        var worked = false;
        try
        {
            worked = await RefreshAsync(_stop.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Stopped.
        }
        try
        {
            _timer?.Change(worked ? _options.RefreshAfter : TimeSpan.FromTicks(Math.Min(RetryAfter.Ticks, _options.RefreshAfter.Ticks)), System.Threading.Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
            // Stopped.
        }
    }

    /// <summary>Fetches and reads the list once. False, with a warning, if it could not be used. Tests call it directly.</summary>
    internal async Task<bool> RefreshAsync(CancellationToken ct)
    {
        await _oneAtATime.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var xml = await Download.GetAsync(_http, _list.Address, EuAgeListReader.MaxSize, Timeout, ct).ConfigureAwait(false);
            // When the download finished, not when it was stored.
            await AcceptAsync(xml, _clock.GetTimestamp(), _clock.GetUtcNow(), ct).ConfigureAwait(false);
            _failure = null;
            return true;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            _failure = e;
            Warn($"The EU's age verification list from {_list.Address} could not be used{(_loaded is null ? "" : $", so the one held is kept until its next update, for at most {_options.MaxAge} after it was last fetched")}: {e.Message}", once: false);
            // Here too, so that the limit is reported when no visitor comes.
            if (_loaded is { } held && IsTooOld(held)) WarnTooOld(held);
            return false;
        }
        finally
        {
            _oneAtATime.Release();
        }
    }

    /// <exception cref="MalformedEuAgeListException"></exception>
    private async Task AcceptAsync(byte[] xml, long fetchedAt, DateTimeOffset fetchedOn, CancellationToken ct)
    {
        var content = EuAgeListReader.Read(xml, _list, _clock.GetUtcNow());
        RequireNewest(content.Sequence, content.ContentHash, _highestSequence, _highestHash);

        // Built again each time, as a service may be recognised from a time that has now come. The same warnings are not given twice for one list.
        if (_loaded is not { } held || !held.Content.ContentHash.AsSpan().SequenceEqual(content.ContentHash)) _warned.Clear();
        // Before the history is written, so that a list that cannot be used is not recorded as the newest.
        var snapshot = Build(content);

        if (_options.History is { } history)
        {
            var newest = await history.KeepNewestAsync(_listId, new SeenTrustList(content.Sequence, content.ContentHash), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (newest?.ClaimsHash is null || newest.Sequence < content.Sequence) throw new InvalidOperationException("The trust list history did not keep the list.");
            RequireNewest(content.Sequence, content.ContentHash, newest.Sequence, newest.ClaimsHash);
        }
        ct.ThrowIfCancellationRequested();
        (_highestSequence, _highestHash) = (content.Sequence, content.ContentHash);
        var loaded = _loaded = new Loaded(content, snapshot, fetchedAt, fetchedOn);
        // Each time, so that lists that no visitor needed for a while are kept too.
        if (_checks.Revocation is CrlRevocationCheck revocation) revocation.Watch(loaded.Snapshot.AuthorityIssuers.SelectMany(i => i.Anchors));
    }

    private static void RequireNewest(long sequence, byte[] hash, long highestSequence, byte[] highestHash)
    {
        if (sequence < highestSequence) throw new MalformedEuAgeListException("EU age verification list refused: it is older than one already seen.");
        if (sequence == highestSequence && !hash.AsSpan().SequenceEqual(highestHash))
            throw new MalformedEuAgeListException("EU age verification list refused: another list had the same sequence.");
    }

    /// <summary>
    /// One issuer for each service. Services of one provider that share a certificate or a key, such as a renewed certificate, are one issuer.
    /// A provider that shares any key or first certificate with another is left out whole, judged over the whole list before the countries are
    /// chosen. An entry that cannot be used is left out, with a warning.
    /// </summary>
    private TrustSnapshot Build(EuAgeListContent content)
    {
        Building?.Invoke(content);
        foreach (var problem in content.Problems) Warn(problem);
        bool Chosen(string country) => _options.Countries is not { } countries || countries.Contains(country);

        // Two providers with one key, or one first certificate, could each vouch for the other's certificates. Neither is trusted. Every certificate
        // counts, also one that cannot sign proofs, and over the whole list, so that choosing countries cannot keep one of them.
        var marks = new Dictionary<string, HashSet<int>>(StringComparer.Ordinal);
        void Mark(string mark, int provider)
        {
            if (!marks.TryGetValue(mark, out var providers)) marks[mark] = providers = [];
            providers.Add(provider);
        }
        foreach (var service in content.Services)
        {
            if (service.Certificates.Count > 0) Mark($"first:{Hash(service.Certificates[0])}", service.Provider);
            foreach (var certificate in service.Certificates)
            {
                // The key as written, from any certificate, whatever its algorithm or key usage. And a P-256 point, however it is written.
                if (RawKeyOf(certificate) is { } raw) Mark($"spki:{raw}", service.Provider);
                if (KeyOf(certificate) is { } point) Mark($"key:{point}", service.Provider);
            }
        }
        var sharing = marks.Values.Where(p => p.Count > 1).SelectMany(p => p).ToHashSet();

        var groups = new List<Group>();
        foreach (var service in content.Services)
        {
            if (!Chosen(service.Country)) continue;
            var what = $"\"{service.Name}\" of {service.Country} on the EU's age verification list";
            if (sharing.Contains(service.Provider))
            {
                Warn($"{what} is left out, because another provider on it has the same key or first certificate.");
                continue;
            }
            if (service.Certificates.Count == 0 || service.Certificates[0].Length == 0)
            {
                Warn($"{what} is left out, because it has no certificate that can be read.");
                continue;
            }
            var anchors = new List<(byte[] Der, string Key)>();
            foreach (var certificate in service.Certificates)
            {
                if (KeyOf(certificate) is { } key) anchors.Add((certificate, key));
                else Warn($"A certificate of {what} is left out, because it does not have a P-256 key. Its SHA-256: {Hash(certificate)}.");
            }
            if (anchors.Count == 0)
            {
                Warn($"{what} is left out, because none of its certificates can sign proofs.");
                continue;
            }

            // From the first certificate that can be used, so that the ID does not change if an unusable one is listed first.
            var group = new Group(service.Provider, service.Country, service.Name, $"eu-av:{service.Country}:{Hash(anchors[0].Der)[..16]}", [.. anchors]);
            foreach (var same in groups.Where(g => g.Provider == group.Provider && g.Country == group.Country && (g.Id == group.Id || g.Keys.Overlaps(group.Keys))).ToArray())
            {
                groups.Remove(same);
                group = same with { Anchors = [.. same.Anchors, .. group.Anchors.Where(a => !same.Anchors.Any(b => b.Der.AsSpan().SequenceEqual(a.Der)))] };
            }
            groups.Add(group);
        }

        var allowed = new List<AuthorityIssuer>();
        foreach (var group in groups)
        {
            var issuer = new AuthorityIssuer(group.Id, _claims, Array.AsReadOnly(group.Anchors.Select(a => a.Der).ToArray()));
            try
            {
                _ = new StaticTrustSource(new TrustSnapshot([], []) { AuthorityIssuers = [issuer], AuthorityChecks = _checks });
                allowed.Add(issuer);
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                Warn($"\"{group.Name}\" ({group.Id}) on the EU's age verification list is left out: {e.Message}");
            }
        }

        var snapshot = new TrustSnapshot([], []) { AuthorityIssuers = Array.AsReadOnly(allowed.ToArray()), AuthorityChecks = _checks };
        try
        {
            return new StaticTrustSource(snapshot).GetAsync().Result; // The same checks again, for all of them together.
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            throw new MalformedEuAgeListException($"EU age verification list refused: {e.Message}", e);
        }
    }

    /// <summary>Called as a list is built. Tests use it to make the build fail.</summary>
    internal Action<EuAgeListContent>? Building { get; set; }

    private sealed record Group(int Provider, string Country, string Name, string Id, (byte[] Der, string Key)[] Anchors)
    {
        public HashSet<string> Keys => [.. Anchors.Select(a => a.Key)];
    }

    /// <summary>The point of a P-256 key, in hex, or null for any other certificate.</summary>
    private static string? KeyOf(byte[] der)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (certificate.PublicKey.Oid.Value != "1.2.840.10045.2.1") return null;
            using var key = certificate.GetECDsaPublicKey();
            var parameters = key?.ExportParameters(false);
            if (parameters is not { Curve: { IsNamed: true } curve, Q: { X: { } x, Y: { } y } }) return null;
            var named = curve.Oid.Value == "1.2.840.10045.3.1.7" || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256" or "secp256r1" or "prime256v1";
            return named ? Convert.ToHexString([.. x, .. y]) : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>The SHA-256 of the certificate's SubjectPublicKeyInfo, as its bytes are written, or null if it cannot be read.</summary>
    private static string? RawKeyOf(byte[] der)
    {
        try
        {
            var reader = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER);
            var tbs = reader.ReadSequence().ReadSequence();
            if (tbs.PeekTag().HasSameClassAndValue(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0))) tbs.ReadEncodedValue(); // version
            for (var i = 0; i < 5; i++) tbs.ReadEncodedValue(); // serialNumber, signature, issuer, validity, subject
            return Hash(tbs.ReadEncodedValue().ToArray());
        }
        catch (Exception e) when (e is System.Formats.Asn1.AsnContentException or CryptographicException)
        {
            return null;
        }
    }

    private static string Hash(byte[] der) => Convert.ToHexStringLower(SHA256.HashData(der));

    /// <param name="once">Only once for each list, such as for an entry that is left out.</param>
    private void Warn(string message, bool once = true)
    {
        if (once && !_warned.Add(message)) return;
        try
        {
            _checks.Warn(message);
        }
        catch (Exception)
        {
            // A failing log must not stop the list.
        }
    }

    /// <summary>Stops fetching. Calling it again does nothing.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _timer?.Dispose();
        _stop.Cancel();
        _stop.Dispose();
        foreach (var owned in _owned) owned.Dispose();
    }
}
