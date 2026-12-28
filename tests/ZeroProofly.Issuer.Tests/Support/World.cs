using System.Collections.Concurrent;
using System.Text;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.OpenId;

namespace ZeroProofly.Issuer.Tests.Support;

internal sealed class TestClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Everything an issuer depends on, with ways to break each part.</summary>
internal sealed class World : IAttributeSource, ISecretSource, IKeyRing
{
    public const string IssuerId = "https://id.example";
    public const string User = "user-7f3a";
    public static readonly DateTimeOffset Start = new(2026, 12, 22, 10, 30, 0, TimeSpan.Zero); // A Tuesday.
    public static readonly DateTimeOffset Monday = new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
    public static readonly SoftwareSigningKey IssuerKey = new([.. Enumerable.Repeat((byte)1, 32)]);
    public static readonly byte[] Certificate = Certificates.CreateIssuerAsync(IssuerKey, "Test issuer", MdocClaim.AgeOver18.DocType, Monday, Monday.AddYears(1)).Result;
    public static readonly Fact Over18 = Fact.AgeAtLeast(18);
    public static readonly Fact Over21 = Fact.AgeAtLeast(21);
    /// <summary>Of another document type, so another issuer must issue it. See <see cref="Club"/>.</summary>
    public static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Member", Rule.All(Rule.IsTrue("member"), Rule.StillValid("member_until")));

    public TestClock Clock { get; } = new(Start);
    public SpyStore Store { get; }
    public ConcurrentQueue<IssuerRefusal> Refusals { get; } = [];
    public Dictionary<string, UserAttributes?> Users { get; } = new() { [User] = Adult() };
    public List<byte[]> NonceKeys { get; } = [[.. Enumerable.Repeat((byte)9, 32)]];
    public KeySet Keys { get; set; } = new([new CertifiedKey(IssuerKey, Certificate)], []);
    public Exception? AttributeFailure { get; set; }
    public Exception? SecretFailure { get; set; }
    public Exception? KeyFailure { get; set; }
    /// <summary>Runs before attributes are read.</summary>
    public Func<Task>? OnAttributes { get; set; }
    public int AttributeReads { get; private set; }
    public OpenIdIssuerOptions Options { get; set; } = new() { IssuerId = IssuerId, Facts = [Over18, Over21] };
    public OpenIdIssuer Issuer => _issuer ??= NewIssuer();
    private OpenIdIssuer? _issuer;

    /// <summary>How far the store's clock is ahead of the servers'.</summary>
    public TimeSpan StoreIsAhead { get; set; }

    /// <param name="store">One that outlives this world, as after a restart.</param>
    public World(ITransactionStore? store = null) => Store = new SpyStore(store ?? new InMemoryTransactionStore(new StoreClock(this)));

    public static World Club(ITransactionStore? store = null) => For(Wallet.NewKey(), [Member], store);

    /// <summary>An issuer of other facts, which must have one document type.</summary>
    public static World For(ISigningKey key, Fact[] facts, ITransactionStore? store = null) => new(store)
    {
        Options = new() { IssuerId = IssuerId, Facts = facts }, Keys = new([Certify(key, facts[0].Claim.DocType)], []),
    };

    public static CertifiedKey Certify(ISigningKey key, string docType, int startWeek = 0, int years = 1) =>
        new(key, Certificates.CreateIssuerAsync(key, "Test", docType, Monday.AddDays(7 * startWeek), Monday.AddYears(years)).Result);

    private sealed class StoreClock(World world) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => world.Clock.Now + world.StoreIsAhead;
    }

    /// <summary>A wallet provider's key, whose attestations the EU issuers of these tests trust.</summary>
    public static readonly SoftwareSigningKey AttesterKey = new([.. Enumerable.Repeat((byte)3, 32)]);
    public static readonly ClientAttestationOptions Attesters = new() { TrustedKeys = [AttesterKey.PublicKey] };

    /// <summary>The configuration that offers and requests name for this fact.</summary>
    public string ConfigurationId(Fact? fact = null) => EuAge is null ? (fact ?? Over18).Id : EuAgeIssuerOptions.ConfigurationId;

    /// <summary>Set for an issuer with an authority's certificate, in place of <see cref="Options"/> and <see cref="Keys"/>.</summary>
    public (EuAgeIssuerOptions Options, DocumentSigner Signer)? EuAge { get; set; }

    /// <summary>Another server for the same issuer, with the same store.</summary>
    public OpenIdIssuer NewIssuer() => EuAge is (var options, var signer)
        ? new(options, signer, this, this, Store, Clock, Refusals.Enqueue)
        : new(Options, this, this, this, Store, Clock, Refusals.Enqueue);

    public static UserAttributes Adult() => new UserAttributes().Set("birth_date", new DateOnly(1990, 5, 17)).Set("member", true).Set("member_until", new DateOnly(2060, 1, 1));

    async Task<UserAttributes?> IAttributeSource.GetAsync(string userId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        AttributeReads++;
        if (OnAttributes is not null) await OnAttributes();
        return AttributeFailure is null ? Users.GetValueOrDefault(userId) : throw AttributeFailure;
    }

    ValueTask<IReadOnlyList<byte[]>> ISecretSource.GetAsync(string name, CancellationToken ct) =>
        SecretFailure is not null ? throw SecretFailure
        : name == Options.NonceSecretName ? ValueTask.FromResult<IReadOnlyList<byte[]>>([.. NonceKeys]) : throw new SecretUnavailableException("Wrong name.");

    ValueTask<KeySet> IKeyRing.GetAsync(CancellationToken ct) => KeyFailure is null ? ValueTask.FromResult(Keys) : throw KeyFailure;

    public IssuerRefusal LastRefusal => Refusals.Last();
}

public enum WhenCancelled { Carry_on, Stop_before_the_work, Do_the_work_and_lose_the_reply }

/// <summary>Records what is stored, and can run something just before a chosen call.</summary>
internal sealed class SpyStore(ITransactionStore inner) : ITransactionStore
{
    private int _calls;

    public ConcurrentQueue<byte[]> Written { get; } = [];
    public int Calls => _calls;
    /// <summary>Gets the number of the call, from 1.</summary>
    public Func<int, Task>? Before { get; set; }

    public int Marks { get; private set; }
    public WhenCancelled WhenCancelled { get; set; }

    public void Reset() => (_calls, Before, WhenCancelled) = (0, null, WhenCancelled.Carry_on);

    private async Task<T> RunAsync<T>(Func<Task<T>> work, CancellationToken ct, params byte[][] data)
    {
        foreach (var item in data) Written.Enqueue(item);
        var call = Interlocked.Increment(ref _calls);
        if (Before is { } before) await before(call);
        if (WhenCancelled == WhenCancelled.Stop_before_the_work) ct.ThrowIfCancellationRequested();
        var result = await work();
        if (WhenCancelled == WhenCancelled.Do_the_work_and_lose_the_reply) ct.ThrowIfCancellationRequested();
        return result;
    }

    public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) =>
        RunAsync(() => inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit), ct, owner, key, value);

    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => RunAsync(async () => { await inner.RemoveOwnerAsync(owner); return true; }, ct, owner);

    public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => RunAsync(() => inner.GetAsync(key), ct, key);

    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => RunAsync(() => inner.TakeAsync(key), ct, key);

    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        Marks++;
        return RunAsync(() => inner.TryMarkUsedAsync(key, expiresAt), ct, key);
    }

    public string AllText => string.Join("\n", Written.Select(w => Encoding.UTF8.GetString(w)));
}
