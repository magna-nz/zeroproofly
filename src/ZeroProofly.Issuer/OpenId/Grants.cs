using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Issuer.OpenId;

/// <param name="CodeHash">For an offer that needs a transaction code.</param>
/// <param name="KeyId">For a token: the only DPoP key it works with.</param>
internal sealed record Grant(string UserId, string FactId, string? CodeHash = null, string? KeyId = null);

/// <summary>
/// Everything the issuer keeps. Codes and tokens are stored only as hashes.
/// <para>
/// Stopping a user must also beat a request that is half done. So a request always saves what it hands out <b>before</b> it uses up,
/// or looks again at, the grant that allows it. <see cref="StopUserAsync"/> removes in the opposite order. Either the request finds its grant
/// gone, or what it saved is removed.
/// </para>
/// </summary>
internal sealed class Grants(string issuerId, ITransactionStore store, TimeProvider clock)
{
    public static readonly TimeSpan OfferLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(10);
    public const int MaxCodeAttempts = 3;
    /// <summary>Per code or token. Each counts for 5 to 15 minutes, depending on the time in its proof. Each leaves a mark behind, so without a limit one holder could fill the store.</summary>
    public const int MaxRequestsPerGrant = 20;

    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    // The oldest is dropped at the limit. High enough for someone with several devices and facts.
    private const int MaxOffers = 10;
    private const int MaxTokens = 20;
    private const int MaxRefreshTokens = 50;

    private const string Offers = "offer";
    private const string Tokens = "token";
    private const string RefreshTokens = "refresh";

    public Task<bool> AddOfferAsync(string code, Grant grant, CancellationToken ct) => AddAsync(Offers, code, grant, OfferLifetime, MaxOffers, ct);
    public Task<Grant?> FindOfferAsync(string code, CancellationToken ct) => FindAsync(Offers, code, ct);
    public Task<bool> UseOfferAsync(string code, CancellationToken ct) => UseAsync(Offers, code, ct);

    public Task<bool> AddTokenAsync(string token, Grant grant, CancellationToken ct) => AddAsync(Tokens, token, grant, TokenLifetime, MaxTokens, ct);
    public Task<Grant?> FindTokenAsync(string token, CancellationToken ct) => FindAsync(Tokens, token, ct);
    public Task<bool> UseTokenAsync(string token, CancellationToken ct) => UseAsync(Tokens, token, ct);

    public Task<bool> AddRefreshTokenAsync(string token, Grant grant, TimeSpan lifetime, CancellationToken ct) =>
        AddAsync(RefreshTokens, token, grant, lifetime, MaxRefreshTokens, ct);
    public Task<Grant?> FindRefreshTokenAsync(string token, CancellationToken ct) => FindAsync(RefreshTokens, token, ct);
    public Task<bool> DeleteRefreshTokenAsync(string token, CancellationToken ct) => UseAsync(RefreshTokens, token, ct);

    /// <summary>The document type that a key has signed this year or last, if that is another one. Only looks.</summary>
    public async Task<string?> FindOtherTypeAsync(byte[] publicKey, string docType, CancellationToken ct)
    {
        foreach (var year in KeyYears())
            if (await FindKeyTypeAsync(publicKey, year, ct).ConfigureAwait(false) is { } known && known != docType) return known;
        return null;
    }

    /// <summary>
    /// Call before signing. Remembers that this key signs this document type, until at least a year after it last did, which is far longer than its credentials
    /// last. Returns the other type if the key has signed one, and then it must not sign.
    /// </summary>
    /// <remarks>
    /// This year's signature also claims next year, and next year first. So two servers that start together always want one of the same entries, even if their
    /// clocks are on different sides of New Year, and only one can add it.
    /// </remarks>
    public async Task<string?> ClaimKeyAsync(byte[] publicKey, string docType, CancellationToken ct)
    {
        // Both years are read before anything is added. Otherwise a server with a wrong setting could claim next year, and so stop the right one.
        var missing = new List<int>();
        foreach (var year in KeyYears())
        {
            var known = await FindKeyTypeAsync(publicKey, year, ct).ConfigureAwait(false);
            if (known is null) missing.Add(year);
            else if (known != docType) return known;
        }
        foreach (var year in missing)
        {
            var key = KeyType(publicKey, year);
            var end = new DateTimeOffset(year + 1, 1, 8, 0, 0, 0, TimeSpan.Zero); // A week longer, for a server whose clock is behind.
            if (await store.TryAddAsync(key, key, Encoding.UTF8.GetBytes(docType), end, ct: ct).ConfigureAwait(false)) continue;
            var known = await FindKeyTypeAsync(publicKey, year, ct).ConfigureAwait(false) ?? throw new InvalidOperationException("The store lost a key's document type.");
            if (known != docType) return known;
        }
        return null;
    }

    /// <summary>For a record that must outlive every credential and certificate. The stores take a date this far away.</summary>
    private static readonly DateTimeOffset Never = new(9999, 12, 31, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Call before signing. Remembers, for ever, which kind of certificate a key signs with: weekly or an authority's. Unlike the document type, this is not
    /// allowed to lapse, because a key that was retired and is brought back years later must still not sign with the other kind. Returns the other kind if
    /// the key has signed with it, and then it must not sign.
    /// </summary>
    public async Task<string?> ClaimKindAsync(byte[] publicKey, string kind, CancellationToken ct)
    {
        if (await FindKindAsync(publicKey, ct).ConfigureAwait(false) is { } known) return known == kind ? null : known;
        var key = KeyKind(publicKey);
        if (await store.TryAddAsync(key, key, Encoding.UTF8.GetBytes(kind), Never, ct: ct).ConfigureAwait(false)) return null;
        var found = await FindKindAsync(publicKey, ct).ConfigureAwait(false) ?? throw new InvalidOperationException("The store lost a key's kind of certificate.");
        return found == kind ? null : found;
    }

    /// <summary>The kind of certificate that a key has signed with, if that is another one. Only looks.</summary>
    public async Task<string?> FindOtherKindAsync(byte[] publicKey, string kind, CancellationToken ct) =>
        await FindKindAsync(publicKey, ct).ConfigureAwait(false) is { } known && known != kind ? known : null;

    private async Task<string?> FindKindAsync(byte[] publicKey, CancellationToken ct) =>
        await store.GetAsync(KeyKind(publicKey), ct).ConfigureAwait(false) is { } saved ? Encoding.UTF8.GetString(saved) : null;

    /// <summary>Without the issuer's ID, as for the document type.</summary>
    internal static byte[] KeyKind(byte[] publicKey) => StoreKey.Hash("zeroproofly-key-kind", Convert.ToHexString(publicKey));

    private int[] KeyYears() => [clock.GetUtcNow().UtcDateTime.Year + 1, clock.GetUtcNow().UtcDateTime.Year];

    private async Task<string?> FindKeyTypeAsync(byte[] publicKey, int year, CancellationToken ct) =>
        await store.GetAsync(KeyType(publicKey, year), ct).ConfigureAwait(false) is { } saved ? Encoding.UTF8.GetString(saved) : null;

    /// <summary>Without the issuer's ID, because two issuers must not share a key either.</summary>
    private static byte[] KeyType(byte[] publicKey, int year) => StoreKey.Hash("zeroproofly-key-type", Convert.ToHexString(publicKey), year.ToString(CultureInfo.InvariantCulture));

    /// <summary>Throws if the store cannot be reached.</summary>
    public Task CheckReadyAsync(CancellationToken ct) => store.GetAsync(Hash("ready"), ct);

    /// <summary>The order matters. See the class summary.</summary>
    public async Task StopUserAsync(string userId, CancellationToken ct)
    {
        await store.RemoveOwnerAsync(Owner(Offers, userId), ct).ConfigureAwait(false);
        await store.RemoveOwnerAsync(Owner(RefreshTokens, userId), ct).ConfigureAwait(false);
        await store.RemoveOwnerAsync(Owner(Tokens, userId), ct).ConfigureAwait(false);
    }

    /// <summary>Takes one of the three attempts at a transaction code. Null if none is left. Give it back if the code was right.</summary>
    public async Task<byte[]?> TakeAttemptAsync(string code, CancellationToken ct) =>
        await TakeSlotAsync(Hash("attempts", code), MaxCodeAttempts, MarkEnd(clock.GetUtcNow() + OfferLifetime), ct).ConfigureAwait(false);

    /// <summary>Takes one of today's batches for this user and fact. Null if none is left. Give it back if no batch was issued.</summary>
    /// <param name="now">The time that the batch's dates are for, so that it counts for the same day.</param>
    public async Task<byte[]?> TakeBatchAsync(string userId, string factId, int maxPerDay, DateTimeOffset now, CancellationToken ct)
    {
        var today = now.UtcDateTime.Date;
        var day = today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        // An hour longer, for a server whose clock is a little behind.
        var expiresAt = new DateTimeOffset(today.AddDays(1), TimeSpan.Zero).AddHours(1);
        return await TakeSlotAsync(Hash("batches", userId, factId, day), maxPerDay, expiresAt, ct).ConfigureAwait(false);
    }

    /// <summary>Cannot be cancelled, for the same reason as taking one.</summary>
    public Task GiveBackAsync(byte[] slot) => store.TakeAsync(slot, CancellationToken.None);

    /// <summary>Counts a request made with a code or token, for as long as its mark is kept. Null if there were too many. Give it back if no mark was added.</summary>
    public Task<byte[]?> TakeRequestAsync(string secret, CheckedDpop proof, CancellationToken ct) =>
        TakeSlotAsync(Hash("requests", secret), MaxRequestsPerGrant, MarkEnd(proof.ExpiresAt), ct);

    /// <summary>False if this DPoP proof was used before.</summary>
    public Task<bool> MarkUsedAsync(CheckedDpop proof, CancellationToken ct) =>
        store.TryMarkUsedAsync(Hash("dpop", proof.KeyId, proof.Id), MarkEnd(proof.ExpiresAt), ct);

    /// <summary>False if this wallet attestation proof was used before.</summary>
    public Task<bool> MarkUsedAsync(CheckedAttestation proof, CancellationToken ct) =>
        store.TryMarkUsedAsync(Hash("attestation-pop", proof.KeyId, proof.ProofId), MarkEnd(proof.ExpiresAt), ct);

    /// <summary>False if this nonce was used before.</summary>
    public Task<bool> MarkUsedAsync(CheckedNonce nonce, CancellationToken ct) =>
        store.TryMarkUsedAsync(Hash("nonce", Convert.ToHexString(nonce.Id)), MarkEnd(nonce.ExpiresAt), ct);

    /// <summary>Longer than the thing itself works, because the store's clock may be ahead of ours, or another server's behind.</summary>
    private static DateTimeOffset MarkEnd(DateTimeOffset expiresAt) => expiresAt + ClockAllowance;

    /// <summary>Includes the offer's own code, which is not stored. The few possible values cannot be tried out by someone who reads the store.</summary>
    public string HashTransactionCode(string code, string transactionCode) => Convert.ToHexString(Hash("tx_code", code, transactionCode));

    /// <summary>A caller who hangs up here could leave a slot taken with nobody to give it back, so the store is not told.</summary>
    private async Task<byte[]?> TakeSlotAsync(byte[] group, int count, DateTimeOffset expiresAt, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        for (var i = 0; i < count; i++)
        {
            var slot = Hash("slot", Convert.ToHexString(group), i.ToString(CultureInfo.InvariantCulture));
            if (await store.TryAddAsync(group, slot, [1], expiresAt, count, CancellationToken.None).ConfigureAwait(false)) return slot;
        }
        return null;
    }

    private Task<bool> AddAsync(string kind, string secret, Grant grant, TimeSpan lifetime, int limit, CancellationToken ct) =>
        store.TryAddAsync(Owner(kind, grant.UserId), Hash(kind, secret), Write(grant), clock.GetUtcNow() + lifetime, limit, ct);

    private async Task<Grant?> FindAsync(string kind, string secret, CancellationToken ct) =>
        await store.GetAsync(Hash(kind, secret), ct).ConfigureAwait(false) is { } value ? Read(value) : null;

    private async Task<bool> UseAsync(string kind, string secret, CancellationToken ct) =>
        await store.TakeAsync(Hash(kind, secret), ct).ConfigureAwait(false) is not null;

    private byte[] Owner(string kind, string userId) => Hash("owner", kind, userId);

    private byte[] Hash(params string[] parts) => StoreKey.Hash(["zeroproofly-issuer", issuerId, .. parts]);

    private static byte[] Write(Grant grant)
    {
        var json = new JsonObject { ["user"] = grant.UserId, ["fact"] = grant.FactId };
        if (grant.CodeHash is not null) json["code"] = grant.CodeHash;
        if (grant.KeyId is not null) json["key"] = grant.KeyId;
        return Encoding.UTF8.GetBytes(json.ToJsonString());
    }

    private static Grant Read(byte[] value)
    {
        var json = StrictJson.ParseObject(value, value.Length);
        return new Grant(Required(json, "user"), Required(json, "fact"), StrictJson.Text(json, "code"), StrictJson.Text(json, "key"));
    }

    private static string Required(JsonElement json, string name) =>
        StrictJson.Text(json, name) ?? throw new InvalidOperationException("A stored entry is damaged.");
}
