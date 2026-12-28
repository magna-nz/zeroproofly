using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Testing;

/// <summary>
/// A pretend wallet for testing issuers and verifiers. It follows every wallet rule, except that the caller decides when it refills, and that its proofs are
/// <see cref="PretendProofs"/>. Keeps keys in memory. Not for real use.
/// It throws <see cref="WalletRefusedException"/> when a server breaks a rule. May be used by several threads.
/// </summary>
public sealed class TestWallet
{
    private const int MaxBatch = 100;
    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _collecting = []; // By issuer.
    private readonly WalletHttp _http;
    private readonly ITrustSource _trust;
    private readonly TimeProvider _clock;
    private readonly Lock _lock = new();
    private readonly List<WalletCredential> _credentials = [];
    private readonly Dictionary<MdocClaim, RefillGrant> _refills = [];

    /// <param name="http">Must not follow redirects.</param>
    /// <exception cref="ArgumentException">It follows redirects.</exception>
    public TestWallet(HttpMessageHandler http, ITrustSource trust, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(trust);
        (_http, _trust, _clock) = (new WalletHttp(http), trust, clock ?? TimeProvider.System);
    }

    /// <summary>
    /// False for a phone that cannot make proofs. It then shows a credential itself, but only one from an issuer with an authority (<see cref="TestAgeAuthority"/>),
    /// and only where the request allows that, as the EU's profile says. Credentials from ZeroProofly's own issuers are never shown.
    /// </summary>
    public bool CanMakeProofs { get; init; } = true;

    /// <summary>Unused and still valid.</summary>
    public int CredentialsLeft(MdocClaim claim)
    {
        lock (_lock) return Usable(claim).Count();
    }

    /// <summary>Accepts an offer. Returns how many credentials it got, which may be fewer than <paramref name="count"/>.</summary>
    public async Task<int> CollectAsync(string offerLink, string? transactionCode, int count = 10, CancellationToken ct = default)
    {
        RequireCount(count);
        var text = VerifierRequest.ReadLink(offerLink, "openid-credential-offer")["credential_offer"] ?? throw Json.Refuse("The link has no credential_offer.");
        JsonElement offer;
        try
        {
            offer = StrictJson.ParseObject(Encoding.UTF8.GetBytes(text), 64 * 1024);
        }
        catch (MalformedJoseException e)
        {
            throw Json.Refuse($"The offer is not allowed. {e.Message}");
        }

        const string where = "The offer";
        var issuerId = offer.RequiredText("credential_issuer", where);
        var ids = offer.Required("credential_configuration_ids", JsonValueKind.Array, where).Texts("credential_configuration_ids");
        Json.Require(ids.Length == 1, "An offer must be for one credential.");
        var details = offer.Required("grants", JsonValueKind.Object, where).Required(IssuerSession.CodeGrant, JsonValueKind.Object, where);
        Json.Require(details.Has("tx_code") == transactionCode is not null, transactionCode is null ? "This offer needs its transaction code." : "This offer has no transaction code.");

        var grant = new Dictionary<string, string> { ["grant_type"] = IssuerSession.CodeGrant, ["pre-authorized_code"] = details.RequiredText("pre-authorized_code", where) };
        if (transactionCode is not null) grant["tx_code"] = transactionCode;
        // A new key for each offer, so that two offers cannot be linked by it.
        return await CollectAsync(issuerId, ids[0], grant, new SoftwareSigningKey(P256.GeneratePrivateKey()), count, ct).ConfigureAwait(false);
    }

    /// <summary>Gets another batch without a new offer.</summary>
    /// <exception cref="WalletRefusedException">There is no refresh token for this fact, or the issuer refused it.</exception>
    public async Task<int> RefillAsync(MdocClaim claim, int count = 10, CancellationToken ct = default)
    {
        RequireCount(count);
        RefillGrant? refill;
        lock (_lock) _refills.TryGetValue(claim, out refill);
        if (refill is null) throw Json.Refuse("The issuer gave no refresh token for this fact.");
        var grant = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = refill.RefreshToken };
        return await CollectAsync(refill.IssuerId, refill.ConfigurationId, grant, refill.DpopKey, count, ct).ConfigureAwait(false);
    }

    private async Task<int> CollectAsync(string issuerId, string configurationId, Dictionary<string, string> grant, ISigningKey dpopKey, int count, CancellationToken ct)
    {
        // One at a time from each issuer. Otherwise a slow one that began before a key change could delete the credentials of a newer one.
        var turn = _collecting.GetOrAdd(issuerId, _ => new SemaphoreSlim(1, 1));
        await turn.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Checked before anything is sent.
            var entries = (await _trust.GetAsync(ct).ConfigureAwait(false)).Issuers.Where(i => i.Issuer.IssuerId == issuerId).ToArray();
            Json.Require(entries.Length > 0, "The issuer is not on the trust list.");
            Json.Require(entries.Length == 1, "The issuer is on the trust list twice.");
            var trusted = entries[0];
            var session = new IssuerSession(_http, trusted, configurationId, dpopKey, _clock);
            var (credentials, refill) = await session.CollectAsync(grant, count, ct).ConfigureAwait(false);
            lock (_lock)
            {
                // Verifiers refuse these: they have expired, or the issuer's key, lifetime or allowed facts changed. They would be used before the new ones.
                // Worked out first, so that an error in between cannot leave the list half changed.
                var now = _clock.GetUtcNow();
                var refused = _credentials.Where(c => c.IssuerId == issuerId && (now >= c.Validity.ValidUntil
                    || !trusted.AllowedClaims.Contains(c.Claim) || !trusted.Issuer.CouldHaveIssued(c.CertificateDer, c.Validity))).ToHashSet();
                _credentials.RemoveAll(refused.Contains);
                _credentials.AddRange(credentials);
                if (refill is not null) _refills[credentials[0].Claim] = refill;
            }
            return credentials.Count;
        }
        finally
        {
            turn.Release();
        }
    }

    /// <summary>From an issuer with an authority.</summary>
    internal void Add(IEnumerable<WalletCredential> credentials)
    {
        lock (_lock) _credentials.AddRange(credentials);
    }

    /// <summary>
    /// Uses the first group it can satisfy. Returns the page to open next, if any. An <c>openid4vp://</c> link is answered with proofs. An <c>av://</c> link,
    /// the EU's profile, is answered with a credential itself, only from an issuer with an authority, and each such credential is used once.
    /// </summary>
    /// <param name="consent">Called once every check has passed. Return false to decline, which uses up nothing.</param>
    /// <exception cref="WalletRefusedException">A check failed, or the request or a credential expired before the user agreed.</exception>
    public async Task<string?> PresentAsync(string requestLink, Func<ConsentRequest, bool> consent, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(consent);
        ArgumentNullException.ThrowIfNull(requestLink);
        if (requestLink.StartsWith(EuAgeRequest.Scheme + ":", StringComparison.Ordinal)) return await PresentEuAgeAsync(requestLink, consent, ct).ConfigureAwait(false);
        var request = await VerifierRequest.FetchAsync(_http, requestLink, _clock, ct).ConfigureAwait(false);
        var reply = request.Reply!;
        if (Agree(request.Groups, request.Host, request.ExpiresAt, consent, CanProve) is not { } agreed)
            return await PostAsync(reply, new() { ["error"] = "access_denied", ["state"] = reply.State }, ct).ConfigureAwait(false);

        var token = await ProveAsync(agreed, request, ct).ConfigureAwait(false);
        if (request.EncryptionKey is not { } key) return await PostAsync(reply, new() { ["vp_token"] = token.ToJsonString(), ["state"] = reply.State }, ct).ConfigureAwait(false);
        return await PostAsync(reply, new() { ["response"] = Encrypt(key, new() { ["vp_token"] = token, ["state"] = reply.State }) }, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Answers a request made through the browser's Digital Credentials API, in place of both the browser and the wallet. Returns what the page would get, to
    /// post to the site: <c>{"protocol":"...","data":{...}}</c>. Null if the user says no, when a real browser gives the page an error.
    /// </summary>
    /// <param name="requests">What the page gives to the browser: <c>{"requests":[...]}</c>.</param>
    /// <param name="origin">The address of the page, such as <c>https://shop.example</c>. A real browser fills this in, and the page cannot change it.</param>
    /// <param name="consent">Called once every check has passed. Return false to decline, which uses up nothing.</param>
    /// <param name="protocol">Which request to answer: <c>org-iso-mdoc</c> or <c>openid4vp-v1-signed</c>. By default the first.</param>
    /// <exception cref="WalletRefusedException">A check failed, or the request or a credential expired before the user agreed.</exception>
    public async Task<string?> AnswerBrowserAsync(string requests, string origin, Func<ConsentRequest, bool> consent, string? protocol = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(requests);
        ArgumentNullException.ThrowIfNull(consent);
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var page)) throw new ArgumentException("The origin must be like https://shop.example.", nameof(origin));

        var (name, data) = BrowserRequests.Choose(requests, protocol);
        var answer = new JsonObject();
        if (name == IsoEncryption.Protocol)
        {
            var request = BrowserRequests.ReadIso(data, origin);
            // A proof whenever it can make one. Only when it cannot, and the request allows it (zkRequired false), is a credential shown itself, and only one
            // from an issuer with an authority, which cannot make pretend proofs. ZeroProofly's own issuers' credentials are never shown.
            bool Proves(WalletCredential c) => CanProve(c) && request.AcceptsPretendProofs;
            bool CanAnswer(WalletCredential c) => Proves(c) || (c.FromAuthority && !request.ZkRequired);
            lock (_lock)
                Json.Require(request.ZkRequired || request.Facts.All(f => Usable(f.Claim).Any(CanAnswer)),
                    "zkRequired is false, and this wallet cannot make a proof for every fact. It never shows a credential itself, except one from an issuer with an authority.");
            if (Agree([request.Facts], page.Host, DateTimeOffset.MaxValue, consent, CanAnswer, Proves) is not { } agreed) return null;
            var (proofs, plain) = (new List<byte[]>(), new List<byte[]>());
            foreach (var (credential, i) in agreed.Chosen.Select((c, i) => (c, i)))
            {
                if (Proves(credential))
                    proofs.Add(await PretendProofs.CreateDocumentAsync(credential, request.Transcript, _clock.GetUtcNow(), requestId: i, ct).ConfigureAwait(false));
                else
                    plain.Add(await AuthorityCredentials.CreateDocumentAsync(credential.IssuerSigned, credential.Key, request.Transcript, ct: ct).ConfigureAwait(false));
            }
            var response = plain.Count == 0 ? PretendProofs.WriteResponse(proofs) : AuthorityCredentials.WriteResponse(plain, proofs);
            answer["response"] = IsoEncryption.Encrypt(request.EncryptionInfo, request.Transcript, response);
        }
        else
        {
            var request = VerifierRequest.ReadFromBrowser(data.RequiredText("request", "The request"), origin, _clock);
            if (Agree(request.Groups, page.Host, request.ExpiresAt, consent, CanProve) is not { } agreed) return null;
            var token = await ProveAsync(agreed, request, ct).ConfigureAwait(false);
            if (request.EncryptionKey is { } key) answer["response"] = Encrypt(key, new() { ["vp_token"] = token });
            else answer["vp_token"] = token;
        }
        return new JsonObject { ["protocol"] = name, ["data"] = answer }.ToJsonString();
    }

    private sealed record Agreed(AskedFact[] Asked, WalletCredential[] Chosen);

    /// <summary>Only ZeroProofly's own issuers' credentials work with <see cref="PretendProofs"/>.</summary>
    private bool CanProve(WalletCredential credential) => CanMakeProofs && !credential.FromAuthority;

    /// <summary>The EU's profile of OpenID4VP: the credential itself, from an issuer with an authority.</summary>
    private async Task<string?> PresentEuAgeAsync(string requestLink, Func<ConsentRequest, bool> consent, CancellationToken ct)
    {
        var request = EuAgeRequest.Read(requestLink);
        var reply = new VerifierReply(request.ResponseUri, request.State ?? "");
        Dictionary<string, string> Form(string name, string value) => request.State is null ? new() { [name] = value } : new() { [name] = value, ["state"] = request.State };
        if (Agree([[request.Fact]], request.Host, DateTimeOffset.MaxValue, consent, c => c.FromAuthority) is not { } agreed)
            return await PostAsync(reply, Form("error", "access_denied"), ct).ConfigureAwait(false);

        var credential = agreed.Chosen[0];
        var document = await AuthorityCredentials.CreateDocumentAsync(credential.IssuerSigned, credential.Key, request.SessionTranscript(), ct: ct).ConfigureAwait(false);
        var token = new JsonObject { [request.Fact.Id] = new JsonArray(Base64Url.Encode(AuthorityCredentials.WriteResponse([document]))) };
        return await PostAsync(reply, Form("vp_token", token.ToJsonString()), ct).ConfigureAwait(false);
    }

    /// <summary>Chooses credentials for the first group it can, asks the user, and forgets them. Null if the user says no.</summary>
    /// <param name="canUse">Which credentials can answer this request.</param>
    /// <param name="prefer">Chosen first, where there is a choice.</param>
    private Agreed? Agree(IReadOnlyList<AskedFact[]> groups, string host, DateTimeOffset expiresAt, Func<ConsentRequest, bool> consent, Func<WalletCredential, bool> canUse,
        Func<WalletCredential, bool>? prefer = null)
    {
        AskedFact[] asked;
        WalletCredential[] chosen;
        lock (_lock)
        {
            (asked, chosen) = groups.Select(group => (group, Choose(group, canUse, prefer))).FirstOrDefault(c => c.Item2 is not null) is ({ } group, { } found)
                ? (group, found) : throw Json.Refuse("There are not enough unused credentials for this request.");
        }

        if (!consent(new ConsentRequest(host, [.. chosen.Select(c => new ConsentFact(c.Claim, c.IssuerId))]))) return null;

        // Forgotten before anything is sent. If sending fails they stay forgotten, because the verifier may have seen them.
        lock (_lock)
        {
            if (!chosen.All(_credentials.Contains)) throw Json.Refuse("Another request used these credentials first. Try again.");
            // The user may have taken a while. Nothing is used up yet, so stop if the answer would come too late.
            var now = _clock.GetUtcNow();
            Json.Require(now < expiresAt, "The request expired before the user agreed. Start again.");
            Json.Require(chosen.All(c => c.Validity.ValidFrom <= now), "A credential is not valid yet. The clock may have changed. Start again.");
            Json.Require(chosen.All(c => now < c.Validity.ValidUntil), "A credential expired before the user agreed. Start again.");
            _credentials.RemoveAll(chosen.Contains);
        }
        return new(asked, chosen);
    }

    /// <summary>The <c>vp_token</c>.</summary>
    private async Task<JsonObject> ProveAsync(Agreed agreed, VerifierRequest request, CancellationToken ct)
    {
        var transcript = request.SessionTranscript();
        var token = new JsonObject();
        foreach (var (fact, credential) in agreed.Asked.Zip(agreed.Chosen))
        {
            var document = await PretendProofs.CreateDocumentAsync(credential, transcript, _clock.GetUtcNow(), requestId: null, ct).ConfigureAwait(false);
            token[fact.Id] = new JsonArray(Base64Url.Encode(PretendProofs.WriteResponse([document])));
        }
        return token;
    }

    private static string Encrypt(JsonElement key, JsonObject content) => AnswerEncryption.Encrypt(key, Encoding.UTF8.GetBytes(content.ToJsonString()));

    private async Task<string?> PostAsync(VerifierReply to, Dictionary<string, string> form, CancellationToken ct)
    {
        var reply = await _http.PostAsync(to.Uri, new FormUrlEncodedContent(form), NoHeaders, ct).ConfigureAwait(false);
        var next = StrictJson.Text(reply, "redirect_uri");
        return Uri.TryCreate(next, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? next : null;
    }

    /// <summary>A different credential for every fact, or null if there are not enough. Call inside the lock.</summary>
    private WalletCredential[]? Choose(AskedFact[] group, Func<WalletCredential, bool> canUse, Func<WalletCredential, bool>? prefer)
    {
        var chosen = new List<WalletCredential>();
        foreach (var fact in group)
        {
            var usable = Usable(fact.Claim).Where(c => canUse(c) && !chosen.Contains(c));
            if ((prefer is null ? usable : usable.OrderByDescending(prefer)).FirstOrDefault() is not { } credential) return null;
            chosen.Add(credential);
        }
        return [.. chosen];
    }

    private IEnumerable<WalletCredential> Usable(MdocClaim claim)
    {
        var now = _clock.GetUtcNow();
        return _credentials.Where(c => c.Claim == claim && c.Validity.ValidFrom <= now && now < c.Validity.ValidUntil);
    }

    private static void RequireCount(int count)
    {
        if (count is < 1 or > MaxBatch) throw new ArgumentOutOfRangeException(nameof(count), $"Collect 1 to {MaxBatch} at a time.");
    }
}
