using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Trust;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>
/// Asks wallets for proofs over OpenID4VP 1.0, or through the browser's Digital Credentials API, and checks them. Safe to share between requests. It never contacts an issuer.
/// Send every reply as it is, with <c>Cache-Control: no-store</c>.
/// </summary>
public sealed class OpenIdVerifier
{
    private const int MaxSessionIdLength = 1024;
    private const int SecretSize = 32;
    // More than one request needs, so that two started at the same moment cannot push out each other's parts.
    private const int MaxEntriesPerSession = 30;
    private const int MaxReplaceAttempts = 10;
    private const string ClientIdPrefix = "x509_san_dns:";
    /// <summary>For the EU's profile, whose requests are not signed (OpenID4VP 1.0, section 5.9.3).</summary>
    private const string RedirectPrefix = "redirect_uri:";
    private const string EuAgeScheme = "av://";
    private const string BrowserProtocol = "openid4vp-v1-signed";
    // A 360 KB proof grows by a third in base64, and again when it is encrypted.
    private const int MaxBytesPerFact = 768 * 1024;
    private const int MaxFacts = ProofPolicy.MaxFacts;
    private static readonly TimeSpan ResultLifetime = TimeSpan.FromMinutes(2);
    /// <summary>More than the trust list and the proof take together. The browser's session outlives the request by this too, or it could end before the result.</summary>
    private static readonly TimeSpan MaxCheckTime = TimeSpan.FromMinutes(1);
    private static readonly ProofResult NotAnswered = new(ProofFailure.NotAnswered, [], RelayProtected: false);

    private readonly OpenIdVerifierOptions _options;
    private readonly ITrustSource _trust;
    private readonly IKeyRing _siteKeys;
    private readonly TrialSigner _trial;
    private readonly ITransactionStore _store;
    private readonly TimeProvider _clock;
    private readonly IZeroKnowledgeProofs _proofs;
    private readonly AnswerChecker _checker;

    /// <summary>How long a browser's session is kept for one request.</summary>
    internal TimeSpan CheckLifetime => _options.RequestLifetime + MaxCheckTime + ResultLifetime;

    /// <summary>The most that a wallet may send.</summary>
    internal const int MaxBodyBytes = MaxFacts * MaxBytesPerFact;

    /// <summary>Only tests change this, because encryption cannot be broken from outside.</summary>
    internal Action CheckEncryption { get; init; } = AnswerEncryption.CheckWorks;
    internal Action CheckIsoEncryption { get; init; } = IsoEncryption.CheckWorks;

    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public OpenIdVerifier(OpenIdVerifierOptions options, IKeyRing siteKeys, ITrustSource trust, ITransactionStore store, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(siteKeys);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options.Proofs, nameof(options));
        _proofs = new CheckedProofs(options.Proofs);
        Validate(options, _proofs.SystemIds);
        (_options, _siteKeys, _trust, _store, _clock) = (options, siteKeys, trust, store, clock ?? TimeProvider.System);
        _checker = new AnswerChecker(trust, _clock, _proofs, new UsedCredentials(store, options.Host));
        _trial = new TrialSigner(_clock);
    }

    /// <summary>Starts a proof for one browser session. It replaces the session's earlier request.</summary>
    /// <param name="sessionId">A secret that only this browser has, such as its session cookie. 1 to 1024 characters. Stored only as a hash.</param>
    /// <exception cref="InvalidOperationException">The verifier has no usable certificate.</exception>
    /// <exception cref="SigningKeyException">The verifier's signing key cannot be used now. The message is for your logs, not for visitors.</exception>
    public async Task<ProofRequest> CreateRequestAsync(string sessionId, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(policy);
        if (!Enum.IsDefined(flow)) throw new ArgumentOutOfRangeException(nameof(flow));

        var (issuedAt, expiresAt) = NewLifetime();
        var signer = FindSigner(await _siteKeys.GetAsync(ct).ConfigureAwait(false), expiresAt);

        // Separate values, so that knowing one does not give away another.
        var (id, requestId, answerId, state, nonce) = (NewSecret(), NewSecret(), NewSecret(), NewSecret(), NewSecret());
        var requestKey = Key("request", requestId);
        var encryption = _options.EncryptAnswers ? AnswerEncryption.CreateKey() : null;
        var saved = new SavedRequest(id, policy, flow, Convert.ToHexString(Key("state", state)), Convert.ToHexString(requestKey),
            ClientIdPrefix + _options.Host, nonce, $"{_options.ResponseUriBase}/{answerId}", encryption is null ? null : ToSaved(encryption));
        var jwt = await SignAsync(signer, RequestObject.Create(saved, state, encryption?.PublicJwk, issuedAt, expiresAt, _proofs.SystemIds), ct).ConfigureAwait(false);

        var owner = Key("owner", sessionId);
        await ReplaceSessionAsync(owner, sessionId, new SavedSession(id, policy, flow), expiresAt + MaxCheckTime + ResultLifetime, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, Key("answer", answerId), saved.ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, requestKey, Encoding.ASCII.GetBytes(jwt), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);

        return new ProofRequest($"openid4vp://?client_id={Uri.EscapeDataString(saved.ClientId)}&request_uri={Uri.EscapeDataString($"{_options.RequestUriBase}/{requestId}")}");
    }

    /// <summary>
    /// Starts a proof through the browser's Digital Credentials API, for one browser session. It replaces the session's earlier request of any kind.
    /// Give the answer to <see cref="ReceiveBrowserAnswerAsync"/>. See section 13.
    /// </summary>
    /// <param name="sessionId">As for <see cref="CreateRequestAsync"/>.</param>
    /// <exception cref="InvalidOperationException"><see cref="OpenIdVerifierOptions.Origin"/> is not set, or the verifier has no usable certificate.</exception>
    /// <exception cref="SigningKeyException">The verifier's signing key cannot be used now. The message is for your logs, not for visitors.</exception>
    public async Task<BrowserProofRequest> CreateBrowserRequestAsync(string sessionId, ProofPolicy policy, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(policy);
        var origin = _options.Origin ?? throw new InvalidOperationException("Set Origin in OpenIdVerifierOptions to use the browser's API.");

        var (issuedAt, expiresAt) = NewLifetime();
        var signer = FindSigner(await _siteKeys.GetAsync(ct).ConfigureAwait(false), expiresAt);
        var requests = new JsonArray();
        var protocols = new Dictionary<string, SavedProtocol>();
        // First, because the EU's app reads only the first. It has no way to say "one of these", so it is only for policies with one option.
        if (policy.Groups is [var claims])
        {
            var privateKey = P256.GeneratePrivateKey();
            var info = IsoEncryption.CreateInfo(RandomNumberGenerator.GetBytes(SecretSize), P256.GetPublicKey(privateKey));
            // The EU's profile says that a verifier must also take the credential itself from a phone that cannot make a proof. Only its issuers may send one.
            var allowsPlain = FromAuthorities(await TryGetTrustAsync(ct).ConfigureAwait(false), claims);
            Offer(IsoEncryption.Protocol, new JsonObject { ["deviceRequest"] = Base64Url.Encode(IsoRequest.Create(claims, _proofs.SystemIds, zkRequired: !allowsPlain)), ["encryptionInfo"] = info },
                new SavedProtocol(null, privateKey, SessionTranscript.ForIsoBrowserApi(origin, info), allowsPlain));
        }

        var (id, nonce) = (NewSecret(), NewSecret());
        var encryption = _options.EncryptAnswers ? AnswerEncryption.CreateKey() : null;
        var key = encryption is null ? null : ToSaved(encryption);
        var request = RequestObject.CreateForBrowser(origin, ClientIdPrefix + _options.Host, nonce, policy, encryption?.PublicJwk, issuedAt, expiresAt, _proofs.SystemIds);
        Offer(BrowserProtocol, new JsonObject { ["request"] = await SignAsync(signer, request, ct).ConfigureAwait(false) },
            new SavedProtocol(key?.Id, key?.PrivateKey, SessionTranscript.ForBrowserApi(origin, nonce, key?.Thumbprint)));

        var owner = Key("owner", sessionId);
        // Finished in the same way as a proof on the same device, with a code.
        await ReplaceSessionAsync(owner, sessionId, new SavedSession(id, policy, ProofFlow.SameDevice), expiresAt + MaxCheckTime + ResultLifetime, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, Key("browser", id), new SavedBrowserRequest(id, policy, protocols).ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);
        return new BrowserProofRequest(new JsonObject { ["requests"] = requests }.ToJsonString());

        void Offer(string protocol, JsonObject data, SavedProtocol saved)
        {
            requests.Add((JsonNode)new JsonObject { ["protocol"] = protocol, ["data"] = data });
            protocols.Add(protocol, saved);
        }
    }

    /// <summary>
    /// Starts a proof with the EU's profile of OpenID4VP, for its age verification app and others like it: an <c>av://</c> link that holds the whole request,
    /// not signed, asking for the credential itself (<c>mso_mdoc</c>) and not for a proof, answered without encryption (SPEC.md section 7). It replaces the
    /// session's earlier request of any kind, and is finished like <see cref="CreateRequestAsync"/>'s. The verifier then sees the credential: the fact, the
    /// issuer's certificate, its dates and a device key. Each credential is accepted once.
    /// </summary>
    /// <param name="sessionId">As for <see cref="CreateRequestAsync"/>.</param>
    /// <exception cref="InvalidOperationException">The policy is not one <c>age_over_NN</c> fact that an issuer with an authority, such as one of the EU's, is trusted for.</exception>
    public async Task<ProofRequest> CreateEuAgeRequestAsync(string sessionId, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        RequireLinkArguments(sessionId, policy, flow);
        // Decided before the trust source is read, so that other policies never depend on it.
        if (CanUseEuLink(policy) is not { } claim || !FromAuthorities(await TryGetTrustAsync(ct).ConfigureAwait(false), [claim]))
            throw new InvalidOperationException("The EU's way of asking is only for one age_over_NN fact that an issuer with an authority, such as one of the EU's, is trusted for.");
        return await CreateEuAgeLinkAsync(sessionId, policy, flow, claim, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The EU's link for a policy that only issuers with an authority can meet, and <see cref="CreateRequestAsync"/>'s otherwise, or if the trust source fails.
    /// The trust source is read once, so that it cannot say one thing and then another.
    /// </summary>
    internal async Task<ProofRequest> CreateLinkRequestAsync(string sessionId, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        RequireLinkArguments(sessionId, policy, flow);
        // Only a policy that could use the EU's link reads the trust source here.
        return CanUseEuLink(policy) is { } claim && PrefersEuAge(await TryGetTrustAsync(ct).ConfigureAwait(false), policy)
            ? await CreateEuAgeLinkAsync(sessionId, policy, flow, claim, ct).ConfigureAwait(false)
            : await CreateRequestAsync(sessionId, policy, flow, ct).ConfigureAwait(false);
    }

    /// <summary>The policy's one fact, if it is one <c>age_over_NN</c> fact, the only kind that the EU's link asks for. Null otherwise.</summary>
    private static MdocClaim? CanUseEuLink(ProofPolicy policy) => policy.Groups is [[var claim]] && AuthorityTrust.IsEuAge(claim) ? claim : null;

    private static void RequireLinkArguments(string sessionId, ProofPolicy policy, ProofFlow flow)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(policy);
        if (!Enum.IsDefined(flow)) throw new ArgumentOutOfRangeException(nameof(flow));
    }

    /// <param name="claim">The policy's one fact, already found to be from issuers with an authority.</param>
    private async Task<ProofRequest> CreateEuAgeLinkAsync(string sessionId, ProofPolicy policy, ProofFlow flow, MdocClaim claim, CancellationToken ct)
    {
        var (_, expiresAt) = NewLifetime();
        var (id, answerId, state, nonce) = (NewSecret(), NewSecret(), NewSecret(), NewSecret());
        var responseUri = $"{_options.ResponseUriBase}/{answerId}";
        // Nothing is stored under the request key, because the link holds the whole request.
        var saved = new SavedRequest(id, policy, flow, Convert.ToHexString(Key("state", state)), Convert.ToHexString(Key("request", NewSecret())),
            RedirectPrefix + responseUri, nonce, responseUri, Key: null, EuAge: true);

        var owner = Key("owner", sessionId);
        await ReplaceSessionAsync(owner, sessionId, new SavedSession(id, policy, flow), expiresAt + MaxCheckTime + ResultLifetime, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, Key("answer", answerId), saved.ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);

        (string Name, string Value)[] query =
        [
            ("response_type", "vp_token"), ("response_mode", "direct_post"), ("client_id", saved.ClientId), ("response_uri", responseUri),
            ("dcql_query", RequestObject.CreatePlainQuery(claim).ToJsonString()), ("nonce", nonce), ("state", state),
        ];
        return new ProofRequest(EuAgeScheme + "?" + string.Join('&', query.Select(p => $"{p.Name}={Uri.EscapeDataString(p.Value)}")));
    }

    /// <summary>
    /// Whether a link for this policy should use the EU's profile: it is one <c>age_over_NN</c> fact that an issuer with an authority is trusted for, and
    /// none of our own issuers is. False if the trust source fails.
    /// </summary>
    internal async Task<bool> PrefersEuAgeAsync(ProofPolicy policy, CancellationToken ct) =>
        CanUseEuLink(policy) is not null && PrefersEuAge(await TryGetTrustAsync(ct).ConfigureAwait(false), policy);

    /// <param name="trusted">Null if the trust source failed.</param>
    /// <remarks>
    /// False for a snapshot with a part missing or broken, such as no list of our own issuers or an entry of it that cannot be read, because then nobody can say
    /// that none of our own issuers could answer. Our signed link is used, which a proof answers.
    /// </remarks>
    private static bool PrefersEuAge(TrustSnapshot? trusted, ProofPolicy policy)
    {
        if (CanUseEuLink(policy) is not { } claim || !FromAuthorities(trusted, [claim])) return false;
        try
        {
            if (trusted!.Issuers is not { } own || !own.All(ZeroKnowledgeChecker.IsComplete)) return false;
            if (trusted.AuthorityIssuers.Any(i => i is not { IssuerId: not null, AllowedClaims: not null, Anchors: not null } || i.Anchors.Any(a => a is null))) return false;
            return !own.Any(i => ZeroKnowledgeChecker.Allows(i.AllowedClaims, claim));
        }
        catch (Exception)
        {
            return false; // An app's own trust source may give anything.
        }
    }

    /// <summary>Whether issuers with an authority are trusted for each of these facts, which must all be <c>age_over_NN</c>. False if the trust source failed, so that a proof is required.</summary>
    /// <param name="trusted">Null if the trust source failed.</param>
    private static bool FromAuthorities(TrustSnapshot? trusted, IReadOnlyList<MdocClaim> claims)
    {
        try
        {
            if (trusted is not { AuthorityIssuers: { Count: > 0 } issuers, AuthorityChecks: not null }) return false;
            return claims.All(c => AuthorityTrust.IsEuAge(c) && issuers.Any(i => i is { IssuerId: not null, AllowedClaims: not null, Anchors: not null } && ZeroKnowledgeChecker.Allows(i.AllowedClaims, c)));
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>One read of the trust source, to decide a request from. Null if it fails.</summary>
    private async Task<TrustSnapshot?> TryGetTrustAsync(CancellationToken ct)
    {
        try
        {
            return await _trust.GetAsync(ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    /// <summary>For health checks. Throws if a proof could not be asked for now, or its answer not read. Does not try <see cref="OpenIdVerifierOptions.Proofs"/>, because that takes a real proof.</summary>
    /// <remarks>Makes a trial signature at most once a minute, so it can be that late to notice that a key has stopped signing.</remarks>
    public async Task CheckReadyAsync(CancellationToken ct = default)
    {
        var keys = await _siteKeys.GetAsync(ct).ConfigureAwait(false);
        CertifiedKey signer;
        try
        {
            signer = FindSigner(keys, _clock.GetUtcNow() + _options.RequestLifetime);
        }
        catch (InvalidOperationException e)
        {
            throw new SigningKeyException(e.Message, e); // So that the reason can be logged.
        }
        await _trial.CheckAsync(signer.Key, ct).ConfigureAwait(false);
        // If this machine cannot decrypt, every answer looks like a bad one from the wallet, and nothing else would say why.
        if (_options.EncryptAnswers) CheckEncryption();
        if (_options.Origin is not null) CheckIsoEncryption();
        if (await _trust.GetAsync(ct).ConfigureAwait(false) is not { Issuers: not null }) throw new TrustUnavailableException("The trust source gave nothing.");
        await _store.GetAsync(Key("ready", NewSecret()), ct).ConfigureAwait(false);
    }

    /// <summary>Reads the list of systems once, before it is checked, so that it cannot change or fail later.</summary>
    private sealed class CheckedProofs(IZeroKnowledgeProofs proofs) : IZeroKnowledgeProofs
    {
        public IReadOnlyList<string> SystemIds { get; } = [.. proofs.SystemIds ?? []];
        public Task<bool> VerifyAsync(ZeroKnowledgeProof proof, CancellationToken ct = default) => proofs.VerifyAsync(proof, ct);
    }

    /// <summary>For <c>GET {RequestUriBase}/{requestId}</c>.</summary>
    public async Task<ProtocolReply> GetRequestObjectAsync(string requestId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(requestId);
        try
        {
            return await _store.GetAsync(Key("request", requestId), ct).ConfigureAwait(false) is { } jwt
                ? new ProtocolReply(200, RequestObject.ContentType, Encoding.ASCII.GetString(jwt))
                : Error(404, "invalid_request");
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>For use before the body is read, so that strangers cannot fill the memory with large ones. Null to go on.</summary>
    internal async Task<ProtocolReply?> RefuseUnknownAnswerAsync(string answerId, CancellationToken ct = default)
    {
        try
        {
            return await _store.GetAsync(Key("answer", answerId), ct).ConfigureAwait(false) is null ? Error(400, "invalid_request") : null;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>For <c>POST {ResponseUriBase}/{answerId}</c>. Do not read more than 1.5 MiB of the body, or wait long for it.</summary>
    /// <param name="contentType">The header as sent. Join repeated ones with a comma.</param>
    public async Task<ProtocolReply> ReceiveAnswerAsync(string answerId, string? contentType, ReadOnlyMemory<byte> body, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(answerId);
        try
        {
            if (!HttpText.IsType(contentType, HttpText.Form) || body.Length > MaxBodyBytes) return Error(400, "invalid_request");
            var answerKey = Key("answer", answerId);
            if (await _store.GetAsync(answerKey, ct).ConfigureAwait(false) is not { } bytes) return Error(400, "invalid_request");
            var request = SavedRequest.Read(bytes);
            if (ReadAnswer(request, body.Span) is not { } answer) return Error(400, "invalid_request");

            // From here on the answer may be used up, so finish even if the wallet hangs up.
            ct.ThrowIfCancellationRequested();
            ct = CancellationToken.None;
            // Only one answer gets past this line, and it is used up whatever it proves.
            if (await _store.TakeAsync(answerKey, ct).ConfigureAwait(false) is null) return Error(400, "invalid_request");
            await _store.TakeAsync(Convert.FromHexString(request.RequestKey), ct).ConfigureAwait(false);

            var isSameDevice = request.Flow == ProofFlow.SameDevice;
            var result = answer.IsError
                ? new ProofResult(ProofFailure.Declined, [], isSameDevice)
                : await _checker.CheckTokenAsync(request.Policy, request.SessionTranscript(), answer.VpToken, isSameDevice, ct, plainOnly: request.EuAge).ConfigureAwait(false);
            var responseCode = isSameDevice ? NewSecret() : null;
            await SaveResultAsync(request.Id, responseCode, result, ct).ConfigureAwait(false);

            // The same for a good and a bad proof, so that a wallet cannot try out what is accepted.
            var reply = new JsonObject();
            if (responseCode is not null) reply["redirect_uri"] = $"{_options.ReturnUri}#response_code={responseCode}";
            return new ProtocolReply(200, HttpText.Json, reply.ToJsonString());
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    internal static ProtocolReply UnknownAnswer => Error(400, "invalid_request");

    /// <summary>For use before the body is read, as for <see cref="RefuseUnknownAnswerAsync"/>.</summary>
    internal async Task<ProtocolReply?> RefuseUnknownBrowserAnswerAsync(string sessionId, CancellationToken ct = default)
    {
        try
        {
            return await FindBrowserRequestAsync(sessionId, ct).ConfigureAwait(false) is null ? Error(400, "invalid_request") : null;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>
    /// For the answer that the browser gave to your page, posted as <c>{"protocol":"...","data":{...}}</c>. The reply holds <c>response_code</c>, for
    /// <see cref="CompleteAsync"/>. Accept it only from a page on your own origin. Do not read more than 1.5 MiB of the body, or wait long for it.
    /// </summary>
    /// <param name="sessionId">The session that the request was made for.</param>
    /// <param name="contentType">The header as sent.</param>
    public async Task<ProtocolReply> ReceiveBrowserAnswerAsync(string sessionId, string? contentType, ReadOnlyMemory<byte> body, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        try
        {
            if (!HttpText.IsType(contentType, HttpText.Json) || body.Length > MaxBodyBytes) return Error(400, "invalid_request");
            if (await FindBrowserRequestAsync(sessionId, ct).ConfigureAwait(false) is not { } bytes) return Error(400, "invalid_request");
            var request = SavedBrowserRequest.Read(bytes);
            if (ReadBrowserAnswer(request, body.Span) is not { } check) return Error(400, "invalid_request");

            // As for a wallet's answer: only one gets past this line, and it is used up whatever it proves.
            ct.ThrowIfCancellationRequested();
            ct = CancellationToken.None;
            if (await _store.TakeAsync(Key("browser", request.Id), ct).ConfigureAwait(false) is null) return Error(400, "invalid_request");
            var responseCode = NewSecret();
            await SaveResultAsync(request.Id, responseCode, await check().ConfigureAwait(false), ct).ConfigureAwait(false);
            return new ProtocolReply(200, HttpText.Json, new JsonObject { ["response_code"] = responseCode }.ToJsonString());
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>
    /// The result, once. <see cref="ProofFailure.NotAnswered"/> also covers a wrong session, policy or code, an expired request, and a result
    /// already read. Those leave an unread result in place.
    /// </summary>
    /// <param name="required">What this page needs. It must equal the policy the request was made with.</param>
    /// <param name="responseCode">Required for a proof on the same device or through the browser's API. Null for one from a QR code.</param>
    public async Task<ProofResult> CompleteAsync(string sessionId, ProofPolicy required, string? responseCode, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(required);
        if (await _store.GetAsync(Key("session", sessionId), ct).ConfigureAwait(false) is not { } bytes) return NotAnswered;
        var session = SavedSession.Read(bytes);
        if (!session.Policy.Equals(required)) return NotAnswered;
        if (session.Flow == ProofFlow.SameDevice != responseCode is not null) return NotAnswered;

        // The code is part of the key, so a wrong one finds nothing. Not cancelled half way, because the result can be read only once.
        ct.ThrowIfCancellationRequested();
        return await _store.TakeAsync(ResultKey(session.RequestId, responseCode), CancellationToken.None).ConfigureAwait(false) is { } result ? SavedResult.Read(result) : NotAnswered;
    }

    private sealed record Answer(bool IsError, JsonElement? VpToken);

    /// <summary>Null if the form is malformed, cannot be decrypted or has the wrong state. None of that uses up the request.</summary>
    private Answer? ReadAnswer(SavedRequest request, ReadOnlySpan<byte> body)
    {
        var maxBytes = MaxAnswerSize(request.Policy);
        try
        {
            var form = HttpText.ParseForm(body, maxBytes);
            if (form.TryGetValue("response", out var encrypted))
            {
                if (request.Key is null || form.ContainsKey("vp_token") || form.ContainsKey("error")) return null;
                var content = StrictJson.ParseObject(AnswerEncryption.Decrypt(request.Key.PrivateKey, request.Key.Id, encrypted, maxBytes), maxBytes);
                return IsState(request, StrictJson.Text(content, "state")) ? ReadContent(content) : null;
            }

            if (!IsState(request, form.GetValueOrDefault("state"))) return null;
            var hasPlainToken = form.TryGetValue("vp_token", out var plain);
            if (form.ContainsKey("error") == hasPlainToken) return null;
            if (!hasPlainToken) return new Answer(true, null); // An error may be sent unencrypted, as the standard says.
            return request.Key is null ? new Answer(false, ParseToken(plain!, maxBytes)) : null;
        }
        catch (Exception e) when (e is MalformedFormException or MalformedJoseException)
        {
            return null;
        }
    }

    /// <summary>Null unless it has either a token or an error.</summary>
    private static Answer? ReadContent(JsonElement content)
    {
        var hasError = content.TryGetProperty("error", out _);
        var hasToken = content.TryGetProperty("vp_token", out var token);
        return hasError == hasToken ? null : new Answer(hasError, hasToken ? token : null);
    }

    /// <summary>What checks the answer. Null if it is malformed, cannot be decrypted or is for a protocol that was not offered. None of that uses up the request.</summary>
    private Func<Task<ProofResult>>? ReadBrowserAnswer(SavedBrowserRequest request, ReadOnlySpan<byte> body)
    {
        var maxBytes = MaxAnswerSize(request.Policy);
        try
        {
            var json = StrictJson.ParseObject(body, maxBytes);
            if (StrictJson.Text(json, "protocol") is not { } protocol || !request.Protocols.TryGetValue(protocol, out var saved)) return null;
            if (!json.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object) return null;
            var encrypted = StrictJson.Text(data, "response");

            if (protocol == IsoEncryption.Protocol)
            {
                if (encrypted is null) return null;
                var response = IsoEncryption.Decrypt(saved.PrivateKey!, saved.Transcript, encrypted, maxBytes);
                return () => _checker.CheckIsoAsync(request.Policy, saved.Transcript, response, relayProtected: true, CancellationToken.None, saved.AllowsPlain);
            }

            if (encrypted is not null)
            {
                if (saved.PrivateKey is null || data.TryGetProperty("vp_token", out _) || data.TryGetProperty("error", out _)) return null;
                data = StrictJson.ParseObject(AnswerEncryption.Decrypt(saved.PrivateKey, saved.KeyId!, encrypted, maxBytes), maxBytes);
            }
            if (ReadContent(data) is not { } answer) return null;
            if (answer.IsError) return () => Task.FromResult(new ProofResult(ProofFailure.Declined, [], RelayProtected: true));
            if (encrypted is null && saved.PrivateKey is not null) return null;
            return () => _checker.CheckTokenAsync(request.Policy, saved.Transcript, answer.VpToken, relayProtected: true, CancellationToken.None);
        }
        catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
        {
            return null;
        }
    }

    /// <summary>The session's current request, if it was made for the browser's API and is not answered yet.</summary>
    private async Task<byte[]?> FindBrowserRequestAsync(string sessionId, CancellationToken ct) =>
        await _store.GetAsync(Key("session", sessionId), ct).ConfigureAwait(false) is { } session
            ? await _store.GetAsync(Key("browser", SavedSession.Read(session).RequestId), ct).ConfigureAwait(false) : null;

    private Task SaveResultAsync(string requestId, string? responseCode, ProofResult result, CancellationToken ct) =>
        _store.TryAddAsync(Key("result-owner", requestId), ResultKey(requestId, responseCode), SavedResult.ToBytes(result), _clock.GetUtcNow() + ResultLifetime, ct: ct);

    private (DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt) NewLifetime()
    {
        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(_clock.GetUtcNow().ToUnixTimeSeconds());
        return (issuedAt, issuedAt + _options.RequestLifetime);
    }

    private static Task<string> SignAsync(CertifiedKey signer, JsonObject claims, CancellationToken ct) => SignedJwt.CreateAsync(
        signer.Key, RequestObject.Type, new JsonObject { ["x5c"] = new JsonArray(Convert.ToBase64String(signer.CertificateDer)) }, claims, signer.CertificateDer, ct);

    private static int MaxAnswerSize(ProofPolicy policy) => policy.Groups.Max(g => g.Count) * MaxBytesPerFact;

    /// <summary>Null if it is not a JSON object, which the checks report as malformed.</summary>
    private static JsonElement? ParseToken(string text, int maxBytes)
    {
        try
        {
            return StrictJson.ParseObject(Encoding.UTF8.GetBytes(text), maxBytes);
        }
        catch (MalformedJoseException)
        {
            return null;
        }
    }

    private bool IsState(SavedRequest request, string? state) =>
        state is not null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(request.StateHash), Key("state", state));

    /// <summary>Makes this the session's only request. If two start together, one of them wins.</summary>
    private async Task ReplaceSessionAsync(byte[] owner, string sessionId, SavedSession session, DateTimeOffset expiresAt, CancellationToken ct)
    {
        for (var i = 0; i < MaxReplaceAttempts; i++)
        {
            await _store.RemoveOwnerAsync(owner, ct).ConfigureAwait(false);
            if (await _store.TryAddAsync(owner, Key("session", sessionId), session.ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false)) return;
        }
        throw new InvalidOperationException("Too many requests were started for this session at the same time.");
    }

    private CertifiedKey FindSigner(KeySet keys, DateTimeOffset until)
    {
        var signer = keys.Current(_clock.GetUtcNow());
        var certificate = Certificates.Read(signer.CertificateDer);
        if (certificate.Host != _options.Host) throw new InvalidOperationException("The verifier's current certificate is for another host.");
        if (certificate.NotAfter < until) throw new InvalidOperationException("The verifier's current certificate has ended, or ends before the request would.");
        return signer;
    }

    private byte[] ResultKey(string requestId, string? responseCode) =>
        responseCode is null ? Key("result", requestId) : Key("result", requestId, responseCode);

    private byte[] Key(params string[] parts) => StoreKey.Hash(["zeroproofly-verifier", _options.Host, .. parts]);

    private static SavedKey ToSaved(AnswerKey key) =>
        new(key.PublicJwk["kid"]!.GetValue<string>(), key.PrivateKeyPkcs8, AnswerEncryption.Thumbprint(JsonElement.Parse(key.PublicJwk.ToJsonString())));

    private static string NewSecret() => Base64Url.Encode(RandomNumberGenerator.GetBytes(SecretSize));

    private static ProtocolReply Error(int status, string error) => new(status, HttpText.Json, new JsonObject { ["error"] = error }.ToJsonString());

    private static void RequireSessionId(string sessionId)
    {
        ArgumentNullException.ThrowIfNull(sessionId);
        if (sessionId.Length is < 1 or > MaxSessionIdLength) throw new ArgumentException("The session ID is 1 to 1024 characters.", nameof(sessionId));
    }

    private static void Validate(OpenIdVerifierOptions options, IReadOnlyList<string> systemIds)
    {
        if (!Certificates.IsHost(options.Host)) throw new ArgumentException("Host must be a DNS name in lower case, such as shop.example.", nameof(options));
        if (!IsHttps(options.ResponseUriBase, out var response) || response!.Query.Length > 0 || options.ResponseUriBase.EndsWith('/'))
            throw new ArgumentException("ResponseUriBase must be an HTTPS address with no query, fragment or final slash.", nameof(options));
        if (response.Host != options.Host) throw new ArgumentException("ResponseUriBase must be on Host. Wallets refuse anything else.", nameof(options));
        if (!IsHttps(options.RequestUriBase, out var request) || request!.Query.Length > 0 || options.RequestUriBase.EndsWith('/'))
            throw new ArgumentException("RequestUriBase must be an HTTPS address with no query, fragment or final slash.", nameof(options));
        if (systemIds.Count == 0) throw new ArgumentException("Proofs has no proof systems.", nameof(options));
        foreach (var systemId in systemIds) RequestObject.Describe(systemId);
        // Browsers write an origin in one way only, and a wallet compares it as text.
        if (options.Origin is { } origin && (!TrustList.IsIssuerId(origin) || new Uri(origin).Host != options.Host))
            throw new ArgumentException("Origin must be like https://shop.example, on Host, in lower case, with no path, final slash or default port.", nameof(options));
        if (!IsHttps(options.ReturnUri, out _)) throw new ArgumentException("ReturnUri must be an HTTPS address with no fragment.", nameof(options));
        if (options.RequestLifetime < TimeSpan.FromSeconds(30) || options.RequestLifetime > TimeSpan.FromMinutes(15))
            throw new ArgumentException("RequestLifetime is 30 seconds to 15 minutes.", nameof(options));
    }

    private static bool IsHttps(string? text, out Uri? uri) =>
        Uri.TryCreate(text, UriKind.Absolute, out uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && !text!.Contains('#');
}
