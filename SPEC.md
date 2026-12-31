# How ZeroProofly works

ZeroProofly uses ISO mdoc credentials, OpenID4VCI, OpenID4VP and Longfellow proofs. This page says which options it uses, and the few rules it adds. It is not a protocol of its own.

**Sources:** [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html), [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), RFC 9449 (DPoP), RFC 7518 and RFC 9053 (ES256), and Multipaz 0.103.0. ISO 18013-5 is not free, so its structures here come from the OpenID text and the Multipaz source.

**Must** marks a security rule. Each needs a test that fails without it. A **verifier** is the website or app that asks for a fact, also called a site, or a relying party in the EU's texts. "Wallet" means any wallet. A real one may break the wallet rules, so no verifier or issuer relies on them.

## 1. Fixed choices

| Item | Value |
|---|---|
| Signatures | ES256 only: P-256 with SHA-256. JOSE `ES256`, COSE `-7`. The Longfellow circuits accept nothing else |
| Age facts | Document type and namespace `eu.europa.ec.av.1`, element `age_over_NN` |
| Facts in a credential | Exactly one, always `true`. A "no" is never issued |
| Issuing | Pre-authorized code only |
| Presenting | Signed request by `request_uri`, answered by `direct_post`. Optionally also through the browser (section 13) |
| Proofs | Longfellow, `longfellow-libzk-v1`, for one fact each |
| Base64 | base64url without padding |
| Random values | 32 bytes, or 16 in the issuer's nonce, our DPoP `jti` and certificate serial numbers. Encryption uses the sizes in its own standard |

The authorization code flow and certificate chains are refused, not half supported.

## 2. Weekly dates

Weeks start on Monday at 00:00 UTC. Every credential made in one week has the same dates:

```
signed = validFrom = weekStart(now)
validUntil = weekStart(now) + (1 + lifetimeWeeks) weeks
```

`lifetimeWeeks` is 1 to 12, and 2 by default. The issuer publishes it. Its certificate **must** cover all of these dates, or it signs nothing. A wallet should refuse other dates. It may allow 5 minutes either side of Monday.

## 3. Credential format

`24(x)` is CBOR tag 24 around a byte string that holds the encoded `x`.

```
IssuerSigned = { "nameSpaces": { ns: [ 24(IssuerSignedItem) ] }, "issuerAuth": COSE_Sign1 }
IssuerSignedItem = { "digestID": 0, "random": 32 bytes, "elementIdentifier": tstr, "elementValue": true }

COSE_Sign1 = [ protected bstr, unprotected map, payload, signature bstr ]     ; no tag 18
issuerAuth: protected { 1: -7 }, unprotected { 33: certificate DER bstr }, payload = bytes of 24(MSO)

MSO = { "version": "1.0", "digestAlgorithm": "SHA-256", "docType": tstr,
        "valueDigests": { ns: { 0: SHA-256 of the whole 24(IssuerSignedItem) } },
        "deviceKeyInfo": { "deviceKey": { 1: 2, -1: 1, -2: x, -3: y } },
        "validityInfo": { "signed": 0(tstr), "validFrom": 0(tstr), "validUntil": 0(tstr) } }
```

Dates look like `2026-12-21T00:00:00Z`. Sizes, nesting, duplicate keys and number forms are checked while reading, and signatures and digests are checked over the received bytes.

A wallet should refuse a credential with any other field, encoding or fixed value, or a `random` that repeats in a batch. Each could mark the user. Verifiers never see these, because a proof hides them.

## 4. Certificates and trust

- Each key has one self-signed P-256 certificate, sent alone, with Key Usage `digitalSignature` and no CA. An issuer may instead have a certificate from an authority (section 6).
  - A **verifier's** certificate has one Subject Alternative Name: `dNSName` with its host.
  - An **issuer's** has one: `uniformResourceIdentifier` with `zeroproofly-doctype:<document type>`. **This is our own rule**, not a standard.
- Trust is by **exact certificate bytes**, from a list that the app supplies.
- **One document type and namespace for each issuer key.** A proof holds whatever namespace is written on it, and the document type is only what the holder says it is. With two, a holder could pass one fact off as the other.
  - An issuer **must** have facts of one document type, and certificates that name it.
  - It remembers in its store which type each key has signed, until at least a year after the last time, and **must** refuse to sign another. That cannot help if the store is lost, so **never** use a key again for another type.
  - A verifier **must** refuse an issuer that it trusts for two document types or namespaces, whose certificate names another type, or that shares a key with another issuer.
- The **current** certificate is the listed one with the latest start that is not after this week's Monday. Two **must not** start together. If the current one has ended, no older one is used.
- A planned replacement **must** start on a future Monday, and be published before that.
- A proof hides the credential's dates, but shows that the credential is valid at the time in the answer: the circuit checks `validFrom <= time <= validUntil`. Whoever has an issuer's key can write any dates, though. So a verifier **must** accept a certificate only while a credential made on schedule could still be valid: it was current on the Monday of this week or of one of the last `lifetimeWeeks` weeks, and it covers that week's credentials. A stolen key then works for weeks, not for the life of its certificate. This also stops an issuer from marking people with certificates of their own.
- An app can have its own `ITrustSource`. An issuer that it lists twice, or whose entry is broken, is refused with `TrustUnavailable`, and the others still work. A signed trust list, or a verifier's settings, with a broken entry is refused **as a whole**, so that the mistake is noticed.

### Issuers with an authority

An `AuthorityIssuer`, such as one on the EU's age verification list, has trust anchors in place of weekly certificates. Its credentials are signed with a document signing certificate that the wallet sends. A verifier tries these issuers only for a certificate that none of its own issuers lists, and **must** accept one only if:

- It is a listed anchor exactly, and that anchor is not an authority. **Never** trust the issuer of such an anchor. If an issuer lists both a certificate and the authority that signed it, the authority is the one that vouches.
- Or a listed authority (basicConstraints CA) signed it with ES256, checked over the received bytes, with **no** certificate between. The authority **must** be valid now, have a P-256 key that is a point on the curve, and allow `keyCertSign` if it limits its key. The certificate's issuer **must** be the authority's subject.
- The certificate is strict DER, version 3, valid now, not a CA, has a P-256 key that is a point on the curve, and allows `digitalSignature` if it limits its key. An unknown critical extension refuses it, and so does a critical Extended Key Usage without ISO 18013-5's mdoc signing (`1.0.18013.5.1.2`), `anyExtendedKeyUsage`, or `1.3.130.2.0.0.1.2`, the EU reference issuer's spelling of mdoc signing. Every extension's value **must** be DER, and Basic Constraints, Key Usage, Extended Key Usage and any critical one **must** read back as the same bytes, so a default written out, such as CA=false, is refused.
- The fact is `age_over_NN` (two digits, not `00`) in document type and namespace `eu.europa.ec.av.1`, and the issuer is trusted for it, compared exactly, whatever comparer an app's set has. Such an issuer may be trusted for nothing else.
- Exactly one issuer vouches for it, and its key is not one of our own issuers'. Otherwise it is refused with `TrustUnavailable`: the list is wrong, not the wallet.
- An issuer ID **must not** be in both lists. A proof from either is refused with `TrustUnavailable`.
- A broken entry in an app's own `ITrustSource` is left out, as above. Only if no complete issuer vouches for the certificate and some entry was broken is it `TrustUnavailable`, not `UntrustedIssuer`.
- A signed trust list cannot hold these issuers: `TrustList.CreateAsync` refuses them.
- It is not revoked. `IRevocationCheck` answers from lists fetched earlier, never while a visitor waits. Revoked is `UntrustedIssuer`. Unknown, such as a list that cannot be fetched, is accepted with a warning, as the EU says, or refused with `TrustUnavailable` if `RefuseUnknownRevocation` is set.
  - `CrlRevocationCheck` holds the last good list from each address, for each issuer by its name and key. It keeps that list after its next update. While an anchor watched from the trusted list needs a list, or the issuer's certificate behind it, neither is forgotten for want of use, though such a list can still give up its place as below if it names no certificate. Which are needed is checked again just before an entry is forgotten; a full table makes room by the marks of the last refresh or of the last change to the anchors watched. An anchor whose issuer's address cannot be read is left unwatched alone, with a warning. Each issuer's address keeps at most 4 versions of its certificate, newest first, preferring those that signed a watched anchor. It holds at most 200 lists and 200 issuers' addresses, and a list of at most 5 MB, so about 1 GB at most. When the table is full, one whose fetch ended without ever giving anything usable, and that no watched anchor needs, makes room for a new one: it holds nothing, so any key may take its place, and such a place can change hands at each answer. If there is none, a list that names no certificate is given up, from the keys that hold at least two more lists than the key that asks: first one that no watched anchor needs, then from the key that holds the most, then one that gave no list, then the one asked for least recently. So a few watched keys cannot fill the table together with lists that name nothing, and two keys one apart do not pass a held list back and forth. A list that names a certificate is never given up to make room, and neither is one not yet fetched or being fetched: when every list that could make room names a certificate, the new one is refused, and what only it would say is Unknown, rather than forgetting that a certificate is revoked. A list made during a refresh counts as needed until a refresh or `Watch` has marked it. One issuer's key has at most 50 of the lists, so that a listed authority's key, which is P-256, cannot fill the table alone. Beyond that, no more are added for it, so what only those would say is Unknown. A key on a prime-field curve, such as P-256, counts once however it is written, and is the same only if its curve and generator are too, as anyone can make another curve on which they have a private key for the same point. Which are needed is worked out in the background, so no signature is checked for this while a visitor waits.
  - One answer reads the lists held once, so a refresh during it cannot mix two versions.
  - **Revoked** if any list held from the certificate's issuer, by its key and equivalent name, in scope for it (authorities only, or others only), names its serial. This counts lists past their next update, lists from other addresses, and a certificate on hold.
  - **NotRevoked** only if one of the certificate's own lists is current, in scope, and does not name it. Otherwise **Unknown**.
  - A list limited to some distribution points (its Issuing Distribution Point names them) says NotRevoked only for a certificate that names one of them, as RFC 5280 section 6.3.3 asks.
  - A certificate that names no HTTP(S) list is Revoked if a list held from its issuer names it. Its issuer is found among all issuer certificates held, by its issuer name and a key that verifies it, also when it has no issuer's address. Otherwise it is NotRevoked, or Unknown if it names only lists of another kind, such as LDAP, or its lists' addresses cannot be read.
  - A name that cannot be compared is the same as another only byte for byte. It never stops the lists of other issuers from being fetched.
  - A certificate and the authority that signed it are each checked alone: if one cannot be checked, the other can still be Revoked.
  - A list last fetched at a time that is still to come, because the clock was ahead and was set back, is fetched again at once.
  - A fetched list replaces the one held at its address only if its signature holds, the serial number of every entry can be read, it is current when it is stored (checked again after the download, and just before it is stored), it covers at least the same certificates and distribution points, and its `thisUpdate` is later. So only a newer current list from the same address releases a certificate on hold. An older list is refused, and one from the same time leaves the held list in place.
- Then the time and the mathematics, as for any proof.

The EU's list, read by `ZeroProofly.EuAge`, **must** also meet these:

- A provider that shares any key with another provider, from any of its certificates, or lists the same first certificate (compared byte for byte), is left out whole, with a warning. A key is compared by the bytes of its SubjectPublicKeyInfo, whatever its algorithm or key usage, and a P-256 key also by its point. Certificates that cannot sign proofs, or cannot be read, count too. This is judged over the whole list, before the verifier's countries (`only`) and ages are applied.
- The list held is used until its next update, and for at most `MaxAge` (7 days if not set, 1 hour to 30 days) after its download last finished and the list was accepted. Age is measured with the clock's timestamp, so setting the wall clock back does not make a list newer. The same list fetched again counts. After that, the source gives `TrustUnavailable` until a fetch works, and a warning is logged, also by the background fetch. A verifier with no issuers of its own then refuses every proof with `TrustUnavailable`. Otherwise its own issuers keep working. A proof from an EU issuer is then `TrustUnavailable` too, because without the list nobody can say that its issuer is not trusted. A certificate that no such list could vouch for is still `UntrustedIssuer`: one that breaks the rules above whoever lists it, such as an ended one or a CA's, one for a fact that the verifier does not take from the list's issuers, such as an age that it did not name, and a weekly certificate of our own kind that the verifier does not list. `TrustEuAgeList` fetches every hour, or every half `MaxAge` if that is shorter.
- Not changed: a history that is slow to store the list counts toward a short `MaxAge`, as the age runs from the end of the download.
- Not changed: the check for shared keys counts only the services recognised now. One recognised from a later time counts from the first read after that time.

These certificates last years, and an authority can make any number, so an issuer could mark people with certificates of their own. After the mathematics holds, a verifier records each new certificate for each issuer in its store, by hashes of the issuer and the certificate's signed part only (not the whole certificate, whose ECDSA signature anyone can write again as (r, n − s)), with times rounded up to a day. Each new one is counted for the window, also above the limit, up to 16 more, and one that is already counted, by another server or before a failure, is not counted again. One that another server counts at the same moment counts toward the limit too, so several new ones at once cannot all pass it. A certificate stays known until a day after the day that it ends. More than 3 new ones in 30 days logs a warning through `AuthorityChecks.Warn`, which is required. With `BlockAboveLimit`, proofs with a certificate above the limit are refused with `UntrustedIssuer`, and not counted, until the window moves on. If the store fails while counting, the proof is accepted with a warning, or refused with `TrustUnavailable` with `BlockAboveLimit`. This does not stop an issuer and a verifier that work together.

## 5. JSON and JWT rules

- Duplicate names, trailing content and nesting deeper than 16 are refused. Unknown JSON fields are ignored, as the standards require.
- Compact JWS only. `alg` **must** be `ES256` and `typ` **must** match. `crit` is refused.
- Public keys are `{"kty":"EC","crv":"P-256","x":"...","y":"..."}`, and **must** be on the curve. `d` is refused, and `kid` is ignored.

## 6. Issuing

The issuer ID is an HTTPS address with no path. It serves both `.well-known` documents, `/token`, `/nonce` and `/credential`.

**Offer:** `openid-credential-offer://?credential_offer=<JSON>`, the scheme that wallets register, the EU's age verification app too. `CredentialOffer.LinkFor` gives the same query on a wallet's own HTTPS address. It has a code that works once, for 5 minutes, and by default an 8-digit numeric transaction code (6 for the EU's profile) that allows 3 tries. The offer's `tx_code` says `input_mode` `numeric` and the `length`.

**Token:** every token and credential request has a DPoP proof. The issuer **must** check its signature, `htm`, `htu`, `iat` within 5 minutes, that its `jti` is new, `ath` on credential requests, and that the key is the one the token belongs to.

**Refills:** a refresh token lasts 90 days by default, and works only with its DPoP key. On **every** refill the issuer **must** ask the app for the user's attributes and check the rule again. `StopUserAsync` ends a user's refills at once.

**Nonce:** made with an HMAC, so that asking for one uses no storage. It lasts 5 minutes and works once. A request that is refused before anything is signed does not use it up.

**Credentials:** 1 to `batch_size` key proofs. The issuer **must** check that each is signed by its own key, that all keys differ from each other and from the DPoP key, and the audience, time and nonce. It then checks the rule once more, and signs one credential for each key, in the same order. It **must not** store or log device keys. A token gives one batch. The attributes can change in the moment between that check and the reply, as they can right after it. Such a credential works until it expires.

Limits for each user: 10 batches of a fact in a day (one that failed because the store did can count too), 10 open offers, 20 access tokens and 50 refresh tokens. The body of a credential request is at most 1 MiB, and its token and DPoP proof **must** be checked before the body is read. Whether the DPoP proof was used before is checked after.

The metadata also has `zeroproofly_rule`, the fact's rule as JSON (section 8), so that anyone can read what a yes means. This field is ours.

### Issuers with an authority's certificate

An issuer for the EU's age verification app signs with a **document signing certificate from a certificate authority**, its own or a qualified provider's, in place of weekly self-signed certificates (EU architecture section 3.4.4). `OpenIdIssuer` takes a `DocumentSigner` and `EuAgeIssuerOptions` for this, or `IssuerSetup.UseAuthorityCertificate` with the settings `ZeroProofly:Issuer:Authority:Key`, `:Certificate` and, if given, `:CaCertificate`. `ForEuAgeApp`, in the package `ZeroProofly.EuAge.Issuer`, does that with the EU's defaults and wallet attestation required, trusting the providers in `ZeroProofly:Issuer:EuAge:TrustedAttesters`. Verifiers trust it as an `AuthorityIssuer` (section 4), anchored at the authority, or at the certificate itself if no authority's certificate is given. Everything else in this section is the same.

- When it starts, the issuer **must** refuse a certificate that is not strict DER version 3, has no P-256 key, is not signed with ES256, is a CA, has no Key Usage with `digitalSignature`, has no Extended Key Usage with ISO 18013-5's mdoc signing (`1.0.18013.5.1.2`), which ISO requires of it, names itself as its issuer or is signed with its own key, has an unknown critical extension, or is not valid now, or whose key is not the signing key. If the authority's certificate is given, it **must** be a valid CA with a P-256 key that may sign certificates, and it **must** have signed the certificate with no certificate between. Each refusal says why. Stricter than a verifier is, so that every verifier accepts it: the EU reference issuer's spelling of mdoc signing is refused here.
- Only `age_over_NN` facts, in document type and namespace `eu.europa.ec.av.1` (Annex A.4), at most 10, and `age_over_18` **must** be one of them. Annex A.4.2 has `age_over_18` in every credential, so **every** credential holds `age_over_18` and every other age of the issuer, each `true` only if it is true until the credential ends, and `false` otherwise. All of them, so that every credential has the same elements and their number tells nothing. They are in order of their names, with digest IDs 0, 1, 2, and so on, each with its own 32-byte random value. Only a user for whom `age_over_18` is true gets an offer or credentials.
- One credential configuration, `eu.europa.ec.eudi.age_verification_mdoc` (`EuAgeIssuerOptions.ConfigurationId`), the EU reference issuer's ID. Its `credential_metadata.claims` lists each age, with that age's `zeroproofly_rule`. Proofs are `jwt` only, with no key attestation.
- A wallet shows one element of a credential. A verifier **must** accept an MSO that holds more digests than are shown: the proof hides them, and without a proof only the one element shown is checked against its digest (section 7).
- Batches of 1 to `BatchSize` credentials, 30 by default (section 3.4.1), each for its own device key. The metadata's `batch_credential_issuance.batch_size` is `BatchSize`: without it the EU's app asks for one. `BatchSize` is a maximum: a request may have 1 to `BatchSize` proofs. The EU's app sends exactly the smaller of 30 and `batch_size`, so with the default it sends 30, as a `proofs.jwt` list, one for each key, and gets one credential for each, in the same order. Shown without a proof, each is used once.
- `signed = validFrom = ` 00:00:00 UTC of the day of issuing, and `validUntil` that many whole months later: `LifetimeMonths`, 1 to 3, and 3 by default (sections 3.4.1 and 3.4.3). Every credential of a day has the same dates, taken from one reading of the clock for the whole request, which also decides the ages and the day that the batch counts for. The document signing certificate, and the authority's certificate if given, **must** both cover them, because a verifier refuses a credential once either has ended. Otherwise nothing is signed, the health check says why, and the issuer does not start. A certificate that starts after midnight signs from the next day.
- `x5chain` (header 33) is the document signing certificate alone, as one byte string, as in the EU's example (Annex A.11) and ISO 18013-5. Verifiers have the authority from their list.
- Refresh tokens last at most 90 days, since the EU asks for the user to be identified again at least every 3 months (section 3.4.2). What counts as that is the app's: `IAttributeSource` is asked on every refill.
- **Never one key for both kinds.** The store remembers, for each key, the kind of certificate that it has signed with, in a record that never expires, so a key that has signed with weekly certificates **must not** sign with an authority's, nor the other way round, even if it is retired and brought back years later. The issuer reads the key's document type records first, and claims its kind only if they allow it, so an issuer that is refused claims nothing. A key that signed before this record was kept has only those records, which lapse a year after it last signed, so **never** give an issuer with an authority's certificate a key that a weekly issuer has ever used. An authority's certificate **must** come from another key: one that names itself as its issuer, or is signed with its own key, is refused, and so is one without ISO 18013-5's mdoc signing purpose (`1.0.18013.5.1.2`) in its Extended Key Usage. The settings of the two kinds **must not** be set together: a weekly issuer refuses to start with any `ZeroProofly:Issuer:Authority:*` or `ZeroProofly:Issuer:EuAge:*` setting, and `Authority:Key` and a key service together are refused too.
- **Wallet attestation** (OAuth 2.0 Attestation-Based Client Authentication, as the EU's app sends it), when `WalletAttestation` is given. The EU asks issuers to check that the app is genuine before issuing (section 4.3). The app always sends the headers `OAuth-Client-Attestation` and `OAuth-Client-Attestation-PoP`, also for a refill, and collects nothing unless the server metadata asks for them. Then `token_endpoint_auth_methods_supported` is `["attest_jwt_client_auth"]` only, with `client_attestation_signing_alg_values_supported` and `client_attestation_pop_signing_alg_values_supported` `["ES256"]`, and every token request **must** have exactly one of each header. The issuer **must** check, before it looks at the code, and refuse with `invalid_client` (401) otherwise:
  - The attestation: `typ` `oauth-client-attestation+jwt`, ES256, signed by one of the trusted keys (the Commission's list of compliant apps is not published, so the operator gives the providers' keys or certificates, and only their keys are used, not `x5c`), an `iss`, a `sub` of 1 to 256 characters, an `exp` after now and not further ahead than `MaxLifetime`, `nbf` and `iat` if given not more than 5 minutes ahead, and `cnf.jwk` a P-256 public key. `MaxLifetime` is 24 hours if not set, and 5 minutes to 366 days, with 5 minutes more allowed for a clock that is ahead. 24 hours is the EU's own limit (TS3, section 2.2.1.1), and its app sends attestations of 5 minutes ([where that is from](design/eu-age-trust.md#how-long-the-apps-attestation-lasts)).
  - The proof: `typ` `oauth-client-attestation-pop+jwt`, ES256, signed by the `cnf.jwk` key, `aud` the issuer ID (a text, or a list of one), `iss` if given the attestation's `sub`, `iat` within 5 minutes as for DPoP, `nbf` if given not more than 5 minutes ahead, `exp` if given after now, a `jti` of 1 to 128 characters, and no `challenge`, since this server gives none. A `client_id` in the form **must** be the `sub`.
  - Its `jti` works once for each attested key. It is marked after the transaction code and the DPoP proof, like them, so that a stranger without a code stores nothing.
  - Not checked: `x5c`, or the wallet provider's other claims, such as `client_status`. Tokens are tied to the DPoP key, not to the attested one.
  - `WalletAttestation = null` turns it off, for tests with other wallets only: then the server metadata says `none`, and the headers are ignored. `UseAuthorityCertificate` alone does this too. In each case, an issuer set up with `IssuerSetup` logs a warning when it starts, unless its environment is Development.
- Not code: the EU also needs the authority to be on its trusted list, which a member state's registrar adds (section 3.4.4), with age checked at level substantial or high. Key attestations, which say that a device key is kept in hardware, are not asked for. The EU's `av-vci://` offer link is not used, because the app does not register it.

## 7. Presenting

**Link:** `openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=...`

**Request:** a signed JWT that lasts 2 minutes by default. Each fact is one entry:

```json
{"id":"proof","format":"mso_mdoc_zk",
 "meta":{"doctype_value":"eu.europa.ec.av.1","zk_system_type":[{
   "id":"longfellow-libzk-v1_7_1_4151_4096_8d07...","system":"longfellow-libzk-v1","version":7,"num_attributes":1,
   "block_enc_hash":4151,"block_enc_sig":4096,"circuit_hash":"8d07..."}]},
 "claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}
```

There is no final standard for `mso_mdoc_zk` and `zk_system_type`. These are the names that Multipaz reads, and they may change.

**Answer:** encrypted by default, with `ECDH-ES` and `A256GCM` to a new key for each request. Each fact has a `DeviceResponse` with one entry:

```
{ "version": "1.0", "status": 0, "zkDocuments": [ { "proof": bstr, "documentData": 24({
    "zkSystemId": tstr, "docType": tstr, "timestamp": 0(tstr), "msoX5chain": certificate DER bstr,
    "issuerSigned": { ns: [ { "elementIdentifier": tstr, "elementValue": true } ] } }) } ] }
```

At most 512 KiB for each response, 768 KiB of body for each fact, and two facts.

### The verifier must check, in this order

1. The answer's address is one that it made. This is checked before the body is read.
2. `state` matches a request that is not answered yet. The request is used up here, whatever follows.
3. Parse the answer. Any field not shown above is refused, because it could tell the verifier who this is. An empty `deviceSigned` map is allowed, because older Multipaz versions always write one. Several entries for one fact in `vp_token` are refused as `SeveralCredentials`, before any of them is read.
4. The fact is the one that was asked for.
5. The issuer is trusted for this fact, and its certificate is in use (section 4).
6. The time in the answer is within 5 minutes of now.
7. The proof, for the fact, the time, the issuer's key and the transcript of **our saved** request.

A check starts on its own thread, and is given up after 10 seconds with `CheckUnavailable`. `ZeroProofly.Longfellow` limits how many run at once. An app with a checker of its own **must** do the same. The wallet gets the same kind of reply for a good and a bad proof.

### Who checks the mathematics

`ZeroProofly.Longfellow` gives step 7 to Google's Longfellow 0.9, through `Tessio.Verifier.Core.Mdoc.Zk` 0.49.0. We have reviewed neither. It accepts the circuits `longfellow-libzk-v1_7_1_4151_4096_8d07...` and `longfellow-libzk-v1_6_1_4096_2945_137e...`, and asks for the first.

- Every value in step 7 **must** reach the library, and the whole system ID **must** be one of these two. The library itself looks only at the hash in it.
- A verifier accepts only the system IDs that its `IZeroKnowledgeProofs` lists, from any issuer. The EU publishes the circuits that it accepts separately from its profile (section A.8), and says that a verifier **must** refuse others. Of ours, version 6 is the one in the EU's example request, and version 7 the one that the EU's app used (section 13). If the EU's list changes, a verifier follows it with the circuits it gives `ZeroProofly.Longfellow`.
- The library passes the time and the document type to C code without their length. So a time in any other form than `2026-12-21T00:00:00Z`, and a document type with a zero byte in it, **must** be refused first.
- A proof over 512 KiB is refused without a check.
- For each proof that may be checked at once, 100 may wait. Any more are not checked, and end as `CheckUnavailable`.
- The app does not start on a system where the library cannot check proofs. That includes one where it refuses a stored proof that holds, accepts one that does not, or gives no answer in a minute.

### The EU's profile of OpenID4VP

The EU's age verification profile (Annex A, section A.6) has its own way of asking over OpenID4VP, for its app and others built like it. That app reads no other kind of link. `CreateEuAgeRequestAsync` makes one, **only** for one `age_over_NN` fact that an `AuthorityIssuer` (section 4) is trusted for. The signed link above stays for our own issuers. `MapZeroProoflyCheck` gives this link only when no issuer of ours is trusted for the fact, deciding from one read of the trust source, and gives the signed link if that read fails. `BrowserProofs.StartEuAgeAsync` gives it also when one is, and throws `InvalidOperationException` if no `AuthorityIssuer` is trusted for the fact at that moment, such as before the EU's list is first fetched.

```
av://?response_type=vp_token&response_mode=direct_post&client_id=redirect_uri%3A<response_uri>&response_uri=<response_uri>
     &dcql_query=<JSON>&nonce=<32 random bytes>&state=<32 random bytes>

{"credentials":[{"id":"proof","format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.av.1"},
  "claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}]}
```

- The whole request is in the link: no `request` or `request_uri`, and no signature. `client_id` is `redirect_uri:` and the response URI, which is on `Host`.
- The EU's profile has no zero-knowledge proofs over OpenID4VP, so this asks for the credential itself (`mso_mdoc`). The answer is a form with `vp_token` and `state`, **not encrypted**. An encrypted answer or a proof is refused.
- The transcript is OpenID4VP 1.0's for a client without a key: `[null, null, ["OpenID4VPHandover", SHA-256([client_id, nonce, null, response_uri])]]`. This gives exactly the transcript of the EU's example in Annex A.11.
- Otherwise it is finished as the signed link is: the same lifetime, one answer that uses the request up, the same session, the same response code for the same device, and the same replies.

### Credentials without a proof, from the EU's issuers

The EU's profile says that a verifier **must** also accept a credential shown without a proof, a plain ISO mdoc, when a phone cannot make a proof (sections A.6, A.8 and A.9). ZeroProofly accepts one **only** from an `AuthorityIssuer`, and only where the request allowed it: the EU's link above, and `org-iso-mdoc` with `zkRequired` false (section 13). Our own issuers' credentials **must never** be accepted this way, because their certificates and dates could mark people. A proof is always asked for first where it can be.

```
DeviceResponse = { "version": "1.0", "documents": [ Document ], "status": 0 }        ; zkDocuments may come too, for other facts
Document = { "docType": tstr, "issuerSigned": IssuerSigned, "deviceSigned": {
    "nameSpaces": 24({}), "deviceAuth": { "deviceSignature": COSE_Sign1 with a null payload } } }
DeviceAuthentication = 24([ "DeviceAuthentication", SessionTranscript, docType, 24({}) ])
```

`IssuerSigned` is as in section 3, except that its dates, its `random` and its other digests are the issuer's own. The verifier **must** check, and refuses at the first that fails:

1. Every field is one shown here, or in section 3's MSO: version `1.0`, digest algorithm `SHA-256`, ES256 for both the issuer and the device, a P-256 device key, and a device signature whose payload is left out (null). Anything else is `ProfileViolation`, as is a `deviceMac`, which needs a key that neither of the EU's ways of asking gives, and any element that the device signs itself.
2. Exactly one element is shown, in exactly one namespace, and it is the fact that was asked for, with the document type, as `true`. Its `random` has at least 16 bytes. The MSO may hold digests of other elements, such as other ages, which stay hidden.
3. No issuer of ours lists the certificate in `x5chain` (header 33, one certificate). Then the authority rules of section 4, as for a proof: the issuer that vouches for it, the fact, and revocation.
4. `validFrom <= now <= validUntil`, with 5 minutes allowed either side.
5. The issuer's signature over the MSO, and the digest of the shown element, over the received bytes.
6. The device's signature, by the MSO's device key, over `DeviceAuthentication` with the transcript of **our saved** request.
7. The new certificate is counted, as for a proof (section 4). A certificate is counted once, however often it is seen.
8. Last, once **every** fact of the answer has passed, its proofs included: none of its credentials has been shown to this verifier before, and each is then marked used. The EU calls these credentials single-use. The verifier remembers each one by the SHA-256 of the MSO bytes that its issuer signed, whichever certificate came with them, in its store, until the MSO's `validUntil` plus 5 minutes plus one day. That is well after the last moment that it could be accepted, even by a server whose clock is behind or a mark that comes late. Every credential of the answer is looked for before any is marked, so an answer with one used credential uses up none of its others. One credential shown for two of its elements in one answer is one use. A second use is `AlreadyUsed`, and fails the whole answer. If the store fails, it is `CheckUnavailable`, and fails the whole answer too.

   The store is atomic for one key only. Two answers checked at the same moment that share some credentials can therefore each use one up and both be refused: credentials are never accepted twice, but such a race can use up more than it needed.

The result is the same `ProvedFact` as for a proof: the fact and the issuer's ID. The credential, its certificate, its dates and its keys are never kept, logged or given to the app.

### Finishing in the browser

| | Same device | Other device (QR code) |
|---|---|---|
| Needs | Browser session **and** response code | Browser session only |
| Stops a request passed on to someone else | Yes | **No.** `RelayProtected` is false |

A result can be read once, for 2 minutes after the answer is checked, and only for the facts that this page requires. It never holds a certificate, a date or anything else that could identify someone.

## 8. Rules: defining your own facts

An issuer writes rules over what it knows about a user. Only a yes is put in a credential.

| Rule | JSON | True when |
|---|---|---|
| `AgeAtLeast`, `AgeUnder` | `{"rule":"age_at_least","attribute":"birth_date","years":18}`, `age_under` | The date of birth gives that age |
| `IsTrue` | `{"rule":"is_true","attribute":"member"}` | It is true |
| `Equal`, `OneOf` | `{"rule":"equal","attribute":"city","value":"Wellington"}`, `one_of` with `values` | The text is exactly the same |
| `AtLeast`, `AtMost` | `{"rule":"at_least","attribute":"points","minimum":100}`, `at_most` with `maximum` | The whole number is in range |
| `OnOrAfter`, `OnOrBefore` | `{"rule":"on_or_after","attribute":"joined","date":"2020-01-31"}`, `on_or_before` | The stored date is in range |
| `StillValid` | `{"rule":"still_valid","attribute":"licence_ends"}` | It ends after the credential does |
| `All`, `Any`, `Not` | `{"rule":"all","rules":[...]}`, `any`, `{"rule":"not","of":{...}}` | Combinations, up to 8 levels and 64 rules |

- A rule **must** hold for as long as the credential lasts, not only now.
- A missing or strange value makes the answer unknown, and so does a date that software stores when none was given, such as 1900-01-01. **Only true issues a credential**, and `Not` of unknown is still unknown.
- Time zones and leap days always count against the user.
- The element is `<id>_v<version>`, such as `member_v1`. A changed rule **must** have a new version.
- Document types under `eu.europa.ec.av` are only for age facts.

## 9. Asking for several facts

`ProofPolicy.AnyOf` takes up to 4 options, and `AllOf` up to two facts in each. An answer **must** hold exactly the entries of one option.

**Several facts do not prove one person.** Two people who share a wallet could combine theirs. If that matters, use one rule, such as `Rule.All`.

## 10. Keys, secrets and shared storage

- A private key is 32 bytes, in base64 in the settings. A key service can hold it instead, through `IKeyRing` and `ISigningKey`.
- Every signature is checked before it is used, so a key service that is set up wrongly cannot hand out bad credentials or requests. Credentials and requests are checked against the certificate that goes with them.
- Keys rotate without a restart. The old certificate stays published until its credentials have expired.
- Storage (`ITransactionStore`) **must** be atomic across servers: of any calls that add one key at the same time, exactly one succeeds, and an entry is never dropped before it expires, even one that expires in the year 9999 (section 6). `ZeroProofly.Redis` works with Redis 6.2 or later and with Valkey. It **must** have the `noeviction` policy, which the store checks.
- Servers and the store **must** have the right time. A server says when each entry ends, and the store ends it by its own clock. If a verifier's server is more than 2 minutes behind the store, its results have ended before anyone can read them, and even a good proof gives `NotAnswered`.
- **An issuer's storage must survive a restart.** It remembers which document type each key has signed. If it is lost, or an old backup is restored, make new keys before you change the issuer's facts to another type.
- An issuer and a verifier should have separate stores.
- Codes, tokens and sessions are stored only as hashes. Codes, tokens, attributes, device keys and credentials are never logged.
- The app **must** limit how often each visitor may call the wallet addresses and start a proof. It should count an IPv6 /64 as one visitor, and limit each /48 too. The [samples](samples/Website/Program.cs) do.

## 11. Signed trust lists

Whoever runs a scheme can publish which issuers may state which facts. It is a JWT with `typ` `zeroproofly-trust-list+jwt`, signed by a key that verifiers know. **This format is ours**, not a standard.

```json
{"iss":"https://trust.example","sequence":42,"iat":1766300000,"exp":1766904800,
 "issuers":[{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["<base64 DER>"],
   "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18"}]}],
 "wallet_attesters":[{"name":"Example Wallet","jwk":{"kty":"EC","crv":"P-256","x":"...","y":"..."}}]}
```

- A reader **must** check the signature, `iss`, the dates, and that `sequence` never goes down. Set `TrustListSource.History` so that it remembers this after a restart.
- One bad entry refuses the whole list. That includes two issuers that share a key, and an issuer with facts of two document types or namespaces.
- Removing an issuer takes effect at the next refresh, one hour by default. If no new list can be fetched, the old one works until its `exp`. After that, nothing is trusted.
- An issuer's own text, for a verifier's settings, is the base64 of one entry without `facts`.

## 12. Known limits

| Limit | What helps |
|---|---|
| **No outside review, and tried on only one real phone**, by hand | Wait, or help us |
| **Other people's code checks the proofs, and we have not reviewed it.** A mistake there could let a false proof pass, or stop the app | An exact version, tests with real proofs, and Longfellow's own published reviews |
| **P-256 is not safe against quantum computers.** Someone with a large one could forge credentials | Nothing here. The circuits accept only P-256 |
| **A person can lend a credential to many others.** Nobody can tell, because its proofs cannot be matched | Wallets that keep keys in the phone's secure hardware and ask for a fingerprint or face. For a high risk, check the person in another way too |
| **An issuer and a verifier that work together can mark people** by using a different certificate for each group. Honest verifiers refuse certificates that are not on the published schedule | Get the issuer's text from a public place, so that everyone has the same |
| **A verifier cannot check that another company's issuer uses each key for one document type** | Trust only issuers that say so, or that use this library |
| **A stolen issuer key** can sign with an earlier date, which works for one lifetime after its replacement starts | Take its certificate off every trust list |
| **An issued credential cannot be recalled** before it expires | Refills stop at once. Use a short lifetime |
| **A proof from another device can be passed on.** A scammer can show their QR code to someone else | Use the same device for anything important. `RelayProtected` says which it was |
| **Anyone who sees a QR code can cancel that proof.** The verifier then gets `Declined` | Let the visitor start again |
| **A wallet may show the credential itself** through the browser, although the request asks only for a proof. The verifier refuses it, but has received it | Use a wallet that does not. Do not log request bodies |
| **With the EU's issuers, a phone that cannot make a proof shows the credential itself**, as the EU's profile requires a verifier to accept (section 7). The verifier then sees the fact, the issuer's certificate, the credential's dates, which the EU rounds, and a device key. So do the EU's link and any verifier that swaps it. The EU accepts this risk, and relies on credentials that are each used once | A proof is always asked for first. Each such credential is accepted once. It is never kept, and the verifier's code never sees it |
| **The EU's link is not signed, and its answer is not encrypted.** Anyone can make or change such a link, and read what is sent to it. The EU accepts this, as it trusts TLS and has no list of verifiers | The device signs the address that the answer goes to, so a credential sent to another verifier cannot be passed on to ours. The browser's API is encrypted, and is used first |
| **The wallet sees which verifiers ask** | The wallet must not tell anyone |
| **Any wallet can collect credentials**, also one that breaks the wallet rules | Not solved. Trust lists can name wallet makers, but the issuer does not check them |
| **IP addresses, cookies and accounts** still identify people | Outside these libraries |

## 13. The browser's Digital Credentials API

A page can ask the browser for a proof with `navigator.credentials.get({ digital: ... })`. The browser finds a wallet, on this device or on a phone nearby, and gives its answer to the page. Some wallets offer zero-knowledge proofs only this way. A verifier turns it on for each check. The link and the QR code still work, and are used when the browser cannot do this.

**Sources:** [W3C Digital Credentials](https://www.w3.org/TR/digital-credentials/), OpenID4VP 1.0 appendix A, RFC 9180 (HPKE), the [EU age verification profile](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification), and the source of Multipaz 0.103.0 and of the EU's Android app 2026.11-1. ISO 18013-7 Annex C is not free, so its structures here come from the last three.

### The request

One request offers up to two protocols, in this order. Each has its own nonce and key pair.

| | `org-iso-mdoc` | `openid4vp-v1-signed` |
|---|---|---|
| Standard | ISO 18013-7 Annex C | OpenID4VP 1.0 appendix A |
| Policies | Only those with one option | All |
| Signed by the verifier | No | Yes, with `expected_origins` |
| Answer | Always encrypted, with HPKE: P-256, HKDF-SHA256, AES-128-GCM | As in section 7, with `dc_api.jwt`, or `dc_api` if `EncryptAnswers` is off |
| Transcript | `[null, null, ["dcapi", SHA-256([encryptionInfo as base64url, origin])]]` | `[null, null, ["OpenID4VPDCAPIHandover", SHA-256([origin, nonce, key thumbprint])]]` |

ISO comes first, because the EU's app reads only the first entry. Its data is:

```
{ "deviceRequest": base64url, "encryptionInfo": base64url }

DeviceRequest = { "version": "1.0", "docRequests": [ { "itemsRequest": 24({          ; one for each fact
    "docType": tstr, "nameSpaces": { ns: { element: false } },
    "requestInfo": { "zkRequest": { "zkRequired": bool, "systemSpecs": [ {
      "zkSystemId": tstr, "system": "longfellow-libzk-v1", "params": { "version", "circuit_hash", "num_attributes", "block_enc_hash", "block_enc_sig" } } ] } } }) } ] }
EncryptionInfo = [ "dcapi", { "nonce": 32 bytes, "recipientPublicKey": COSE_Key } ]

Answer: { "response": base64url of [ "dcapi", { "enc": 65 bytes, "cipherText": bstr } ] }
```

The decrypted answer is one `DeviceResponse` as in section 7, with one `zkDocuments` entry for each fact. An entry may also have `docRequestIds`, which **must** hold only the number of the request for that same fact.

`zkRequired` is `true`, unless an `AuthorityIssuer` is trusted for every fact of the request, which must then all be `age_over_NN`. Then it is `false`, because the EU's profile says that a verifier **must** also take the credential itself from a phone that cannot make a proof. A wallet that can make a proof still sends one. A credential without a proof then comes in `documents`, and is checked as section 7 says. Whether it was allowed is saved with the request, so trust that changes later does not change it. If the trust source fails while asking, a proof is required. With a verifier that also trusts one of our own issuers for the same fact, a wallet that holds only our credential and cannot make a proof may send it without a proof. It is refused, but the verifier has then received it. This is the price of meeting the EU's rule, and our wallets always make proofs.

### What ties an answer to the verifier

- The **origin** is in both transcripts, so a proof made on another site's page does not hold on ours. It **must** come from the verifier's settings, never from the request, its headers or the page.
- The request is stored under the browser's session, and the page gets no ID for it. An answer is checked only against that session's own request. This is looked up before the body is read.
- The answer names its protocol. It **must** be one that was offered, and is checked only with that protocol's own key and transcript. A link's answer cannot be used here, or the other way round.
- A readable answer uses the request up, whatever it proves. One that cannot be decrypted does not.
- A new request of any kind replaces the session's earlier one. An answer to the earlier one that can still be read then counts as an answer to the new one, and uses it up. With encryption on, that is only a decline, which the standard lets a wallet send without encryption. It never passes as a proof, because the earlier request's nonce is not the new one's. A visitor with two tabs then starts again in one of them.
- The page that posts the answer **must** be on the same origin: `Sec-Fetch-Site` has to be `same-origin`, and the body JSON. Every browser with this API sends that header.
- The reply holds a response code, which finishes the check as a link's does.
- A credential that is shown instead of a proof is refused, and nothing in it is kept, unless the request allowed one. Even then, one from our own issuers is refused.

`RelayProtected` is true. For a phone and another computer, that relies on the browser and the phone, which check that they are close to each other.

### The page

`MapZeroProoflyCheck` has the option `browserApi`. The verifier then serves one script, `/zeroproofly/check.js`, which works with `script-src 'self'; connect-src 'self'; form-action 'self' openid4vp:`, and also `av:` where the EU's link is used (section 7). It takes over forms that have `data-zeroproofly`. If the browser has no such API, the form is sent as usual, which gives the link. The same happens if the check does not start in about 4 seconds, because browsers open a wallet only shortly after a press. If the wallet gives nothing, the next press does that. A page asks for one proof at a time. A press while it waits for a wallet stops the waiting and uses the link, unless it comes within 2 seconds. For 10 seconds after a check is done, presses do nothing, and for 10 seconds after a check did not start, they use the link. Both end when the visitor comes back to the page.

### The EU's age verification app

The EU's texts call a verifier a relying party. What the EU's app asks of a verifier, from its profile and source:

| | |
|---|---|
| Zero-knowledge proofs | Only through this API, and only with `org-iso-mdoc` |
| Without a proof | A verifier **must** accept the credential itself from a phone that cannot make one, through this API, and through its own OpenID4VP way (section 7), which never has proofs |
| Fact | `age_over_18` and others, with our document type and namespace, and the same Longfellow circuits |
| Request | Not signed. The app trusts no list of verifiers. This API's answer is always encrypted, and the OpenID4VP way's never is |

The request above, and the EU's link of section 7, are made to fit that, for `AuthorityIssuer`s (section 4) only. A verifier that trusts the EU's issuers that way, such as with `TrustEuAgeList` from `ZeroProofly.EuAge`, meets each of these rules. So it meets the EU's age verification rules for verifiers, except the issuer list, which is for issuers. What it cannot change:

1. **The app does not collect from our own weekly issuers.** It takes an offer from any issuer, also one on no list, but only if that issuer asks for a wallet attestation, and any code that it gives has 4 to 6 digits. Our own ask for none, and their codes have 8 digits. An issuer made with `ZeroProofly.EuAge.Issuer` does both, and the app collects from it. [How we know](design/eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026).
2. **The app shows the whole credential if it cannot make a proof**, even when the request forbids that. For a fact that only our own issuers can state, the request requires a proof, and the verifier refuses such an answer, but by then it has received it.

The EU has not approved or reviewed this project. The EU's examples of credentials without a proof, in Annex A.11, are tests: both are accepted with the EU's reference authority, once each.

**Tested:** both protocols with Multipaz 0.103.0 and real proofs, on desktop Java, where our test took the browser's place. The EU's way end to end, through a real verifier over TLS: `ZeroProofly.EuAge` reads a signed list of our own as it reads the EU's, and a `TestWallet` that cannot make proofs uses the `av://` link (`RealSiteTests`). The script was also tried by hand in Chromium 156, under a strict Content-Security-Policy, with a stand-in for the wallet.

**The EU's app itself**, on 28 December 2026: a debug build of its release `2026.11-1`, on an Android emulator, answered a ZeroProofly verifier through Chrome with a zero-knowledge proof of `age_over_18`. `ZeroProofly.Longfellow` accepts that proof, and refuses it with a changed session transcript. That verifier refused it as `UntrustedIssuer`, because it did not trust the EU's issuers. With the EU's reference authority as an `AuthorityIssuer`, the same answer is accepted (`EuAgeAppTests`), and so it is by a verifier that trusts saved copies of the EU's test list with `ZeroProofly.EuAge` (`EuAppTests`). The released app refuses to run on an emulator, and on a real phone Google Play services failed before the app was asked through this API. [The details.](design/eu-age-trust.md#first-test-with-the-eus-app-28-december-2026)

The same day, the debug build also answered the `av://` link, with a credential and no proof. A verifier accepted one from a test issuer made with `ZeroProofly.EuAge.Issuer`, once, and refused one from our own weekly issuer with `ProfileViolation` (`EuAppPlainAnswerTests`). Multipaz's own wallet app, a development build, answered `org-iso-mdoc` through Chrome with a proof, and an `openid4vp://` link too. [The details.](design/eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026)

**On a real phone**, the released EU app answered the `av://` link, and Multipaz's normal wallet app answered an `openid4vp://` link with a proof. This API did not work there, because Play services could not read its own store of credentials. [The details.](design/eu-age-trust.md#both-wallets-on-a-real-phone-28-december-2026)

**Not tested:** this API working on a real phone, or in any real browser but Chrome on Android, `openid4vp-v1-signed` in a real browser, and an EU issuer in production, such as Denmark's AltID.

## 14. A verifier that runs beside the app

> **Built, and in releases from 0.4.0.** The hand-over is built in `ZeroProofly.Verifier.AspNetCore`, and the service in `service/ZeroProofly.Service`. Each rule here that is put on the service has a test: `HandOverTests` and `HandOverAttackTests` for a check and the hand-over, and `ServiceTests`, `ServiceAttackTests`, `SettingsTests`, `VisitorAddressTests`, `FailureTests`, `RedisTests` and `ProxyTests` for the two listeners, the settings, the rate limit, the proxy's header and what a failure may say. `service/Dockerfile` builds the container image that the service runs in. `ImageTests` start that image as for real visitors, and `ExampleTests` start the example in `service/examples`, where a shop in PHP follows the rules for the app below. `StarterTests` start the files in `service/starter`, which are for real visitors. `service/openapi.yaml` describes what the app's server calls, and `ApiFileTests` check the service's real replies against it. In `interop/android`, a test wallet app on an Android emulator answers the service's image with real proofs. Two wallet apps of others have answered it through Chrome, by hand, in test builds on an emulator. No real phone has. Each release from 0.4.0 publishes the image as `ghcr.io/magna-nz/zeroproofly-verifier`.

A site in any language can use a verifier that runs as a program of its own, for example in a container. Here the **service** is that program, and the **app** is the site that needs the fact. What a wallet or a browser sees stays as sections 7 and 13 say. This section adds only how the result gets from the service to the app. **This part is ours**, not a standard.

### One origin, two listeners

- The service **must** be served under the app's own origin. The app's proxy sends it `/zeroproofly/...` and each check's path with everything under it, and sends everything else to the app. A subdomain or another address does not work, because the session cookie, the `Sec-Fetch-Site` checks and the origin in the transcripts (section 13) all need one origin.
- The origin, the checks and their return paths **must** come from the service's settings, never from a request. A setting that is missing or not allowed **must** stop the service from starting.
- The service has a **public** listener, which the proxy calls, and a **private** one, which only the app's server calls. The private one **must not** be reachable from the internet. It also says whether the service is healthy, at `GET /health`, and gives a description of its own addresses, at `GET /openapi.yaml`. Each of these two answers `GET` only, and `405` to any other method.
- What one listener answers **must not** exist on the other. An address for browsers and wallets answers `404` on the private listener, as the private addresses do on the public one. The private listener has no rate limit, so nothing that a visitor can call may be there.
- The service **must** limit how often each visitor may call it, as section 10 asks of an app. It takes a visitor's address from the proxy's header only when the call comes from a proxy that its settings name. The header is `X-Forwarded-For`, and the visitor is the last address in it that is not a named proxy's. So an address that a visitor writes into the header changes nothing. With no proxy named, the header is not read.
- Settings that name every address as a proxy **must** stop the service from starting. So **must** settings that name far more addresses than a site's proxies can have: a network wider than `/8` for IPv4 or `/7` for IPv6, or networks that together hold more than one in 16 of all IPv4 addresses, or of all IPv6 addresses. `0.0.0.0/1 128.0.0.0/1` names every address too, and so do 256 networks of `/8`. All private networks together, `10.0.0.0/8` and `fc00::/7` among them, are far below this.
- An IPv4 address can be written as an IPv6 one, `::ffff:10.0.0.5`, and a listener on every address gets an IPv4 caller in that form. The service **must** read it as the IPv4 address that it is: in the settings, as the caller, and in the header. An IPv6 network **must not** hold an IPv4 address, however it is written.
- A request that the web server cannot read is the caller's mistake, on both listeners: a body in chunks with a size that is not a number, for example. The service **must** answer `400`, read nothing more on that connection, and write no error to its log for it. Anyone can send such a request, on the public listener with no secret and no cookie.
- The app **must not** set or change a cookie whose name starts with `__Host-zeroproofly`.

### A check

Each check in the settings has a path, such as `/age-check`, a policy (section 9) and a **return path**, such as `/age-checked`, which is a page of the app.

- A return path **must** start with one `/`, and have no `?`, `#`, `\`, `%`, space, control character or character outside ASCII. No part of it is empty, `.` or `..`, as in `/a//b` or `/a/../b`. It is not `/zeroproofly`, a check's path, or under either.
- A path is compared as it is written, so it **must not** have another way of being read. A browser takes out a part that is `.` or `..`, many proxies take out an empty part, and a `%` can stand for any character. So `/x/../age-check` and `/%61ge-check` are refused, and so is every other `%`: a page whose address needs one cannot be a return path.
- A check's path follows the same rules. It also has no part such as `{id}`, does not end with `/`, and is not another check's path, under one or over one. It is not `/health` or `/openapi.yaml` either, in any case of letters, because the private listener has those. The app names a check by exactly this text.
- Each check **must** have a return path of its own. The app knows which check a result is for only by the page that the visitor came back to.
- Paths are compared without regard to letter case, as addresses are matched.

The app's page starts a check as section 13 says, with a form that posts to the check's path. The service does the rest, up to reading the result (section 7).

### Handing over the result

Reading the result uses it up. The service then:

1. Makes a **code** of 32 random bytes, written in base64url with no padding.
2. Saves the result, to be read within 2 minutes, under a hash of the code, the browser's session and the check's path. An earlier one of that session is dropped, whether or not it was read.
3. Sends the browser to the return path, with `303` and `?code=...`.

It does this for an answer that failed too, such as `Declined` or `UntrustedIssuer`, so that the app can tell the visitor.

`NotAnswered` is not an answer. Nothing was read: the response code was wrong or was used before, the proof belongs to another check, or the browser has no session. The service **must not** save anything then. It sends the browser to the return path with no code, where the app has nothing to ask for. A browser whose result could not be saved is sent there with no code too.

Saving drops the session's earlier result, so a finish with nothing to show would otherwise lose a result that the app has not read yet. Any site can cause such a finish. It cannot post to the last step itself, but it can send the visitor to `/zeroproofly/return`, whose script then posts from the app's own origin. So can a visitor who goes back a page, or a browser that sends the last step twice. With this rule, only an answer to the session's own request drops the session's earlier result.

The app's server then asks on the private listener:

```
POST /zeroproofly/result
Authorization: Bearer <secret>
Content-Type: application/json

{"check":"/age-check","code":"...","session":"<the value of the cookie __Host-zeroproofly>"}
```

```json
{"valid":true,"failure":null,"relay_protected":true,
 "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18","issuer_id":"https://bank.example"}]}
```

`failure` is null for a yes. Otherwise it is the failure's name, such as `Declined` or `CheckUnavailable`, and `facts` is empty. The reply holds what a result holds (section 7), and nothing else.

The service **must**:

- Answer `404` to this address on the public listener, to every method. Which listener a call came in on is read from the connection's own port, never from the `Host` header or a forwarded header, which the caller chooses.
- Answer `401` without the secret, before it reads the body. The secret is 32 random bytes or more, in base64, and is compared in constant time. There may be two at once, so that it can be replaced. A request with two `Authorization` headers has no secret.
- Give a result to the first call with the right code, session and check, and to the same call again for 60 seconds, because a reply can be lost on its way. The 60 seconds are counted from the first read. A repeat never makes them longer. Calls at the same moment all get the result, also from services that share one store.
- Answer `{"valid":false,"failure":"NotAnswered","relay_protected":false,"facts":[]}` after the 60 seconds, and after the 2 minutes for a result that nobody read.
- Give this reply for a wrong code, session or check too. Such a call changes nothing: it starts no 60 seconds, and leaves the result in place.
- Judge a call by when it came, however slow the store is. Two calls get `NotAnswered` all the same, because the store does not say that the result was read in time: one that the store keeps waiting until 3 minutes after the result was saved, and one that comes after the 2 minutes while the store is still saving the time of a first read that came just before.
- Give the result also when its store cannot save the time of the first read. The result is then still one that nobody read: calls get it until 2 minutes after it was saved, and the first of them whose time can be saved starts the 60 seconds.
- Read the body by the rules of section 5, up to 1 KiB, and answer `400` to anything else: a larger body, a body that the web server cannot read, another content type than `application/json`, or one of the three names missing or not text. Other names are ignored.
- Answer `405` to any method but `POST`, and `503` while its store cannot be reached. Neither uses a result up, nor makes its time longer. After a `503` the app can make the same call again.
- Keep the code and the session only as a hash, and never log them or the secret (section 10).
- Send the redirect and the reply with `Cache-Control: no-store`, and the redirect with `Referrer-Policy: no-referrer`.

The app **must**:

- Ask from its server, never from a page. The secret never goes to a browser.
- Name the check that this return path is for. The name comes from the app's own code, not from the request. Otherwise a proof of one fact could pass for another.
- Send the cookie's value as the browser sent it. The name is exactly `__Host-zeroproofly`. One in other letters, such as `__host-zeroproofly`, is another cookie, which a subdomain could have set. Some languages give an app its cookies with the letter case ignored or with characters in a name changed. Such an app **must** read the `Cookie` header itself.
- Take only `"valid":true` as a yes. Any other reply, an error or no reply is a no.
- Keep what it decides in its own session. After the 60 seconds the result cannot be read again.
- Reach the private listener over a network that only it and the service use, or over TLS that it checks.

| Part | What it stops |
|---|---|
| The code ends 60 seconds after it is first used | An address that was logged or passed on gives nothing later |
| The session | A code that reaches another browser gives nothing there |
| The check's path | A proof that someone is over 18 passing where over 65 is needed |
| The private listener and the secret | A stranger reading results |

### Not offered

- A QR code for another device. Nothing here waits for a phone, so `relay_protected` is true in every valid reply. It is there so that an app need not change if this is added.
- Pages of the app's own that start a proof, as `BrowserProofs` allows.
- One service for several origins.

### What this adds to the known limits

| Limit | What helps |
|---|---|
| **The app believes whatever answers at the private address.** Someone who can answer there can say yes to everyone | A network that only the app and the service use |
| **The code is in an address**, so the proxy's log may keep it | Alone it gives nothing: it needs the session too, and ends 60 seconds after it is first used |
| **The app's server sees the session cookie.** It could before, as it is on the same origin | The cookie holds only a random number, which ties a browser to a check |
| **Services that share a store each use their own clock** | A difference between their clocks makes the 2 minutes and the 60 seconds that much shorter or longer for a call that another one answers. They must have the right time in any case (section 10) |
| **A reply can be lost on its way to the app**, or come after the app stopped waiting for it | The app makes the same call again within the 60 seconds. If it does not, a yes becomes a no, never a no a yes, and the visitor does the check again |
