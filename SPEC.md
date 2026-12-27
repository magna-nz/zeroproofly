# How ZeroProofly works

ZeroProofly uses ISO mdoc credentials, OpenID4VCI, OpenID4VP and Longfellow proofs. This page says which options it uses, and the few rules it adds. It is not a protocol of its own.

**Sources:** [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html), [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), RFC 9449 (DPoP), RFC 7518 and RFC 9053 (ES256), and Multipaz 0.103.0. ISO 18013-5 is not free, so its structures here come from the OpenID text and the Multipaz source.

**Must** marks a security rule. Each needs a test that fails without it. "Wallet" means any wallet. A real one may break the wallet rules, so no site or issuer relies on them.

## 1. Fixed choices

| Item | Value |
|---|---|
| Signatures | ES256 only: P-256 with SHA-256. JOSE `ES256`, COSE `-7`. The Longfellow circuits accept nothing else |
| Age facts | Document type and namespace `eu.europa.ec.av.1`, element `age_over_NN` |
| Facts in a credential | Exactly one, always `true`. A "no" is never issued |
| Issuing | Pre-authorized code only |
| Presenting | Signed request by `request_uri`, answered by `direct_post` |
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

A wallet should refuse a credential with any other field, encoding or fixed value, or a `random` that repeats in a batch. Each could mark the user. Sites never see these, because a proof hides them.

## 4. Certificates and trust

- Each key has one self-signed P-256 certificate, sent alone, with Key Usage `digitalSignature` and no CA.
  - A **site's** certificate has one Subject Alternative Name: `dNSName` with its host.
  - An **issuer's** has one: `uniformResourceIdentifier` with `zeroproofly-doctype:<document type>`. **This is our own rule**, not a standard.
- Trust is by **exact certificate bytes**, from a list that the app supplies.
- **One document type and namespace for each issuer key.** A proof holds whatever namespace is written on it, and the document type is only what the holder says it is. With two, a holder could pass one fact off as the other.
  - An issuer **must** have facts of one document type, and certificates that name it.
  - It remembers in its store which type each key has signed, until at least a year after the last time, and **must** refuse to sign another. That cannot help if the store is lost, so **never** use a key again for another type.
  - A site **must** refuse an issuer that it trusts for two document types or namespaces, whose certificate names another type, or that shares a key with another issuer.
- The **current** certificate is the listed one with the latest start that is not after this week's Monday. Two **must not** start together. If the current one has ended, no older one is used.
- A planned replacement **must** start on a future Monday, and be published before that.
- A proof hides the credential's dates. So a site **must** accept a certificate only while a credential made on schedule could still be valid: it was current on the Monday of this week or of one of the last `lifetimeWeeks` weeks, and it covers that week's credentials. This also stops an issuer from marking people with certificates of their own.
- An app can have its own `ITrustSource`. An issuer that it lists twice, or whose entry is broken, is refused with `TrustUnavailable`, and the others still work. A signed trust list, or a site's settings, with a broken entry is refused **as a whole**, so that the mistake is noticed.

## 5. JSON and JWT rules

- Duplicate names, trailing content and nesting deeper than 16 are refused. Unknown JSON fields are ignored, as the standards require.
- Compact JWS only. `alg` **must** be `ES256` and `typ` **must** match. `crit` is refused.
- Public keys are `{"kty":"EC","crv":"P-256","x":"...","y":"..."}`, and **must** be on the curve. `d` is refused, and `kid` is ignored.

## 6. Issuing

The issuer ID is an HTTPS address with no path. It serves both `.well-known` documents, `/token`, `/nonce` and `/credential`.

**Offer:** `openid-credential-offer://?credential_offer=<JSON>`. It has a code that works once, for 5 minutes, and by default an 8-digit transaction code that allows 3 tries.

**Token:** every token and credential request has a DPoP proof. The issuer **must** check its signature, `htm`, `htu`, `iat` within 5 minutes, that its `jti` is new, `ath` on credential requests, and that the key is the one the token belongs to.

**Refills:** a refresh token lasts 90 days by default, and works only with its DPoP key. On **every** refill the issuer **must** ask the app for the user's attributes and check the rule again. `StopUserAsync` ends a user's refills at once.

**Nonce:** made with an HMAC, so that asking for one uses no storage. It lasts 5 minutes and works once. A request that is refused before anything is signed does not use it up.

**Credentials:** 1 to `batch_size` key proofs. The issuer **must** check that each is signed by its own key, that all keys differ from each other and from the DPoP key, and the audience, time and nonce. It then checks the rule once more, and signs one credential for each key, in the same order. It **must not** store or log device keys. A token gives one batch. The attributes can change in the moment between that check and the reply, as they can right after it. Such a credential works until it expires.

Limits for each user: 10 batches of a fact in a day (one that failed because the store did can count too), 10 open offers, 20 access tokens and 50 refresh tokens. The body of a credential request is at most 1 MiB, and its token and DPoP proof **must** be checked before the body is read. Whether the DPoP proof was used before is checked after.

The metadata also has `zeroproofly_rule`, the fact's rule as JSON (section 8), so that anyone can read what a yes means. This field is ours.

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

### The site must check, in this order

1. The answer's address is one that it made. This is checked before the body is read.
2. `state` matches a request that is not answered yet. The request is used up here, whatever follows.
3. Parse the answer. Any field not shown above is refused, because it could tell the site who this is.
4. The fact is the one that was asked for.
5. The issuer is trusted for this fact, and its certificate is in use (section 4).
6. The time in the answer is within 5 minutes of now.
7. The proof, for the fact, the time, the issuer's key and the transcript of **our saved** request.

A check starts on its own thread, and is given up after 10 seconds with `CheckUnavailable`. `ZeroProofly.Longfellow` limits how many run at once. An app with a checker of its own **must** do the same. The wallet gets the same kind of reply for a good and a bad proof.

### Who checks the mathematics

`ZeroProofly.Longfellow` gives step 7 to Google's Longfellow 0.9, through `Tessio.Verifier.Core.Mdoc.Zk` 0.49.0. We have reviewed neither. It accepts the circuits `longfellow-libzk-v1_7_1_4151_4096_8d07...` and `longfellow-libzk-v1_6_1_4096_2945_137e...`, and asks for the first.

- Every value in step 7 **must** reach the library, and the whole system ID **must** be one of these two. The library itself looks only at the hash in it.
- The library passes the time and the document type to C code without their length. So a time in any other form than `2026-12-21T00:00:00Z`, and a document type with a zero byte in it, **must** be refused first.
- A proof over 512 KiB is refused without a check.
- For each proof that may be checked at once, 100 may wait. Any more are not checked, and end as `CheckUnavailable`.
- The app does not start on a system where the library cannot check proofs. That includes one where it refuses a stored proof that holds, accepts one that does not, or gives no answer in a minute.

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
- Storage (`ITransactionStore`) **must** be atomic across servers. `ZeroProofly.Redis` works with Redis 6.2 or later and with Valkey. It **must** have the `noeviction` policy, which the store checks.
- Servers and the store **must** have the right time. A server says when each entry ends, and the store ends it by its own clock. If a site's server is more than 2 minutes behind the store, its results have ended before anyone can read them, and even a good proof gives `NotAnswered`.
- **An issuer's storage must survive a restart.** It remembers which document type each key has signed. If it is lost, or an old backup is restored, make new keys before you change the issuer's facts to another type.
- An issuer and a site should have separate stores.
- Codes, tokens and sessions are stored only as hashes. Codes, tokens, attributes, device keys and credentials are never logged.
- The app **must** limit how often each visitor may call the wallet addresses and start a proof. It should count an IPv6 /64 as one visitor, and limit each /48 too. The [samples](samples/Website/Program.cs) do.

## 11. Signed trust lists

Whoever runs a scheme can publish which issuers may state which facts. It is a JWT with `typ` `zeroproofly-trust-list+jwt`, signed by a key that sites know. **This format is ours**, not a standard.

```json
{"iss":"https://trust.example","sequence":42,"iat":1766300000,"exp":1766904800,
 "issuers":[{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["<base64 DER>"],
   "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18"}]}],
 "wallet_attesters":[{"name":"Example Wallet","jwk":{"kty":"EC","crv":"P-256","x":"...","y":"..."}}]}
```

- A reader **must** check the signature, `iss`, the dates, and that `sequence` never goes down. Set `TrustListSource.History` so that it remembers this after a restart.
- One bad entry refuses the whole list. That includes two issuers that share a key, and an issuer with facts of two document types or namespaces.
- Removing an issuer takes effect at the next refresh, one hour by default. If no new list can be fetched, the old one works until its `exp`. After that, nothing is trusted.
- An issuer's own text, for a site's settings, is the base64 of one entry without `facts`.

## 12. Known limits

| Limit | What helps |
|---|---|
| **No outside review, and not tried on a phone** | Wait, or help us |
| **Other people's code checks the proofs, and we have not reviewed it.** A mistake there could let a false proof pass, or stop the app | An exact version, tests with real proofs, and Longfellow's own published reviews |
| **P-256 is not safe against quantum computers.** Someone with a large one could forge credentials | Nothing here. The circuits accept only P-256 |
| **A person can lend a credential to many others.** Nobody can tell, because its proofs cannot be matched | Wallets that keep keys in the phone's secure hardware and ask for a fingerprint or face. For a high risk, check the person in another way too |
| **An issuer and a site that work together can mark people** by using a different certificate for each group. Honest sites refuse certificates that are not on the published schedule | Get the issuer's text from a public place, so that everyone has the same |
| **A site cannot check that another company's issuer uses each key for one document type** | Trust only issuers that say so, or that use this library |
| **A stolen issuer key** can sign with an earlier date, which works for one lifetime after its replacement starts | Take its certificate off every trust list |
| **An issued credential cannot be recalled** before it expires | Refills stop at once. Use a short lifetime |
| **A proof from another device can be passed on.** A scammer can show their QR code to someone else | Use the same device for anything important. `RelayProtected` says which it was |
| **Anyone who sees a QR code can cancel that proof.** The site then gets `Declined` | Let the visitor start again |
| **The wallet sees which sites ask** | The wallet must not tell anyone |
| **Any wallet can collect credentials**, also one that breaks the wallet rules | Not solved. Trust lists can name wallet makers, but the issuer does not check them |
| **IP addresses, cookies and accounts** still identify people | Outside these libraries |
