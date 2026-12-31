# ZeroProofly.EuAge

Lets a ZeroProofly verifier accept zero-knowledge proofs of age from the issuers on the EU's age verification trusted list. This includes proofs from the EU's age verification app.

**Preview.** No outside security expert has reviewed it.

## Use

```csharp
builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
{
    verifier.UseLongfellow();
    verifier.TrustEuAgeList(EuAgeList.Live);
});
```

For the EU's test issuers, use `EuAgeList.Test`. Never use it for real visitors: its issuers give credentials to anyone.

You can limit what the verifier takes from the list:

```csharp
verifier.TrustEuAgeList(EuAgeList.Live, only: ["DK"], ages: [18, 21]);
```

It works beside `verifier.Trust(...)`. The verifier's own issuers keep working if the EU's list cannot be read. But if you trust one of your own for the same age, the check's link is for other wallets, and the EU's app cannot open it. Then also ask through the browser, or start the EU's link yourself with `BrowserProofs.StartEuAgeAsync`.

For these issuers only, as the EU's rules ask, the verifier also accepts a credential sent without a proof when a phone cannot make one, and can ask with the EU's `av://` link. The verifier then sees the credential, and that link is not signed and its answer not encrypted. The EU accepts this. If your page sends a Content-Security-Policy with `form-action`, allow `av:` too. [SPEC.md section 7](https://github.com/magna-nz/zeroproofly/blob/main/SPEC.md#credentials-without-a-proof-from-the-eus-issuers) has the rules.

## What it does

- It fetches the Commission's list over HTTPS: `https://trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml`, or the test list. It does this in the background, every hour, never while a visitor waits. A list issued up to 5 minutes in the future is taken, for servers whose clocks are a little slow.
- It checks the list's one XML signature against the Commission's signing certificates, which ship with the package. They are the six that the Commission published in the Official Journal, C/2026/1944. For the test list, it is the one certificate that signs it. You can give your own with `EuAgeList.Live with { Signers = [...] }`. A list never adds to them.
- It refuses a list after its own next update, and a list with a lower sequence than one already seen. If fetches keep failing, it uses the list held for at most 7 days after it was last fetched. After that it trusts none of its issuers until a fetch works, and logs a warning. The same list fetched again counts. Set this with `maxAge:`, from 1 hour to 30 days. With a `maxAge:` under 2 hours, the list is fetched every half `maxAge:` instead of every hour. If the verifier's store is also an `ITrustListHistory`, such as `RedisTransactionStore`, the sequence is kept through a restart.
- Each recognised proof of age service on the list becomes one issuer. Its ID is `eu-av:<country>:<16 hex digits>`, which is the start of the SHA-256 of its first certificate with a P-256 key. Your code sees that ID, and never the document signing certificate. Services of one provider that share a key, such as a renewed certificate, are one issuer.
- It trusts these issuers for `age_over_NN` only, and only for the ages that you name. If you name none, it trusts them for 18 only.
- It leaves out, with a warning, a certificate without a P-256 key and a service that cannot be read. If two providers share a key, from any of their certificates, or list the same first certificate, it leaves out both providers whole. This is judged over the whole list, before `only:` and `ages:`, so choosing countries cannot keep one of them.
- It fetches each issuer's certificate revocation lists in the background. It checks each list's signature with the key of the authority that issued the certificate. A certificate seen for the first time has an unknown status until its list arrives. It keeps the last good list from each address, also after the list's next update. **An expired list can still say "revoked", but never "not revoked".** A certificate stays revoked, or on hold, until a newer current list from the same address leaves it out.
- Warnings go to the app's log.

The rules of `SPEC.md` section 4 then apply to every proof. A document signing certificate must be a listed certificate exactly, or be signed by a listed authority with nothing between. Each new certificate is counted, because an issuer could mark people with certificates of their own.

## It follows the EU's defaults

- A certificate whose revocation status is unknown is accepted, with a warning. To refuse it, set `refuseUnknownRevocation: true`.
- An issuer that uses more than 3 new certificates in 30 days is reported, not refused. To refuse its proofs, set `blockAboveLimit: true`.
- A certificate that names no revocation list counts as not revoked, because there is nothing to check, unless a list held from its issuer names it. The EU does not require revocation. So `refuseUnknownRevocation: true` does **not** refuse such a certificate. One that names only lists that cannot be fetched here, such as LDAP, is unknown.

## Good to know

- **The first fetch:** the list is first fetched when the verifier first checks a proof, so EU proofs are refused with `TrustUnavailable` for the first moments after the app starts. The same happens whenever there is no list that is new enough. Issuers of the verifier's own keep working.
- **Revocation lists can tell an issuer something.** The verifier fetches each certificate's revocation list from the address in it, in the background. An issuer that gave each person a certificate of their own, with an address of its own, would learn roughly when that person's credential was shown. That is the same risk as an issuer marking people with certificates of their own: the count of new certificates warns about it.

## What it does not do

- **It does not put an issuer on the list.** Only the Commission does that, for issuers that a member state notifies.
- **It does not follow new signing certificates by itself.** It does no LOTL pivot processing. When the Commission publishes new ones, update the package or give your own.
- **It does not use OCSP**, LDAP revocation lists, delta lists, or lists that cover only some reasons.
- **It cannot stop an issuer and a verifier that work together** to recognise people. The EU accepts this risk too.
