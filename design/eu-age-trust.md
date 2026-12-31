# Design: accepting proofs from the EU's age verification app

Status: **built**, in the package `ZeroProofly.EuAge` and in `SPEC.md` sections 4, 7 and 13. Written 28 December 2026, as a draft. Where this document and those differ, they are right: [the package's README](../src/ZeroProofly.EuAge/README.md) says what it does now.

## The goal

A ZeroProofly verifier can accept a zero-knowledge proof of `age_over_18` from the EU's age verification app, or another app built from the EU's blueprint, for credentials that an issuer on the EU's age verification trusted list has signed.

This began as only **checking** such proofs. On 28 December 2026 the goal grew: see [the decision](#the-decision-of-28-december-2026). ZeroProofly's own issuers stay as they are. We thought then that the EU's app collects only from issuers that are built into it. [A later test](#both-wallets-on-an-emulator-28-december-2026) showed that it also takes an offer from others, if they ask for a wallet attestation.

## What we found

### A correction: the proof does show that a credential has not expired

Earlier we said that a proof hides a credential's dates, so a verifier cannot tell whether a credential has expired. The second half was wrong. Longfellow's circuit checks `validFrom <= now <= validUntil`, with `now` the time that the wallet states (`lib/circuits/mdoc/mdoc_hash.h`, lines 38–39 and 202–216). The verifier checks that time against its own clock, give or take 5 minutes. The dates stay hidden, but an expired credential cannot make a proof that holds.

So the weekly certificates in `SPEC.md` section 4 are not there because of expiry. They do two other jobs:

1. **A stolen issuer key** stops working within weeks. Whoever has the key can write any dates into a new credential.
2. **An issuer cannot mark people.** A proof hides everything about the credential except the issuer's key, and the verifier sees the issuer's certificate. With exactly one current certificate per issuer, everyone with a credential from that issuer looks the same.

`SPEC.md` sections 4 and 13 gave expiry as the reason. The pull request that adds this document corrects them.

### How the EU says to trust issuers

From the EU's technical specification (`av-doc-technical-specification`, commit `8b97287`, sections 3.4 and 4) and its Annex A:

- A verifier **must** check that the issuer is on the trusted list that the Commission publishes. "A Relying Party can trust all Attestation Providers on the list."
- The list follows ETSI TS 119 612: an XML file, signed by the Commission. Each issuer has one or more certificates, called trust anchors.
- An issuer either has its own certificate authority or gets a document signing certificate from a qualified provider. Credentials are signed with that document signing certificate, which travels in the credential (`msoX5chain`), so the verifier sees it.
- Credentials should last at most 3 months. There is no revocation. Issuers make batches of about 30, with times rounded so that they are all the same.
- The circuits that verifiers may accept are published by the scheme owner separately. The specification's example uses `longfellow-libzk-v1_6_1_4096_2945_137e…`, which ZeroProofly already accepts.

### The lists as they are today

We read both lists on 28 December 2026.

**The live list** is at `https://trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml`. It has sequence 5, was issued on 5 November 2026, and its next update is due on 28 April 2027. It is signed by the European Commission (XAdES, RSA with SHA-512). It holds **one issuer**: Denmark's Agency for Digital Government, with "AltID Bevisudstedelsesservice", recognised since 3 June 2026. The listed certificate is the **document signing certificate itself**, not an authority. It is a P-256 key, issued by the commercial Buypass Class 3 CA, and valid from May 2026 to May 2029.

The address that the EU's own documents give, `ec.europa.eu/tools/lotl/av/av-tl.xml`, returns 404. The dashboard links to the one above.

**The test list** is at `https://acceptance.trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml`. It has sequence 19 and was issued on 8 October 2026. It holds test issuers from Ireland, Italy, Spain, France, Denmark and Austria, and the EU's reference issuer at `issuer.ageverification.dev`.

The certificates on it come in **every shape**:

- authorities that may sign document signing certificates (France, Ireland and the EU reference issuer)
- document signing certificates listed directly (Denmark, Italy and Austria)
- certificates signed by themselves without being authorities (Spain and an Austrian test issuer)

Several have expired: Ireland's, Spain's and a Danish test certificate. One of the Italian ones uses RSA, which Longfellow cannot check.

### What the EU accepts as a risk

The EU's threat model (`AV-threat-model.md`) accepts two risks:

- **T-14:** an issuer and a verifier that work together can identify a user. It calls this "a legal and governance problem more than a technical one".
- **T-13:** the issuer that signed a proof is visible, which usually reveals the user's country.

## What changes, and what could go wrong

Today a verifier trusts exact certificates that change weekly. With the EU's list, a verifier would trust certificates that last years, and authorities that can make any number of document signing certificates.

| Risk | Why it matters | What the design does |
|---|---|---|
| **Marking people.** An issuer with an authority can give each person, or each small group, their own document signing certificate | Every verifier that person visits sees the same certificate, so verifiers can match visits. The proof cannot stop this, because the issuer's key is public in it | A cap: a verifier records each new document signing certificate that it accepts per issuer, and refuses more than a few new ones in a rolling window. It also logs a warning. This does not stop an issuer and a verifier that work together, which the EU also accepts. But an honest verifier notices an issuer that tries it, and stops accepting its marked certificates |
| **A stolen document signing key** works until its certificate ends, which can be years | Someone could make credentials that say "over 18" for anyone | Check the certificate revocation list when the certificate names one. The verifier fetches it on a schedule, never while a visitor waits. Follow the EU list: an issuer that is withdrawn or deprecated stops working at the next read |
| **A key that signs other documents.** An authority like France's may also sign identity cards or driving licences. The proof does not cover the document type | A credential of another kind could be shown as an age credential | Only accept `age_over_NN` from EU issuers. Those mean the same in ISO driving licences, EU identity documents and EU age credentials. The documents say that an `age_over_18` from the same authority's other credentials also counts |
| **Treating the issuer of a listed certificate as trusted.** Denmark's certificate is signed by Buypass, which signs certificates for many others | Anyone with a Buypass certificate could sign "over 18" | A listed certificate that is not an authority is trusted only as itself, byte for byte. Only a listed authority may sign others, and only one level down |
| **The XML list itself.** Signed XML is a known source of attacks, such as hiding a second document behind a valid signature | Someone could add an issuer of their own | Refuse any document type declaration and limit the size. Require exactly one signature, covering the whole document. Read the list only from the part that was checked. Pin the Commission's signing certificates. Never let the sequence go down, with the existing `TrustListSource.History` |
| **A stale list** | A withdrawn issuer would still be trusted | Refuse the list after its own "next update" date. Read it again often: it is served with a 5-minute cache |

## Proposed design

This is the draft as written. What was built differs in places, to follow the EU's defaults: a certificate whose revocation status is unknown is accepted with a warning, unless `refuseUnknownRevocation` is set, and an issuer above the cap is reported, not refused, unless `blockAboveLimit` is set. `ages:` chooses the ages, 18 if none.

### A separate package: `ZeroProofly.EuAge`

The core stays free of XML. The new package depends on Microsoft's `System.Security.Cryptography.Xml`.

```csharp
verifier.TrustEuAgeList(EuAgeList.Live);          // or EuAgeList.Test, for the acceptance list
verifier.TrustEuAgeList(EuAgeList.Live, only: ["DK", "FR"]);   // only some countries
```

- It reads and checks the list in the background, never while a visitor waits. It keeps the last good list, and refuses everything once that list has expired.
- The Commission's signing certificates ship with the package. A verifier can give its own. A new signing certificate counts only if a list signed by a trusted one names it.
- Only issuers whose status is "recognised" now, and only `age_over_NN` facts.
- The issuer that a verifier's code sees is `eu-av:<country>:<hash of the listed certificate>`. It never sees the document signing certificate.

### Checking a proof from an EU issuer

In place of `SPEC.md` section 4's "certificate is in use" rule, for EU issuers only:

1. The document signing certificate is either a listed certificate exactly, or signed by a listed authority with no certificate in between.
2. It is valid now, has a P-256 key, and allows digital signatures. A listed authority must be marked as one.
3. It is not on its revocation list, if it names one. A list that cannot be fetched counts as revoked once it is past its own "next update".
4. It is within the cap on new document signing certificates for its issuer.
5. Then everything that a proof needs today: the fact, the time within 5 minutes, and the mathematics.

Our own issuers keep the weekly schedule, with no change.

## What this does not do

- **It does not put anyone on the EU's list.** That is for issuers, which a member state notifies.
- **It cannot stop an issuer and a verifier that work together.** See the first risk.
- **It does not make ZeroProofly's own issuers usable in the EU app.** The app refuses their 8-digit codes and collects nothing from an issuer that does not ask for a wallet attestation. A credential of theirs sent without a proof is refused.

## The decision of 28 December 2026

The draft said: **proofs only.** A credential sent without a proof would stay refused, because it shows the credential, and it is single-use only by agreement. So a ZeroProofly verifier would not fully meet the EU's rules, and phones that cannot make a proof would fail.

Later on the same day, that changed to: **meet all the EU's rules for verifiers, except the issuer list**, which is for issuers. For the EU's issuers only, a verifier also accepts a credential sent without a proof when a phone cannot make one, and can ask the EU's OpenID4VP way (`av://`). ZeroProofly's own issuers keep proofs only and signed requests.

What that costs, and the EU accepts:

- Without a proof, the verifier sees the credential: the `age_over_NN` element, the issuer's certificate, the dates, which the EU rounds, and a device key that is used once.
- The `av://` link is not signed, so it can be swapped, and its answer is not encrypted.

`SPEC.md` section 7 has the rules for both.

## How it would be tested

1. **Unit and attack tests** with our own test authority and certificates in each of the shapes above, and our own signed test lists. These cover a second document behind the signature, a document type declaration, the wrong signer, a lower sequence, an expired list, a withdrawn issuer, a revoked certificate, a certificate signed by the issuer of a listed one, chains that are too long, RSA keys and the cap.
2. **The real lists:** saved copies of the live and test lists, checked with the Commission's real signatures.
3. **The real app, end to end:**
   1. Run the EU's reference app on the Android emulator. Its demo build is 188 MB, from its GitHub release `2026.11-1`, under EUPL-1.2.
   2. Collect a test credential from the EU's online test issuer.
   3. Prove over 18 through Chrome's Digital Credentials API to a local ZeroProofly verifier that trusts the test list.

   This needs Chrome and Google Play services on the emulator. We have not checked that the Digital Credentials API works there.
4. **Not possible here:** AltID in production, which needs a Danish citizen.

## First test with the EU's app, 28 December 2026

We used the EU's demo app, release `2026.11-1`, on an Android 17 emulator with Google Play: Chrome 149 and Play services 26.32. The verifier was ZeroProofly's sample website, run from a copy that was never committed. That copy accepted `http://localhost` and kept what the app sent.

| Step | Result |
|---|---|
| Collect from the EU's test issuer, with the mock "national eID" | **Worked.** The app holds "Proof of Age, Age Over 18: yes", issued on 27 December 2026 and estimated to expire on 27 March 2027 |
| The verifier asks through Chrome's Digital Credentials API (`org-iso-mdoc`) | **Worked.** Chrome asked "Do you trust this site with your data?" |
| Android picks a credential for our request | **Worked.** Android's picker offered the app's "Proof of Age" with "Age Over 18" |
| The app answers | **Blocked.** "Device Not Supported. This device does not meet the security requirements needed to protect your wallet." The app's release builds refuse any device whose keys are not in secure hardware (`SplashInteractor.kt`, lines 63–66). An emulator has none. Debug builds skip this check |

So the verifier received no answer, and we do not yet know whether the app makes a zero-knowledge proof for our request, or whether Longfellow accepts it. To find out, we need either the app built for debugging from its source, or a real Android phone.

**Then on a real phone**, an Android 17 phone with Chrome 159 and Play services 26.49, with the same app:

| Step | Result |
|---|---|
| Set up the app, with the owner's fingerprint or face | **Worked.** On this phone it cannot be skipped |
| Collect from the EU's test issuer | **Worked**, twice. The app holds 30 single-use proofs from one credential |
| Chrome asks the wallet for our verifier | **Worked** |
| Android offers a credential on the phone | **Failed.** Android showed only a QR code for another device. Google Play services logged "Couldn't read registry" with `BAD_DECRYPT`: it could not decrypt its store of the credentials that wallet apps register. That still happened after a restart, and after the app registered again |

The phone has other wallet apps that use the same store. We changed nothing in them or in Play services. This is a fault in Play services on that phone, not in ZeroProofly or in the EU's app.

**Then with a debug build of the same app, on the emulator.** We built it from the app's source at the release's commit, `6b4f815`. A debug build differs only in skipping the hardware check and writing more to the log. The emulator was given a screen lock and an emulated fingerprint, which the app requires.

| Step | Result |
|---|---|
| Collect from the EU's test issuer | **Worked** |
| Chrome asks, and Android offers the app's "Proof of Age" | **Worked** |
| The app asks for its PIN and fingerprint, and shows "Online service requests: Proof of Age, Age Over 18" | **Worked.** It names no verifier, because the request is not signed |
| The app answers our verifier | **Worked.** It sent a zero-knowledge proof of `age_over_18` for `eu.europa.ec.av.1`, 360 KB, with the circuit `longfellow-libzk-v1_7_1_4151_4096_8d07…`. Our verifier read the answer up to the trust check, then refused it with `UntrustedIssuer`, as it should, because it trusts no EU issuer yet |
| Longfellow checks the proof, through `ZeroProofly.Longfellow` in its Linux container | **The proof holds.** The same proof with one byte of the session transcript changed does not |
| The credential's signer | "Age Verification DS - 003", issued by "Age Verification Issuer CA 01", the EU reference issuer's authority on the EU's test list. `openssl verify` against that list's certificate: OK. We did not check the list's own XML signature |

CI keeps this answer as tests: `ZeroProofly.Longfellow.Tests` checks the proof, and `ZeroProofly.Verifier.Tests` (`EuAgeAppTests`) checks that a verifier reads the whole answer. Running the EU's app itself in CI would depend on the EU's online test issuer and on Google's screens, so it is not done.

So everything up to trust works with the EU's app: the request, the encryption, the answer, the proof and the mathematics. **The only missing part was the trust design in this document.** It is now built: a verifier that trusts saved copies of the EU's test list with `ZeroProofly.EuAge` accepts the same answer (`EuAppTests`). Not tested: the released app on a phone with working Play services, a production issuer such as Denmark's, and any browser but Chrome on Android.

## Both wallets on an emulator, 28 December 2026

This was the first test with our own issuers and verifiers at public HTTPS addresses, through a temporary tunnel that is now closed. The phone was the same kind of Android 17 emulator, with Chrome 149 and Play services 26.32. The people, the issuers' keys and the authority were made for the test. `ZeroProofly.Longfellow` checked every proof, in its Linux container. No library code had to change.

**Multipaz's own wallet app**, the development build "Multipaz Wallet Dev" `2026.W51.1-186` from apps.multipaz.org, used without an account:

| Step | Result |
|---|---|
| Collect "over 18" from a `ZeroProofly.Issuer.AspNetCore` issuer, from an `openid-credential-offer://` link and an 8-digit code | **Passed.** 5 credentials |
| Prove it to a verifier, from an `openid4vp://` link in Chrome | **Passed.** The app says "The website requesting this data is unknown", and lets the person go on |
| Prove it through Chrome's Digital Credentials API | **Passed**, with `org-iso-mdoc` |
| The same, where the verifier also trusts an EU issuer and so accepts credentials without a proof | **Passed.** The app still sent a proof |

Our issuer asks for no wallet attestation, so the app never needed one.

**The EU's app**, the same debug build as above:

| Step | Result |
|---|---|
| Open an offer from an issuer that is on no list, made with `ZeroProofly.EuAge.Issuer` | **Passed.** The app shows the issuer's address and asks for the 6-digit code |
| Collect while the issuer does not trust the app's wallet provider | **Refused, as it should be:** "The wallet attestation is not signed by a trusted key." The app says only "Something went wrong issuing your document(s)" |
| Collect once it does | **Passed.** 30 credentials, each for its own key |
| Answer the verifier's `av://` link | **Passed.** The app sent a credential **without a proof**, and the verifier accepted it |
| Answer the same verifier through Chrome's Digital Credentials API | **Passed.** Here the app sent a **zero-knowledge proof** |
| Prove "over 21" with a credential that holds over 18 (yes), over 21 (yes) and over 65 (no) | **Passed** |
| Send a credential from our own weekly issuer without a proof | **Refused, as it should be:** `ProfileViolation`. To get that credential into the app, the test issuer had to say that it wants a wallet attestation and give an offer with no code |
| Collect from our own weekly issuer with its normal 8-digit code | **Refused by the app:** "Invalid transaction code format. Length should be between 4 to 6 digits" |

Two things in the app to know about:

- **It can ignore an `av://` link while it is already open.** Twice, with the app open on its home screen, the link brought it to the front and nothing more. With the app closed, the link worked each time. The link was the same kind each time.
- **It can send two credentials for one question.** Holding one from an EU issuer and one from ours, it ticked both and sent both. OpenID4VP allows only one, so the verifier refused the answer as `Malformed`.

We ran both wallets once more to make [the recordings](https://magna-nz.github.io/zeroproofly/what-people-see.html), with the same builds: Multipaz from a link, and the EU's app through Chrome. The verifiers accepted both proofs. That showed three more things:

- **Multipaz's development build crashed both times that a verifier's link had to start it from fully closed**, before it sent anything: `lateinit property presentmentSource has not been initialized`. With the app already running, the same link worked.
- **With both wallets installed, Android asks which one opens an issuer's offer.** Both apps handle `openid-credential-offer://`.
- **Android can offer a credential from a wallet that is switched off.** With Multipaz disabled, its credential was still the one offered in Chrome's prompt, and nothing answered. After we removed that credential from Multipaz, Android offered the EU app's. Few people would meet this.

CI keeps the real answers as tests: `EuAppPlainAnswerTests` (the `av://` answers), `EuAppAttestationTests` (the attestation) and `ZeroProofly.Longfellow.Tests` (the "over 21" proof).

### Which key signs the app's attestation

The attestation that this build sends carries its signer's certificate: "Age Verification Wallet Provider - 002", from "Age Verification Issuer CA 01", valid from 29 January 2026 to 24 April 2027, with SHA-256 `344963a96e415b9e799dd414de96e45d0ec608e8abe096407535f3b5defb4ba5`. That authority is the one on the EU's **test** list. The provider is `wallet-provider.ageverification.dev`, which the app's own production guide calls a mock, to be replaced.

So this certificate in `ZeroProofly:Issuer:EuAge:TrustedAttesters` lets an issuer test with a debug build. **Do not trust it in production.** [The released build of the EU's app](#both-wallets-on-a-real-phone-28-december-2026) uses the same test key. We do not know which keys the countries' own apps use, and we still know of no published list of genuine apps' keys.

### How long the app's attestation lasts

Looked up on 31 December 2026, for the longest that an issuer should accept (SPEC.md section 6):

| Source | What it says |
|---|---|
| The attestation that the app sent in this test, now in `EuAppAttestationTests`. A debug build of the release's commit, `6b4f815` | **Measured:** 5 minutes, from `iat` to `exp` |
| The EU's released app, `2026.11-1` | **Not measured, but the same provider sets it.** In [the phone test](#both-wallets-on-a-real-phone-28-december-2026) we wrote down only the signer, which is the same. The source of that commit names one provider for every build, sends it only the app's key, and asks for a new attestation each time it collects (`WalletAttestationRepository`, and `WalletAttestationKey` in `eudi-lib-android-wallet-core` 0.28.1). So the app has no say in how long it lasts. The iOS app's source, commit `50c2485`, names the same provider |
| The EU's wallet provider, `eudi-srv-wallet-provider`, commit `c0bd188` | 5 minutes unless set, and it refuses a setting of 24 hours or more (`WalletInstanceAttestationValidity`) |
| The EU's technical specification TS3, version of 8 June 2026, section 2.2.1.1 | A wallet provider **shall** make it last less than 24 hours |
| The EU's age verification specification, Annex A | Its app attestation "corresponds to" the one in TS3 |

So an issuer takes one that ends at most 24 hours from now, unless it is set to another time. We do not know what the countries' own apps send. One whose provider does not keep to TS3 would be refused, and the log says why.

### Not tested

A production issuer or a real authority's certificate, and `openid4vp-v1-signed` in a real browser. A real phone came next.

## Both wallets on a real phone, 28 December 2026

One Android 17 phone with a locked bootloader, Chrome 159 and Play services 26.49. The same test issuers and verifiers, at new temporary addresses that are now closed. The phone's owner gave the fingerprints. No library code had to change.

**Multipaz's normal wallet app**, "Multipaz Wallet" `2026.W51.1-186` from apps.multipaz.org, without an account:

| Step | Result |
|---|---|
| Collect "over 18" from a `ZeroProofly.Issuer.AspNetCore` issuer, from a link and an 8-digit code | **Passed.** 5 credentials |
| Prove it from an `openid4vp://` link, started in the phone's default browser, which was not Chrome | **Passed**, with a proof |
| The same, started in Chrome | **Did not finish.** The app sent its proof, then opened the way back in the default browser. The verifier ties a check to the browser that started it, so it said "This check has ended" |
| Prove it through Chrome's Digital Credentials API | **Blocked by the phone.** Android offered only a QR code for another device |

**The EU's released app**, `app-demo-release.apk` of `2026.11-1`, the EU's own reference build. The file on the phone has the same SHA-256 as the published one, `b2db6998…2e88a9d`:

| Step | Result |
|---|---|
| Open an offer from a `ZeroProofly.EuAge.Issuer` issuer that is on no list, and collect | **Passed.** The attestation has the same signer as the debug build's |
| Answer the verifier's `av://` link, started in the default browser | **Passed**, with a credential and no proof |
| The same, holding a credential of the EU's test issuer as well, with both left ticked | **Refused:** the app sent both, and the verifier said `Malformed` |

The Digital Credentials API was not tried again with the EU's app, because the fault is in the phone and not in one wallet: with Multipaz, Play services logged `RegistryDataStore` and `BAD_DECRYPT`, as it did in [the first test](#first-test-with-the-eus-app-28-december-2026). It cannot read its own store of the credentials that wallet apps register.

**Not tested:** the Digital Credentials API on a phone whose Play services work, a second phone, a country's own app, and a production issuer.

## Open questions

1. **The risk of marking.** Decided: we accept it, as the EU does, with the cap as a tripwire. By default it only warns. `blockAboveLimit` makes it refuse.
2. **Downloads for the end-to-end test.** Decided: the EU's demo app was used, and a debug build of it from its source, in the first test above.
3. **Is AltID's age proof a zero-knowledge proof?** Still open. News reports say so, but we found no technical document to confirm it. Not tried: a production issuer, which needs a Danish citizen.

Decided, and then changed, on 28 December 2026: credentials without a proof were to stay refused. They are now accepted from the EU's issuers only. See [the decision](#the-decision-of-28-december-2026).

## Sources

- Longfellow circuit: `github.com/google/longfellow-zk`, `lib/circuits/mdoc/mdoc_hash.h`
- EU specification, Annex A, Annex B and the threat model: `github.com/eu-digital-identity-wallet/av-doc-technical-specification`, commit `8b97287`
- Live and test lists: the addresses above, read on 28 December 2026
- The EU's notes on the trusted list: `docs.ageverification.dev/AV Trusted List/`
- The eIDAS Dashboard: `eidas.ec.europa.eu/efda/trust-services/browse/av-tl`
