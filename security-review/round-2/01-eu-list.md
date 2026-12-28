# EU trust list: download, XML signature, parsing, app setup — security review (round 2)

Component: `src/ZeroProofly.EuAge` — `ListReader.cs`, `EuAgeTrustSource.cs`, `EuAgeList.cs`, `EuAgeSetup.cs`, `Download.cs`, `InternalAccess.cs`.
Commit checked: `7e1734741d70636df79d0e90841c80ed57bb8ba8`, `git diff --stat` against `src` and `SPEC.md` printed nothing.

I built a probe (`security-review/round-2/probe-01/`) that signs a test list with `SignedXml` itself and calls the real internal `EuAgeListReader.Read`. Results are quoted under the guarantees.

## Findings

### 1. An app-supplied HTTP client that follows redirects sends the request to the attacker-chosen address before the redirect is refused — Low

- Status: UNPROVEN (reasoned from the code; proving it needs a listening server, and the rules forbid contacting network addresses)
- File and line: `src/ZeroProofly.EuAge/EuAgeTrustSource.cs:119-120` (the public constructor takes any client and checks nothing about it):

```csharp
    public EuAgeTrustSource(HttpClient http, EuAgeList list, AuthorityChecks checks, EuAgeTrustOptions? options = null, TimeProvider? clock = null)
        : this(http, list, checks, options, clock, background: true, owned: []) { }
```

with `src/ZeroProofly.EuAge/Download.cs:16-18`, where the redirect is noticed only after `SendAsync` has finished:

```csharp
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
            // A client that follows redirects reports the last address.
            if (response.RequestMessage?.RequestUri?.AbsoluteUri != address.AbsoluteUri) throw new HttpRequestException($"{address} sent us to another address.");
```

- Who the attacker is, and what they control: whoever answers the fetch — for the list, that is the list server itself (or something that has replaced its answer); for revocation lists, anyone on the network, because the addresses inside the list's certificates may be plain HTTP, as the comment at `src/ZeroProofly.EuAge/EuAgeSetup.cs:81-84` says: "Revocation lists may have plain HTTP addresses, so anyone on the way can answer with a redirect. Download sees that only after the second request was sent, perhaps to a server inside the app's own network." The attacker controls the HTTP response, including a 3xx whose `Location` points at a localhost, private-network or cloud-metadata address.
- The steps:
  1. The app constructs its own `HttpClient` with a handler that follows redirects (the classic `HttpClientHandler` does by default) and passes it to `new EuAgeTrustSource(http, list, checks)`, or registers it for the name `ZeroProofly.EuAge` through a handler kind the `NoRedirects` filter cannot unwrap (a custom handler — `EuAgeSetup.cs:13-18` documents against this but the code does not enforce it).
  2. The attacker answers the list or CRL fetch with a redirect to an internal address.
  3. The client sends the second request to that internal address. `Download.cs:18` then compares the final `RequestUri` with the requested address and refuses the response, but the request to the attacker-chosen address has already been sent.
- What stops it today, if anything: in the `TrustEuAgeList` path both clients are made by `NewClient` (`EuAgeSetup.cs:98`), either from the app's `IHttpClientFactory` under the name `ZeroProofly.EuAge`, where the `NoRedirects` filter (`EuAgeSetup.cs:85-96`) turns redirects off, or from `Download.NewClient` (`Download.cs:42-45`), which sets `AllowAutoRedirect = false`. I ran the filter against `Microsoft.Extensions.Http`: it is outermost when inserted at index 0 as `TrustEuAgeList` does (`EuAgeSetup.cs:63`), runs after the app's own handler configuration, and flips `AllowAutoRedirect` off on both `SocketsHttpHandler` and `HttpClientHandler`, including the factory's default handler, which follows redirects. What is left unguarded is exactly the documented misuse: a client the app supplies itself. The remarks at `EuAgeTrustSource.cs:82` say "The HttpClient must not follow redirects. A redirect is refused." — but the refusal comes after the request was sent. The harm is limited to the one request already made (a blind probe), not its answer, which is refused.
- The smallest fix: in the internal constructor, refuse or warn when the given client's handler chain is known to follow redirects, or route the download through a handler the component controls instead of the app's.

### 2. Nothing in the code stops an app from trusting `EuAgeList.Test` in production — Low

- Status: UNPROVEN (reasoned from the code)
- File and line: `src/ZeroProofly.EuAge/EuAgeList.cs:22-28`:

```csharp
    /// The test list, with the EU's test issuers and its reference issuer. Never use it for real visitors: its issuers give credentials to anyone.
    /// It is signed by "TEST European Commission", which the list itself does not name. We took that certificate from the list on 28 December 2026.
    /// </summary>
    public static EuAgeList Test { get; } = new(
        new Uri("https://acceptance.trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml"),
        "https://trust.tech.ec.europa.eu/lists/age-verification/tsl-type",
        Load("test-0ccf87a5abf4db89"));
```

`TrustEuAgeList` (`EuAgeSetup.cs:55-56`) takes whatever `EuAgeList` the app passes, and unlike the verifier's own settings it has no environment check.

- Who the attacker is, and what they control: not an attacker so much as a developer mistake. The test list's issuers "give credentials to anyone", so a site that calls `verifier.TrustEuAgeList(EuAgeList.Test)` outside development accepts age proofs from anyone who asks a test issuer.
- The steps: the app calls `TrustEuAgeList(EuAgeList.Test)` in production; the source fetches the acceptance list; its issuers become trusted; anyone can obtain a credential from the test issuers and pass the age check.
- What stops it today, if anything: only the XML doc comment. The codebase does have environment checks elsewhere (`RequireAllowedEnvironment`, the no-history warning at `EuAgeSetup.cs:70-71`), but nothing here looks at `IHostEnvironment`.
- The smallest fix: in `TrustEuAgeList`, log a warning or throw when `list` is `EuAgeList.Test` and the environment is not development.

Neither finding is described in SPEC.md lines 302-322 or in OPEN.md, so neither is KNOWN. The closest OPEN.md entries — "Shared keys are compared only across services recognised now" and "A very short MaxAge with slow history storage" — are different, and match what the SPEC itself says the code does.

## Guarantees

| Promise | Verdict | Decided at |
|---|---|---|
| 1. Only a list signed by a pinned signer certificate is accepted, and everything the code trusts comes from the signed part | HOLDS | `ListReader.cs:51-66` (read order: load, verify, then read content), `ListReader.cs:99-143` (exactly one signature on the root, exact shape, pin byte-match at 136, validity at 138, `CheckSignature` at 140, signed-properties digest match at 141 and 163-175), `ListReader.cs:177-235` (content read only from the signed document). Probe: an honestly signed list is ACCEPTED (sequence 1, country DK, anchor certificate matches), and seven tampered variants — territory, provider country, anchor certificate, sequence, injected service, signed-properties certificate digest, duplicated signature Id — are all REFUSED with "its signature does not hold", so .NET 10's `SignedXml.CheckSignature` does verify the reference digests. |
| 2. A provider that shares any key with another provider, or lists the same first certificate, is left out whole, over the whole list, before country and age filters | HOLDS | `EuAgeTrustSource.cs:273-289` marks first-certificate hashes, SPKI hashes and P-256 points over every service in `content.Services` — all recognised PAA services of all countries — and `EuAgeTrustSource.cs:291-300` applies the country filter only afterwards and leaves sharing providers out whole. Only currently recognised services are marked (`ListReader.cs:208`, `ListReader.cs:230`), which is what the SPEC's "Not changed" note and OPEN.md say is intended. |
| 3. A held list is used until its next update, and for at most MaxAge after its download; setting the wall clock back does not make a list newer | HOLDS | `EuAgeTrustSource.cs:159-168` (`GetAsync`: next-update check at 163, then `IsTooOld`), `EuAgeTrustSource.cs:170` (`IsTooOld` uses `_clock.GetElapsedTime(loaded.FetchedAt)`, the monotonic timestamp, not the wall clock), `EuAgeTrustSource.cs:210` (`FetchedAt` taken when the download finished). Note: the next-update check itself is wall-clock, so a clock set back can hold a list past its real `NextUpdate`, but `MaxAge` still bounds the trust, and that is what the SPEC's clock-back sentence covers. |
| 4. An older list never replaces a newer one, including after a restart when a history is configured | HOLDS when a history is configured; without one the restart case is documented and warned about, not a break of the promise as worded | `EuAgeTrustSource.cs:232` (in-memory `RequireNewest`), `EuAgeTrustSource.cs:239-245` (history `KeepNewestAsync`, then `RequireNewest` again on what the history returned), `EuAgeTrustSource.cs:253-258` (lower sequence refused; same sequence with another hash refused). The Redis implementation is one atomic Lua script (`src/ZeroProofly.Redis/RedisTransactionStore.cs:79-92`). Without a history the in-memory state is lost at restart; `EuAgeSetup.cs:70-71` warns about exactly this outside development. |
| 5. No request is sent to an address that an attacker on the network chose | BROKEN in one path, guarded in the rest | The list address must be HTTPS, absolute, without user info or fragment (`EuAgeTrustSource.cs:127-129`). The `TrustEuAgeList` clients are guarded: `NoRedirects` (`EuAgeSetup.cs:85-96`, which I ran) or `Download.NewClient` (`Download.cs:42-45`). A client the app supplies to the public constructor (`EuAgeTrustSource.cs:119-120`) is not checked, and `Download.cs:16-18` notices a redirect only after the client has sent the second request — Finding 1. |

## Answers

1. **Can any value be read from an element that the signature does not cover?** No, as far as I can show. `ReadContent` (`ListReader.cs:177-235`) reads version, sequence, type, issue and next-update times, territory, provider country, service status times, names and certificates only from the signed document. `Verify` (`ListReader.cs:99-143`) demands exactly one signature whose parent is the root, with the exact four-part shape (`ListReader.cs:107-110`), two references — the whole list (enveloped then exclusive C14N) and the XAdES signed properties — from a pinned RSA certificate that is valid now, with `SignedXml.CheckSignature` verifying the digests and `RequireSigningCertificate` (`ListReader.cs:163-175`) binding the signed properties to the same pinned bytes. My probe tampered with territory, country URI, anchor certificate, sequence, an injected service, the signed-properties certificate digest and a duplicated signature Id after signing; every one was refused. The values read from outside the covered area are the signature's own shape and the `KeyInfo` certificate, and those are bound by the pin comparison (`ListReader.cs:136`), the exact-shape checks, and the signed-properties digest match.

2. **What does each download do when the app supplies its own HTTP client, proxy or message handler?** The constructor stores the client as given (`EuAgeTrustSource.cs:119-120`, `:147`) and checks nothing about it. `Download.GetAsync` (`Download.cs:9-37`) sends through it with a 30-second linked timeout, refuses a non-200 answer and an over-long body (counted while reading, because the header may lie), and compares the final `RequestUri` with the requested address — but only after `SendAsync` has completed, so a following client has already sent the second request. `TrustEuAgeList` avoids this by making its own clients (`EuAgeSetup.cs:98`): from the app's `IHttpClientFactory` under the name `ZeroProofly.EuAge`, where the `NoRedirects` filter flips `AllowAutoRedirect` off on `SocketsHttpHandler` or `HttpClientHandler` — I ran this and confirmed it runs last and works, including on the factory's default handler, which follows redirects — or from `Download.NewClient` (`Download.cs:42-45`), which never follows and uses no cookies. A custom handler kind or a factory other than .NET's is only documented against (`EuAgeSetup.cs:13-18`). See Finding 1.

3. **Which addresses come from inside downloaded data?** None for the list itself: the address is the app's `EuAgeList.Address`, checked HTTPS at `EuAgeTrustSource.cs:127-129`. Addresses from downloaded data appear only on the revocation path: the CRL and AIA addresses inside the certificates of the signed list are fetched by `CrlRevocationCheck`, which `EuAgeSetup.cs:73-77` wires to a second client built the same guarded way, and the anchors it watches come from the accepted list (`EuAgeTrustSource.cs:250`). Those addresses may be plain HTTP (`EuAgeSetup.cs:81-84`), so what stops them pointing at localhost or a metadata address is the no-redirect handling above plus `CrlRevocationCheck`'s own rules, which are another component's code and I did not audit them here.

4. **What happens when a refresh fails half way, two refreshes overlap, or the list is accepted but storing its history fails?** One refresh at a time: `RefreshAsync` holds `_oneAtATime` (`EuAgeTrustSource.cs:205`, `:224`), and the timer is one-shot, re-armed after each run (`EuAgeTrustSource.cs:192-199`), so two refreshes cannot overlap; a failed run retries after `min(1 minute, RefreshAfter)`. A half-way failure leaves the held list untouched: the exception is caught, `_failure` is set, a warning is given, `false` is returned (`EuAgeTrustSource.cs:214-221`). If the history write fails, the new list is not accepted, because the write happens before `_loaded` is replaced (`EuAgeTrustSource.cs:239-248`), which is the documented behaviour of `EuAgeTrustOptions.History`.

5. **What happens at the exact moment that a list, a service or a signer certificate starts or ends?** A list: `GetAsync` stops trusting it at `NextUpdate` (`EuAgeTrustSource.cs:163-164`), and the reader refuses a list whose next update has come or that is issued more than five minutes ahead (`ListReader.cs:190-193`). A service: it is left out while `StatusStartingTime` is in the future (`ListReader.cs:229-230`) and counted from the first rebuild after that time, because the snapshot is rebuilt at every refresh (`EuAgeTrustSource.cs:234-237`). A signer certificate: a list signed by a pin whose validity has ended, or not yet begun, is refused (`ListReader.cs:138`) — fail-closed both times.

## Coverage

| File | Lines | Read |
|---|---|---|
| `src/ZeroProofly.EuAge/ListReader.cs` | 303 | 1-200, 201-303 (in full), then 152-196 again while checking citations |
| `src/ZeroProofly.EuAge/EuAgeTrustSource.cs` | 421 | 1-200, 201-421 (in full), then 99-200 and 264-313 again while checking citations |
| `src/ZeroProofly.EuAge/EuAgeList.cs` | 37 | 1-37 (in full) |
| `src/ZeroProofly.EuAge/EuAgeSetup.cs` | 99 | 1-99 (in full), then 80-99 again while checking citations |
| `src/ZeroProofly.EuAge/Download.cs` | 46 | 1-46 (in full) |
| `src/ZeroProofly.EuAge/InternalAccess.cs` | 1 | 1-1 (in full) |

Other files opened to follow calls, not part of the review and not read in full: `src/ZeroProofly.Core/Trust/ITrustSource.cs`, `src/ZeroProofly.Core/Trust/ITrustListHistory.cs`, `src/ZeroProofly.Core/Trust/AuthorityIssuer.cs`, `src/ZeroProofly.Core/Common/SharedTypes.cs`, `src/ZeroProofly.Redis/RedisTransactionStore.cs` (lines 1-240), `src/ZeroProofly.Verifier.AspNetCore/VerifierHosting.cs` (lines 40-120, 180-224).

Probe: `security-review/round-2/probe-01/` builds against the real `ZeroProofly.EuAge` assembly (named `ZeroProofly.EuAge.Tests` to use its `InternalsVisibleTo`) and calls the real `EuAgeListReader.Read`. Run output: honest list ACCEPTED; all seven tampered variants REFUSED.