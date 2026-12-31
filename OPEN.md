# Open questions and loose ends

Last updated 31 December 2026. Every pull request that answers or adds one updates this page. [STATUS.md](STATUS.md) says what works and what is not done yet. This page holds what nobody has answered yet, and the smaller gaps that the tests do not cover.

## Questions that need an answer from outside

| Question | Why it matters | Who could answer |
|---|---|---|
| Which keys sign the attestations of genuine age verification apps? The EU's texts say the Commission publishes them. We have not found that list. We know only the key of the EU's own reference app, debug and released: [the test wallet provider's](design/eu-age-trust.md#which-key-signs-the-apps-attestation), which the EU's guide calls a mock. It says nothing about the countries' own apps. | An EU issuer must enter these keys itself, in `ZeroProofly:Issuer:EuAge:TrustedAttesters`, until there is a list to read. | The Commission, or the EU app's team |
| How does a member state register an issuer for the EU's age list, and do the countries' own apps collect from any issuer with a valid offer? The EU's released reference app does: it collected from our test issuer, which is on no list. | Without registration, verifiers on the EU's list do not trust our issuer. | A member state's supervisory body, the EU app's team |
| Will the EU require key attestations, which show that the device keys are in secure hardware, when a credential is issued? | We do not check them yet. The EU's reference issuer checks them only when one is sent. | The EU's specification |
| What will OpenID4VP call a request for a zero-knowledge proof? We use the names Multipaz reads. | They are not standardised and may change. | The OpenID Foundation's DCP working group |
| Does Annex A.4.2 allow a credential that holds `age_over_18` and other ages set to false? We put every configured age in every credential, so that how many there are says nothing. | If not, an EU issuer could only give `age_over_18`. | The EU's specification |

### For a bridge in Australia

[The design](design/australia-bridge.md) is a proposal, and nothing is built. The first question decides whether it is worth building.

| Question | Why it matters | Who could answer |
|---|---|---|
| When a website uses ConnectID through an age-check company, does the bank's record name the website or that company? | The bridge's main advantage is that the bank does not learn which websites a person visits. If its record never names them, that advantage is small. | ConnectID |
| Do ConnectID's terms allow a credential to be made from an answer? | If not, the first check needs another source. | ConnectID |
| Is a proof from a credential issued days earlier an acceptable age signal? What would be enough against lending, if proofs cannot be matched? | Websites need to know that they can rely on it. | eSafety |
| If the first check used government ID or an accredited Digital ID service, does section 63DB of the Online Safety Act count the later proof as using it? | It limits what social media platforms may use. | eSafety, and a lawyer |
| May an issuer keep a "yes" for refills, given section 63F of that Act? | If not, people must be checked again every 2 to 3 weeks. | The privacy regulator (OAIC), and a lawyer |
| Do the Digital ID Act's rules limit passing on an answer from an accredited provider? | It decides which sources an issuer may use. | The Digital ID regulator (ACCC), and a lawyer |
| Who may use Austroads' Digital Trust Service, and will it cover online checks? | An issuer that reads digital licences must know which are genuine. | Austroads |
| Will any state's licence app answer websites, or make zero-knowledge proofs? | Then a bridge may not be needed. | Queensland, New South Wales |

## Loose ends in the code

- **Error code for an old EU list.** When the EU list is too old but a verifier's own issuers are fine, an EU proof is refused with `UntrustedIssuer` instead of `TrustUnavailable`. It is still refused. The fix reaches into the core.
- **Access tokens are not tied to the attested app key.** The wallet attestation is checked at the token endpoint, but the access token is not bound to its key.
- **The EU's app can send two credentials for one question.** If it holds matching credentials from two issuers, it ticks both and sends both. OpenID4VP allows only one, so our verifier refuses the answer as `SeveralCredentials`, and the site must ask the person to untick one. The released app does this too. Two **proofs** for one fact would be too large for our limit of 768 KiB for each fact, so the wallet would get an error and the site no result, or `NotAnswered` through the browser's API. We have not seen a wallet send two.
- **A check that starts in one browser and ends in another fails.** After a link, Multipaz's app opens the way back in the phone's default browser. If the check began in another browser, the verifier refuses to finish it, because a check belongs to the browser that started it. That is on purpose, and the message says to start again in the browser that opened. If the browser that opened also started a check of its own in the last 5 minutes, the site gets `NotAnswered` instead, and must say so itself.
- **Multipaz's development build crashed both times that a verifier's link had to start it from fully closed.** Its log says `lateinit property presentmentSource has not been initialized`. With the app already running, the same link worked. This is in the wallet, version `2026.W51.1-186`, and we have not reported it to Multipaz yet. We have not tried it with the released app.
- **Keys that signed before the key-kind record.** A key that a weekly issuer used before key kinds were kept, and whose type records have lapsed (a year after it last signed), can still be given to an issuer with an authority's certificate. Only the rule in [SPEC.md section 6](SPEC.md) stops it: never give such an issuer a key that a weekly issuer has ever used.
- **The key-kind record needs a lasting, shared store.** In the in-memory store it is lost on restart, and issuers with separate stores do not share it. Use one Redis store for every issuer that may hold the key.
- **`UseAuthorityCertificate` without `ForEuAgeApp`** issues EU credentials with no wallet attestation, and logs no warning. `ForEuAgeApp` warns when attestation is turned off.
- **No upper limit on how long a wallet attestation may be valid.** An attestation valid for years is accepted, if a trusted key signed it.
- **The Redis store with a record that never expires** has not been run on this machine. The Redis tests run in CI only.
- **Changing an authority-signed document signing key needs a restart.** No key source reloads it.
- **Development defaults make no throwaway authority** for trying EU issuing locally.
- **A very short `MaxAge` with slow history storage** can refuse EU issuers for a short time after a refresh.
- **Shared keys are compared only across services recognised now**, not ones whose recognition starts later.
- **One test depends on timing:** `A_store_that_keeps_history_keeps_the_lists_sequence` failed once during a mutation run, and once more in a whole run on 30 December 2026, with `Collection was modified` at the line that reads the log. So it reads the log's lines while the list is still being fetched in the background. It passed three runs straight after.
- **The verifier service's example cannot be answered by a person.** It runs in development, where only the pretend wallet of `ZeroProofly.Testing` can answer, and that is a library for tests. Someone who tries the example sees the shop and the button, and no yes. A small program that plays the wallet would show the rest.
- **The base images of the verifier service's image are named by digest, and nothing reminds anyone to renew them.** They are in [service/Dockerfile](service/Dockerfile), and a newer one has the security fixes of .NET and Ubuntu.
- **The verifier service needs two ports, and some hosts give a container one.** Nobody has tried it on such a host.
- **A browser that sends no `Sec-Fetch-Site` lets another site start a check.** Chrome has sent it since 2019, Firefox since 2021 and Safari since 2023. An older one posts another site's form to a check's path with no cookie, because the cookie is `SameSite=Lax`, and gets a new session cookie in the reply. This was read from the code, and not tried in such a browser. A result of the old session that the app has not read yet can then no longer be asked for. It turns a yes into a no, never the other way, and it is in the start of a check (SPEC.md section 13), with or without the verifier service.
- **A result can be lost between the store and the app.** The store gives a result once. If its reply is lost, or the app stops waiting, the result is gone and the visitor has to do the check again. SPEC.md section 14 has it as a limit. Keeping a taken result for a short time, so that the same call can get it again, would close it, and would need a rule for who may ask again.
- **The verifier service has met Chrome and wallet apps of others only by hand, on an emulator.** On 30 December 2026 Multipaz's own app and the EU's app answered it through Chrome, in test builds ([the record](design/verifier-service.md#with-two-wallet-apps-and-chrome-by-hand-30-december-2026)). No test repeats that: in the Android test our own test app answers, and the test stands in for the browser. A real phone, the apps' released builds, and browsers other than Chrome are untested with the service.
