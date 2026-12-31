# Where ZeroProofly is at

Last updated 31 December 2026. Every pull request that changes something here updates this page. [SPEC.md](SPEC.md) says how it works, and [OPEN.md](OPEN.md) lists open questions and loose ends.

**In short:** ZeroProofly is a .NET library for issuers and verifiers. It is not a wallet, and nothing in it runs on a phone. The issuer, the verifier and their tests work, also with real proofs from two real wallet apps: Multipaz's, and the EU's age verification app. Their released apps work from a link on one real Android phone, and test builds also work through Chrome on an emulator. It is a preview: nobody outside the project has reviewed it.

## Works

| Part | Checked by |
|---|---|
| Issuer: over 18 and other ages, or facts of your own, with refills | Unit and web server tests |
| Verifier: asks for one fact or two, on the same device or with a QR code | Unit and web server tests |
| Verifier: asks through the browser's Digital Credentials API, with a script for the page, and the link when the browser cannot | Unit and web server tests, and the interop test. By hand, Chrome on an Android emulator with both wallet apps below. Both answered with `org-iso-mdoc`, so `openid4vp-v1-signed` has not been used by a real browser |
| Real proofs, from the Multipaz 0.103.0 wallet library to our verifiers | [Interop test](interop/README.md) |
| Checking real proofs, on Linux x64, with `ZeroProofly.Longfellow`. [Someone else's library](https://magna-nz.github.io/zeroproofly/checking.html#whose) does the mathematics, and we have not reviewed it | Tests with four real proofs, two of them from the EU's age verification app, and the interop test |
| The same from a small test app on Android 15, in an emulator, built with Multipaz | [Android test](interop/android/README.md), 41 checks |
| Multipaz's own wallet app, the development build `2026.W51.1-186`: it collects from our issuer, and proves to our verifiers from a link and through Chrome | [By hand, on an Android 17 emulator](design/eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026), on 28 December 2026 |
| [Recordings of both wallets](https://magna-nz.github.io/zeroproofly/what-people-see.html), from an issuer to a shop, 40 seconds each | Made by hand on the same emulator, with the same test builds, on 28 December 2026. Both proofs were accepted |
| Both wallets' released apps on a real Android 17 phone: each collects from our issuer and answers our verifier's link. Multipaz's sends a proof, and the EU's a credential without one | [By hand, on one phone](design/eu-age-trust.md#both-wallets-on-a-real-phone-28-december-2026), on 28 December 2026. Not through the browser's Digital Credentials API, because Google Play services was broken on that phone |
| A verifier reads a whole answer from a debug build of the EU's age verification app, release 2026.11-1, and accepts it when it trusts the EU's test list | Tests that keep the answer that the app sent on an Android emulator |
| Trusting the issuers on the EU's age verification list, with `ZeroProofly.EuAge`: the signed list, read in the background, with the Commission's signers pinned and the EU's defaults. [Its README](src/ZeroProofly.EuAge/README.md) | Unit and attack tests, saved copies of the real lists, and an end-to-end test through a real verifier |
| For the EU's issuers only, a credential sent without a proof, when a phone cannot make one, and the EU's own OpenID4VP link (`av://`). So a verifier meets the EU's age verification rules for verifiers, except the issuer list, which is for issuers. Without a proof, the verifier sees the credential, and the `av://` link is not signed and its answer not encrypted. The EU accepts this. Our own issuers keep proofs only | The EU's two published examples, `TestWallet`, the end-to-end test, and real answers from a debug build of the EU's app on an Android emulator: accepted from an EU issuer, refused from our own |
| EU issuers: giving the EU's age credentials to the EU's age verification app, with `ZeroProofly.EuAge.Issuer`: a document signing certificate from an authority, wallet attestation, batches of 30, and `age_over_18` in every credential. [Its README](src/ZeroProofly.EuAge.Issuer/README.md). Needs registration by a member state before verifiers on the EU's list trust it | Tests, and a debug build of the EU's app on an Android emulator. It collected 30 credentials from a test issuer with a made-up authority, and verifiers accepted them with and without a proof. The EU's released reference app collected too, on a real phone. Not tried with a real authority or a country's own app |
| Storage shared by several servers, with Redis | Tests with a real Redis |
| Signed trust lists | Unit and web server tests |
| [Documentation site](https://magna-nz.github.io/zeroproofly/), from [docs](docs), and the C# that it shows | [A script](.github/scripts/check-docs.py), [a test](.github/scripts/test-site.mjs) of the diagram on How it works, and [an app](docs/code) that runs most of the C# |
| Packages on NuGet | [The release workflow](.github/workflows/release.yml), which tests and checks them before it publishes |
| Testing an app without a phone, with a pretend wallet and pretend proofs | Its own tests, and the samples |
| The verifier as a program of its own, for a site in any language: [the verifier service](service/README.md). It runs in a container beside the site, under the site's own address, and hands each result to the site's server on a private port, as [SPEC.md section 14](SPEC.md#14-a-verifier-that-runs-beside-the-app) says. **In releases from 0.4.0, with [its image](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier) published** | Unit, web server and attack tests with a pretend wallet. Tests with a real Redis between two services, and behind a real nginx. Tests that start the built image: by itself as for real visitors, on a read-only file system, where it becomes healthy with the real proof checker, and in [an example](service/examples) with Caddy and a shop in PHP, which the pretend wallet takes to a yes, and in [a starter](service/starter) for real visitors, with Caddy and Redis, which becomes healthy and whose proxy sends the service its own paths only. [A file](service/openapi.yaml) says what a site's server calls, and a test checks real replies against it. In [the Android test](interop/android/README.md), our test app on an emulator answers the image with real proofs, and the shop in PHP says yes. Multipaz's own wallet app and the EU's app answered it through Chrome, [by hand](design/verifier-service.md#with-two-wallet-apps-and-chrome-by-hand-30-december-2026), once, in test builds on an emulator. No real phone has answered it |

## Not done yet

- [ ] A test of the browser's Digital Credentials API on a real phone. On the one phone we tried, Google Play services could not read its own store of credentials
- [ ] A run of our Android test app on a real phone. It is ready for it, but has only run in an emulator
- [ ] A test with an EU issuer in production, such as Denmark's AltID
- [ ] A test with other wallets: the EU's reference wallet, wwWallet or Google Wallet, and with iPhones
- [ ] A test of the browser's Digital Credentials API with any real browser but Chrome on Android
- [ ] Checking real proofs on anything but Linux x64
- [ ] The verifier service on a real phone, with a wallet app's released build, or with a browser other than Chrome. On emulators, our own test app answers it in a test, and two wallet apps answered it [by hand](design/verifier-service.md#with-two-wallet-apps-and-chrome-by-hand-30-december-2026) in test builds
- [ ] A rebuild of [the verifier service's published image](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier) on its own when its base image gets a security fix. Dependabot proposes the new base image, and a weekly check says when the published one is behind, but a person has to merge and release it. The image is signed from the release after 0.4.1
- [ ] An outside security review

## Not planned for now

- Accepting a credential sent without a proof from our own issuers. Only the EU's issuers' are accepted that way
- Checking which wallet app collects a credential from our own issuers. EU issuers check the wallet's attestation
- Protection from quantum computers. The proofs work only with P-256

What the design cannot prevent is in [known limits](SPEC.md#12-known-limits).
