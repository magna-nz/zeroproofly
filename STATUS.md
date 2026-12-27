# Where ZeroProofly is at

Last updated 28 December 2026. Every pull request that changes something here updates this page. [SPEC.md](SPEC.md) says how it works.

**In short:** ZeroProofly is a .NET library for issuers and sites. It is not a wallet, and nothing in it runs on a phone. The issuer, the site and their tests work, also with a real wallet library and real proofs. It is a preview: nothing is on NuGet, nobody outside the project has reviewed it, and it has been tried on an Android emulator but not yet on a real phone.

## Works

| Part | Checked by |
|---|---|
| Issuer: over 18 and other ages, or facts of your own, with refills | Unit and web server tests |
| Site: asks for one fact or two, on the same device or with a QR code | Unit and web server tests |
| Site: asks through the browser's Digital Credentials API, with a script for the page, and the link when the browser cannot | Unit and web server tests, and the interop test. No real browser with a real wallet |
| Real proofs, from the Multipaz 0.103.0 wallet library to our sites | [Interop test](interop/README.md) |
| Checking real proofs, on Linux x64, with `ZeroProofly.Longfellow`. [Someone else's library](https://magna-nz.github.io/zeroproofly/checking.html#whose) does the mathematics, and we have not reviewed it | Tests with three real proofs, one of them from the EU's age verification app, and the interop test |
| The same from a small test app on Android 15, in an emulator, built with Multipaz | [Android test](interop/android/README.md), 33 checks |
| A site reads a whole answer from a debug build of the EU's age verification app, release 2026.11-1, up to the trust check | A test that keeps the answer that the app sent on an Android emulator |
| Storage shared by several servers, with Redis | Tests with a real Redis |
| Signed trust lists | Unit and web server tests |
| [Documentation site](https://magna-nz.github.io/zeroproofly/), from [docs](docs), and the C# that it shows | [A script](.github/scripts/check-docs.py), and [an app](docs/code) that runs most of the C# |
| Testing an app without a phone, with a pretend wallet and pretend proofs | Its own tests, and the samples |

## Not done yet

- [ ] The first release on NuGet. The workflow for it is written, but has never run
- [ ] A test on a real phone. The Android test app is ready for it, but has only run in an emulator
- [ ] Trusting the EU's age verification issuers, in a planned package, `ZeroProofly.EuAge`. It is not available. Until then, [the EU's age verification app does not work with us](SPEC.md#the-eus-age-verification-app), although a debug build of it already sent our site a proof that `ZeroProofly.Longfellow` accepts. CI keeps that answer as a test, so a change that stops us reading it fails. [The draft design](design/eu-age-trust.md)
- [ ] A test of the released EU app on a real phone. It refused to run on an emulator, and on one real phone Google Play services failed before the app was asked
- [ ] A test with other wallets: Multipaz's own wallet app, the EU's reference wallet, wwWallet or Google Wallet
- [ ] A test of the browser's Digital Credentials API with a real browser and a real wallet
- [ ] Checking real proofs on anything but Linux x64
- [ ] An outside security review

## Not planned for now

- Accepting a credential sent without a proof. The EU's rules ask sites to accept one when a phone cannot make a proof, so a ZeroProofly site does not fully meet them, and phones that cannot make a proof fail
- Giving credentials to the EU's age verification app. It collects only from issuers that are built into it and registered on the EU's list
- Checking which wallet app collects a credential
- Protection from quantum computers. The proofs work only with P-256

What the design cannot prevent is in [known limits](SPEC.md#12-known-limits).
