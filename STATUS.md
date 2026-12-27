# Where ZeroProofly is at

Last updated 27 December 2026. Every pull request that changes something here updates this page. [SPEC.md](SPEC.md) says how it works.

**In short:** the issuer, the site and their tests work, also with a real wallet library and real proofs. It is a preview: nothing is on NuGet, nobody outside the project has reviewed it, and it has not been tried on a phone.

## Works

| Part | Checked by |
|---|---|
| Issuer: over 18 and other ages, or facts of your own, with refills | Unit and web server tests |
| Site: asks for one fact or two, on the same device or with a QR code | Unit and web server tests |
| Real proofs, from the Multipaz 0.103.0 wallet library to our sites | [Interop test](interop/README.md) |
| Storage shared by several servers, with Redis | Tests with a real Redis |
| Signed trust lists | Unit tests |
| Documentation, in [docs](docs), and the C# that it shows | [A script](.github/scripts/check-docs.py), and [an app](docs/code) that runs most of the C# |
| Testing an app without a phone, with a pretend wallet and pretend proofs | Its own tests, and the samples |

## Not done yet

- [ ] Publishing the [documentation site](docs) on GitHub Pages. Its pages are ready
- [ ] More tests: nginx in front of a site, and a check that is given up before it starts
- [ ] The first release on NuGet. The workflow for it is written, but has never run
- [ ] A ready-made package that checks Longfellow proofs. Today a site writes a small class around another library
- [ ] A test on a real phone
- [ ] An outside security review

## Not planned for now

- The browser's Digital Credentials API, which the EU's age verification app needs for zero-knowledge proofs
- Checking which wallet app collects a credential
- Protection from quantum computers. The proofs work only with P-256

What the design cannot prevent is in [known limits](SPEC.md#12-known-limits).
