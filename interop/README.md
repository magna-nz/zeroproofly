# Interop test

The published [Multipaz](https://github.com/openwallet-foundation/multipaz) wallet library collects credentials from our issuers and proves facts to our verifiers, over HTTPS and in the way that a browser would ask it. `ZeroProofly.Longfellow` checks the proofs.

It needs .NET 10, Docker, Gradle, and Java 21 or later in `JAVA_HOME`. It takes about a minute once everything is downloaded.

```bash
interop/run
```

With `KEEP_PROOFS=<folder>`, it writes one real proof for each circuit there, to replace those that the package and its tests hold. Their keys are made for the run, and they are about nobody.

| Folder | Holds |
|---|---|
| `multipaz` | The wallet, on desktop Java |
| `dotnet` | Our issuers and verifiers in real web servers, and the checks |
| `android` | A small wallet app for Android, and [its own test](android/README.md) on an emulator, which also answers [the verifier service](../service/README.md) |
| `checker` | A small program that asks `ZeroProofly.Longfellow`. It runs in a Linux x64 container, because real proofs can be checked only there |

## What it shows

On 28 December 2026, with Multipaz 0.103.0 and [Tessio](https://www.nuget.org/packages/Tessio.Verifier.Core.Mdoc.Zk) 0.49.0 in `ZeroProofly.Longfellow`, all 58 checks passed.

- "Over 18" and a fact of our own, on the same device and across devices, and both in one answer. With the current circuit, 7, and with 6.
- The same facts through the browser's Digital Credentials API, with both protocols: `org-iso-mdoc` and `openid4vp-v1-signed`. Multipaz runs the code that it runs on a phone. The test takes the browser's place, and tells it which verifier is asking.
- Such an answer does not work from another site's page, in another session, for an earlier request, twice, or as an answer to a link.
- Nothing in an answer identifies the credential. None of its six repeating values is there, and two proofs from it share no run of 16 bytes. Two people's answers differ only in the proof, its size and the time. This does not test the cryptography, which we rely on Longfellow for.
- A proof does not hold for another fact, time, issuer, request or stated document type, or with a bit changed.
- A verifier refuses a proof that is late, repeated, from an issuer it does not trust, or relabelled as another fact.

**A proof does hold with another namespace written on it.** The document type is covered only as far as the holder states it: an earlier trial showed that a dishonest wallet can state another one. That is why each issuer key has only one document type and namespace.

Checking a proof took 300 to 420 ms in the middle, and 551 ms at most, in an emulated container on an Apple M4 Pro. Expect other numbers on a real server.

## Not tested

A real phone, a real browser, a wallet app that people use, the EU's app, and .NET checking on anything but Linux x64. Multipaz's own wallet app and the EU's app were tried [by hand](../design/eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026), on an Android emulator and [on a real phone](../design/eu-age-trust.md#both-wallets-on-a-real-phone-28-december-2026).
