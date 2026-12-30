# Test on Android

A small wallet app for Android, made with the published [Multipaz](https://github.com/openwallet-foundation/multipaz) library. One command starts our own issuers and verifiers on your computer, uses the app as its owner would, and checks what the verifiers got. The proofs are real, made on the Android device and checked by Longfellow. It also starts [the verifier service](../../service/README.md) as a site runs it, beside a shop in PHP, and has the app answer that.

**It has run on an Android emulator. Nobody has run it on a real phone yet.**

**The app is only for this test.** Do not collect a real credential with it. It does not ask for a fingerprint or face, and it writes a log for the test. There is no app to download.

## Run it on an emulator

You need .NET 10, Docker, `openssl`, Gradle 8.12 or later, a JDK (17 or later) in `JAVA_HOME`, and the Android SDK in `ANDROID_HOME` with platform 35, build tools 35.0.0 and the emulator. Get the Android 15 image once. On a computer with an Intel or AMD processor it ends in `x86_64`:

```bash
sdkmanager "system-images;android-35;google_apis;arm64-v8a"
```

Then:

```bash
interop/android/run
```

It makes an emulator device called `zeroproofly_test` the first time, and keeps it for the next. It builds the verifier service's image as `zeroproofly-verifier:interop`, and keeps that too. Everything else that it starts, it stops, except for `adb`'s own background service. `--pictures FOLDER` saves a picture of each step.

If `avdmanager` is not in `$ANDROID_HOME/cmdline-tools/latest/bin`, set `AVDMANAGER` to where it is. `GRADLE` does the same for Gradle.

## Run it on a phone

This should work, but **has not been tried**. You need Android 8 or later, on a 64-bit phone.

1. Turn on developer options and USB debugging, connect the phone, and accept the computer's key on its screen.
2. Keep the phone unlocked, with its screen on.
3. Find its serial number with `adb devices`, and run the same test:

```bash
interop/android/run --phone SERIAL
```

It installs the app, uses it by tapping the screen, and removes it at the end. A copy that an earlier test left is replaced, with everything in it. Some phones have another setting that must allow taps through USB debugging. The phone needs no network, because its connections to the test servers go through the cable. If it works, or does not, please open an issue with the phone's model and what the test printed.

## How it works

| Part | What it does |
|---|---|
| `src/main` | The app. It opens an issuer's `openid-credential-offer://` link and a verifier's `openid4vp://` link, asks its owner, and collects or proves. The keys are P-256 keys in Android Keystore |
| `src/debug` | What only the test build has: trust in the test authority, for names under `.example` |
| `trial` | Our issuers and verifiers, from [the other interop test](../README.md), the code that reads the screen, types and taps, and the verifier service with what it runs beside, in Docker |
| `run` | Builds and starts everything. It makes the test authority too, whose key stays in `build` |

HTTPS is checked as usual. In the test build, names under `.example` lead to the computer through `adb reverse`, but the server's certificate must still be right for the name.

## What it shows

On 30 December 2026, with Multipaz 0.103.0 on Android 15 in an emulator, all 41 checks passed:

- **Collecting:** over 18 with a transaction code, and a fact of our own without one. The issuer hears nothing before the owner agrees. A wrong code gives nothing. After three wrong codes, the right one does not work either. An offer works once.
- **Proving:** over 18, a fact of our own, and two facts from two issuers in one answer. Also after the app was closed and opened again, and for a verifier that is open on another device. The app shows who asks, for what, and which issuer says so.
- **Not being recognised:** two verifiers get answers that differ only in the proof, its size and the time. The two proofs share no run of 16 bytes, and none of the credential's six identifying values is in them. This does not test the cryptography, which we rely on Longfellow for.
- **Refusing:** if the owner refuses, no proof is made, and the verifier learns only that. The app refuses a verifier that asks for the credential itself instead of a proof, or that does not name itself, or whose question nothing in the app fits. The verifier refuses a proof from an issuer that it does not trust, an answer that is sent a second time, and a proof that was made for another request. Requests that have expired fail in the app and at the verifier.
- **HTTPS:** the app does not connect to a site whose certificate is from another authority or for another name.
- **The verifier service:** the app answers [the service](../../service/README.md), which runs from its image as for real visitors: not in development, with a key that its own command made, a Redis, nginx with [the example's file](../../service/examples/nginx.conf), and [the example's shop in PHP](../../service/examples/shop/index.php). After a proof the shop says yes, and after a refusal it says no. The shop's server reads what was proved once, and not with another browser's session. The image checks each proof itself, and nothing secret is in its log. Started again with trust in another issuer, the service refuses the same app's proof. Here too the test is the visitor's browser.

## Numbers

**These are from emulators, not from a phone.** They use the computer's own processor, so a phone will differ, and a cheap one can be much slower. "Usual" is the middle one. The Mac had little else to do: when it was busy, one proof took 2.2 seconds.

| | Emulator on an Apple M4 Pro | Emulator on GitHub's Linux runner |
|---|---|---|
| Making a proof, usual | 0.4 s | 5.9 s |
| Making a proof, fastest and slowest of 11 | 0.38 to 0.42 s | 5.4 to 6.9 s |
| From the owner's yes to the verifier's reply, for one fact, usual | 0.9 s | 6.6 s |
| Reading the proof circuits, once each time the app starts | 0.3 s | 0.7 s |
| Memory while making a proof, on top of the app's own | 145 MB | 135 MB |
| Memory of the whole app at that moment | 344 MB | 319 MB |

The verifier service replied 0.84 to 0.97 s after the owner's yes, in six visits over three runs on 30 December 2026. Its image checks the proof itself, and ran emulated on that Mac.

The test build of the app is 16 MB. It holds the proof code for two kinds of processor, 2.4 MB for arm64 and 3.0 MB for x86_64, and a phone needs only one.

## In GitHub Actions

[The `android` workflow](../../.github/workflows/android.yml) runs the same command on an emulator when this folder or the code that it tests changes. It took about 7 minutes before the verifier service was added. With the service it has not run there yet. It keeps the pictures. A pull request can be merged without it.

## Limits of the app

- To show who asks, it must first fetch the verifier's request, so the verifier knows that the link was opened. A verifier can also ask which kinds of proof the app can make at that moment. If the app cannot do what is asked, it tells the verifier so without asking its owner.
- It names an issuer or verifier without its port. For an issuer, that is where the credential was collected.

## Not tested

- A real phone, or any other version of Android.
- Keys in a phone's secure hardware. The emulator says that its keys are kept in software.
- Asking for a fingerprint, face or PIN before a proof.
- A button in a real browser that opens the app, and the way back to the site. The test opens the links with `adb`, and reads the address that the app would go back to.
- Android closing the app while it makes a proof, a full phone, a bad network, and refills.
- The app's release build, which nobody needs.
- The verifier service through a browser's Digital Credentials API, or with more than one check. Chrome and two wallet apps of others were tried with the service [by hand](../../design/verifier-service.md#with-two-wallet-apps-and-chrome-by-hand-30-december-2026).
- iPhones, and wallet apps that people use. Two were tried [by hand](../../design/eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026), in test builds on an emulator, and their released apps [on a real phone](../../design/eu-age-trust.md#both-wallets-on-a-real-phone-28-december-2026).
