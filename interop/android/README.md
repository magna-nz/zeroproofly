# Test on Android

A small wallet app for Android, made with the published [Multipaz](https://github.com/openwallet-foundation/multipaz) library. One command starts our own issuers and sites on your computer, uses the app as its owner would, and checks what the sites got. The proofs are real, made on the Android device and checked by Longfellow.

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

It makes an emulator device called `zeroproofly_test` the first time, and keeps it for the next. Everything else that it starts, it stops, except for `adb`'s own background service. `--pictures FOLDER` saves a picture of each step.

If `avdmanager` is not in `$ANDROID_HOME/cmdline-tools/latest/bin`, set `AVDMANAGER` to where it is. `GRADLE` does the same for Gradle.

## Run it on a phone

This should work, but **has not been tried**. You need Android 8 or later, on a 64-bit phone.

1. Turn on developer options and USB debugging, connect the phone, and accept the computer's key on its screen.
2. Keep the phone unlocked, with its screen on.
3. Find its serial number with `adb devices`, and run the same test:

```bash
interop/android/run --phone SERIAL
```

It installs the app, uses it by tapping the screen, and removes it at the end. Some phones have another setting that must allow taps through USB debugging. The phone needs no network, because its connections to the test servers go through the cable. If it works, or does not, please open an issue with the phone's model and what the test printed.

## How it works

| Part | What it does |
|---|---|
| `src/main` | The app. It opens an issuer's `openid-credential-offer://` link and a site's `openid4vp://` link, asks its owner, and collects or proves. The keys are P-256 keys in Android Keystore |
| `src/debug` | What only the test build has: trust in the test authority, for names under `.example` |
| `trial` | Our issuers and sites, from [the other interop test](../README.md), and the code that reads the screen, types and taps |
| `run` | Builds and starts everything. It makes the test authority too, whose key stays in `build` |

HTTPS is checked as usual. In the test build, names under `.example` lead to the computer through `adb reverse`, but the server's certificate must still be right for the name.

## What it shows

On 28 December 2026, with Multipaz 0.103.0 on Android 15 in an emulator, all @CHECKS@ checks passed:

- **Collecting:** over 18 with a transaction code, and a fact of our own without one. A wrong code gives nothing. After three wrong codes, the right one does not work either. An offer works once.
- **Proving:** over 18, a fact of our own, and two facts from two issuers in one answer. Also after the app was closed and opened again, and for a site that is open on another device. The app shows who asks, for what, and which issuer says so.
- **Not being recognised:** two sites get answers that differ only in the proof, its size and the time. The two proofs share no run of 16 bytes, and none of the credential's six identifying values is in them. This does not test the cryptography, which we rely on Longfellow for.
- **Refusing:** if the owner refuses, no proof is made, and the site learns only that. The site refuses a proof from an issuer that it does not trust, an answer that is sent a second time, and a proof that was made for another request. Requests that have expired fail in the app and at the site.
- **HTTPS:** the app does not connect to a site whose certificate is from another authority or for another name.

## Numbers

**These are from an emulator on an Apple M4 Pro, not from a phone.** A phone can be much slower, and a cheap one slower still.

| | |
|---|---|
@NUMBERS@

## Not tested

- A real phone, or any other version of Android.
- Keys in a phone's secure hardware. The emulator says that its keys are kept in software.
- Asking for a fingerprint, face or PIN before a proof.
- A button in a real browser that opens the app, and the way back to the site. The test opens the links with `adb`, and reads the address that the app would go back to.
- Android closing the app while it makes a proof, a full phone, a bad network, and refills.
- iPhones, and wallet apps that people use.
