<div align="center">
  <img src="docs/mark.svg" alt="ZeroProofly logo: a zero with a tick inside" width="96" />
  <h1>ZeroProofly</h1>
  <p><strong>.NET libraries that let a person prove one fact, such as being over 18, without showing who they are.</strong></p>
  <p>
    <a href="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml"><img src="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/.NET-10-512BD4" alt=".NET 10" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-14264a" alt="MIT licence" /></a>
  </p>
  <p><a href="https://magna-nz.github.io/zeroproofly/">Documentation</a> · <a href="STATUS.md">Status</a> · <a href="SPEC.md">Specification</a></p>
  <img src="docs/how-it-works.gif" alt="Animation in five steps. A bank checks its own records and gives Alice's wallet a signed credential that says over 18. A wine shop asks if she is over 18. She agrees, and her wallet makes a new proof. The shop learns only that the answer is yes and that her bank signed it. Another site gets a different proof, and nothing in the two proofs shows that both came from Alice." width="820" />
</div>

> **This is a preview.** Nobody outside the project has reviewed its security. It has been tried on an Android emulator, but not yet on a real phone. Nothing is on NuGet yet. Do not rely on it for anything important. See [what works](STATUS.md) and the [limits](SPEC.md#12-known-limits).

## What it is

ZeroProofly is a .NET library for the two server sides:

- **Issuers** give people credentials, with OpenID4VCI.
- **Sites**, also called verifiers, ask for zero-knowledge proofs and check them, with OpenID4VP or the browser's Digital Credentials API. `ZeroProofly.Longfellow` checks the mathematics.

It is built on the same standards that the EU chose for age verification: ISO mdoc, OpenID4VCI, OpenID4VP and Longfellow. **It is not a wallet, and nothing in it runs on a phone.** It is not only for age: an issuer can also give [facts of its own](https://magna-nz.github.io/zeroproofly/facts.html), such as "club member".

| Role | Built with |
|---|---|
| Issuer | ZeroProofly (.NET) |
| Site | ZeroProofly (.NET) and `ZeroProofly.Longfellow` |
| Wallet | [Multipaz](https://github.com/openwallet-foundation/multipaz) (Kotlin, for Android, iOS and desktop, Apache 2.0, from the OpenWallet Foundation), or an existing wallet that follows the same standards |

## How it works

Many sites must know one thing about a visitor, such as "over 18". Asking for a photo of an ID gives them far more than that, and they then have to keep it safe.

With ZeroProofly, the visitor proves only the one fact:

1. An **issuer** that already knows the person, such as a bank, puts a signed **credential** in their **wallet** app.
2. A **site** asks a yes/no question, such as "over 18?".
3. The wallet asks its owner, then makes a **zero-knowledge proof** for that request. It shows that the wallet holds a valid credential from that issuer, without showing the credential.
4. The site checks the proof. It learns that the answer is yes, and which issuer vouches for it. It gets no name, no date of birth, and nothing in the proof that it could recognise the person by.

Two proofs from one credential look unrelated. So two sites cannot compare proofs to find out that they met the same person. The [interop test](interop/README.md) looks for anything that repeats, with a real wallet library.

You write ordinary ASP.NET Core code, and need no knowledge of the mathematics. ZeroProofly is the code for the issuer and the site. The wallet is someone else's app.

## Wallets, as they are today

### The EU's age verification app

- **A proof from it holds.** On 28 December 2026, a debug build of its release 2026.11-1, on an Android emulator, sent a ZeroProofly site a zero-knowledge proof that `ZeroProofly.Longfellow` accepts. CI keeps that answer as a test.
- **Sites cannot trust the EU's issuers yet**, so the site refused that proof. A package for that, `ZeroProofly.EuAge`, is planned. It is not available. [The draft design](design/eu-age-trust.md)
- **ZeroProofly's issuers cannot give credentials to the EU app.** It collects only from issuers that are built into it and registered on the EU's list, under the EU's certificate rules.
- **ZeroProofly refuses a credential sent without a proof**, because that shows the credential. The EU's rules ask sites to accept one when a phone cannot make a proof. So a ZeroProofly site does not fully meet the EU's rules, and phones that cannot make a proof fail.
- **No released EU app on a real phone has been tried.** The released app refused to run on an emulator. On one real phone, Google Play services failed before the app was asked.

The EU has not approved or reviewed this project. [The details](SPEC.md#the-eus-age-verification-app) are in the specification.

### Multipaz

- **Its library, 0.103.0, works with ZeroProofly** in the [interop test](interop/README.md). It collects from our issuers and proves to our sites.
- **Our [Android test app](interop/android/README.md) is built with it**, and passed 33 checks on an emulator.
- **A team can build a wallet with Multipaz.** A real wallet still needs its own screens, consent, PIN or fingerprint, backup, a release in the app stores, and a security review.
- **Not tried:** Multipaz's own wallet app, a real phone, and other wallets, such as the EU's reference wallet, wwWallet and Google Wallet. Google Wallet holds only IDs from issuers that Google works with.

The names used to ask for zero-knowledge proofs over OpenID4VP are not standardised yet, and may change.

## Try it

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download), and no phone.

```bash
git clone https://github.com/magna-nz/zeroproofly
cd zeroproofly
dotnet run --project samples/Over18
```

It runs an issuer, a shop and a pretend wallet on your computer. The proofs in it are pretend ones, which hide nothing. [samples/Issuer](samples/Issuer) and [samples/Website](samples/Website) are two apps to copy, and [samples/Website.Tests](samples/Website.Tests) shows how to test them.

Nothing is on NuGet yet, so [refer to the projects in your copy](https://magna-nz.github.io/zeroproofly/install.html#your-app) for now.

## Site

Name the issuer that you trust, and what checks the proofs:

```csharp
builder.Services.AddZeroProoflyVerifier("https://shop.example", site =>
{
    site.Trust("ExampleBank", MdocClaim.AgeOver18);
    // ...
    if (builder.Environment.IsDevelopment())
    {
        site.Proofs = _ => new PretendProofs(); // Works only with the test wallet.
        site.UseDevelopmentDefaults();
    }
    else
    {
        site.UseLongfellow(); // Real proofs. On Linux x64 only.
    }
});
```

Then ask, and decide what happens:

```csharp
var app = builder.Build();
app.UseRateLimiter();
app.MapZeroProoflyVerifier().RequireRateLimiting("visitors");

app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
{
    if (!result.IsValid)
    {
        return Results.Redirect("/sorry");
    }
    // The visitor is over 18. Remember it in your own session, then:
    return Results.Redirect("/wine");
}).RequireRateLimiting("visitors");
```

```html
<form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
```

**Some wallets answer only through the browser**, with its Digital Credentials API. Add `browserApi: true` to the check, `data-zeroproofly` to the form, and one script to the page to [ask that way too](https://magna-nz.github.io/zeroproofly/site.html#browser). The link stays as the fallback.

**Set up the rate limit yourself**, here called "visitors", with `AddRateLimiter`. Strangers can call these addresses, and the library does not limit them. [samples/Website](samples/Website/Program.cs) has limits to copy.

**`UseLongfellow` checks real proofs**, and is in the package `ZeroProofly.Longfellow`. It runs on Linux x64 only, and a site that calls it anywhere else does not start. The mathematics is checked by Google's Longfellow code, through [another company's package](https://www.nuget.org/packages/Tessio.Verifier.Core.Mdoc.Zk). **We have not reviewed either.** [Checking the proofs](https://magna-nz.github.io/zeroproofly/checking.html) says what the server needs, and how to use another library.

**Behind nginx, set `client_max_body_size 2m;`.** An answer is about 630 KB for one fact and 1.25 MB for two, and nginx refuses more than 1 MB by default.

## Issuer

`UserRecords` is your class that looks up a user:

```csharp
builder.Services.AddZeroProoflyIssuer<UserRecords>("https://id.example", issuer =>
{
    issuer.Facts.Add(Fact.AgeAtLeast(18));
    if (builder.Environment.IsDevelopment())
    {
        issuer.UseDevelopmentDefaults();
    }
});

var app = builder.Build();
app.UseRateLimiter();
app.MapZeroProoflyIssuer().RequireRateLimiting("wallets");
```

It needs a rate limit too, here called "wallets".

Then offer the credential to someone who is signed in:

```csharp
var offer = await issuer.CreateOfferAsync(userId, "age_over_18");
if (offer is null)
{
    return Results.Text("We can't confirm this for you."); // Not over 18, or not known.
}
```

`offer.Link` opens their wallet. Also show them `offer.TransactionCode`, because the wallet asks for it. It stops someone else who gets hold of the link.

**All facts of one issuer must have the same document type.** Ages go together, such as over 18 and over 65. A [fact of your own](https://magna-nz.github.io/zeroproofly/facts.html), such as "club member", needs a second issuer with its own key. With one key, a person could pass one fact off as the other. The library enforces this.

## Limits

The most important ones. [All of them](SPEC.md#12-known-limits) are in the specification.

- **There is no wallet app that people use and that we know works with it.** We have tested only the [Multipaz](https://github.com/openwallet-foundation/multipaz) wallet library, on desktop Java and in a small test app on an Android emulator. The EU's age verification app [does not work with it yet](#the-eus-age-verification-app): sites cannot trust its issuers.
- **People can lend their credentials**, and nobody can tell.
- **A QR code can be passed on** to someone else. A button on the same device cannot.
- **A credential cannot be recalled.** It works until it expires, after 2 to 3 weeks by default.
- **A large quantum computer could forge credentials.** The proofs work only with P-256 signatures.
- **Cookies, accounts and IP addresses** still identify people.

## Built on existing standards

ZeroProofly does not invent a protocol or any cryptography.

| Part | Standard |
|---|---|
| Credentials | [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) (mdoc), also used for mobile driving licences |
| Collecting them | [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) |
| Asking for proofs | [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), and the [Digital Credentials API](https://www.w3.org/TR/digital-credentials/) of browsers |
| Signatures | ES256 (P-256) |
| Zero-knowledge proofs | [Longfellow](https://github.com/google/longfellow-zk), made by Google |

How a site asks for these proofs has no final standard yet. We use the names that Multipaz reads. [SPEC.md](SPEC.md) lists our choices and the few rules we added.

## Where it came from

The code started as a copy of [Bareproof](https://github.com/magna-nz/bareproof), by the same author. Bareproof signs with ML-DSA-65, which is designed to resist quantum computers, but its proofs show the whole credential. ZeroProofly hides the credential, and uses P-256.

[Report a security problem](SECURITY.md) · [MIT licence](LICENSE)
