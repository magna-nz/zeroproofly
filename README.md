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

> **This is a preview.** Nobody outside the project has reviewed its security. It has been tried on an Android emulator, but not yet on a real phone. Nothing is on NuGet yet. Do not rely on it for anything important. See [what works](STATUS.md) and the [limits](https://magna-nz.github.io/zeroproofly/security.html#limits).

## What it is

ZeroProofly is a .NET library for the two server sides:

- **Issuers** give people credentials, with OpenID4VCI.
- **Sites**, also called verifiers, ask for zero-knowledge proofs and check them, with OpenID4VP or the browser's Digital Credentials API. `ZeroProofly.Longfellow` checks the mathematics.

**It is not a wallet, and nothing in it runs on a phone.** It uses the standards that the EU chose for age verification: ISO mdoc, OpenID4VCI, OpenID4VP and Longfellow. It is not only for age: an issuer can also give [facts of its own](https://magna-nz.github.io/zeroproofly/facts.html), such as "club member".

## How it works

It uses **zero-knowledge proofs**.

1. An **issuer** that already knows the person, such as a bank, puts a signed credential that says "over 18" in their **wallet** app.
2. A **site** asks "over 18?". The wallet asks its owner, then makes a new proof for this one request.
3. The site checks the proof. It learns that the answer is yes, which issuer vouches for it, and when. Nothing else: no name, no date of birth, not the credential.

Two proofs from one credential cannot be matched, so two sites cannot find out that they met the same person. [The science](https://magna-nz.github.io/zeroproofly/science.html) explains how, and [How it works](https://magna-nz.github.io/zeroproofly/how-it-works.html) goes step by step.

## Compared with other ways

| Way to check | What the site learns | Can sites match the person across sites? | What the site must keep safe | What the person needs |
|---|---|---|---|---|
| A photo of an ID document | All of the document: name, date of birth, number, photo, often the address | Yes, by name or document number | Copies of ID documents, or whatever its provider keeps | The document and a camera |
| A selfie, with a face age estimate | An estimate of the age, which can be wrong near the limit | Yes, if a picture or data of the face is kept | Pictures of faces, unless they are deleted at once | A camera |
| A login or identity check by another company, such as a bank or an ID provider | What that company passes on, often a name or an account number | Yes, if the company gives the same number to every site. The company also sees each site that asks | What it is passed | An account with that company |
| A digital credential shown without a proof | Only the element asked for, and also the issuer's signature, the wallet's key and the dates | Yes, if the wallet shows the same credential twice: the signature and the key repeat. Unless it uses a new credential each time | Little, but those values can mark the person | A wallet app |
| **ZeroProofly** | The one fact, which issuer vouches for it, and the time | No. Two proofs from one credential cannot be matched | Nothing that names the person | A wallet app that makes Longfellow proofs, and a credential from an issuer that the site trusts |

With every way, cookies, accounts and IP addresses still identify people. With ZeroProofly, the issuer does not learn where the credential is used, but the wallet does.

## Wallets

**The EU's age verification app**

- **A proof from it holds.** On 28 December 2026, a debug build of its release 2026.11-1, on an Android emulator, sent a ZeroProofly site a zero-knowledge proof that `ZeroProofly.Longfellow` accepts, and a site that trusts the EU's test list accepts it. CI keeps that answer as a test.
- **Sites can trust its issuers**, with `ZeroProofly.EuAge`. A site then meets the EU's age verification rules for sites, except the issuer list, which is for issuers. When a phone cannot make a proof, the site sees the credential. Not tried: the real app sending a credential without a proof, the released app on a real phone, and a production issuer. Our issuers cannot give credentials to the app, and the EU has not approved or reviewed this project. [The details](https://magna-nz.github.io/zeroproofly/standards.html#wallets)

**Multipaz**

- **Its library, 0.103.0, works with ZeroProofly** in the [interop test](interop/README.md): it collects from our issuers and proves to our sites. Our [Android test app](interop/android/README.md) is built with it, and passed 33 checks on an emulator.
- **It is a library for building wallets.** A real wallet still needs its own screens, consent, PIN or fingerprint, backup, a release in the app stores, and a security review.

Not tried yet: Multipaz's own wallet app, a real phone, the EU's reference wallet, wwWallet and Google Wallet.

## Limits

People can lend their credentials, a QR code can be passed on, a credential cannot be recalled, and P-256 is not safe against quantum computers. [All the limits](https://magna-nz.github.io/zeroproofly/security.html#limits) are in the docs.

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

Before you go live, read [Going live](https://magna-nz.github.io/zeroproofly/going-live.html): you set up the rate limits, here "visitors", yourself, and a proxy needs a setting for the large answers. [Asking for a proof](https://magna-nz.github.io/zeroproofly/site.html) also shows how to ask [through the browser](https://magna-nz.github.io/zeroproofly/site.html#browser), and [Checking the proofs](https://magna-nz.github.io/zeroproofly/checking.html) what `UseLongfellow` needs.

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

Then offer the credential to someone who is signed in:

```csharp
var offer = await issuer.CreateOfferAsync(userId, "age_over_18");
if (offer is null)
{
    return Results.Text("We can't confirm this for you."); // Not over 18, or not known.
}
```

`offer.Link` opens their wallet. Also show them `offer.TransactionCode`, because the wallet asks for it. It stops someone else who gets hold of the link.

**All facts of one issuer must have the same document type**, such as ages. A [fact of your own](https://magna-nz.github.io/zeroproofly/facts.html#second-issuer), such as "club member", needs a second issuer with its own key. The library enforces this.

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

[Report a security problem](SECURITY.md) · [MIT licence](LICENSE)
