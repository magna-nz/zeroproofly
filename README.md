<div align="center">
  <img src="docs/mark.svg" alt="ZeroProofly logo: a zero with a tick inside" width="96" />
  <h1>ZeroProofly</h1>
  <p><strong>Let a person prove a fact, such as being over 18, without showing who they are.</strong></p>
  <p>
    <a href="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml"><img src="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/.NET-10-512BD4" alt=".NET 10" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-14264a" alt="MIT licence" /></a>
  </p>
  <p><a href="https://magna-nz.github.io/zeroproofly/">Documentation</a> · <a href="STATUS.md">Status</a> · <a href="SPEC.md">Specification</a></p>
  <img src="docs/how-it-works.gif" alt="Animation in five steps. A bank checks its own records and gives Alice's wallet a signed credential that says over 18. A wine shop asks if she is over 18. She agrees, and her wallet makes a new proof. The shop learns only that the answer is yes and that her bank signed it. Another site gets a different proof, and nothing in the two proofs shows that both came from Alice." width="820" />
</div>

> **This is currently in preview.** See [what works](STATUS.md) and the [limits](https://magna-nz.github.io/zeroproofly/security.html#limits).

## What it is

ZeroProofly is a .NET library for the two server sides:

- **Issuers** give people credentials, with OpenID4VCI.
- **Verifiers** ask for zero-knowledge proofs and check them, with OpenID4VP or the browser's Digital Credentials API. `ZeroProofly.Longfellow` checks the mathematics.

**It is not a wallet, and nothing in it runs on a phone.** It uses the standards that the EU chose for age verification: ISO mdoc, OpenID4VCI, OpenID4VP and Longfellow. It is not only for age: an issuer can also give [facts of its own](https://magna-nz.github.io/zeroproofly/facts.html), such as "club member".

## Where to start

A **verifier** is the website or app that asks for a fact. It is also called a site, or a relying party in the EU's texts.

| You are | With the EU's age app | With a wallet built with Multipaz |
|---|---|---|
| **An issuer** | `ZeroProofly.EuAge.Issuer`. [Guide](https://magna-nz.github.io/zeroproofly/start-eu-issuer.html) | `ZeroProofly.Issuer.AspNetCore`. [Guide](https://magna-nz.github.io/zeroproofly/start-issuer.html) |
| **A verifier** | `ZeroProofly.EuAge`, with `ZeroProofly.Verifier.AspNetCore`. [Guide](https://magna-nz.github.io/zeroproofly/start-eu-verifier.html) | `ZeroProofly.Verifier.AspNetCore`. [Guide](https://magna-nz.github.io/zeroproofly/start-verifier.html) |

## How it works

It uses **zero-knowledge proofs**.

1. An **issuer** that already knows the person, such as a bank, puts a signed credential that says "over 18" in their **wallet** app.
2. A **verifier** asks "over 18?". The wallet asks its owner, then makes a new proof for this one request.
3. The verifier checks the proof. It learns that the answer is yes, which issuer vouches for it, and when. Nothing else: no name, no date of birth, not the credential.

Two proofs from one credential cannot be matched, so two verifiers cannot find out that they met the same person. [The science](https://magna-nz.github.io/zeroproofly/science.html) explains how, and [How it works](https://magna-nz.github.io/zeroproofly/how-it-works.html) goes step by step.

## Packages

They are on [NuGet](https://www.nuget.org/packages?q=ZeroProofly), as previews.

| Package | What it is for |
|---|---|
| `ZeroProofly.Issuer.AspNetCore` | Giving people credentials, from an ASP.NET Core app |
| `ZeroProofly.Verifier.AspNetCore` | Asking for a fact and checking the proof, in an ASP.NET Core app |
| `ZeroProofly.Longfellow` | Checking real proofs, on Linux x64 |
| `ZeroProofly.EuAge` | Accepting the EU's age verification app, by trusting the issuers on the EU's list |
| `ZeroProofly.EuAge.Issuer` | Giving credentials to the EU's age verification app, with a certificate from an authority |
| `ZeroProofly.Redis` | Shared storage, for an app on more than one server |
| `ZeroProofly.Testing` | Testing without a phone, with a pretend wallet |

## Supported Wallets

| Wallet | Collects from an issuer | Answers a verifier |
|---|---|---|
| **The EU's age verification app** | ✅ | ✅ |
| **[Multipaz](https://github.com/openwallet-foundation/multipaz)** | ✅ | ✅ |

Both work on a real Android phone with their released apps, from a link. Through the browser's own wallet prompt, they have worked only on an emulator so far. [What was tested, and how](https://magna-nz.github.io/zeroproofly/standards.html#wallets).

Watch each one collect a proof of age and use it in a shop:

<details>
<summary><b>The EU's age verification app</b> (40 seconds)</summary>
<br>
<img src="docs/wallet-eu.gif" alt="Recording in eight steps. An ID service offers Alice a proof of age, with a link and a code. She opens the EU's age verification app, adds the proof of age, types the code and touches the fingerprint sensor. A wine shop asks if she is over 18. Her browser finds the app. Android and the app each show that only this will be shared, and she agrees. The shop thanks her. It learned that she is over 18 and that Example ID confirmed it." width="820" />
</details>

<details>
<summary><b>Multipaz's wallet app</b> (40 seconds)</summary>
<br>
<img src="docs/wallet-multipaz.gif" alt="Recording in eight steps. Alice's bank offers a proof of age, with a link and a code. She opens Multipaz Wallet, types the code and touches the fingerprint sensor, and the proof of age is in her wallet. A wine shop asks if she is over 18. Her wallet shows that only this will be shared, and she agrees. The shop thanks her. It learned that she is over 18 and that Example Bank confirmed it." width="820" />
</details>

[What people see](https://magna-nz.github.io/zeroproofly/what-people-see.html) explains the recordings, and which parts you build yourself.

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

To use it in your own app, [add the packages](https://magna-nz.github.io/zeroproofly/install.html#your-app).

## Verifier

Name the issuer that you trust, and what checks the proofs:

```csharp
builder.Services.AddZeroProoflyVerifier("https://shop.example", verifier =>
{
    verifier.Trust("ExampleBank", MdocClaim.AgeOver18);
    // ...
    if (builder.Environment.IsDevelopment())
    {
        verifier.Proofs = _ => new PretendProofs(); // Works only with the test wallet.
        verifier.UseDevelopmentDefaults();
    }
    else
    {
        verifier.UseLongfellow(); // Real proofs. On Linux x64 only.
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

How a verifier asks for these proofs has no final standard yet. We use the names that Multipaz reads. [SPEC.md](SPEC.md) lists our choices and the few rules we added.

[Report a security problem](SECURITY.md) · [MIT licence](LICENSE)
