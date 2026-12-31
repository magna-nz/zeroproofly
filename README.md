<div align="center">
  <img src="docs/mark.svg" alt="ZeroProofly logo: a zero with a tick inside" width="96" />
  <h1>ZeroProofly</h1>
  <p><strong>Let a person prove a fact, such as being over 18, without showing who they are.</strong></p>
  <p>
    <a href="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml"><img src="https://github.com/magna-nz/zeroproofly/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/.NET-10-512BD4" alt=".NET 10" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b" alt="MIT licence" /></a>
    <a href="https://github.com/eu-digital-identity-wallet/av-app-android-wallet-ui"><img src="https://img.shields.io/badge/wallets-EU%20age%20app-0f766e" alt="Works with the EU's age verification app" /></a><a href="https://github.com/openwallet-foundation/multipaz-wallet"><img src="https://img.shields.io/badge/%C2%B7%20Multipaz-0f766e" alt="Works with Multipaz's wallet" /></a>
    <br />
    <a href="https://www.nuget.org/packages/ZeroProofly.Verifier.AspNetCore"><img src="https://img.shields.io/nuget/v/ZeroProofly.Verifier.AspNetCore?label=nuget%20(stable)&amp;color=14264a" alt="Latest stable version on NuGet" /></a>
    <a href="https://www.nuget.org/packages/ZeroProofly.Verifier.AspNetCore/1.0.0-rc.1"><img src="https://img.shields.io/nuget/vpre/ZeroProofly.Verifier.AspNetCore?label=nuget%20(rc)&amp;color=14264a" alt="Release candidate on NuGet" /></a>
    <a href="https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier"><img src="https://img.shields.io/github/v/release/magna-nz/zeroproofly?label=verifier%20image%20(stable)&amp;color=2496ed" alt="Latest stable version of the verifier service's Docker image" /></a>
    <a href="https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier"><img src="https://img.shields.io/github/v/release/magna-nz/zeroproofly?include_prereleases&amp;label=verifier%20image%20(rc)&amp;color=2496ed" alt="Release candidate of the verifier service's Docker image" /></a>
  </p>
  <p><a href="#try-it">Try it</a> · <a href="https://magna-nz.github.io/zeroproofly/">Documentation</a> · <a href="STATUS.md">Status</a> · <a href="SPEC.md">Specification</a></p>
  <img src="docs/how-it-works.gif" alt="Animation in five steps. A bank checks its own records and gives Alice's wallet a signed credential that says over 18. A wine shop asks if she is over 18. She agrees, and her wallet makes a new proof. The shop learns only that the answer is yes and that her bank signed it. Another site gets a different proof, and nothing in the two proofs shows that both came from Alice." width="820" />
</div>

> **This is a preview.** Ongoing security audit with Qwen4 35B A3B, a local AI model. Real proofs can be checked only on Linux x64. See [what works](STATUS.md) and the [limits](https://magna-nz.github.io/zeroproofly/security.html#limits).

## What it is

ZeroProofly is a .NET library for the two server sides:

- **Issuers** give people credentials, with OpenID4VCI.
- **Verifiers** ask for zero-knowledge proofs and check them, with OpenID4VP or the browser's Digital Credentials API. `ZeroProofly.Longfellow` checks the mathematics.

**It is not a wallet, and nothing in it runs on a phone.** It uses the standards that the EU chose for age verification: ISO mdoc, OpenID4VCI, OpenID4VP and Longfellow. It is not only for age: an issuer can also give [facts of its own](https://magna-nz.github.io/zeroproofly/facts.html), such as "club member".

**The verifier also comes as a container**, for a site in any language: the [verifier service](https://magna-nz.github.io/zeroproofly/service.html). Start it [on your own computer](https://magna-nz.github.io/zeroproofly/service-local.html) or [in production](https://magna-nz.github.io/zeroproofly/service-production.html). Its image is [`ghcr.io/magna-nz/zeroproofly-verifier`](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier).

## How it works

It uses **zero-knowledge proofs**.

1. An **issuer** that already knows the person, such as a bank, puts a signed credential that says "over 18" in their **wallet** app.
2. A **verifier**, the website or app that needs to know, asks "over 18?". The wallet asks its owner, then makes a new proof for this one request.
3. The verifier checks the proof. It learns that the answer is yes, which issuer vouches for it, and when. Nothing else about the person: no name, no date of birth, not the credential.

Two proofs from one credential cannot be matched, so two verifiers cannot find out that they met the same person. [The science](https://magna-nz.github.io/zeroproofly/science.html) explains how, and [How it works](https://magna-nz.github.io/zeroproofly/how-it-works.html) goes step by step.

## Try it

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download), and no phone.

```bash
git clone https://github.com/magna-nz/zeroproofly
cd zeroproofly
dotnet run --project samples/Over18
```

It runs an issuer, a shop and a pretend wallet on your computer. The proofs in it are pretend ones, which hide nothing. [samples/Issuer](samples/Issuer) and [samples/Website](samples/Website) are two apps to copy, and [samples/Website.Tests](samples/Website.Tests) shows how to test them.

## Add it to your app

For a website that asks for a fact:

```bash
# Release candidate (1.0.0-rc.1), which these docs describe
dotnet add package ZeroProofly.Verifier.AspNetCore --prerelease
dotnet add package ZeroProofly.Longfellow --prerelease
```

```bash
# Latest stable
dotnet add package ZeroProofly.Verifier.AspNetCore
dotnet add package ZeroProofly.Longfellow
```

What you need depends on your side, and on the wallet:

| You are | Wallet | Packages | Start here |
|---|---|---|:---:|
| **Verifier** | Built with Multipaz | `ZeroProofly.Verifier.AspNetCore`, `ZeroProofly.Longfellow` | [Guide](https://magna-nz.github.io/zeroproofly/start-verifier.html) |
| **Verifier** | The EU's age app | The same two, and `ZeroProofly.EuAge` | [Guide](https://magna-nz.github.io/zeroproofly/start-eu-verifier.html) |
| **Issuer** | Built with Multipaz | `ZeroProofly.Issuer.AspNetCore` | [Guide](https://magna-nz.github.io/zeroproofly/start-issuer.html) |
| **Issuer** | The EU's age app | `ZeroProofly.EuAge.Issuer`, with a certificate from an authority | [Guide](https://magna-nz.github.io/zeroproofly/start-eu-issuer.html) |

Add `ZeroProofly.Redis` to share storage between servers and keep it through a restart, and `ZeroProofly.Testing` to test with a pretend wallet. All of them need .NET 10. [More about the packages](https://magna-nz.github.io/zeroproofly/install.html#your-app).

**Is your site not in .NET?** The [verifier service](service/README.md) runs the verifier in a container beside a site in any language. The site adds a form to a page, and one route. It is a preview. Get [its image](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier):

```bash
# Release candidate, which these docs describe
docker pull --platform linux/amd64 ghcr.io/magna-nz/zeroproofly-verifier:1.0.0-rc.1
```

```bash
# Latest stable
docker pull --platform linux/amd64 ghcr.io/magna-nz/zeroproofly-verifier:latest
```

## Supported wallets

| Wallet | Collects from an issuer | Answers a verifier | Ages | Facts of your own |
|---|---|---|---|---|
| **The EU's age verification app** | ✅ | ✅ | ✅ | ❌ |
| **[Multipaz](https://github.com/openwallet-foundation/multipaz)** | ✅ | ✅ | ✅ | ✅ |

With ages, both work on a real Android phone with their released apps, from a link. Through the browser's own wallet prompt, they have worked only on an emulator so far. Facts of your own work in a development build of Multipaz's app on an Android emulator, but have not been tried with its released app, which needs a real phone. [What was tested, and how](https://magna-nz.github.io/zeroproofly/standards.html#wallets).

From a link, the EU's app sends the credential itself, not a proof. [What the verifier then sees](https://magna-nz.github.io/zeroproofly/start-eu-verifier.html#before).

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

## Verifier

This is for wallets built with Multipaz. For the EU's age app, follow [its guide](https://magna-nz.github.io/zeroproofly/start-eu-verifier.html).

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

Say which facts you can confirm. `UserRecords` is your class that looks up a user:

```csharp
builder.Services.AddZeroProoflyIssuer<UserRecords>("https://id.example", issuer =>
{
    issuer.Facts.Add(Fact.AgeAtLeast(18));
    // ...
});
```

Then offer the credential to someone who is signed in:

```csharp
var offer = await issuer.CreateOfferAsync(userId, "age_over_18");
```

`offer.Link` opens their wallet. Also show them `offer.TransactionCode`, which the wallet asks for, so that nobody else can use the link. The offer is null if the fact is not true or not known. [The issuer guide](https://magna-nz.github.io/zeroproofly/start-issuer.html) has the rest.

### Facts of your own

A fact can be any yes/no question that your records answer. Give it a name, a version, a document type of your own, and a rule:

```csharp
public static readonly Fact Member = Fact.Define(
    id: "member",
    version: 1,
    docType: "example.club.facts.1",
    name: "Club member",
    Rule.All(
        Rule.IsTrue("has_paid"),
        Rule.StillValid("membership_ends")));
```

> **For now, facts of your own work only with a wallet built with Multipaz.** The EU's age app is for ages only. Google Wallet holds only IDs from issuers that Google works with.

It also needs [an issuer of its own](https://magna-nz.github.io/zeroproofly/facts.html#second-issuer), apart from one that gives ages. [Facts of your own](https://magna-nz.github.io/zeroproofly/facts.html) lists the rules.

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

## Help

Questions, bugs and ideas are welcome as [issues](https://github.com/magna-nz/zeroproofly/issues). Please [report security problems privately](SECURITY.md) instead.

[MIT licence](LICENSE)
