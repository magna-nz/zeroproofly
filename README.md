# ZeroProofly

.NET libraries that let a person prove one fact, such as being over 18, with a zero-knowledge proof. The site learns that the answer is yes and who vouches for it. It does not receive a name, a date of birth, or anything it could recognise the person by.

> **Preview.** Nobody outside the project has reviewed its security, and it has not been tried on a phone. Do not rely on it for anything important yet. See [where it is at](STATUS.md) and its [limits](SPEC.md#12-known-limits).

## How it works

1. An **issuer** that already knows the person, such as a bank, puts a signed credential in their **wallet** app.
2. A **site** asks a yes/no question, such as "over 18?".
3. The wallet asks its owner, then makes a new proof for that request. The proof shows that it holds a valid credential from the issuer that says yes, without showing the credential.
4. The site checks the proof.

Two proofs from one credential look unrelated. So two sites cannot tell that they met the same person, and neither can one site on two visits. The [interop test](interop/README.md) looks for anything that repeats, with a real wallet library.

## Built on existing standards

ZeroProofly does not invent a protocol or any cryptography.

| Part | Standard |
|---|---|
| Credentials | ISO/IEC 18013-5 (mdoc), also used for mobile driving licences |
| Collecting them | [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) |
| Asking for proofs | [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) |
| Signatures | ES256 (P-256) |
| Zero-knowledge proofs | [Longfellow](https://github.com/google/longfellow-zk), made by Google |

How a site asks for these proofs has no final standard yet. ZeroProofly uses the names that the [Multipaz](https://github.com/openwallet-foundation/multipaz) wallet library reads. [SPEC.md](SPEC.md) lists the choices we made and the few rules we added.

## Issuer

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
app.MapZeroProoflyIssuer().RequireRateLimiting("wallets");
```

`UserRecords` is your class that looks up a user. Then offer the credential to someone who is signed in:

```csharp
var offer = await issuer.CreateOfferAsync(userId, "age_over_18"); // Null if the answer is not yes.
```

`offer.Link` opens their wallet, which collects the credential. Also show them `offer.TransactionCode`, because the wallet asks for it. It stops someone else who gets hold of the link.

**All facts of one issuer must have the same document type.** Ages, such as over 18 and over 65, go together. A fact of your own, such as "club member", needs a second issuer with its own key. A proof does not show which type a credential has, so with one key a person could pass one fact off as the other. The library enforces this.

## Site

```csharp
builder.Services.AddZeroProoflyVerifier("https://shop.example", site =>
{
    site.Trust("ExampleBank", MdocClaim.AgeOver18);
    site.Proofs = services => new MyProofChecker(); // See below.
    if (builder.Environment.IsDevelopment())
    {
        site.UseDevelopmentDefaults();
    }
});

var app = builder.Build();
app.MapZeroProoflyVerifier().RequireRateLimiting("visitors");
app.MapZeroProoflyCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
    Results.Redirect(result.IsValid ? "/wine" : "/sorry")).RequireRateLimiting("visitors");
```

```html
<form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
```

**You choose what checks the proof itself**, by implementing `IZeroKnowledgeProofs`. ZeroProofly checks everything around it: the request, the issuer, the dates and that it is used once. The [interop test](interop/checker/Program.cs) shows how with `Tessio.Verifier.Core.Mdoc.Zk`, which runs on Linux x64 only. In development, use `PretendProofs` from `ZeroProofly.Testing`.

An answer is about 630 KB for one fact and 1.25 MB for two. nginx refuses more than 1 MB unless you raise `client_max_body_size`.

## Try it

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
dotnet run --project samples/Over18
```

It runs an issuer, a shop and a pretend wallet on your computer, with pretend proofs. [samples/Issuer](samples/Issuer) and [samples/Website](samples/Website) are apps to copy.

## Where it came from

The code started as a copy of [Bareproof](https://github.com/magna-nz/bareproof), by the same author. Bareproof signs with ML-DSA-65, which is designed to resist quantum computers, but its proofs show the whole credential. ZeroProofly hides the credential, and uses P-256, which a large quantum computer could break.

[Report a security problem](SECURITY.md) · [MIT licence](LICENSE)
