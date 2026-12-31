# ZeroProofly.EuAge.Issuer

Lets a ZeroProofly issuer give the EU's age credentials to the EU's age verification app. Install it if you are, or will be, an issuer on the EU's age verification list.

**Preview.** No outside security expert has reviewed it, and it has not been tried with a country's own app. The EU's released reference app, on a real phone, collected credentials from a test issuer, and a verifier accepted one. The app needs the issuer to have a public HTTPS address.

## Use

```csharp
builder.Services.AddZeroProoflyIssuer<Users>("https://id.example", issuer =>
{
    issuer.Facts.Add(Fact.AgeAtLeast(18));
    issuer.ForEuAgeApp();
});
```

With the settings:

| Setting | What it is |
|---|---|
| `ZeroProofly:Issuer:Authority:Key` | The document signing key, 32 bytes in base64. Or set `eu.Key` to sign with a key service |
| `ZeroProofly:Issuer:Authority:Certificate` | The document signing certificate that your authority made for that key, in base64 DER |
| `ZeroProofly:Issuer:Authority:CaCertificate` | The authority's own certificate, in base64 DER, if you have it |
| `ZeroProofly:Issuer:EuAge:TrustedAttesters` | The signing certificate of each wallet provider whose apps may collect credentials, in base64 DER, separated by spaces |
| `ZeroProofly:Issuer:NonceKey` | As for any ZeroProofly issuer |

Offers name the one credential configuration, `EuAgeIssuerOptions.ConfigurationId`:

```csharp
var offer = await issuer.CreateOfferAsync(userId, EuAgeIssuerOptions.ConfigurationId);
```

Show `offer.Link` (`openid-credential-offer://...`) as a QR code or a link, and `offer.TransactionCode`, 6 digits, separately. `offer.LinkFor("https://wallet.example/offer")` gives the same offer for a wallet's own HTTPS address.

## What it turns on

- **The authority's certificate.** Credentials are signed with a document signing certificate from a certificate authority, your own or a qualified provider's, in place of ZeroProofly's weekly self-signed certificates. It is checked when the app starts.
- **The EU's credential.** Document type and namespace `eu.europa.ec.av.1`. Every credential holds `age_over_18` and every other age that you add with `Fact.AgeAtLeast`, each true or false, so that all of them look the same. Only a user who is over 18 gets credentials. With no facts, it offers `age_over_18` alone. At most 10 ages.
- **Batches.** 30 credentials, each for its own device key, as the app asks. They last 3 months, from midnight UTC of the day of issuing. Set `eu.BatchSize` (1 to 100) and `eu.LifetimeMonths` (1 to 3).
- **Wallet attestation.** The app always sends an attestation from its wallet provider with each token request (OAuth 2.0 Attestation-Based Client Authentication), and collects nothing from an issuer that does not ask for one. The token endpoint requires it, signed by one of `TrustedAttesters`, and checks the wallet's proof of its key. The EU asks issuers to accept the apps on the Commission's list of compliant apps. That list is not published yet, so you choose the providers. Add certificates in code with `eu.TrustedAttesters.Add(...)`. An attestation that ends more than 24 hours from now is refused, as the EU allows less than that. `eu.MaxAttestationLifetime` (5 minutes to 366 days) changes it. In each case, 5 minutes more are allowed for a clock that is ahead.
- **A 6-digit transaction code**, the most that the app takes.

Set `eu.RequireWalletAttestation = false` only to test with other wallets. The EU's app then cannot collect credentials, and any wallet can. A warning is logged outside Development.

To test with the EU's reference app, trust [its test wallet provider](https://github.com/magna-nz/zeroproofly/blob/main/design/eu-age-trust.md#which-key-signs-the-apps-attestation). Never do that in production.

[SPEC.md section 6](https://github.com/magna-nz/zeroproofly/blob/main/SPEC.md#issuers-with-an-authoritys-certificate) has the rules.

## What it does not do

- **It does not put you on the EU's list.** A member state's registrar adds your authority. Until then, no verifier that reads the list trusts your credentials.
- **It does not check the user's age** at level substantial or high, as the EU asks. Your `IAttributeSource` says who is over 18.
- **It does not check key attestations**, which say that a device key is kept in hardware. It asks for plain JWT proofs, which the app sends.
- **The EU's own `av-vci://` link.** The app does not register it.
