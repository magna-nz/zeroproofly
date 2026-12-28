# ZeroProofly

.NET libraries that let a person prove one fact, such as being over 18, with a zero-knowledge proof. A verifier learns that the answer is yes and who vouches for it. It does not receive a name, a date of birth, or anything it could recognise the person by.

Built on ISO mdoc, OpenID4VCI, OpenID4VP and Longfellow proofs.

**Preview.** No outside security expert has reviewed it, and it has been tried on only one real phone. Read the [limits](https://github.com/magna-nz/zeroproofly/blob/main/SPEC.md#12-known-limits) first.

## Packages

| Package | Use it for |
|---|---|
| `ZeroProofly.Issuer.AspNetCore` | An ASP.NET Core app that gives credentials to its users |
| `ZeroProofly.Verifier.AspNetCore` | An ASP.NET Core app that asks for a fact and checks the answer |
| `ZeroProofly.Longfellow` | Checking real proofs for a verifier, on Linux x64 |
| `ZeroProofly.EuAge` | Accepting proofs from the EU's age verification app, by trusting the issuers on the EU's signed list |
| `ZeroProofly.EuAge.Issuer` | Giving the EU's age credentials to the EU's age verification app, with a certificate from an authority and wallet attestation |
| `ZeroProofly.Redis` | Shared storage, when an app runs on more than one server |
| `ZeroProofly.Testing` | Testing an issuer or a verifier with a pretend wallet and pretend proofs |
| `ZeroProofly.Issuer`, `ZeroProofly.Verifier`, `ZeroProofly.Core` | Installed by the packages above. Use the first two directly to host them without ASP.NET Core |

They need .NET 10. Use the same version of every ZeroProofly package.

`ZeroProofly.Longfellow` leaves the mathematics to Google's Longfellow code, through the package `Tessio.Verifier.Core.Mdoc.Zk`. We have not reviewed either. [What we know about them](https://magna-nz.github.io/zeroproofly/checking.html#whose).

[Source and samples](https://github.com/magna-nz/zeroproofly) · [Report a security problem](https://github.com/magna-nz/zeroproofly/security/policy) · MIT licence
