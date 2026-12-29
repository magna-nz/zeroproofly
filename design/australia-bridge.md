# Design: a bridge for online age checks in Australia

Status: **a proposal. Nothing is built.** Written 29 December 2026. The parts about law are our reading, not legal advice.

## In short

- **It can be done with what ZeroProofly has now.** A trusted service checks a person's age once and puts an "over 18" credential in their wallet. Websites then ask for a zero-knowledge proof.
- **What is missing is an issuer that Australian websites would trust.** That is an agreement between companies, not code.
- **There is already a strong alternative.** ConnectID lets some banks answer "over 18?" online, with no new app. A bridge has to be better than that for somebody.
- **Our advice:** build a demo with made-up people, and use it to ask possible issuers and websites. Do not build a product until one issuer and one website want it.

## The idea in plain words

Think of a wristband at a festival. Staff check your ID once at the gate and give you a wristband. After that, each bar looks only at the wristband. The bars never see your ID, and the gate does not hear what you drink.

The bridge does this for websites:

1. **The gate.** Alice shows a trusted company that she is over 18, once. Her bank could confirm it.
2. **The wristband.** The company puts a digital "over 18" in the wallet app on her phone.
3. **The bar.** A website asks "over 18?". Alice approves with her fingerprint, and her phone sends a proof.

It is better than a wristband in one way: each proof looks new, so two websites cannot tell that they met the same Alice.

It is called a bridge because it joins two things that do not meet today: the age checks that Australia already has, such as banks and digital licences, and private proofs on websites. ZeroProofly would supply the software for the company in step 1 and the website in step 3. It would not be the company, and it does not make the wallet.

## The goal

An adult in Australia proves to a website that they are over 18. The website learns that, and which issuer vouches for it. It does not learn who they are. The issuer does not learn which websites they visit, and two websites cannot tell that they met the same person.

Not goals: a new wallet, a replacement for driver licences, or checks for people who have no way to show their age.

## What Australia has now

| What | State | Use for us |
|---|---|---|
| **Digital driver licences** | [Queensland's](https://www.qld.gov.au/digital-licence/about) follows ISO 18013-5, and can show just a photo and "over 18". New South Wales is [testing an upgraded one](https://www.biometricupdate.com/202610/nsw-to-upgrade-digital-drivers-licenses-to-enable-proof-of-age-with-selective-disclosure), with a rollout planned for 2027 | Made for showing in person. We have not confirmed that any state's app answers websites, and found none that makes zero-knowledge proofs |
| **Austroads' [Digital Trust Service](https://dts.gov.au/)** | Being developed | Would tell a reader which licence issuers are genuine |
| **ConnectID** | [Live for age checks](https://www.biometricupdate.com/202610/yoti-adds-connectid-bank-verification-to-its-age-assurance-product-in-australia), with Snapchat and Reddit among its users | A bank answers yes or no, for [over 16, 18, 21 and other ages](https://docs.trinsic.id/docs/australia-connect-id) |
| **myID and the government's Digital ID system** | Private companies [can apply to join since 1 December 2026](https://www.digitalidsystem.gov.au/news/private-sector-expansion-from-1-december-2026). Fees are not settled | A possible source for the first check |
| **A national age app like the EU's** | We found none | |

### What the rules ask for

**For material restricted to adults**, eSafety's [guidance of September 2026](https://www.esafety.gov.au/sites/default/files/2026-09/Online-Safety-Codes-and-Standards-Regulatory-Guidance-September2026.pdf), Appendix F, helps the idea:

- "Digital identity wallets or systems" are on its list of examples of appropriate checks.
- A service may rely on a check by another party, confirmed by an age signal, if that party's own check was appropriate.
- It asks services to consider wallets and zero-knowledge proofs as they improve their checks.
- It requires no particular technology, and recommends no provider.

It also asks for things that a bridge must answer:

- Reasonable steps against getting round the check. Its examples include relying on another person who was checked, and used phones that still hold the last owner's credentials.
- Testing, and preferably an independent audit or certificate.
- A choice of methods. Government ID as the only one is unlikely to be fair enough.

**For social media, where the age is 16**, the [Act](https://www.legislation.gov.au/C2024A00127/asmade/2024-12-10/text/original/epub/OEBPS/document_1/document_1.html) adds two limits. We read it as it was passed in 2024, not with later changes:

- Section 63DB: a platform may not collect government ID, or use an accredited Digital ID service, unless it also offers a reasonable alternative.
- Section 63F: whoever holds personal information collected for this check must destroy it after using it for that purpose.

**So start with over 18.** It has fewer legal limits, and ZeroProofly's examples already use it.

## Ways to do it

| Way | Verdict |
|---|---|
| **A. Check once, then issue a credential of our own kind** | **Recommended.** Uses today's issuer, wallet and verifier. Needs a trusted issuer |
| **B. The website asks the licence app directly** | Best in the long run, if states support it. Today we have not confirmed online support. Without zero-knowledge proofs, the licence's signature could also let websites match a person. Our verifier would refuse it |
| **C. The website reads a licence through the computer's camera and Bluetooth** | No. In-person licence checks are not tied to a website, so a scammer could pass one on. It also fails when the person browses on the phone that holds the licence |
| **D. The website uses ConnectID directly** | Works today, and is the simplest for most websites. The bank takes part in every check |

### Is A better than ConnectID?

Only in some ways:

| | ConnectID directly | The bridge |
|---|---|---|
| New app for the person | No | **Yes, a wallet** |
| Works today | Yes | No |
| Who takes part in each check | The person's bank, and ConnectID [is told that a check happened](https://auth0.com/blog/connectid-for-auth0-powered-by-persona/) | Only the wallet and the website |
| What the bank records | At Westpac, the service that asked and the date, for every check | The issuer, once |
| If the bank's service is down | No check | Works until the credential expires |
| Sources | The banks that take part | Banks, licences, a shop counter |

**What the bank records is the main difference.** [Westpac's terms](https://www.westpac.com.au/about-westpac/innovation/connectID-your-digital-identity/connectID-customer-terms-and-conditions/) say that it keeps a record of each request, even one that is not completed, with the identity of the "Service Provider", the date, and the types of data shared. We have not read the other banks' terms.

One thing is still open. Many websites use ConnectID through an age-check company, such as Yoti or Persona. The bank's record may then name that company and not the website, which would make the advantage smaller. This is the first thing to find out.

## The flow

**Once, to collect:**

1. The person goes to the issuer, on its website or at a counter.
2. The issuer checks their age, in one of the ways below.
3. The issuer shows a link or QR code, and an 8-digit code. The person's wallet collects the credential, which says only "over 18".
4. The issuer keeps as little as it can.

**Each time, to prove:**

1. A website asks "over 18?", and names the issuers that it trusts.
2. The wallet asks its owner, and makes a new proof.
3. The website checks the proof. The issuer is not contacted.

ZeroProofly already does the collecting (step 3) and all of the proving, with wallets built with [Multipaz](https://github.com/openwallet-foundation/multipaz).

### How the issuer checks the age

| Check | Good | Bad |
|---|---|---|
| **The issuer is a bank**, and already knows | Strongest. No new check | Needs a bank to run it |
| **ConnectID**, asking only "over 18?" | The issuer never learns a name or birth date | Needs a contract. We do not know if its terms allow a new credential to be made from an answer |
| **A digital licence, read at a counter** | Staff see the person. The reader can ask for "over 18" and the photo only | Needs a reader, staff and Austroads' list. ZeroProofly has no licence reader |
| **An age-check company's own check** | They already do this for websites | Often collects photos or documents |

## Who could issue

| Issuer | Fit |
|---|---|
| **An age-check company already used in Australia** | **Ask first.** It has the checks, the websites as customers and a reason to add a private option |
| **A bank, or ConnectID itself** | Most trusted. Slow to persuade, and it may see no need |
| **A shop, club or post office network** | Good for people who do not bank online. Needs training and equipment |
| **A state government** | Would do better to add zero-knowledge proofs to its own licence app |
| **The ZeroProofly project** | **No.** An issuer answers for mistakes and for personal information. A library's maintainers should not |

## What ZeroProofly has, and what it lacks

| Piece | State |
|---|---|
| Issue "over 18" from a birth date, prove it, check it | Works. Real proofs are checked only on Linux x64 |
| Issue it from a plain yes, as ConnectID gives | **Needs a choice, below** |
| Trust several issuers | Works, with [signed trust lists](https://magna-nz.github.io/zeroproofly/trust.html). Somebody must run the list |
| Read a digital licence | Not here. Another product does it |
| Check that the wallet is genuine, for our own kind of issuer | **Missing.** Only issuers for the EU's app check it |
| iPhones | **Not tested** |
| An outside security review | **Not done.** Needed before real people use this |

**Issuing from a plain yes.** `Fact.AgeAtLeast(18)` needs a birth date, and ConnectID's yes has none. Never make up a birth date to fit. There are two honest ways:

1. **A fact of the issuer's own**, such as `au_over_18_v1` in its own document type, with the rule `IsTrue`. Works with today's code, and our interop test covers facts of this kind. Websites must ask for this fact by name.
2. **Let the age fact accept a confirmed yes.** Websites would then ask one question for every issuer. This changes what the published rule means, so it needs a change to `SPEC.md`.

Use the first for a demo. Decide on the second only if an issuer wants it.

## Privacy

| Who | Learns | Does not learn |
|---|---|---|
| Source, such as a bank | That the person asked this issuer for a check | Which websites they visit later |
| Issuer | What its check shows, and when the person collected | Which websites they visit |
| Website | Over 18, the issuer, the time | Name, birth date, or that another website met the same person |
| Wallet | Everything that it does | |

Four things can weaken this:

- **A small issuer.** The website sees which issuer vouches. If it has 50 users, that says a lot.
- **Timing.** Someone who collects a credential and uses it a minute later can be matched by an issuer and a website that compare notes.
- **Refills.** To renew without a new check, the issuer must remember that a user is over 18. It can keep a random ID and a yes, and no name. Without refills it can keep less, but the person must be checked again every 2 to 3 weeks.
- **IP addresses, cookies and accounts** still identify people.

## Risks

| Risk | What helps | What remains |
|---|---|---|
| **An adult lends or sells their credential** | A wallet that asks for a fingerprint or face each time. Short lifetimes. A limit on collections for each person | A willing adult can still help a child. Because proofs cannot be matched, nobody sees that one credential is used by many. **This is the hardest question that eSafety would ask** |
| **A child uses a parent's phone, or an old one** | The same fingerprint or face check. Remove credentials before passing on a phone | Children whose fingerprint is on the phone |
| **The wrong person collects** | Offer it only in a session that the person has just signed in to, with the 8-digit code. At a counter, compare the photo | Stolen bank logins |
| **A fake wallet copies the key** | Check that the wallet is genuine | Missing today, as above |
| **A proof is passed on from another device** | Prefer the same device. `RelayProtected` says which it was | A QR code shown to somebody else |
| **The issuer's key is stolen** | A key service, and certificates that are replaced on schedule | False proofs until websites stop trusting it |
| **A credential was issued by mistake** | Stop refills | It works until it expires: 2 to 3 weeks by default |

A website cannot use some of the steps in eSafety's examples, such as spotting one credential in many places, without giving up the privacy that is the point of this. That needs a talk with eSafety, not a workaround.

## A small pilot

1. **Demo, with made-up people.** One issuer that takes a pretend yes, one website, a real wallet on an Android phone. *Done when* a person collects once and proves twice, and the issuer's log shows no contact at the second proof.
2. **Ask.** Show it to one age-check company, ConnectID and one website that must check ages. *Go on only if* an issuer and a website both say that they would try it.
3. **Before real people:** an outside security review, a privacy impact assessment, legal advice, a genuine-wallet check and tests on iPhones.
4. **A closed trial** with adults who agreed to it, beside the website's present checks and not in place of them.

**Stop if** banks' records never name the website, and websites are happy with ConnectID. Or if states add zero-knowledge proofs to their licence apps: then help with way B.

## Questions for others

| Question | Who |
|---|---|
| When a website uses an age-check company, does the bank's record name the website or that company? Do the terms allow a credential to be made from an answer? | ConnectID |
| Is a proof from a credential issued days earlier an acceptable age signal? What would be enough against lending, if proofs cannot be matched? | eSafety |
| If the first check used government ID or an accredited service, does section 63DB count the later proof as using it? | eSafety, and a lawyer |
| May an issuer keep a yes for refills, given section 63F? | The privacy regulator (OAIC), and a lawyer |
| Do the Digital ID Act's rules limit passing on an answer from an accredited provider? | The Digital ID regulator (ACCC), and a lawyer |
| Who may use the Digital Trust Service, and will it cover online checks? | Austroads |
| Will any state's licence app answer websites, or make zero-knowledge proofs? | Queensland, New South Wales |

Where to ask:

- **ConnectID first**, on its [contact page](https://connectid.com.au/faq-contact/). Its answers decide whether this is worth building.
- **eSafety**, at codes@eSafety.gov.au, the address in its guidance. It gives general guidance, not legal advice.
- **Austroads**, through the [Digital Trust Service](https://dts.gov.au/), only if we want to read licences.

## What we did not check

- ConnectID's own documents. Its website refuses automated reading, so the facts here come from companies that connect to it, and from news.
- The Digital ID Act's rules in detail, and changes to the Online Safety Act since 2024.
- Which wallet Australians would accept, and what any of this would cost.
