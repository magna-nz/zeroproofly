# Design: a verifier service in a container

Status: **built, and in releases from 0.4.0.** Stages 1 to 4 of [the order below](#the-order-to-build-it-in) are done: the hand-over, in `ZeroProofly.Verifier.AspNetCore`, the program, in `service/ZeroProofly.Service`, the container with its example, and the API file. After them came a starter for real visitors, six pages of docs, the README's part, and a job that publishes the image at a release. That job first ran for 0.4.0, on 30 December 2026, and [the image](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier) is published. They are under [the last heading](#the-starter-the-images-release-and-the-docs-pages-30-december-2026). [service/README.md](../service/README.md) says how to use what is built. What was decided on the way is under [Decisions made while building](#decisions-made-while-building). Written 30 December 2026. [SPEC.md section 14](../SPEC.md#14-a-verifier-that-runs-beside-the-app) has the rules for handing a result to the site. This note has everything else: the image, its settings, how to host it, and the order to build it in. Where the two differ, the SPEC is right.

## In short

- **What it is:** the verifier we already have, run as a program of its own beside a site in any language. The site adds a form, a script tag and one route.
- **Why not a second library:** a port to another language means writing the security logic again, and having it reviewed again. A container reaches every language with the code that is tested now.
- **One part is new and matters for security:** handing the result from the service to the site. SPEC section 14 says how.
- **It is served under the site's own address.** The site's proxy sends a few paths to the service. A separate address does not work, because the verifier ties a check to one origin.
- **Linux x64 only**, like the proof checker.

## The picture

```
 browser, wallet
       │ HTTPS
       ▼
   the site's proxy  (TLS, https://shop.example, body limit 2 MB)
       ├── /zeroproofly/*, /age-check/*  ──►  service :8080  (public)
       └── everything else  ──►  the site  ──►  service :8081  (private)
                                                    │
                                                    ├──►  Redis or Valkey
                                                    └──►  the EU's list (only if it is trusted)
```

## What a site's developer does

1. Runs the service and Redis, and sends `/zeroproofly/*` and each check's path to the service's public port.
2. Puts the form and the script tag on the page, the same as [the sample shop](../samples/Website/Program.cs) does.
3. Adds one route, the check's return path. It asks the service's private port for the result, and keeps the answer in the site's own session.

## Decisions

The first three are defaults. The owner has not confirmed them yet.

| Decision | Choice | Why |
|---|---|---|
| Is the image published? | Yes, to `ghcr.io/magna-nz/zeroproofly-verifier` | It has to be easy. The cost is a rebuild on a schedule, for security fixes in the base image |
| Where does the hand-over code live? | In `ZeroProofly.Verifier.AspNetCore` | It needs that package's own reader for the session cookie, and gets its tests. A .NET site with a separate front end can use it too. It adds public API |
| Names | Folder `service/`, image `zeroproofly-verifier` | |
| Other addresses than the site's own | Not offered | The session cookie, the `Sec-Fetch-Site` checks and the origin in the transcripts all need one origin |
| A QR code for another device | Not offered at first | `MapZeroProoflyCheck` is for the same device. Nothing here waits for a phone |
| Which listener a call came in on | Decided by the connection's local port | The `Host` header comes from the caller, so it proves nothing |
| The API file | Written by hand, with a test that keeps it true | One address. The SPEC is the source, not the code |
| Swagger UI in the image | No | It is more code that strangers could reach, for one address |

## The image

| Item | Plan |
|---|---|
| Name and tags | `ghcr.io/magna-nz/zeroproofly-verifier`, with the exact version. No `latest` while this is a preview |
| Base | `mcr.microsoft.com/dotnet/aspnet:10.0-noble`, by digest. The "chiseled" and Alpine images lack what the proof checker needs |
| Platform | `linux/amd64` only |
| Ports | 8080 public and 8081 private, both plain HTTP. TLS ends at the proxy |
| State | None. Everything is in Redis, so there are no volumes |
| User | Not root. A read-only file system is the goal |
| Logs | Standard output. Never a code, a token, a session or a secret |
| Licences | Ours, and the notices of what is inside, such as the proof checker |

One entry point, with these commands:

| Command | What it does |
|---|---|
| none | Runs the service |
| `health` | Calls its own health check, and ends with 0 or 1. The base image has no `curl` |
| `new-key <host>` | Prints a key and its certificate, as `NewKey.ForVerifierAsync` does. People without .NET cannot run the C# in the docs |
| `check` | Reads the settings, says which one is wrong, and ends |

## Settings

Environment variables, with two underscores for each colon. A secret can also be a file in a folder that is mounted into the container. From 1.0, only a new major version may change these names. [Versions](https://magna-nz.github.io/zeroproofly/status.html#versions) says what else it covers, and `StableNamesTests` fails if one is gone.

| Setting | What it is |
|---|---|
| `ZeroProofly__Verifier__Key` | Exists. Secret. Signs requests |
| `ZeroProofly__Verifier__Certificate` | Exists. Names the host |
| `ZeroProofly__Verifier__Issuers__<name>` | Exists. The text from each issuer |
| `ZeroProofly__Service__Address` | The site's public address, such as `https://shop.example` |
| `ZeroProofly__Service__Secret` | Secret. What the site sends to the private port. 32 random bytes or more, in base64. Two with a space between them, while one is replaced |
| `ZeroProofly__Service__Redis` | Where the store is. Required outside development |
| `ZeroProofly__Service__Proxies` | The addresses that may say who a visitor is. Without it, every visitor would share one rate limit |
| `ZeroProofly__Service__Checks__<name>__Path` | Such as `/age-check` |
| `ZeroProofly__Service__Checks__<name>__Return` | A page of the site, such as `/age-checked` |
| `ZeroProofly__Service__Checks__<name>__Fact` | Such as `age_over_18`. A fact of your own needs its document type and namespace too |
| `ZeroProofly__Service__Trust__<name>` | The facts that this issuer is trusted for. Today that is in code, in `VerifierSetup.Trust` |
| `ZeroProofly__Service__EuAgeList` | `off`, `live` or `test`. Trusts the issuers on the EU's list, with `ZeroProofly.EuAge` |
| `ZeroProofly__Service__ChecksAtOnce` | How many proofs are checked at the same time. Usually not set |
| `ZeroProofly__Service__Limits__*` | Calls a minute for each visitor and each network. The sample's numbers are the defaults: 60 and 600 |

- A missing or wrong setting stops the service when it starts, and the error names the setting. The library already does this for keys.
- With `ASPNETCORE_ENVIRONMENT=Development` it uses pretend proofs, throwaway keys and storage in memory, so that it can be tried without a phone. The library refuses these anywhere else.

## Size and health

A proof check needs up to 200 MB of memory, and one processor for about 0.3 seconds. The number that run at once comes from the memory limit and the processors, as `LongfellowProofs` works it out:

| Limit | At once |
|---|---|
| 1 GiB, 2 processors | 1 |
| 2 GiB, 4 processors | 3 |
| 4 GiB, 8 processors | 7 |

- **At least 1 GiB and 2 processors. Always set a memory limit.** If the memory runs out during a check, the proof checker ends the whole program.
- **Starting takes time.** The service checks a stored proof first. That took 5 seconds on a slow system, and it gives up after a minute. Allow a minute before the first health check counts.
- **Health** is `/health` on the private port only. It covers the keys, the store, the trusted issuers and the proof checker.
- **More than one** can run, with one Redis between them.

## Hosting it

- **The easy way:** Docker Compose on one x64 server, with Caddy for TLS, the site, the service and Redis. This is the example we ship.
- **Kubernetes:** two or more on amd64 nodes, a path rule to port 8080, a network policy that lets only the site reach port 8081, secrets as files, and a memory request equal to the limit.
- **What any host must give:** Linux x64, two ports with one of them private, paths sent by the proxy under the site's own address, a body limit of 2 MB, and the right time.
- **Redis** 6.2 or later, or Valkey, with `noeviction`, persistence, TLS and a password. The store refuses another eviction policy.
- **Not ARM servers.** On an Apple computer the image runs emulated. A check took 300 to 550 ms that way on an M4 Pro, says [the interop test](../interop/README.md).
- **One service for one site.** Two sites need two.

## The API file

- `service/openapi.yaml`, OpenAPI 3.1, written by hand. It has what a site's code calls: `POST /zeroproofly/result` and `GET /health`.
- The service gives the same file on the private port.
- A test checks real replies against it, and that the private port has these addresses and no others.
- The public addresses are for browsers and wallets. They go in a table for whoever sets up the proxy, not in this file.

## Where it goes

```
service/
  README.md
  Dockerfile
  openapi.yaml
  ZeroProofly.Service/        the program. Not a NuGet package
  examples/
    compose.yaml
    Caddyfile
    nginx.conf
    shop/                     a small shop in PHP, in one file
tests/ZeroProofly.Service.Tests/
```

## Docs and README

- **Docs:** a new group in the menu, "The verifier service", between Guides and Reference. Four pages: Try it, Settings, Hosting it, The API. Every page has the same menu, so all of them change. [The docs check](../.github/scripts/check-docs.py) knows five languages for code, so PHP and YAML need adding.
- **README:** it stays about .NET first. A short part, "Not on .NET?", comes after "Add it to your app", with one `docker run` line and a link. Not before the service has passed with a real wallet, as [STATUS.md](../STATUS.md) asks of everything.

## The order to build it in

Each stage ends with its tests passing, and with one commit.

| Stage | What | Done when |
|---|---|---|
| 1 | **The hand-over, in `ZeroProofly.Verifier.AspNetCore`.** A check that sends the browser to a return path with a code, and the address that gives the result | Each rule that SPEC section 14 puts on the service has a test that fails without it. The attack tests cover a code used twice, a code in another browser, a code at another check, a wrong secret, and the address called on the public port |
| 2 | **The program, in `service/ZeroProofly.Service`.** Settings, rate limits, the proxy's headers, health, and the four commands | It runs from settings alone. A wrong setting is named. A test takes a pretend wallet through a whole check, on both ports |
| 3 | **The container.** The Dockerfile, the Compose example with a shop in PHP, and a job in CI | The image builds from a new clone. A test drives the example to a yes, with no phone. Started with real settings, the image becomes healthy, which shows that the proof checker works inside it |
| 4 | **The API file**, and STATUS.md | The test in "The API file" passes. STATUS.md says what was built, how it was checked, and what is left |
| 5 | **The docs**, and the SPEC | The new pages pass the docs check. Section 14 is no longer marked as proposed. Sections 10 and 12 say what changed |
| 6 | **The README, and publishing the image** | Only when the owner says so, because it publishes something |

## What the build must get right

- **The private address must not answer on the public port.** Tell the two apart by the connection's local port. Never by the `Host` header.
- **Read the session cookie with the library's own reader.** It takes only the exact name `__Host-zeroproofly`. A copy that ignores letter case could read a cookie that a subdomain set.
- **The return path comes from the settings only.** Never from the form, or anything else in a request.
- **The secret is compared in constant time**, and never logged.
- **A wrong code, session or check leaves an unread result in place.** Otherwise a stranger could use up someone's result.
- **The program is not a package.** It has `IsPackable` set to false, as the samples do, so `dotnet pack` and the package check stay as they are.
- **The development defaults work only in development.** The library enforces this. Do not go around it.

## Not known yet

- ~~Whether the image can run without root, on a read-only file system.~~ It can. A test of stage 3 starts it that way, and the proof checker checks a stored proof.
- **Hosts that give a container one port.** The private address needs a second one.
- **The setting names.** They are proposals.
- **Whether a site's developers find one route easy enough.** Nobody outside the project has tried it.

## Decisions made while building

Where this note or the SPEC left a choice, this is what was chosen, and why.

### Stage 1: the hand-over

- **Three new public names, and no more.** `MapZeroProoflyHandOver(path, fact or policy, returnPath, browserApi)` maps a check, `MapZeroProoflyResult(options)` maps the address for the app's server, and `HandOverOptions` holds the private port and the secrets. The options are given in code, not read from settings by the library, because the service reads its own settings and can then name the one that is wrong.
- **The hand-over uses the verifier's own store.** So with Redis, any instance can give a result that another one saved. Its keys start with `zeroproofly-handover` and the site's host, inside the hash.
- **A check with a hand-over has a fixed path.** No part such as `{id}`, no `/` at the end, and not under `/zeroproofly`. The app names the check by this exact text, so one path has to be one check.
- **Each check has its own return path, and no check is under another.** Two checks that came back to one page would leave the app unable to say which check a code is for, which is the one thing the check's path in the hash is there to stop. A check also cannot be over another check's return path, because the proxy sends everything under a check's path to the service.
- **Paths hold only visible ASCII.** The SPEC named `?`, `#`, `\` and control characters. A space or a letter outside ASCII would have to be changed before it can go in a `Location` header, and then the app and the service could disagree about the text. Write such a path with `%` in the settings. [Changed later](#after-an-independent-check-of-stages-1-to-4): every `%` is refused.
- **Paths are compared without regard to letter case**, as ASP.NET Core matches addresses. The check's name in the hash is still the exact text from the settings.
- **A wrong content type, a body over 1 KiB and a slow body all get `400`.** The SPEC says "`400` to anything else", so the address does not also answer `413`, `415` or `408`.
- **Any method but `POST` gets `405` on the private port.** On the public port every method gets the same `404` as an address that does not exist.
- **While the store cannot be reached, the app gets `503`** with `{"error":"temporarily_unavailable"}`, and the result stays. [Changed later](#after-an-independent-check-of-stages-1-to-4): it stays in all cases but one. A `200` that said `NotAnswered` would have told the app that the visitor failed.
- **A result that cannot be saved sends the visitor back with no code.** The proof was used up when it was read, so there is nothing to try again with. The app then gets `NotAnswered` and shows its own page, which is better than an error page from the service.
- **The refusals are small JSON:** `{"error":"invalid_token"}` with `WWW-Authenticate: Bearer` for `401`, and `{"error":"invalid_request"}` for `400`. The names are the ones OAuth uses, which a developer may know.
- **Only hashes of the secrets are kept in memory.** What the app's server sends is hashed, and compared with each of them in constant time, every one each time. So the time taken says nothing about a secret, its length, or which of the two matched.
- **A secret is standard base64 with no white space.** The decoder would skip a line end, and the app's server would then send a text that is not the one in the settings. The service takes a line end off a secret that it reads from a file.
- **`Authorization` given twice counts as no secret.** One proxy or library may read the first and another the last.
- **A result is saved for a failed check and for `NotAnswered` too**, as the SPEC says. So the app always gets a code when the browser has a session, and cannot tell from the address alone how the check went. [Changed later](#after-an-independent-check-of-stages-1-to-4): `NotAnswered` is not saved.
- **The attack tests for the hand-over are in `tests/ZeroProofly.AspNetCore.Tests/HandOverAttackTests.cs`**, not in `tests/ZeroProofly.Attacks.Tests`. Each one needs a web server with two listeners, and that project has no web server.
- **`--minimum-expected-tests` goes up by the number of tests added**, in `ci.yml` and in `macos.yml`, as it did for earlier changes.

### Stage 2: the program

**Settings**

- **Names that this note did not have.** `ZeroProofly__Service__PublicPort` and `PrivatePort` (8080 and 8081), `Limits__Visitor` and `Limits__Network` (60 and 600), `Checks__<name>__DocType` and `Namespace` for a fact of one's own, and `SecretsFolder`.
- **A name that is not known is refused**, under `ZeroProofly:Service`, under `Limits` and in each check. A setting that is spelled wrong would otherwise be left out without a word, and a rate limit or a proxy that was meant would not be there.
- **Development leaves out only the store and the key.** The address, the secret, the checks and what is trusted are asked for in development too, so that what is tried is what will run. Half a key, with no certificate or the other way round, is refused anywhere.
- **A fact with no document type is an age**, `age_over_01` to `age_over_99`, in the EU's age document. Anything else needs both `DocType` and `Namespace`. The names are 1 to 128 visible ASCII characters.
- **`Trust__<name>` lists facts by their last part**, such as `age_over_18`, with spaces or commas between them. Each must be one that a check asks for, so that a slip of the pen trusts nothing. An issuer's text with no `Trust` for it is refused, and so is a check whose fact nobody is trusted for. [Changed later](#after-an-independent-check-of-stages-1-to-4): a last part that two facts share is refused, and a fact can be named in full.
- **`EuAgeList` trusts the EU's issuers only for the ages that a check asks for.** With no age check it is refused.
- **The browser's API is on for every check.** A site that does not load the script loses nothing, and wallets that need the API work.
- **`Proxies` takes addresses and networks, never host names.** A name is looked up at one moment, and the answer can change or fail. So the Compose example gives its proxy a fixed address. A network must be written from its start: .NET reads `10.0.0.5/8` as all of `10.0.0.0/8`, which is refused here. Every address, `/0`, is refused. [Changed later](#after-an-independent-check-of-stages-1-to-4): so is far less than every address.
- **Only `X-Forwarded-For` is read**, and only from a named proxy. Several named proxies in a row are followed back to the first address that is not one. ASP.NET Core's own setting `ForwardedHeaders_Enabled`, which believes the header from anyone, changes nothing here: a test found that it did, and the service now sets these options last. [Changed later](#after-an-independent-check-of-stages-1-to-4): the service reads the header itself.
- **A secret can be a file.** `SecretsFolder` names a folder, and `/run/secrets` is used if it is there. Each file is named as the environment variable is, and a file is used before a variable of the same name.
- **The Redis setting is the text that StackExchange.Redis reads.** A text that cannot be read is refused without showing it or the reason, as either could hold the password. The service does not wait for Redis to start: until Redis answers, the health check says no.

**The two ports**

- **An address exists on one port only.** The result and health are marked as private, and exist on the private port. Everything else exists on the public port. The port is read from the connection after the address is matched, and on the wrong port the reply is the same `404` as for an address that nobody has. So a proxy that sent one path too many to the private port would still open nothing that has no rate limit.
- **Both ports listen on every address**, with plain HTTP, as a container needs. The `Server` header is off. No body over 2 MB is read, which is the limit that the proxy should have too.
- **The rate limits are the sample's:** for each IPv4 address or IPv6 /64, and for each IPv6 /48. They are on every public address and on none of the private ones.
- **Health says only what is healthy:** `{"status":"Healthy","checks":{"zeroproofly-verifier":"Healthy","zeroproofly-longfellow":"Healthy"}}`, with `200`, or `503` if a part is not. No reason is given, as one could hold an address.
- **A failure that nothing else answers** gives `503` with a line of text if the store could not be reached, and `500` otherwise. The log gets the kind of failure and where it was, not its message, which another library wrote. No page of errors is shown, in development either.

**The commands**

- **They end with 0 if it went well, 1 if the service cannot start or is not healthy, and 2 if the command was not understood.** A word that is not a command is not taken for a setting.
- **`check` needs no network.** It does not listen, uses no store and does not fetch the EU's list. It does read the key, the certificate and each issuer's text, and outside development it loads the proof checker, so it fails wherever the service would.
- **`health` asks `127.0.0.1` on the private port**, which it reads from `ZeroProofly__Service__PrivatePort` or the command line, and gives up after 20 seconds.
- **`new-key` prints lines for an env file:** comments that start with `#`, and the two settings. With `--replacement` after the host it makes a key that starts on a later Monday, to put after the one in use.
- **The program is named `zeroproofly-verifier`.** Its log starts at the level Information, and ASP.NET Core's at Warning, so that calls are not logged one by one. `Logging__LogLevel__Default` changes it.

**Tests**

- **They are in `tests/ZeroProofly.Service.Tests`.** The service runs in the test's own process, in development, with pretend proofs, because the proof checker loads on Linux x64 only. Every setting is given as it is for real: a key from `new-key`, a secret, and the text of an issuer that runs in a web server of its own. What stands in for the site's proxy takes TLS off and passes the bytes on.
- **The attacks on the program are in `ServiceAttackTests`:** the wrong port, a spoofed `Host`, and a forwarded header from an address that is not a named proxy. The attacks on the hand-over stay in `HandOverAttackTests`, beside the library.
- **`RedisTests` need `ZEROPROOFLY_REDIS`, and `ProxyTests` need Docker and `ZEROPROOFLY_NGINX`**, as the library's own tests of that kind do. Without them they are skipped. The new CI job `service` sets both and fails if a test was skipped.
- **In the nginx tests a header stands in for the visitor's address.** Every call there comes from one computer, so nginx's `realip` module is told to take the address from `X-Test-Visitor`. What nginx then puts into `X-Forwarded-For` is its own doing.
- **Each rule was broken on purpose once**, to see that a test fails. The list is in the report of this stage, not in the repository.

### Stage 3: the container

**The image**

- **It is built in two parts.** The first runs on the platform of the computer that builds, and publishes for Linux x64. The second is `mcr.microsoft.com/dotnet/aspnet:10.0-noble`. Both base images are named by digest. So nothing is compiled under emulation, and the build takes about half a minute on an Apple computer.
- **A build for another platform stops with a message.** On a computer that is not x64, `docker build` needs `--platform linux/amd64`. Writing the platform into the Dockerfile instead made an image that Docker on an Apple computer then could not find by that platform.
- **The program needs .NET from the base image.** It is not trimmed and not compiled ahead of time, because the libraries are not tested that way.
- **It runs as the base image's user `app`, not root, and needs nothing that it can write to.** `ImageTests` start it on a read-only file system, with every capability dropped and `no-new-privileges`, and it becomes healthy with the real proof checker. That answers the first question under "Not known yet".
- **The health check is in the image:** the `health` command, every 30 seconds, and every 3 seconds in the first 90, which do not count against it. It gives up after 25 seconds, and the command itself after 20.
- **Nothing in the image says development.** It holds the pretend proofs of `ZeroProofly.Testing`, because the example needs them, and they work only when the site sets `ASPNETCORE_ENVIRONMENT` to `Development`. A test starts the image with too little for real visitors, and it does not start.
- **`ASPNETCORE_HTTP_PORTS` is empty.** The base image sets it to 8080, and the service has two ports of its own, so ASP.NET Core would warn at each start.
- **The licences are in `/app/licenses`:** ours, a list of every NuGet package inside with its licence, and each package's own licence and notice files where it has them. The proof checker's are among them. .NET itself comes with the base image.
- **What is sent to the build is in `service/Dockerfile.dockerignore`**, beside the Dockerfile, so that the repository needs no such file at its top.
- **No name, tag or label for publishing yet.** That is stage 6.

**The example**

- **It runs in development**, at `https://localhost:8443`, with Caddy's own certificate. The proofs are pretend and the key is a throwaway one, so it starts with nothing but a secret. No wallet on a phone can answer it. It shows how the parts fit, and a test drives it.
- **It trusts the EU's test issuers**, because a check needs someone to trust, and that is the one choice that needs no text from an issuer. So it fetches the EU's list when it starts. The test gives it a bank of its own instead, and needs no network.
- **The secret is not in any file.** Compose stops with a line that says how to make one. So nobody runs it with a secret that everyone knows.
- **The network has a fixed range, and Caddy a fixed address in it,** because `Proxies` takes addresses. The other containers get theirs from the upper half, after a first run in which the shop took Caddy's.
- **Caddy sends on `/zeroproofly/*`, `/age-check` and `/age-check/*`.** Not `/age-check*`, which would take the shop's `/age-checked`. It has no body limit: Caddy has none of its own, and one of 2 MB never came first in a test, as the service refuses a larger body by the size that it is told.
- **`nginx.conf` is one `server` block.** The nginx tests of stage 2 now read this file, and change only where things are. Here the body limit is needed: nginx allows a megabyte unless told.
- **The shop is one file of PHP,** run by PHP's own web server as the user `nobody`. It reads the session cookie from the `Cookie` header by its exact name, not from PHP's own list, which decodes values and has changed characters in names. It keeps a yes in its own session and takes a new session id for it. A yes that it has is not asked for again, so the same address opened twice does not turn it into a no.
- **Redis has no password and keeps nothing on disk here.** Only the example's network reaches it. The README of stage 4 says what a real one needs.
- **The service may use 1 GiB.** The proof checker works out from the limit how many proofs it checks at once.

**Tests**

- **`ExampleTests` start the example with Compose, with its files as they are.** A second Compose file changes three things: the image is the one that was built, the port is a free one, and a bank of the test's own is trusted in place of the EU's list. A pretend wallet then takes a visitor to a yes through the shop, with a link and through the browser's API. The test believes only Caddy's own authority, which it reads from the container.
- **The rate limit behind Caddy is tested from inside the example's network.** Every call from the test's computer comes from one address. So containers with addresses of their own make the calls.
- **`ImageTests` start the image by itself, not in development,** with a key from its own `new-key`, a real Redis and a bank's text. It becomes healthy, which needs the real proof checker to check a stored proof. Its `check` command accepts the same settings.
- **No test shows a yes outside development.** That needs a real proof, and so a real wallet. The pretend wallet reads the signed request, checks it, and then stops, because the request does not allow pretend proofs. The test asserts that.
- **Both need Docker and `ZEROPROOFLY_IMAGE`**, the name of the built image, and are skipped without it. The CI job `service` builds the image from its checkout and sets it. Containers that a stopped run left behind are removed by the next run, by their label or their Compose name.
- **The example and its test cannot run at the same time.** They use one network range.
- **Each rule was broken on purpose once** here too: in the shop, the Compose file, both proxies and the Dockerfile.

### Stage 4: the API file

- **The file is at `GET /openapi.yaml`, on the private port.** It is built into the program, so the image gives the file that it was built with. It needs no secret, as it holds none.
- **It lists itself.** The test asks that the private port has the file's addresses and no others, and the file is one of them.
- **Its version is its own, `0.1.0`,** not the library's. It changes when what a site's server calls changes, and a release that changes nothing there need not touch it.
- **Health and the file answer `GET` only, and `405` to any other method.** Before this, health answered every method. The method is checked beside the port, not in the route: a route with a method answers `405` to the others by itself, and it would have done that on the public port too, which would show that the address is there.
- **The failure names are listed in the file, as an `enum`.** A test compares them with the library's own, so a new one cannot be left out. The file says that a later version may add names, and that any name is a no.
- **`405` and `404` are in the file's words, not in its replies.** They are the same for every address, and OpenAPI has a place for a reply only under a method that exists.
- **The test reads the YAML with YamlDotNet,** which only the test project uses. It checks values against the file's schemas itself, with the few words of JSON Schema that the file uses. A word that it does not know fails the test, so the file cannot say what nothing checks.
- **The test works both ways.** Each real reply must be as the file says, to the letter where the file shows one example. And each reply in the file must be one that the test got for real. So the file has no reply that the service never gives. It found one mistake in the first draft of the file: a result that the visitor declined has `relay_protected` true.
- **The private port's addresses are asked of the service's own list of routes,** so one that is added later is found. Every other route must answer `404` on the private port, and be under `/zeroproofly` or a check's path, which is what the site's proxy is told to send on.
- **`service/README.md` is for someone who runs the service.** It has the table of what the proxy sends on, which this note planned for the docs. The pages on the documentation site are stage 5.
- **STATUS.md and OPEN.md say what is left:** a real wallet, the docs, the README's part, and publishing the image.

### After stage 4: the service in the Android test

The owner asked for a test on emulators. Until then only the pretend wallet had answered the service.

- **The service joined the Android test in `interop/android`,** and got no test of its own. That test already has the emulator, a wallet app that makes real proofs, an issuer, and an authority that the app trusts for names under `.example`.
- **It runs as `service/README.md` says to run it for real visitors:** the built image, not in development, on a read-only file system, with a key from its own `new-key`, a Redis, and the example's `nginx.conf` and shop in PHP as they are. So the image's own proof checker checks what the app sends. A check asserts that the test's own checker was not asked.
- **The shop is `phpshop.example`,** and nginx shows a certificate for it from the test authority. Only nginx can be reached from outside the containers' network, on a free port that `adb reverse` gives to the phone.
- **The network is `172.30.15.0/24`, with nginx at `.2`,** because `Proxies` takes addresses. It is not the example's range, so both can run at once.
- **The test is the visitor's browser,** as in the rest of the Android test: it posts the shop's form, opens the link on the phone, and goes back with what the app would give the browser.
- **For one visit the test asks for the result in the shop's place,** to see all of it. It asks from inside the shop's container, with the shop's secret, so the private port stays unpublished.
- **For the last check the service starts anew with trust in another issuer,** and must refuse the app's proof. The service has a fixed address for this, so that nginx finds it again.
- **The service's part runs after the measurements,** so the numbers in the Android test's README stay those of the app and our own checker.
- **`interop/android/run` builds the image each time,** as `zeroproofly-verifier:interop`. So it tests the source as it is.
- **The `android` workflow now also runs when `service/` changes.** It has not run with the service yet.
- **Multipaz's own app, the EU's app and Chrome are not in this test.** Those apps trust only public certificates, so the service has to be at a public HTTPS address. They were tried by hand, as below.

### After an independent check of stages 1 to 4

Someone who had not built it checked stages 1 to 4 and found six defects. Each is fixed, and each fix has a test that failed first. These are the decisions.

**A finish with nothing to show**

- **`NotAnswered` is not saved, and the browser goes back with no code.** Saving drops the session's earlier result. Any site can cause a finish with nothing to show: it sends the visitor to `/zeroproofly/return`, whose script posts from the site's own origin. So a stranger could turn a visitor's unread yes into a no. The app loses nothing by this, because for such a code it was told the same as for no code.
- **What the address now shows.** A code says that a wallet answered, and never what it said: a refusal and an untrusted issuer get a code too.
- **The check's cookie is not deleted at the finish.** That would be in `ProofCheck.cs`, and it changes what visitors of `MapZeroProoflyCheck` see when they go back a page. Deleting it on every finish would also let a stranger's finish break a check that is under way. With the fix, a finish with nothing to show saves nothing, so the cookie gives a stranger nothing to drop.
- **What else a stranger can cause.** A result is now saved for a session only when an answer to that session's own request is read, with the response code that only the answering wallet's redirect has. A stranger gets there only by answering the visitor's request themself. That needs the link from the visitor's own browser, and then the proof is the stranger's: the relay limit that section 13 has already. Posts from another site are refused by `Sec-Fetch-Site`, and another session's response code finds nothing.
- **One thing found and left.** A browser too old to send `Sec-Fetch-Site` lets another site start a check with a form. The browser then gets a new session, and an unread result of the old one can no longer be asked for. That is the start of section 13, not the hand-over. It is in [OPEN.md](../OPEN.md).

**Paths**

- **Every `%` is refused,** in a check's path and in a return path. A `%` can stand for any character, so `/%61ge-check` is `/age-check` to a browser and another text to a comparison. Refusing all of them leaves no question of which ones are safe, or of how a proxy reads them.
- **A part that is empty, `.` or `..` is refused.** A browser takes out `.` and `..` before it asks, and many proxies take out an empty part.
- **Signs such as `;`, `"` and `^` stay allowed.** A test takes a check with such a path from its start to its result, by the link and by the browser's API.
- **`/done` and `/done/` are two return paths.** A site can have both, and nobody asked for them to be one.
- **The library gives an `ArgumentException` for every path it refuses.** ASP.NET Core's routing has an exception of its own for a path that it cannot read, such as `/a//b`. The library asks routing inside its own check, so the service can name the setting, and `check` ends with 1 and no stack of calls.

**Proxies**

- **A network may be as wide as `/8` for IPv4 and `/7` for IPv6.** The check's suggestion was `/8` and `/16`. But `fc00::/7` is to IPv6 what `10.0.0.0/8` is to IPv4, the private range, and a site may name all of it.
- **All networks of one kind together may hold one address in 16 of that kind.** That refuses halves that add up to everything, and 256 networks of `/8`. A network inside another is counted once. Every private and local range together is under 2 in 100 of IPv4.
- **An IPv4 address written as IPv6 is that IPv4 address.** In the settings, `::ffff:10.0.0.0/104` is read as `10.0.0.0/8`, and the rules above are then those for IPv4. A caller and each address in the header are read the same way before anything is compared. A network that starts at `::ffff:` and is wider than `/96` stays an IPv6 network, and holds no caller.
- **The service reads `X-Forwarded-For` itself,** in `VisitorAddress`. Each address is first read as what it is, and then IPv4 is compared with IPv4 only, and IPv6 with IPv6, bit by bit. The options of ASP.NET Core's own reading are still emptied last, so `ForwardedHeaders_Enabled` changes nothing.
- **In the header, an address may have a port, and an empty part is passed over.** A part that is not an address ends the reading: nothing before it is believed.

**Trust**

- **A name that fits more than one fact is refused,** and the message names the facts. With the EU's `age_over_18` in one check and a club's own `age_over_18` in another, `Trust__Bank=age_over_18` used to trust the bank for both.
- **A fact in full is `<DocType>/<Namespace>/<Fact>`,** as in `eu.europa.ec.av.1/eu.europa.ec.av.1/age_over_18`. These are the three names that the check's own settings have. The last part alone still works where it fits one fact, so no settings that were right have to change.
- **The full form is compared, not taken apart.** A name may hold a slash, so two facts could be given one full name, or one's full name could be another's last part. Then the name fits both and is refused. Nobody is trusted by a guess.

**A request that cannot be read**

- **It is refused where the body is read,** in `src/Shared/HttpReplies.cs`, which both hosting packages use. So the issuer's addresses refuse it too, and an app that uses the library without the service gets no exception for it. The check's suggestion was the status of the web server's `BadHttpRequestException`. That is used. But a chunk size too large for a number makes the server fail with a plain `IOException`, so the reader takes every `IOException` from the body as the sender's mistake, as ASP.NET Core does when it reads a body for an app.
- **The reply is that address's own `400`:** `{"error":"invalid_request"}` on the private port, as for any other body that cannot be used.
- **The server closes the connection by itself.** A test sends a second request behind the bad body, and gets no reply to it.
- **The service's own handler knows such a request too,** for anything that reads a body in another way: the status that the server names, `Connection: close`, and a line for debugging, not an error.
- **The refusal of an answer can leave before the body has been read, and says how long it is.** An answer to a check that has ended, or one whose stated length is too large, is refused without reading it, so that strangers cannot fill the memory. Over HTTP/1.1, Caddy may then close its connection to the service as soon as it has the reply's text. A reply without a length ends with a mark after the text. That mark could get lost, and the caller got a broken reply: in trials, up to 6 of 1,000 calls. With a length nothing comes after the text, and none of 109,000 calls was cut that way. nginx takes in the whole body first, and cut none in either case. An app that compresses its replies takes the length off again, so there the old fault stays.
- **What stays:** Caddy stops taking the body once it has replied. Over HTTP/1.1, a caller who is still sending half a second later is cut off, and does not see the refusal. Over HTTP/2, with a body that took 2 seconds to send, .NET's client reported an error for about 1 in 20 refusals, and curl for none of 60. We did not try browsers or wallets. Reading the rest first would help, but would keep each such call open for longer, so the service does not. The answer is refused all the same, and the visitor's page treats a broken reply like a refusal.
- **A caller who went away is no error either.** And every other failure is caught in the handler, also when the caller has gone. Before, such a failure went on to the web server, which writes the whole of it to the log, message and all.

**Smaller things**

- **A `503` does not promise that the result is still there.** The store gives a result once. If it gave it and its reply was lost, the result is gone, and the service cannot tell that from a store that never answered. Section 14 now says so, and has it as a limit, with the app that stops waiting. The service asks once: asking again could not bring the result back. **Changed after 0.4.1:** the result stays in the store, and the same call gets it again for 60 seconds after the first read. So a `503`, a lost reply and an app that stops waiting lose nothing any more.
- **The shop follows no redirect when it asks.** PHP sends the same headers again to wherever a redirect points. A test has a stand-in for the service answer with a redirect, and sees that nothing follows it.
- **A failure's message is never logged,** and now a test gives the handler each kind of failure and looks for the message. Another looks for the store's address in the log of a running service.
- **Nothing that a visitor of the example gets holds the secret.** A test asks for every page and address it can think of, before and after a check.
- **The comparison of the secret in constant time has no test.** A test of time would be noise. The check said the same.
- **The image still has the pretend proofs in it,** for development. Whether to take them out is the owner's decision.

### With two wallet apps and Chrome, by hand, 30 December 2026

The owner asked for this too. It was done once, by hand. No test repeats it.

The service ran as in the Android test: the built image, not in development, with a key from its own `new-key`, a Redis, the example's `nginx.conf` and the example's shop in PHP. It trusted one test issuer of ours for `age_over_18`, and `EuAgeList` was `test`. A temporary tunnel gave the shop a public HTTPS address. It is closed now.

The phone was a copy of the Android 17 emulator [of 28 December](eu-age-trust.md#both-wallets-on-an-emulator-28-december-2026), with Google Play. Chrome updated itself before the first press, to 159.0.8154.112. Play services was 26.49.34.

**Multipaz's own wallet app**, the development build "Multipaz Wallet Dev" `2026.W51.1-186`:

| Step | Result |
|---|---|
| Collect "over 18" from a test issuer of ours, at a public address | **Passed** |
| Press the shop's button in Chrome. The page's script asks through the Digital Credentials API | **Passed**, twice. Chrome asks "Do you trust this site with your data?", Android offers the credential, and the app names the shop's address. The shop says "You have shown that you are over 18." |
| Press again after closing Chrome's question, so that the form is sent as usual and the service answers with an `openid4vp://` link | **Passed.** Chrome asks the same question before it opens the app. The app says "Unknown website", sends its answer to the service, and opens the service's return page in a new tab of Chrome. The shop says yes |

**The EU's app**, the debug build of `2026.11-1`, through the Digital Credentials API:

| Step | Result |
|---|---|
| Answer with a credential from an issuer that is on no list | **Refused, as it should be:** `UntrustedIssuer` in the service's log, and the shop says "That did not show that you are over 18." |
| Answer with a credential from the EU's test issuer, which is on the EU's test list | **Passed**, twice |

What it showed besides:

- **An answer is about 480 KB.** Multipaz's was 482,767 bytes as a request, and the EU app's 482,537. That is the size of a zero-knowledge proof, so both apps sent one. The example's nginx file allows 2 MB.
- **A slow proxy changes which way a check goes.** One tunnel held each request for about 3 seconds. The page's script waits 4 seconds for the service before it gives up on the browser's API. So the form was sent as usual, and the visitor went by the link. That is what the script is for.
- **A proxy that slows large requests breaks the answer.** That tunnel cut Multipaz's answer off after 90 seconds, and the app showed nothing. Another tunnel carried the tests.
- **Multipaz's development build still crashes when Android has to start it for the browser's API:** `lateinit property presentmentSource has not been initialized`. The browser tells the page nothing, and the page stays as it is. With the app running, it works.
- **The service's log stayed clean:** one line for the refused proof, warnings that a certificate and a revocation list of issuers on the EU's test list could not be fetched, and nothing else. The service used 378 MB of memory at the end.

Not seen: the results themselves. The shop read each one, and a result can be read only once. So we do not know which of the two protocols Chrome used, or what a result said about relay.

Not tested: a real phone, the apps' released builds, a country's own app, any browser but Chrome, and an iPhone.

### The starter, the image's release, and the docs pages, 30 December 2026

The owner asked for all three, and for the README's link. They take the place of stages 5 and 6 as planned above.

**The starter**, in `service/starter`

- **It is a folder to copy to one server:** a Compose file with Caddy, Redis and the service, a settings file, a Caddyfile, and a script. The site's developer fills in two files, runs the script once, and starts it.
- **The settings are in `appsettings.json`.** The program read one from `/app` already, so nothing in the program changed. The file is mounted read-only.
- **What is secret is in `.env`,** which `new-secrets.sh` writes once, for its owner only: the secret for the result, the store's password, and the service's key with its certificate, from the image's own `new-key`. The script refuses to write over one that is there. It makes everything first, and writes under another name that it then renames, so a step that fails leaves no `.env`. A review found that one could leave an empty or half-written file and still say that all was well. Compose refuses to start without each of the four, and says where to look.
- **A setting from the environment is used, and not the same one in the file.** So the four secrets and the store's address are in `compose.yaml`, and everything else is in the file.
- **Nothing in it says development,** and it trusts the EU's live list. A test checks both.
- **Caddy has a fixed address,** in a network of the three containers alone, so that `Proxies` can name it. The network is `172.30.15.0/24`. A server that has this network already must change it in both files.
- **Only Caddy has ports that the server publishes.** Port 8081 and Redis are on that network only.
- **Redis gets its password from a file that only Redis can read,** which its start command writes from the environment. The password is not in the command that Docker shows. Redis has no TLS here, because nothing else is on the network.
- **The image is `ZEROPROOFLY_IMAGE`, or `ghcr.io/magna-nz/zeroproofly-verifier:latest`.** Until a release has published the image, only the first works.
- **Not tested: visitors over IPv6.** Where the server has an IPv6 address and Docker's network has none, Docker may hand Caddy all of them from one address of its own. They would then share one rate limit.
- **Not tested: the service started with the EU's live list.** The tests give it a bank of their own, so that they need no network.
- **`StarterTests` copy the folder, change `shop.example` to `localhost`, and do the steps:** the script, the `check` command, and `up`. Then the service is healthy, Caddy sends it `/zeroproofly/...` and the check's paths and nothing else, and Redis asks for its password. Three of the seven tests need no Docker: the settings file passes `check` once it has a secret, the Caddyfile, the settings and the Compose file agree on the paths and on the proxy's address, and the script writes nothing when a step of it fails.

**The image's release**, in `.github/workflows/release.yml`

- **A job `image` pushes the image after the packages are published.** It needs the `publish` job, so the one approval of a release is for both.
- **It pushes the image that the tests ran,** not a second build. `ci.yml` keeps that image as a file when the release workflow calls it, in two steps with no pipe, so that an image that cannot be saved fails there and not after the packages are out. The job refuses an image whose labels name another commit or another version than the tag.
- **The tags are the version, and `latest` for a version with no dash.** A preview does not become what people get who name no version. `latest` is the last one pushed, not the highest: a fix to an older version would move it back.
- **It logs in with the run's own token,** and only that job may write packages. No key is stored anywhere.
- **Before a release, its steps were run by hand on one computer,** without the login and the push: the image with its labels, the file, the two refusals, and which tags a version gets.
- **The first release with the image was 0.4.0, on 30 December 2026.** [The package](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier) is public, as the repository is. Nothing had to be set.
- **The job's first run was refused.** The registry took the layers and the image, made the package, and then answered `denied`. Run again with "Re-run failed jobs", the job pushed `0.4.0` and `latest`. Our guess, which we did not look into: a package that the registry has just made is not ready for the next upload at once. A later release pushes to a package that is there.
- **Checked afterwards with no login:** both tags name one image, for Linux x64, whose labels name the tag's commit and version 0.4.0. It was pulled and run, and the starter's script and its `check` step ran with it.
- **Not done:** a rebuild on a schedule for security fixes in the base image, which [Decisions](#decisions) names as the cost of publishing, and a signature or a record of where the image was built.

**The docs pages**, `docs/service*.html`

- **Six pages, under "Verifier as a service" in the Guides, after "Checking the proofs".** The owner chose the heading and the pages' names, and asked for each to be short. They are not the four that [Docs and README](#docs-and-readme) planned:
  - **Overview:** what the service is, and where it runs.
  - **Set up for Local:** the example, on one computer.
  - **Set up for Production:** the starter's five steps, and the image.
  - **Add to your site:** the form, the return page, and the rules.
  - **Endpoints:** every address of the two ports, and what a proxy sends.
  - **API:** what a site's server calls, with each reply.
- **The API is written by hand on its page, from `service/openapi.yaml`.** No Swagger UI: the site's pages load nothing from another site, and it is one address with a body. The docs check fails if the page does not name an address, a reply, an error or a failure that the file has.
- **No PHP or YAML is on the pages,** so the docs check knows the same languages as before.
- **The docs workflow now runs for a change under `service/` too,** because the API file is there.

### After a second review, before the pull request, 30 December 2026

Another reviewer read the whole branch and named sixteen things, and then thirteen in what was changed for the first sixteen. A last check of those changes named nine more. Each was tried here first.

**Changed**

- **The command `health` reads its port as the service does.** It read the environment and the command line only, so a private port that was set in `appsettings.json` or in the folder of secrets made a service that was well look unhealthy, and the container with it. What is no port is refused as the service refuses it, and the command does not ask on 8081 in its place.
- **The command `health` asks this computer directly.** It used the proxy that the environment names, as Docker gives one to every container on a network that needs one. The proxy answered in the service's place, or not at all. It follows no redirect either.
- **A file of settings or of secrets that cannot be read gets one line from every command,** which names the file. `check` and the service ended with a page of the program's own for an `appsettings.json` with a mistake in it, which is the likeliest mistake of all.
- **A value in a refusal is on one line.** The folder of secrets is shown like any other value: cut short, and with no line break.
- **A check cannot be at `/health` or `/openapi.yaml`,** in any case of letters. The private port answered `404` and not `405` to a `POST` there, against section 14.
- **A name under `ZeroProofly:Verifier` that is not one is refused,** as under `ZeroProofly:Service`. A name spelled wrong beside the right one was left out without a word.
- **`age_over_00` is refused with its document type written out too.** The command `check` passed it, and the service with the EU's list then refused to start.
- **A store that says it saved nothing gives the visitor no code.** The hand-over did not look at the store's answer. No store here says no for a new random code, so nothing went wrong before.
- **The starter's Redis writes each change to disk before it answers,** with `appendfsync always`. Once a second is Redis's own choice, and after a power cut it could give a result a second time.
- **The docs check reads `service/openapi.yaml` less narrowly:** every method of an address, a status in either kind of quotes or none, and every value in a list of values, so the page now names the three that health can be. It still reads lines and not YAML.
- **Five tests could pass with the rule broken, and no longer can:** the store is asked once before a `503`; a wrong method leaves a waiting result where it is; `check` does not trust the EU's list; the starter's proxy is on the server's ports 80 and 443.

**Not changed**

- **Two runs of `new-secrets.sh` at the same moment can both write.** It is run by hand, once. One after another, the second is refused.
- **`/health` reads from the store and does not write.** A store that is full answers a read, so health says yes while a check that starts then fails. A write at every ask is the cost of knowing, and the starter's Redis has no limit to reach.
- **A full store is answered with `500` and not `503`** when a check starts. It is as temporary as a store that cannot be reached, so `503` would be the better answer. It is left for a change of its own.
- **The image's health check does not see a port that is set on the command line,** or in a file that only the command line names. Docker runs the command with nothing after it. The README says so.
- **A method in other letters, such as `get`, is taken for `GET`,** on both ports. ASP.NET Core compares methods so. Nothing is given to it that `GET` would not get.
- **The docs check asks that the page names each thing somewhere,** not under the right address. A status that two addresses have is found if either names it.
- **A setting's spaces at its ends are cut off before it is read,** a path's too. The path that is used is the one that is checked.
- **A check's path may be so long that no request for its result fits in 1 KiB.** A thousand letters is not a path that anyone gives a check.
