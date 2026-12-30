# Design: a verifier service in a container

Status: **a proposal. Nothing is built.** Written 30 December 2026. [SPEC.md section 14](../SPEC.md#14-a-verifier-that-runs-beside-the-app) has the rules for handing a result to the site. This note has everything else: the image, its settings, how to host it, and the order to build it in. Where the two differ, the SPEC is right.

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

Environment variables, with two underscores for each colon. A secret can also be a file in a folder that is mounted into the container. The names under `Service` are new, and may change.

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

- **Whether the image can run without root, on a read-only file system.** The proof checker is native code, and nobody has tried.
- **Hosts that give a container one port.** The private address needs a second one.
- **The setting names.** They are proposals.
- **Whether a site's developers find one route easy enough.** Nobody outside the project has tried it.
