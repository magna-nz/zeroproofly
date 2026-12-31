# The ZeroProofly verifier service

A site in any language can ask a visitor's wallet for a proof, such as a proof of being over 18, without writing any .NET. The verifier runs beside the site as a program of its own, in a container. The site adds a form to a page, and one route.

**Preview.** Each release publishes its image as [`ghcr.io/magna-nz/zeroproofly-verifier`](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier), from 0.4.0. Our own test wallet app answers it with real proofs, on an Android emulator, in [the Android test](../interop/android/README.md). Multipaz's own wallet app and the EU's app have answered it through Chrome, [by hand](../design/verifier-service.md#with-two-wallet-apps-and-chrome-by-hand-30-december-2026), in test builds on an emulator. No real phone has. No outside security expert has reviewed it. [SPEC.md section 14](../SPEC.md#14-a-verifier-that-runs-beside-the-app) has the rules, and [the design note](../design/verifier-service.md) the reasons.

## How it fits

```
visitor's browser and wallet
          |  HTTPS, the site's own address
     the site's proxy
      |            |
      |            +-- /zeroproofly/... and /age-check...  ->  the service, port 8080
      +-- everything else  ->  the site
                                  |
                                  +-- asks for the result  ->  the service, port 8081
                                                                    |
                                                                  Redis
```

- The service is served **under the site's own address**. A subdomain does not work.
- **Port 8080** is for the site's proxy. Browsers and wallets reach it through the proxy.
- **Port 8081** is for the site's server only. Never let the internet reach it.
- The service keeps nothing itself. Everything is in Redis.

## Try it

The example in [examples](examples) runs a small shop, Caddy, Redis and the service on one computer. You need Docker.

```sh
cd service/examples
export ZEROPROOFLY_SECRET=$(openssl rand -base64 32)
docker compose up --build
```

Then open `https://localhost:8443`. Caddy makes its own certificate, so the browser warns once.

The example runs in development: the proofs are pretend, and the key is a throwaway one. So **no wallet on a phone can answer it**, and the button leads nowhere on your computer. It shows how the parts fit. The tests in `ExampleTests` start these same files and take a visitor to a yes with a pretend wallet.

## What the site does

**1. A form on a page.** It posts to the check's path. With the script, a browser that can ask a wallet itself does so, and any other opens the wallet with a link.

```html
<form method="post" action="/age-check" data-zeroproofly>
  <button>Show that you are over 18</button>
</form>
<script src="/zeroproofly/check.js" defer></script>
```

**2. One route: the page that the visitor comes back to.** The service sends the browser there with a code, such as `/age-checked?code=...`. A visitor whose wallet gave no answer comes back with no code, and so does one who opens the page by hand: that is a no, and there is nothing to ask. With a code, the site's server asks the service what the result was:

```sh
curl http://verifier:8081/zeroproofly/result \
  -H "Authorization: Bearer $ZEROPROOFLY_SECRET" -H "Content-Type: application/json" \
  -d '{"check":"/age-check","code":"<the code>","session":"<the value of the cookie __Host-zeroproofly>"}'
```

```json
{"valid":true,"failure":null,"relay_protected":true,
 "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18","issuer_id":"https://bank.example"}]}
```

[The shop in PHP](examples/shop/index.php) does both, in one file. The site **must**:

- Ask from its server, never from a page. The secret never goes to a browser.
- Name the check in its own code, not from the request. Otherwise a proof of one fact could pass for another.
- Send the cookie's value as the browser sent it, by the exact name `__Host-zeroproofly`. PHP's `$_COOKIE` and ASP.NET Core's `Request.Cookies` do not keep names exact, so read the `Cookie` header.
- Take only `"valid":true` as a yes. Any other reply, an error or no reply is a no.
- Keep what it decides in its own session. Read a result within 2 minutes. It ends 60 seconds after the first time.
- Not set or change a cookie whose name starts with `__Host-zeroproofly`.

Two things more are worth doing:

- Ask with a client that follows no redirect. The service never sends one, and a client that follows them by itself, as PHP's does, sends the secret along to wherever one points.
- Ask again if no reply comes, or a `503`. The same call gets the same reply for 60 seconds after the first time. If the site does not ask again, the visitor has to do the check again.

## What the proxy does

Send these to port 8080, and everything else to the site:

| Path | Who calls it |
|---|---|
| `/zeroproofly/...` | The page's script, the wallet, and the browser when it comes back from the wallet |
| Each check's path, such as `/age-check` | The form |
| Everything under a check's path, such as `/age-check/finish` | The page's script |

- Match a check's path exactly, and what is under it. Not every path that starts with the same letters: `/age-checked` is the site's.
- Allow a body of 2 MB on these paths. A wallet's answer is larger than the megabyte that nginx allows unless told.
- Put the visitor's address into `X-Forwarded-For`, and tell the service the proxy's address in `ZeroProofly__Service__Proxies`. Without that, all visitors share one rate limit.
- Send nothing to port 8081.

[Caddyfile](examples/Caddyfile) and [nginx.conf](examples/nginx.conf) are examples of both, and tests run them.

## Settings

The settings are environment variables. A setting that is missing, wrong or not known stops the service from starting, and the message names it. The message writes each `__` as a colon.

| Setting | What it is |
|---|---|
| `ZeroProofly__Service__Address` | The site's public address, such as `https://shop.example` |
| `ZeroProofly__Service__Secret` | What the site's server sends to read a result: 32 random bytes or more, in base64. Two with a space between them while you replace one |
| `ZeroProofly__Service__Checks__<name>__Path` | Where a check starts, such as `/age-check`. There must be one check or more, each with a name of your choosing. A path is plain: no `%`, `?` or `#`, and no part that is empty, `.` or `..`. Not `/health` or `/openapi.yaml`, which the private port has |
| `ZeroProofly__Service__Checks__<name>__Return` | The page of the site that the visitor comes back to, such as `/age-checked`. Each check has its own. It is plain in the same way, so a page whose address needs a `%` cannot be one |
| `ZeroProofly__Service__Checks__<name>__Fact` | What the check asks for: `age_over_18`, or another age. For a fact of your own, also set `__DocType` and `__Namespace` |
| `ZeroProofly__Service__Trust__<name>` | The facts that you believe from one issuer, such as `age_over_18`, with spaces between them. If two checks ask for facts with the same last part, write each one in full, as `<DocType>/<Namespace>/<Fact>`: `eu.europa.ec.av.1/eu.europa.ec.av.1/age_over_18` |
| `ZeroProofly__Verifier__Issuers__<name>` | That issuer's line of text, which it gives to those who check its proofs |
| `ZeroProofly__Service__EuAgeList` | `live` to trust the issuers on the EU's age verification list. `test` for the EU's test issuers, which give a credential to anyone: never for real visitors |
| `ZeroProofly__Verifier__Key` and `__Certificate` | The service's own key. The `new-key` command makes them. Not needed in development |
| `ZeroProofly__Service__Redis` | Where Redis is, as StackExchange.Redis reads it, such as `redis:6379,password=...,ssl=true`. Not needed in development |
| `ZeroProofly__Service__Proxies` | The addresses or networks of the site's proxy, such as `10.0.0.5` or `10.0.0.0/24`. Only these may say who a visitor is, so name no more than the proxy has. A network wider than `/8` for IPv4 or `/7` for IPv6 is refused, and so are networks that together hold more than one in 16 of all addresses. An IPv4 address written as IPv6, `::ffff:10.0.0.5`, is read as `10.0.0.5` |
| `ZeroProofly__Service__Limits__Visitor` and `__Network` | Calls a minute for one visitor, 60 unless set, and for one IPv6 network, 600 unless set |
| `ZeroProofly__Service__ChecksAtOnce` | How many proofs are checked at the same time. Unless set, the service works it out from the memory limit and the processors |
| `ZeroProofly__Service__PublicPort` and `__PrivatePort` | 8080 and 8081 unless set. The image's own health check runs the program with nothing after `health`, so it sees the environment, `appsettings.json` and `/run/secrets` only. A port that is set on the command line, or in a file that only the command line names, makes the container look unhealthy |
| `ZeroProofly__Service__SecretsFolder` | A folder with one file for each setting that is secret, named as the variable is. `/run/secrets` is used if it is there |
| `ASPNETCORE_ENVIRONMENT` | `Development` only to try it: the proofs are then pretend. Leave it out for real visitors |

Each check needs someone to trust for its fact: an issuer of your own, or the EU's list.

## Commands

```sh
docker run --rm --platform linux/amd64 ghcr.io/magna-nz/zeroproofly-verifier:1.0.0-rc.1 new-key shop.example
```

| Command | What it does |
|---|---|
| none | Runs the service |
| `check` | Reads the settings, says which one is wrong, and ends. It does not try the store or the network |
| `health` | Asks the running service whether it is healthy. Ends with 0 for yes, and 1 for no. The image's own health check is this |
| `new-key <host>` | Prints a new key and its certificate, as two settings. With `--replacement` after the host, for a key that takes over from one in use |

## For real visitors

### The image

Each release publishes the image, with the release's version as its tag, and `latest` for a release that is not a preview:

```sh
# Release candidate, which these docs describe
docker pull --platform linux/amd64 ghcr.io/magna-nz/zeroproofly-verifier:1.0.0-rc.1
```

```sh
# Latest stable
docker pull --platform linux/amd64 ghcr.io/magna-nz/zeroproofly-verifier:latest
```

Where you run it, name a version and not `latest`, so that an update is a step of your own. The first release with the image is 0.4.0, and [its page](https://github.com/magna-nz/zeroproofly/pkgs/container/zeroproofly-verifier) lists every version.

Images are signed from 1.0.0-rc.1 on. 0.4.1 is not signed. The signature says that this repository's release workflow pushed that exact image. It does not say that the image has no flaws. To check it, you need the [GitHub CLI](https://cli.github.com/), signed in:

```sh
gh attestation verify oci://ghcr.io/magna-nz/zeroproofly-verifier:1.0.0-rc.1 \
  --repo magna-nz/zeroproofly \
  --signer-workflow magna-nz/zeroproofly/.github/workflows/release.yml
```

A tag can be moved to another image. To check exactly what you run, use the digest that `docker pull` prints: check `oci://ghcr.io/magna-nz/zeroproofly-verifier@sha256:…`, and run `ghcr.io/magna-nz/zeroproofly-verifier@sha256:…`.

You can also build the image yourself, from the top of the repository:

```sh
docker build --platform linux/amd64 -f service/Dockerfile -t zeroproofly-verifier .
```

It is for `linux/amd64` only, because the library that checks proofs is. On an Apple computer it runs emulated, which is for trying it only.

### The starter

[starter](starter) is a folder to copy to one Linux x64 server. It runs the service, Redis and Caddy with Docker Compose, beside your site. You fill in two files, and a script makes what is secret:

1. **`appsettings.json`**: your site's address, your checks, and whom you trust. It has the settings of the table above, with each `__` as a level of JSON. As it comes, it has one check, for over 18, and trusts the issuers on the EU's list.
2. **`Caddyfile`**: your host, and where your site is. A check that you add needs its path here too.
3. **`./new-secrets.sh shop.example`**, once, with your host. It writes `.env`: what your site's server sends to read a result, the store's password, and the service's key. Only you can read the file. Keep it out of source control.
4. **`docker compose run --rm --no-deps verifier check`** says which setting is wrong, if one is.
5. **`docker compose up -d`**.

```sh
cp -r service/starter shop && cd shop
# Fill in appsettings.json and Caddyfile. Then:
./new-secrets.sh shop.example
docker compose run --rm --no-deps verifier check
docker compose up -d
```

- **With an image that you built**, set `ZEROPROOFLY_IMAGE` to its name before steps 3 to 5.
- **Your site's server** reads results at `http://verifier:8081`, and sends `ZEROPROOFLY_SECRET` from `.env`. `compose.yaml` shows where a site that runs there too goes.
- **The key's certificate lasts a year.** Before then, make the next one with `docker compose run --rm --no-deps verifier new-key shop.example --replacement`. In `.env`, put each of its two texts after the one in use, with a space between them.
- **A setting in `compose.yaml` or `.env` is used and not the same one in `appsettings.json`.** So keep each setting in one place.
- **A variable that your shell has is used and not the one in `.env`.** If you tried the example in the same shell, run `unset ZEROPROOFLY_SECRET` first.
- **Only Caddy can be reached from outside**, on ports 80 and 443. The service's port 8081 and Redis are on the network of the three alone.

`StarterTests` copy the folder, fill it in for `localhost`, and do these five steps with the built image. They also run the script with each of its steps failing: it then writes nothing.

### By hand

Without the starter, the service needs:

- **A key**, from `new-key`, for the site's host. Keep the key secret.
- **Redis** 6.2 or later, or Valkey, with the `noeviction` policy, a password, and TLS wherever others share the network. The service says that it is not healthy with another policy. Let it keep what it has on disk, with `appendonly yes` and `appendfsync always` as the starter does: a result ends 60 seconds after it is first read, and after a power cut a store that writes only once a second could forget that it was read.
- **Someone to trust**: an issuer's text, or the EU's list.
- **The proxy's address**, in `ZeroProofly__Service__Proxies`.
- **A memory limit, of 1 GiB or more, and two processors.** A proof check needs up to 200 MB. If the memory runs out during a check, the proof checker ends the whole program.
- **A network that only the site and the service use** for port 8081, or TLS that the site checks.
- **The right time**, and a minute to start before its health counts.

```sh
docker run --read-only --cap-drop ALL --security-opt no-new-privileges --memory 1g \
  --env-file verifier.env ghcr.io/magna-nz/zeroproofly-verifier:1.0.0-rc.1
```

The image runs as a user that is not root and writes nothing, so a read-only file system works. More than one can run, with one Redis between them. One service is for one site.

`GET /health` on port 8081 says whether the service can check proofs: `200` if so, and `503` if not.

## The API

[openapi.yaml](openapi.yaml) describes what the site's server calls: the result, health, and the file itself, which the service gives at `GET /openapi.yaml` on port 8081. A test checks the service's real replies against it.

## Not offered

- A QR code for a wallet on another device.
- One service for several sites.
- ARM servers.

## Tests

They are in [tests/ZeroProofly.Service.Tests](../tests/ZeroProofly.Service.Tests). Most run anywhere. Some need more, and are skipped without it:

```sh
docker build --platform linux/amd64 -f service/Dockerfile -t zeroproofly-verifier:test .
ZEROPROOFLY_IMAGE=zeroproofly-verifier:test ZEROPROOFLY_REDIS=localhost:6379 ZEROPROOFLY_NGINX=nginx:stable-alpine \
  dotnet test --project tests/ZeroProofly.Service.Tests
```

| Variable | What then runs |
|---|---|
| `ZEROPROOFLY_IMAGE` | The image by itself as for real visitors, and the example with Compose. Needs Docker |
| `ZEROPROOFLY_REDIS` | Two services with one real Redis between them |
| `ZEROPROOFLY_NGINX` | The service behind a real nginx. Needs Docker |

[The Android test](../interop/android/README.md) is apart from these. It builds the image, starts it as for real visitors beside the example's shop, and has a wallet app on an Android emulator answer it with real proofs.
