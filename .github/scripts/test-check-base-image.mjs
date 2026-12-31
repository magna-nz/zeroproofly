// Tests check-base-image.mjs: node .github/scripts/test-check-base-image.mjs
// Pretend registries on this computer hold pretend images. The real ones are asked by the workflow image.yml.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("check-base-image.mjs", import.meta.url));
const sha256 = body => "sha256:" + createHash("sha256").update(body).digest("hex");
const made = layer => ({ created_by: `RUN ${layer}` }); // What the history of an image says for a layer.
const servers = [];

async function serve(handler) {
  const server = createServer(handler);
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  return `127.0.0.1:${server.address().port}`;
}

// A pretend registry. As GitHub's does, it can ask for a token first, and send the reader to another server for a blob, which must not get the token.
async function registry({ token = false, tokenStatus = 200, redirect = false } = {}) {
  const content = new Map(); // By path, such as /v2/app/manifests/latest.
  const faults = new Map(); // By the same: what is answered in place of what is held, one for each time, with the last one for good.
  const give = (response, held) => held ? response.writeHead(200, { "content-type": held.type }).end(held.body) : response.writeHead(404).end("{}");
  const storage = redirect && await serve((request, response) => request.headers.authorization ? response.writeHead(400).end() : give(response, content.get(request.url)));
  const host = await serve((request, response) => {
    const { pathname, searchParams } = new URL(request.url, "http://registry");
    if (pathname === "/token") {
      const right = searchParams.get("service") === "pretend" && searchParams.get("scope") === "repository:app:pull";
      return response.writeHead(right ? tokenStatus : 400).end(JSON.stringify({ token: "let-in" }));
    }
    if (token && pathname.startsWith("/v2/app/") && request.headers.authorization !== "Bearer let-in")
      return response.writeHead(401, { "www-authenticate": `Bearer realm="http://${host}/token",service="pretend",scope="repository:app:pull"` }).end("{}");
    const fault = faults.get(pathname)?.length > 1 ? faults.get(pathname).shift() : faults.get(pathname)?.[0];
    if (fault === "silence") return; // Takes the request, and never answers.
    if (fault) return response.writeHead(fault).end("{}");
    if (storage && pathname.includes("/blobs/")) return response.writeHead(307, { location: `http://${storage}${pathname}` }).end();
    give(response, content.get(pathname));
  });

  const hold = (repository, kind, type, value, tag) => {
    const body = JSON.stringify(value);
    for (const name of [sha256(body), ...tag ? [tag] : []]) content.set(`/v2/${repository}/${kind}/${name}`, { body, type });
    return { digest: sha256(body), size: body.length };
  };
  // Puts an image there with these layers. With platforms, the tag names a list of them, as the real registries' tags do.
  function push(repository, tag, layers, { platforms = ["linux/amd64", "unknown/unknown"], version, config, history = layers.map(made) } = {}) {
    const images = (platforms ?? ["linux/amd64"]).map(platform => {
      const [os, architecture] = platform.split("/");
      const described = hold(repository, "blobs", "application/octet-stream", config ?? {
        os, architecture, created: "2026-12-24T12:30:30Z", config: { Labels: version ? { "org.opencontainers.image.version": version } : {} }, history,
        rootfs: { type: "layers", diff_ids: os === "linux" && architecture === "amd64" ? layers.map(sha256) : [sha256(`${platform} layer`)] },
      });
      const manifest = hold(repository, "manifests", "application/vnd.oci.image.manifest.v1+json", { schemaVersion: 2, config: described }, platforms ? undefined : tag);
      return { ...manifest, platform: { os, architecture } };
    });
    const list = platforms && hold(repository, "manifests", "application/vnd.oci.image.index.v1+json", { schemaVersion: 2, manifests: images }, tag);
    return { name: `${host}/${repository}:${tag}`, digest: (list || images[0]).digest };
  }
  return { host, push, faults, content };
}

function check(image, base, env = {}) {
  return new Promise(resolve => {
    const clean = { ...process.env, GITHUB_ACTIONS: "", GITHUB_STEP_SUMMARY: "", ...env };
    execFile(process.execPath, [script, image, base], { env: clean, timeout: 60_000 }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, output: stdout + stderr }));
  });
}

const hub = await registry(); // For the base image, as Microsoft's: no token.
const own = await registry({ token: true, redirect: true }); // For ours, as GitHub's.

const older = ["ubuntu", "dotnet 10.0.0"], newer = ["ubuntu", "dotnet 10.0.1"];
// The same layers, and a setting that differs: one image is built on the base that has it now, and one on the base that had another value.
const setTo = value => [...newer.map(made), { created_by: `ENV SAFE=${value}`, created: "2026-12-24T05:15:36.100000000Z", empty_layer: false }];
const setting = hub.push("aspnet", "setting", newer, { history: setTo(1) });
// A builder wrote the base's entries again: the time shorter, and no flag that says false. They are still the same instructions.
const rewritten = setTo(1).map(({ created_by }) => ({ created_by, created: "2026-12-24T05:15:36.1Z" }));
const onSetting = own.push("app", "on-setting", [...newer, "our program"], { history: [...rewritten, made("our program")] });
const onOtherSetting = own.push("app", "on-other-setting", [...newer, "our program"], { history: [...setTo(0), made("our program")] });
const base = hub.push("aspnet", "10.0", newer, { platforms: ["linux/arm64", "linux/amd64"] });
const sameHistory = hub.push("aspnet", "same-history", older, { history: newer.map(made) }); // Other layers, and nothing else differs.
const olderBase = hub.push("aspnet", "older", older);
const current = own.push("app", "latest", [...newer, "our program"], { version: "0.4.1" });
const behind = own.push("app", "behind", [...older, "our program"], { version: "0.4.0" });
const short = own.push("app", "short", ["ubuntu"]);
const single = own.push("app", "single", [...newer, "our program"], { platforms: null });
const noAmd64 = own.push("app", "arm-only", newer, { platforms: ["linux/arm64"] });
const noLayers = own.push("app", "no-layers", newer, { config: { os: "linux", architecture: "amd64" } });

// Passes, and ends with 0.
async function upToDate(image, baseName) {
  const { code, output } = await check(image, baseName);
  assert.equal(code, 0, output);
  assert.match(output, /^Up to date: /);
}

// Ends with 1, and says what to do.
async function outOfDate(image, baseName, newestDigest) {
  const { code, output } = await check(image, baseName);
  assert.equal(code, 1, output);
  assert.match(output, /^Out of date: /);
  assert.ok(output.includes(`last FROM line of service/Dockerfile on main must then name ${newestDigest}`), output);
  assert.match(output, /Merge Dependabot's pull request[\s\S]*run this check again[\s\S]*Raise <Version>[\s\S]*no dash[\s\S]*Release it/);
}

// Ends with 2, and does not say that the image is out of date.
async function couldNotCheck(image, baseName, why, env) {
  const { code, output } = await check(image, baseName, env);
  assert.equal(code, 2, output);
  assert.match(output, /^Could not check /);
  assert.match(output, why);
  assert.doesNotMatch(output, /Out of date|Dependabot/);
}

// Faults of their own, so that the tests can run together.
const faulty = async (faults) => {
  const made = await registry();
  const image = made.push("app", "latest", [...newer, "our program"]);
  made.faults.set("/v2/app/manifests/latest", faults);
  return image.name;
};
const refusing = await registry({ token: true, tokenStatus: 403 });
const altered = await registry();
const corrupt = altered.push("app", "latest", [...newer, "our program"]);
for (const [path, held] of altered.content) if (path.includes("/blobs/")) altered.content.set(path, { ...held, body: held.body.replace("2026", "2025") });

const unused = createServer();
await new Promise(resolve => unused.listen(0, "127.0.0.1", resolve));
const nobody = `127.0.0.1:${unused.address().port}/app:latest`;
await new Promise(resolve => unused.close(resolve));

await Promise.all([
  upToDate(current.name, base.name),
  upToDate(single.name, base.name),
  upToDate(current.name, `${hub.host}/aspnet:10.0@${base.digest}`),
  upToDate(`${own.host}/app@${current.digest}`, base.name),
  upToDate(await faulty([503, undefined]), base.name), // Answers the second time.
  upToDate(onSetting.name, setting.name),
  outOfDate(current.name, setting.name, setting.digest), // The layers are the same, and the base has a setting that the image does not.
  outOfDate(onOtherSetting.name, setting.name, setting.digest), // As many entries, and one says another value.
  outOfDate(current.name, sameHistory.name, sameHistory.digest), // The history is the same, and the layers are not.
  outOfDate(behind.name, base.name, base.digest),
  outOfDate(short.name, base.name, base.digest),
  outOfDate(current.name, olderBase.name, olderBase.digest), // The other way round: any base but its own.
  couldNotCheck(await faulty([500]), base.name, /answered 500/),
  couldNotCheck(await faulty([429]), base.name, /answered 429/),
  couldNotCheck(current.name, await faulty([500]), /answered 500/),
  couldNotCheck(await faulty(["silence"]), base.name, /did not answer/, { REGISTRY_TIMEOUT_MS: "500" }),
  couldNotCheck(nobody, base.name, /did not answer/),
  couldNotCheck(`${own.host}/app:not-there`, base.name, /answered 404/),
  couldNotCheck(current.name, `${hub.host}/aspnet:not-there`, /answered 404/),
  couldNotCheck(noAmd64.name, base.name, /no image for linux\/amd64/),
  couldNotCheck(noLayers.name, base.name, /with layers/),
  couldNotCheck(corrupt.name, base.name, /another digest/),
  couldNotCheck(refusing.push("app", "latest", newer).name, base.name, /answered 403 when asked for a token/),
  couldNotCheck("zeroproofly-verifier", base.name, /does not name/),
]);

// In GitHub Actions: an error on the run's page, on one line, and the message in the run's summary.
const folder = mkdtempSync(join(tmpdir(), "check-base-image-"));
const summary = join(folder, "summary.md");
const inActions = await check(behind.name, base.name, { GITHUB_ACTIONS: "true", GITHUB_STEP_SUMMARY: summary });
assert.equal(inActions.code, 1, inActions.output);
assert.match(inActions.output, /^::error title=The published image is not on the newest base::Out of date: [^\n]*%0ATo bring it up to date:%0A1\. [^\n]*\n$/);
assert.match(readFileSync(summary, "utf8"), /\(version 0\.4\.0\) is not built on the newest[\s\S]*\n3\. Release it/);
rmSync(folder, { recursive: true });

for (const server of servers) {
  server.closeAllConnections();
  server.close();
}
console.log("check-base-image OK");
