// Fails when the published image of the verifier service is built on an older .NET base image than the newest one.
// node .github/scripts/check-base-image.mjs [image] [base image]
//
// An image is built on a base when the base's layers are its first layers. This compares them by their digests before compression, rootfs.diff_ids,
// which stay the same when an image is saved, loaded and pushed again. So it needs no label, and works for images that are published already. The
// instructions in the base's history must be the first in the image's history too, which tells apart two bases that differ in settings only, such as an
// environment variable. Only the instructions: a builder may write the rest of an entry, such as its time, in another way than it read it.
//
// It ends with 0 when the image is on the newest base, 1 when it is not, and 2 when it could not check, such as when a registry does not answer.
// It asks both registries without a password. test-check-base-image.mjs tests it, with pretend registries.
import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";

const [image = "ghcr.io/magna-nz/zeroproofly-verifier:latest", base = "mcr.microsoft.com/dotnet/aspnet:10.0-noble"] = process.argv.slice(2);
// For one try. Every try of every question takes 14 minutes at the worst, which image.yml gives it, so that it can say why it failed.
const timeout = Number(process.env.REGISTRY_TIMEOUT_MS || 30_000);
const accept = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json",
].join(", ");
const sha256 = body => "sha256:" + createHash("sha256").update(body).digest("hex");

// Three tries, when there is no answer, or the server says that it cannot answer now.
async function get(url, headers) {
  for (let attempt = 1; ; attempt++) {
    let failure;
    try {
      const response = await fetch(url, { headers, signal: AbortSignal.timeout(timeout) });
      const body = Buffer.from(await response.arrayBuffer());
      if (response.status < 500 && response.status !== 429) return { response, body };
      failure = `answered ${response.status}`;
    } catch (error) {
      failure = `did not answer: ${error.cause?.message || error.cause?.code || error.message}`;
    }
    if (attempt === 3) throw new Error(`${url} ${failure}`);
    await new Promise(resolve => setTimeout(resolve, attempt * 1000));
  }
}

// What a registry has at a path of a repository. It may ask for a token first: for a public repository it gives one to anybody.
async function read({ host, repository }, path) {
  // Without TLS only on this computer, for the tests.
  const url = `${/^(localhost|127\.0\.0\.1)(:|$)/.test(host) ? "http" : "https"}://${host}/v2/${repository}/${path}`;
  let { response, body } = await get(url, { accept });
  const challenge = response.headers.get("www-authenticate") ?? "";
  if (response.status === 401 && /^bearer /i.test(challenge)) {
    const asked = Object.fromEntries([...challenge.matchAll(/(\w+)="([^"]*)"/g)].map(([, name, value]) => [name, value]));
    const realm = new URL(asked.realm);
    for (const name of ["service", "scope"]) if (asked[name]) realm.searchParams.set(name, asked[name]);
    const signIn = await get(realm, {});
    if (!signIn.response.ok) throw new Error(`${realm} answered ${signIn.response.status} when asked for a token`);
    const { token, access_token } = JSON.parse(signIn.body);
    ({ response, body } = await get(url, { accept, authorization: `Bearer ${token ?? access_token}` }));
  }
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  return body;
}

// A registry names content by its digest. This asks by that name, and checks that what came has it.
async function readByDigest(reference, kind, digest) {
  if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error(`${reference.repository} names something by "${digest}", which is not a digest`);
  const body = await read(reference, `${kind}/${digest}`);
  if (sha256(body) !== digest) throw new Error(`what came for ${digest} of ${reference.repository} has another digest`);
  return body;
}

// The Linux x64 image that a name such as ghcr.io/owner/name:tag stands for: the digest of what it names, and what its configuration says.
async function inspect(name) {
  const [, host, repository, tag, pinned] = /^([^/]+)\/([^:@]+)(?::([\w][\w.-]*))?(?:@(sha256:[0-9a-f]{64}))?$/.exec(name) ?? [];
  if (!(tag || pinned)) throw new Error(`"${name}" does not name a registry, a repository and a tag or digest`);
  const reference = { host, repository };
  const top = pinned ? await readByDigest(reference, "manifests", pinned) : await read(reference, `manifests/${tag}`);
  let manifest = JSON.parse(top);
  // A list of images for several platforms. An entry for "unknown" is not an image: it says how one was built.
  if (Array.isArray(manifest.manifests)) {
    const entry = manifest.manifests.find(m => m.platform?.os === "linux" && m.platform.architecture === "amd64");
    if (!entry) throw new Error(`${name} has no image for linux/amd64`);
    manifest = JSON.parse(await readByDigest(reference, "manifests", entry.digest));
  }
  const config = JSON.parse(await readByDigest(reference, "blobs", manifest.config?.digest));
  const layers = config.rootfs?.diff_ids;
  if (config.os !== "linux" || config.architecture !== "amd64" || !Array.isArray(layers) || layers.length === 0)
    throw new Error(`${name} is not an image for linux/amd64 with layers`);
  const instructions = (config.history ?? []).map(entry => entry.created_by);
  return { digest: sha256(top), layers, instructions, version: config.config?.Labels?.["org.opencontainers.image.version"], made: config.created?.slice(0, 10) };
}

const startsWith = (whole, start) => start.every((part, i) => whole[i] === part);

// In GitHub Actions, the message is also on the run's page.
function report(message, failure) {
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${message}\n`);
  const escaped = message.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
  console.log(failure && process.env.GITHUB_ACTIONS ? `::error title=${failure}::${escaped}` : message);
}

try {
  const [ours, newest] = await Promise.all([inspect(image), inspect(base)]);
  const published = `${image}${ours.version ? ` (version ${ours.version})` : ""}`;
  const onto = `${base} (${newest.digest}${newest.made ? `, made ${newest.made}` : ""})`;
  if (startsWith(ours.layers, newest.layers) && startsWith(ours.instructions, newest.instructions)) report(`Up to date: ${published} is built on the newest ${onto}.`);
  else {
    report(`Out of date: ${published} is not built on the newest ${onto}. That one may have security fixes of .NET or Ubuntu that the image does not.

To bring it up to date:
1. Merge Dependabot's pull request for the base image, if one is open. The last FROM line of service/Dockerfile on main must then name ${newest.digest}. If it names another, run this check again, because a newer base may have come out since. Then write the digest that it names into that line: Dependabot may not have proposed it yet. It runs on Mondays, and you can ask it to check now: Insights > Dependency graph > Dependabot.
2. Raise <Version> in Directory.Build.props. Use a version with no dash, because latest does not move for a preview.
3. Release it, as the top of .github/workflows/release.yml says.`, "The published image is not on the newest base");
    process.exitCode = 1;
  }
} catch (error) {
  report(`Could not check ${image} against ${base}: ${error.message}. This does not say that the image is out of date. Run it again later.`,
    "Could not check the published image's base");
  process.exitCode = 2;
}
