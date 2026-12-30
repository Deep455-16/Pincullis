import { createHash, createPrivateKey, sign } from "node:crypto";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const DOMAIN = "pincullis.desktop.update/1";

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function argValue(flag) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : undefined;
}

const artifact = argValue("--artifact");
const version = argValue("--version");
const minEngineVersion = argValue("--min-engine") ?? "0.1.0";
const platform = argValue("--platform") ?? process.platform;
const arch = argValue("--arch") ?? (process.arch === "arm64" ? "arm64" : "x64");
const releaseUrl = argValue("--url");
const output = argValue("--out") ?? "update-manifest.json";
const keyId = argValue("--key-id");
const channel = argValue("--channel");
const seqRaw = argValue("--sequence");
const expiresHoursRaw = argValue("--expires-hours");
const isTestManifest = process.argv.includes("--test-key");
const keyPem = process.env.PINCULLIS_RELEASE_SIGNING_KEY;

if (!artifact || !version || !releaseUrl) {
  console.error(
    "Usage: node generate-update-manifest.mjs --artifact <file> --version <semver> --url <https://...> [--platform darwin|win32|linux] [--arch x64|arm64] [--min-engine 0.1.0] [--key-id id] [--channel stable|beta|canary|dev] [--sequence N] [--expires-hours H] [--test-key] [--out update-manifest.json]",
  );
  process.exit(1);
}
if (!releaseUrl.startsWith("https://")) {
  console.error("ERROR: --url must use https://");
  process.exit(1);
}
const fullArtifact = resolve(artifact);
if (!existsSync(fullArtifact)) {
  console.error(`ERROR: artifact not found: ${fullArtifact}`);
  process.exit(1);
}

const data = readFileSync(fullArtifact);
const sha256 = createHash("sha256").update(data).digest("hex");
const publishedMs = Date.now();
const unsigned = {
  version,
  minEngineVersion,
  platform,
  arch,
  releaseUrl,
  sha256,
  artifactBytes: statSync(fullArtifact).size,
  publishedAt: new Date(publishedMs).toISOString(),
  ...(keyId ? { keyId } : {}),
  ...(channel ? { channel } : {}),
  ...(seqRaw ? { sequence: Number(seqRaw) } : {}),
  ...(expiresHoursRaw ? { expiresAt: new Date(publishedMs + Number(expiresHoursRaw) * 3_600_000).toISOString() } : {}),
  ...(isTestManifest ? { isTestManifest: true } : {}),
};

if (!keyPem) {
  console.error("ERROR: PINCULLIS_RELEASE_SIGNING_KEY (Ed25519 PEM) is required to sign update-manifest.json.");
  process.exit(1);
}

const privKey = createPrivateKey(keyPem);
const sigInput = Buffer.from(`${DOMAIN}\n${canonicalJson(unsigned)}`, "utf8");
const signature = sign(null, sigInput, privKey).toString("base64url");
const signed = { ...unsigned, signature };

writeFileSync(resolve(output), JSON.stringify(signed, null, 2) + "\n", { mode: 0o644 });
console.log(`OK: wrote signed update manifest to ${resolve(output)} (sha256=${sha256}${isTestManifest ? ", TEST_KEY" : ""})`);
