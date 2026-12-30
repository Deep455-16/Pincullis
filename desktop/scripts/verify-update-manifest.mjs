import { createHash, createPublicKey, verify } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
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

const manifestPath = argValue("--manifest");
const artifactPath = argValue("--artifact");
const expectedChannel = argValue("--channel");
const expectedPlatform = argValue("--platform");
const expectedArch = argValue("--arch");
const allowTestKeys = process.argv.includes("--allow-test-keys");
const pubKeyPem = process.env.PINCULLIS_UPDATE_PUBLIC_KEY;

if (!manifestPath) {
  console.error(
    "Usage: node verify-update-manifest.mjs --manifest <file> [--artifact <file>] [--channel stable|beta|canary|dev] [--platform darwin|win32|linux] [--arch x64|arm64] [--allow-test-keys]",
  );
  process.exit(1);
}
if (!pubKeyPem) {
  console.error("ERROR: PINCULLIS_UPDATE_PUBLIC_KEY (Ed25519 PEM) is required.");
  process.exit(1);
}
if (!existsSync(resolve(manifestPath))) {
  console.error(`ERROR: manifest not found: ${resolve(manifestPath)}`);
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(resolve(manifestPath), "utf8"));
if (manifest.isTestManifest && !allowTestKeys) {
  console.error("ERROR: refusing test manifest without --allow-test-keys.");
  process.exit(1);
}
if (typeof manifest.signature !== "string" || !manifest.signature) {
  console.error("ERROR: manifest is missing Ed25519 signature.");
  process.exit(1);
}
const { signature, ...unsigned } = manifest;
const pubKey = createPublicKey(pubKeyPem);
const sigInput = Buffer.from(`${DOMAIN}\n${canonicalJson(unsigned)}`, "utf8");
if (!verify(null, sigInput, pubKey, Buffer.from(signature, "base64url"))) {
  console.error("ERROR: Ed25519 signature verification failed.");
  process.exit(1);
}
if (expectedChannel && manifest.channel !== expectedChannel) {
  console.error(`ERROR: channel mismatch (${manifest.channel} != ${expectedChannel}).`);
  process.exit(1);
}
if (expectedPlatform && manifest.platform !== expectedPlatform) {
  console.error(`ERROR: platform mismatch (${manifest.platform} != ${expectedPlatform}).`);
  process.exit(1);
}
if (expectedArch && manifest.arch !== expectedArch) {
  console.error(`ERROR: arch mismatch (${manifest.arch} != ${expectedArch}).`);
  process.exit(1);
}
if (manifest.expiresAt && Date.now() > Date.parse(manifest.expiresAt)) {
  console.error(`ERROR: manifest expired at ${manifest.expiresAt}.`);
  process.exit(1);
}
if (artifactPath) {
  const bytes = readFileSync(resolve(artifactPath));
  const actualSha = createHash("sha256").update(bytes).digest("hex");
  if (actualSha.toLowerCase() !== String(manifest.sha256).toLowerCase()) {
    console.error(`ERROR: artifact SHA-256 mismatch (${actualSha} != ${manifest.sha256}).`);
    process.exit(1);
  }
  if (manifest.artifactBytes !== undefined && bytes.byteLength !== manifest.artifactBytes) {
    console.error(`ERROR: artifact byte length mismatch (${bytes.byteLength} != ${manifest.artifactBytes}).`);
    process.exit(1);
  }
}

console.log(JSON.stringify({ ok: true, version: manifest.version, platform: manifest.platform, arch: manifest.arch, channel: manifest.channel, isTestManifest: Boolean(manifest.isTestManifest) }));
