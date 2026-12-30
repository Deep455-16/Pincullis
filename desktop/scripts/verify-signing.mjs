import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

/**
 * Code Signing & Notarization Preflight + Post-Packaging Verification (LIM-09).
 *
 * Modes:
 *   node verify-signing.mjs --preflight [--platform darwin|win32|linux] [--require-signed]
 *   node verify-signing.mjs --verify <releaseDir> [--require-signed] [--out <report.json>]
 *
 * Never fabricates signed/notarized status. In `--require-signed` mode (used on
 * production `release` events), missing credentials or unsigned artifacts FAIL CLOSED.
 */

const args = process.argv.slice(2);
const hasFlag = (f) => args.includes(f);
const argValue = (f) => {
  const i = args.indexOf(f);
  return i >= 0 && args[i + 1] ? args[i + 1] : undefined;
};

const requireSigned = hasFlag("--require-signed");
const isPreflight = hasFlag("--preflight");
const verifyDir = argValue("--verify");
const outFile = argValue("--out");
const platform = argValue("--platform") ?? process.platform;

function checkPreflight() {
  const macCert = Boolean(process.env.CSC_LINK || process.env.MAC_CSC_LINK);
  const macPass = Boolean(process.env.CSC_KEY_PASSWORD || process.env.MAC_CSC_KEY_PASSWORD);
  const appleId = Boolean(process.env.APPLE_ID);
  const applePwd = Boolean(process.env.APPLE_APP_SPECIFIC_PASSWORD);
  const appleTeam = Boolean(process.env.APPLE_TEAM_ID);
  const winCert = Boolean(process.env.WIN_CSC_LINK);
  const winPass = Boolean(process.env.WIN_CSC_KEY_PASSWORD);

  const missing = [];
  let signingConfigured = false;
  let notarizationConfigured = false;

  if (platform === "darwin") {
    signingConfigured = macCert && macPass;
    notarizationConfigured = signingConfigured && appleId && applePwd && appleTeam;
    if (!macCert) missing.push("MAC_CSC_LINK");
    if (!macPass) missing.push("MAC_CSC_KEY_PASSWORD");
    if (!appleId) missing.push("APPLE_ID");
    if (!applePwd) missing.push("APPLE_APP_SPECIFIC_PASSWORD");
    if (!appleTeam) missing.push("APPLE_TEAM_ID");
  } else if (platform === "win32") {
    signingConfigured = winCert && winPass;
    if (!winCert) missing.push("WIN_CSC_LINK");
    if (!winPass) missing.push("WIN_CSC_KEY_PASSWORD");
  } else {
    // Linux AppImage/DEB uses SHA256SUMS + Ed25519 update manifest signing.
    signingConfigured = false;
    missing.push("GPG_SIGNING_KEY (optional for Linux .deb)");
  }

  const report = {
    mode: "preflight",
    platform,
    requireSigned,
    signingConfigured,
    notarizationConfigured,
    buildClassification: signingConfigured ? "SIGNED_CANDIDATE" : "UNSIGNED_DEVELOPMENT_PRE_RELEASE",
    missingSecrets: missing,
    checkedAt: new Date().toISOString(),
  };

  if (outFile) {
    mkdirSync(dirname(resolve(outFile)), { recursive: true });
    writeFileSync(resolve(outFile), JSON.stringify(report, null, 2) + "\n", "utf8");
  }
  console.log(JSON.stringify(report, null, 2));

  if (requireSigned && platform !== "linux" && !signingConfigured) {
    console.error(`ERROR: --require-signed set on ${platform}, but required signing secrets are missing: ${missing.join(", ")}`);
    process.exit(1);
  }
  if (requireSigned && platform === "darwin" && !notarizationConfigured) {
    console.error(`ERROR: --require-signed set on macOS, but notarization secrets are missing: ${missing.join(", ")}`);
    process.exit(1);
  }
}

function verifyMacArtifact(fullPath) {
  const result = { file: fullPath, signed: false, hardenedRuntime: false, timestamped: false, gatekeeperAccepted: false, notarizedStapled: false, detail: "" };
  const cs = spawnSync("codesign", ["--verify", "--deep", "--strict", "--verbose=2", fullPath], { encoding: "utf8" });
  const info = spawnSync("codesign", ["-dv", "--verbose=4", fullPath], { encoding: "utf8" });
  const infoText = `${info.stdout ?? ""}\n${info.stderr ?? ""}`;
  result.signed = cs.status === 0 && !/code object is not signed/i.test(infoText);
  result.hardenedRuntime = /flags=.*runtime/i.test(infoText);
  result.timestamped = /Timestamp=/i.test(infoText);
  if (fullPath.endsWith(".dmg")) {
    const sp = spawnSync("spctl", ["--assess", "--type", "open", "--context", "context:primary-signature", "-v", fullPath], { encoding: "utf8" });
    result.gatekeeperAccepted = sp.status === 0;
    const st = spawnSync("xcrun", ["stapler", "validate", fullPath], { encoding: "utf8" });
    result.notarizedStapled = st.status === 0;
  }
  result.detail = result.signed ? "signature verified" : (cs.stderr || info.stderr || "unsigned").trim().slice(0, 300);
  return result;
}

function verifyWinArtifact(fullPath) {
  const psScript = [
    "$ErrorActionPreference = 'Stop'",
    "$sig = Get-AuthenticodeSignature -LiteralPath $env:PINCULLIS_VERIFY_FILE",
    "@{ status = [string]$sig.Status; subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }; thumbprint = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null }; timestamped = [bool]$sig.TimeStamperCertificate } | ConvertTo-Json -Compress",
  ].join("\n");
  const r = spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", psScript], {
    encoding: "utf8",
    env: { ...process.env, PINCULLIS_VERIFY_FILE: fullPath },
    windowsHide: true,
  });
  if (r.error || r.status !== 0) {
    return { file: fullPath, signed: false, timestamped: false, detail: r.error?.message ?? (r.stderr || "verification failed").trim().slice(0, 300) };
  }
  const parsed = JSON.parse((r.stdout ?? "").trim().split(/\r?\n/).pop() || "{}");
  return {
    file: fullPath,
    signed: parsed.status === "Valid",
    status: parsed.status,
    publisher: parsed.subject ?? null,
    thumbprint: parsed.thumbprint ?? null,
    timestamped: Boolean(parsed.timestamped),
    detail: `Authenticode status: ${parsed.status}`,
  };
}

function runVerify(dirArg) {
  const dir = resolve(dirArg);
  if (!existsSync(dir)) {
    console.error(`ERROR: release directory not found: ${dir}`);
    process.exit(1);
  }
  const files = readdirSync(dir)
    .filter((f) => !f.startsWith("."))
    .sort()
    .map((f) => join(dir, f))
    .filter((f) => statSync(f).isFile() && /\.(dmg|zip|exe|AppImage|deb)$/i.test(f));

  const results = [];
  for (const f of files) {
    if (process.platform === "darwin" && /\.(dmg|zip)$/i.test(f)) {
      results.push(verifyMacArtifact(f));
    } else if (process.platform === "win32" && /\.exe$/i.test(f)) {
      results.push(verifyWinArtifact(f));
    } else {
      results.push({ file: f, signed: false, timestamped: false, detail: `unsigned artifact (${process.platform}); integrity via SHA256SUMS.txt` });
    }
  }

  const allSigned = results.length > 0 && results.every((r) => r.signed);
  const report = {
    mode: "verify",
    platform: process.platform,
    releaseDir: dir,
    requireSigned,
    artifactCount: results.length,
    allSigned,
    buildClassification: allSigned ? "SIGNED_VERIFIED" : "UNSIGNED_DEVELOPMENT_PRE_RELEASE",
    results,
    checkedAt: new Date().toISOString(),
  };

  if (outFile) {
    mkdirSync(dirname(resolve(outFile)), { recursive: true });
    writeFileSync(resolve(outFile), JSON.stringify(report, null, 2) + "\n", "utf8");
  }
  console.log(JSON.stringify(report, null, 2));

  if (requireSigned && process.platform !== "linux" && !allSigned) {
    console.error("ERROR: --require-signed failed because one or more artifacts are unsigned or failed signature verification.");
    process.exit(1);
  }
}

if (isPreflight) {
  checkPreflight();
} else if (verifyDir) {
  runVerify(verifyDir);
} else {
  console.error("Usage: node verify-signing.mjs --preflight | --verify <releaseDir> [--require-signed] [--out <file>]");
  process.exit(1);
}
