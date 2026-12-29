import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

// Minimal DER encoder for pure-Node X.509 v3 Ed25519 certificates (zero external openssl dependency).
function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

const seq = (...items: Buffer[]) => derTlv(0x30, Buffer.concat(items));
const set = (...items: Buffer[]) => derTlv(0x31, Buffer.concat(items));
const oid = (dotted: string) => {
  const parts = dotted.split(".").map(Number);
  const out: number[] = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const tmp = [v & 0x7f];
    v >>>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    out.push(...tmp);
  }
  return derTlv(0x06, Buffer.from(out));
};
const utf8 = (s: string) => derTlv(0x0c, Buffer.from(s, "utf8"));
const octet = (b: Buffer) => derTlv(0x04, b);
const bitStr = (b: Buffer) => derTlv(0x03, Buffer.concat([Buffer.from([0x00]), b]));
const bool = (v: boolean) => derTlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const intBuf = (b: Buffer) => {
  const trimmed = b.length > 0 && (b[0] & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), b]) : b;
  return derTlv(0x02, trimmed);
};
const ctx = (n: number, content: Buffer) => derTlv(0xa0 | n, content);
const ctxPrim = (n: number, content: Buffer) => derTlv(0x80 | n, content);

function generalizedTime(d: Date): Buffer {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const s =
    p(d.getUTCFullYear(), 4) +
    p(d.getUTCMonth() + 1) +
    p(d.getUTCDate()) +
    p(d.getUTCHours()) +
    p(d.getUTCMinutes()) +
    p(d.getUTCSeconds()) +
    "Z";
  return derTlv(0x18, Buffer.from(s, "ascii"));
}

function derToPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

const ed25519AlgId = () => seq(oid("1.3.101.112"));
const commonName = (cn: string) => seq(set(seq(oid("2.5.4.3"), utf8(cn))));

function makeCert(opts: {
  subjectCn: string;
  issuerCn: string;
  subjectPublicKeyPem: string;
  issuerPrivateKeyPem: string;
  isCa?: boolean;
  sanIps?: string[];
  sanDns?: string[];
}): string {
  const now = Date.now();
  const notBefore = new Date(now - 60_000);
  const notAfter = new Date(now + 24 * 60 * 60 * 1000);
  const serial = randomBytes(12);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  const spki = createPublicKey(opts.subjectPublicKeyPem).export({ type: "spki", format: "der" });
  const exts: Buffer[] = [];
  if (opts.isCa) {
    exts.push(seq(oid("2.5.29.19"), bool(true), octet(seq(bool(true)))));
    exts.push(seq(oid("2.5.29.15"), bool(true), octet(derTlv(0x03, Buffer.from([0x01, 0x06])))));
  } else {
    exts.push(seq(oid("2.5.29.19"), bool(true), octet(seq())));
    const sanItems: Buffer[] = [];
    for (const dns of opts.sanDns ?? []) sanItems.push(ctxPrim(2, Buffer.from(dns, "ascii")));
    for (const ip of opts.sanIps ?? []) {
      const octets = ip.split(".").map(Number);
      sanItems.push(ctxPrim(7, Buffer.from(octets)));
    }
    if (sanItems.length > 0) {
      exts.push(seq(oid("2.5.29.17"), octet(seq(...sanItems))));
    }
  }

  const tbs = seq(
    ctx(0, intBuf(Buffer.from([0x02]))), // v3
    intBuf(serial),
    ed25519AlgId(),
    commonName(opts.issuerCn),
    seq(generalizedTime(notBefore), generalizedTime(notAfter)),
    commonName(opts.subjectCn),
    spki,
    ctx(3, seq(...exts)),
  );
  const sig = cryptoSign(null, tbs, createPrivateKey(opts.issuerPrivateKeyPem));
  return derToPem("CERTIFICATE", seq(tbs, ed25519AlgId(), bitStr(sig)));
}

function genEd25519Pem() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export interface TestPkiFiles {
  caCertFile: string;
  serverCertFile: string;
  serverKeyFile: string;
  clientCertFile: string;
  clientKeyFile: string;
  rogueClientCertFile: string;
  rogueClientKeyFile: string;
}

/** Generates an isolated Ed25519 CA, server cert (SAN 127.0.0.1/localhost), valid client cert, and rogue client cert. */
export function generateTestPki(dir: string): TestPkiFiles {
  const ca = genEd25519Pem();
  const srv = genEd25519Pem();
  const cli = genEd25519Pem();
  const rogueCa = genEd25519Pem();
  const rogueCli = genEd25519Pem();

  const caCert = makeCert({
    subjectCn: "Pincullis Test Root CA",
    issuerCn: "Pincullis Test Root CA",
    subjectPublicKeyPem: ca.publicKeyPem,
    issuerPrivateKeyPem: ca.privateKeyPem,
    isCa: true,
  });
  const serverCert = makeCert({
    subjectCn: "localhost",
    issuerCn: "Pincullis Test Root CA",
    subjectPublicKeyPem: srv.publicKeyPem,
    issuerPrivateKeyPem: ca.privateKeyPem,
    sanDns: ["localhost"],
    sanIps: ["127.0.0.1"],
  });
  const clientCert = makeCert({
    subjectCn: "gw-mtls",
    issuerCn: "Pincullis Test Root CA",
    subjectPublicKeyPem: cli.publicKeyPem,
    issuerPrivateKeyPem: ca.privateKeyPem,
  });
  const rogueClientCert = makeCert({
    subjectCn: "gw-rogue",
    issuerCn: "Rogue Untrusted CA",
    subjectPublicKeyPem: rogueCli.publicKeyPem,
    issuerPrivateKeyPem: rogueCa.privateKeyPem,
  });

  const files: TestPkiFiles = {
    caCertFile: join(dir, "ca.pem"),
    serverCertFile: join(dir, "server.pem"),
    serverKeyFile: join(dir, "server.key"),
    clientCertFile: join(dir, "client.pem"),
    clientKeyFile: join(dir, "client.key"),
    rogueClientCertFile: join(dir, "rogue-client.pem"),
    rogueClientKeyFile: join(dir, "rogue-client.key"),
  };
  writeFileSync(files.caCertFile, caCert, "utf8");
  writeFileSync(files.serverCertFile, serverCert, "utf8");
  writeFileSync(files.serverKeyFile, srv.privateKeyPem, "utf8");
  writeFileSync(files.clientCertFile, clientCert, "utf8");
  writeFileSync(files.clientKeyFile, cli.privateKeyPem, "utf8");
  writeFileSync(files.rogueClientCertFile, rogueClientCert, "utf8");
  writeFileSync(files.rogueClientKeyFile, rogueCli.privateKeyPem, "utf8");
  return files;
}
