/**
 * Local TLS for the desktop vault: a per-install CA and a 127.0.0.1/localhost leaf.
 * The app window trusts the CA for its own origin; for Bitwarden desktop/CLI the
 * same CA is offered to the user's trust store by trustLocalCa().
 */

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import forge from "node-forge";

export interface LocalTls {
  readonly caFile: string;
  readonly certFile: string;
  readonly keyFile: string;
  readonly caPem: string;
}

function randomSerial(): string {
  let hex = forge.util.bytesToHex(forge.random.getBytesSync(16)).replace(/^0+/, "") || "01";
  // X.509 serials are positive integers: prefix 00 when the high bit would make it negative.
  if (Number.parseInt(hex[0]!, 16) >= 8) hex = `00${hex}`;
  return hex;
}

function createMaterial(): { caCert: forge.pki.Certificate; caKey: forge.pki.rsa.PrivateKey; cert: forge.pki.Certificate; key: forge.pki.rsa.PrivateKey } {
  const caKeys = forge.pki.rsa.generateKeyPair(2048);
  const caCert = forge.pki.createCertificate();
  caCert.publicKey = caKeys.publicKey;
  caCert.serialNumber = randomSerial();
  caCert.validity.notBefore = new Date(Date.now() - 60 * 60 * 1000);
  caCert.validity.notAfter = new Date(Date.now() + 10 * 365 * 24 * 60 * 60 * 1000);
  const caSubject = [
    { name: "commonName", value: "acrylmicrovmts Local CA" },
    { name: "organizationName", value: "acrylmicrovmts" },
  ];
  caCert.setSubject(caSubject);
  caCert.setIssuer(caSubject);
  caCert.setExtensions([
    { name: "basicConstraints", cA: true, critical: true },
    { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true },
    { name: "subjectKeyIdentifier" },
  ]);
  caCert.sign(caKeys.privateKey, forge.md.sha256.create());

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = randomSerial();
  cert.validity.notBefore = new Date(Date.now() - 60 * 60 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 5 * 365 * 24 * 60 * 60 * 1000);
  cert.setSubject([{ name: "commonName", value: "127.0.0.1" }]);
  cert.setIssuer(caSubject);
  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true, keyEncipherment: true, critical: true },
    { name: "extKeyUsage", serverAuth: true },
    {
      name: "subjectAltName",
      altNames: [
        { type: 7, ip: "127.0.0.1" },
        { type: 2, value: "localhost" },
      ],
    },
  ]);
  cert.sign(caKeys.privateKey, forge.md.sha256.create());
  return { caCert, caKey: caKeys.privateKey, cert, key: keys.privateKey };
}

export function ensureLocalTls(tlsDir: string): LocalTls {
  mkdirSync(tlsDir, { recursive: true, mode: 0o700 });
  const caFile = join(tlsDir, "ca.pem");
  const certFile = join(tlsDir, "cert.pem");
  const keyFile = join(tlsDir, "key.pem");
  if (!existsSync(caFile) || !existsSync(certFile) || !existsSync(keyFile)) {
    const material = createMaterial();
    writeFileSync(caFile, forge.pki.certificateToPem(material.caCert), { mode: 0o600 });
    writeFileSync(certFile, forge.pki.certificateToPem(material.cert), { mode: 0o600 });
    writeFileSync(keyFile, forge.pki.privateKeyToPem(material.key), { mode: 0o600 });
  }
  return { caFile, certFile, keyFile, caPem: readFileSync(caFile, "utf8") };
}

export interface TrustResult {
  readonly trusted: boolean;
  readonly detail: string;
}

function runQuiet(command: string, args: string[], timeoutMs: number): Promise<{ status: number | null; detail: string }> {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      resolve({ status: null, detail: "timed out" });
    }, timeoutMs);
    child.stdout.on("data", (chunk) => { output += chunk.toString(); });
    child.stderr.on("data", (chunk) => { output += chunk.toString(); });
    child.once("error", (error) => {
      clearTimeout(timer);
      resolve({ status: null, detail: error.message });
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve({ status: code, detail: output.trim().slice(-300) });
    });
  });
}

/**
 * Best effort per-user trust for the local CA so Bitwarden desktop and CLI accept
 * https://127.0.0.1:<port>. Never rejects; the OS prompt (if any) is the only thing
 * the person sees, and a refusal is reported in plain words by the caller.
 */
export async function trustLocalCa(tlsDir: string, tls: LocalTls, platform: NodeJS.Platform = process.platform): Promise<TrustResult> {
  const marker = join(tlsDir, "trusted.json");
  if (existsSync(marker)) {
    try {
      const saved = JSON.parse(readFileSync(marker, "utf8")) as { caFile?: string; platform?: string };
      if (saved.caFile === tls.caFile && saved.platform === platform) return { trusted: true, detail: "already trusted" };
    } catch {
      // redo below
    }
  }
  let result: TrustResult;
  if (platform === "darwin") {
    const keychain = join(homedir(), "Library", "Keychains", "login.keychain-db");
    const run = await runQuiet(
      "security",
      ["add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychain, tls.caFile],
      60_000,
    );
    result = run.status === 0
      ? { trusted: true, detail: "added to the login keychain" }
      : { trusted: false, detail: run.detail || "the keychain refused the certificate" };
  } else if (platform === "win32") {
    const run = await runQuiet("certutil", ["-user", "-addstore", "Root", tls.caFile], 60_000);
    result = run.status === 0
      ? { trusted: true, detail: "added to the current-user root store" }
      : { trusted: false, detail: run.detail || "certutil could not add the certificate" };
  } else {
    const nssdb = join(homedir(), ".pki", "nssdb");
    const probe = await runQuiet("certutil", ["-H"], 10_000);
    if (probe.status !== 0) {
      result = {
        trusted: false,
        detail: `Bitwarden needs this computer's local certificate trusted. Install the libnss3-tools package (or run: NODE_EXTRA_CA_CERTS=${tls.caFile}) to use Bitwarden with this vault.`,
      };
    } else {
      if (!existsSync(nssdb)) {
        mkdirSync(nssdb, { recursive: true, mode: 0o700 });
        await runQuiet("certutil", ["-N", "--empty-password", "-d", `sql:${nssdb}`], 10_000);
      }
      const run = await runQuiet(
        "certutil",
        ["-A", "-n", "acrylmicrovmts Local CA", "-t", "C,,", "-i", tls.caFile, "-d", `sql:${nssdb}`],
        30_000,
      );
      result = run.status === 0
        ? { trusted: true, detail: "added to the user NSS database" }
        : { trusted: false, detail: run.detail || "certutil could not add the certificate" };
    }
  }
  if (result.trusted) {
    writeFileSync(marker, `${JSON.stringify({ caFile: tls.caFile, platform, detail: result.detail }, null, 2)}\n`, { mode: 0o600 });
  }
  return result;
}
