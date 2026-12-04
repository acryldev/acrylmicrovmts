#!/usr/bin/env node
/**
 * Proof for spec 001 phase P2: two logins, one vault.
 *
 * One master password, one account made by our client (`createVaultAccount`: OPAQUE
 * registration and the Bitwarden registration in one call). Then, against the real
 * server binary over https:
 *
 *   - the official Bitwarden CLI logs in with the master password hash and creates an item;
 *     our client logs in with OPAQUE and reads that item decrypted,
 *   - our client writes an item; `bw sync` and `bw get item` read it,
 *   - our client changes the master password; `bw` logs in with the new one and the old
 *     one is refused,
 *
 * once for Argon2id and once for PBKDF2 accounts. The CLI is a test tool only (installed
 * in a temp folder), its data dir is a temp folder, and the script fails if the real
 * ~/Library/Application Support/Bitwarden CLI appears or changes.
 *
 * Run: npm run build && node scripts/two-logins-proof.mjs
 * Reuse an installed CLI: BW_CLI_DIR=/path/with/node_modules node scripts/two-logins-proof.mjs
 */

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import tls from "node:tls";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "dist", "cli.js");
if (!existsSync(cli)) throw new Error("dist/cli.js is missing: run `npm run build` first");
const { createVaultAccount, loginVault, DEFAULT_KDF } = await import(pathToFileURL(join(root, "dist", "vault", "index.js")).href);

const work = mkdtempSync(join(tmpdir(), "two-logins-proof-"));
const realBwDir = join(homedir(), "Library", "Application Support", "Bitwarden CLI");
const realBwBefore = existsSync(realBwDir) ? statSync(realBwDir).mtimeMs : null;
let server;
const step = (message) => console.log(`ok  ${message}`);
const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64");

const freePort = () =>
  new Promise((done) => {
    const probe = createServer().listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => done(port));
    });
  });

async function installBw() {
  if (process.env.BW_CLI_DIR) return join(process.env.BW_CLI_DIR, "node_modules", ".bin", "bw");
  const dir = join(work, "bw-install");
  await run("npm", ["install", "--prefix", dir, "@bitwarden/cli", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd: work });
  const bw = join(dir, "node_modules", ".bin", "bw");
  const { stdout } = await run(bw, ["--version"], { env: { ...process.env, BITWARDENCLI_APPDATA_DIR: join(work, "version-check") } });
  console.log(`using @bitwarden/cli ${stdout.trim()}`);
  return bw;
}

async function selfSignedCert() {
  const key = join(work, "key.pem");
  const cert = join(work, "cert.pem");
  await run("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=127.0.0.1",
    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ]);
  // Our client runs in this process: trust the throw-away certificate here (the CLI gets NODE_EXTRA_CA_CERTS).
  tls.setDefaultCACertificates([...tls.getCACertificates("default"), readFileSync(cert, "utf8")]);
  return { key, cert };
}

async function startServer({ key, cert }) {
  const port = await freePort();
  server = spawn(process.execPath, [cli, "serve", "--port", String(port), "--data", join(work, "vault-data"), "--tls-cert", cert, "--tls-key", key], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((done, fail) => {
    server.once("exit", (code) => fail(new Error(`server exited early (${code})`)));
    server.stdout.on("data", (chunk) => String(chunk).includes("listening") && done());
  });
  return `https://127.0.0.1:${port}`;
}

async function proof(bw, env, url, { email, password, newPassword, kdfName, kdf }) {
  const tag = `[${kdfName}]`;
  const bwEnv = { ...env, BITWARDENCLI_APPDATA_DIR: join(work, `appdata-${kdfName}`) };
  const bwRun = async (args, { session, pass } = {}) => {
    const { stdout } = await run(bw, [...args, "--nointeraction"], {
      env: { ...bwEnv, BW_PASSWORD: pass ?? password, ...(session ? { BW_SESSION: session } : {}) },
    });
    return stdout.trim();
  };
  const json = async (args, session) => JSON.parse(await bwRun(args, { session }));
  const bwLogin = (pass) => bwRun(["login", email, "--passwordenv", "BW_PASSWORD", "--raw"], { pass });

  const { serverKey } = await createVaultAccount({ server: url, email, password, kdf });
  step(`${tag} createVaultAccount: OPAQUE + Bitwarden registration from one master password`);

  // 1. the app writes, our client reads
  await bwRun(["config", "server", url]);
  let session = await bwLogin(password);
  const template = await json(["get", "template", "item"], session);
  const fromApp = await json(["create", "item", b64({
    ...template, type: 1, name: "Written by bw", notes: "app note",
    login: { username: "octocat", password: "app-secret-1", uris: [{ match: null, uri: "https://github.com" }] },
  })], session);
  step(`${tag} bw login (master password hash) + bw create item`);

  let ours = await loginVault({ server: url, email, password, pinnedServerKey: serverKey });
  const seen = (await ours.items()).find((item) => item.id === fromApp.id);
  assert.ok(seen, "our client did not find the item bw created");
  assert.equal(seen.name, "Written by bw");
  assert.equal(seen.notes, "app note");
  assert.deepEqual(seen.login, { username: "octocat", password: "app-secret-1", uris: ["https://github.com"] });
  step(`${tag} our client logged in with OPAQUE and decrypted the bw item (name, note, username, password, uri)`);

  // 2. our client writes, the app reads
  const made = await ours.createLogin({ name: "Written by our client", username: "dana", password: "client-secret-2", uri: "https://example.org", notes: "client note" });
  await bwRun(["sync"], { session });
  const back = await json(["get", "item", made.id], session);
  assert.equal(back.name, "Written by our client");
  assert.equal(back.notes, "client note");
  assert.equal(back.login.username, "dana");
  assert.equal(back.login.password, "client-secret-2");
  assert.equal(back.login.uris[0].uri, "https://example.org");
  assert.equal(await bwRun(["get", "password", made.id], { session }), "client-secret-2");
  step(`${tag} our client wrote an item; bw sync + bw get item decrypt it`);

  // 3. change the master password from our client: both logins follow
  await ours.changeMasterPassword({ currentPassword: password, newPassword });
  await bwRun(["logout"]);
  await assert.rejects(bwLogin(password), "the old master password still works in bw");
  session = await bwLogin(newPassword);
  assert.equal(await bwRun(["get", "password", made.id], { session }), "client-secret-2");
  await assert.rejects(loginVault({ server: url, email, password, pinnedServerKey: serverKey }), "the old password still works with OPAQUE");
  ours = await loginVault({ server: url, email, password: newPassword, pinnedServerKey: serverKey });
  assert.equal((await ours.item(fromApp.id)).login.password, "app-secret-1");
  step(`${tag} master password changed from our client: bw and OPAQUE both take the new one, the old one is refused, items intact`);
  await bwRun(["logout"]);
}

try {
  const bw = await installBw();
  const tlsFiles = await selfSignedCert();
  const url = await startServer(tlsFiles);
  const env = { ...process.env, NODE_EXTRA_CA_CERTS: tlsFiles.cert };
  step(`server up at ${url}`);
  await proof(bw, env, url, { email: "argon@example.com", password: "correct horse battery staple", newPassword: "a brand new passphrase 1", kdfName: "argon2id", kdf: DEFAULT_KDF });
  await proof(bw, env, url, { email: "pbkdf2@example.com", password: "another long passphrase", newPassword: "a brand new passphrase 2", kdfName: "pbkdf2", kdf: { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null } });

  const stored = readFileSync(join(work, "vault-data", "vault.json"), "utf8");
  for (const plain of ["Written by bw", "Written by our client", "app-secret-1", "client-secret-2", "octocat", "correct horse battery staple", "a brand new passphrase"]) {
    assert.ok(!stored.includes(plain), `plaintext "${plain}" found in vault.json`);
  }
  step("vault.json holds no plaintext and no master password");

  const realBwAfter = existsSync(realBwDir) ? statSync(realBwDir).mtimeMs : null;
  assert.equal(realBwAfter, realBwBefore, `${realBwDir} was touched`);
  step(`${realBwDir} ${realBwBefore === null ? "does not exist" : "is unchanged"}`);
  console.log("\nPASS: one master password, two logins, one vault (official Bitwarden CLI and our OPAQUE client)");
} catch (error) {
  console.error("\nFAIL:", error instanceof Error ? (error.stdout ? `${error.message}\n${error.stdout}\n${error.stderr}` : error.stack) : error);
  process.exitCode = 1;
} finally {
  server?.kill();
  rmSync(work, { recursive: true, force: true });
}
