#!/usr/bin/env node
/**
 * Proof for spec 001 phase P1: the official Bitwarden CLI works against our server.
 *
 * The CLI (`@bitwarden/cli`, GPL) is only a test tool here: it is installed in a
 * temporary folder and never becomes a dependency. The script
 *
 *   1. starts our server through the real binary (`dist/cli.js serve`) on a free
 *      port, over https with a throw-away certificate (the CLI refuses plain http),
 *   2. creates an account with `dist/cli.js register`,
 *   3. drives `bw`: config server, login, sync, folder and item create / edit /
 *      delete (trash, restore, permanent), logout, login again,
 *   4. checks the server's data file holds ciphertext only,
 *
 * once for Argon2id and once for PBKDF2 accounts. Everything lives under a temp
 * dir (BITWARDENCLI_APPDATA_DIR too), which is removed at the end.
 *
 * Run: npm run build && node scripts/bw-cli-proof.mjs
 * Reuse an installed CLI: BW_CLI_DIR=/path/with/node_modules node scripts/bw-cli-proof.mjs
 */

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "dist", "cli.js");
if (!existsSync(cli)) throw new Error("dist/cli.js is missing: run `npm run build` first");

const work = mkdtempSync(join(tmpdir(), "bw-proof-"));
let server;
const step = (message) => console.log(`ok  ${message}`);

const freePort = () =>
  new Promise((done) => {
    const probe = createServer().listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => done(port));
    });
  });

const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64");

async function installBw() {
  if (process.env.BW_CLI_DIR) return join(process.env.BW_CLI_DIR, "node_modules", ".bin", "bw");
  const dir = join(work, "bw-install");
  await run("npm", ["install", "--prefix", dir, "@bitwarden/cli", "--ignore-scripts", "--no-audit", "--no-fund"], {
    cwd: work,
  });
  const { stdout } = await run(join(dir, "node_modules", ".bin", "bw"), ["--version"], {
    env: { ...process.env, BITWARDENCLI_APPDATA_DIR: join(work, "version-check") },
  });
  console.log(`using @bitwarden/cli ${stdout.trim()}`);
  return join(dir, "node_modules", ".bin", "bw");
}

async function selfSignedCert() {
  const key = join(work, "key.pem");
  const cert = join(work, "cert.pem");
  await run("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=127.0.0.1",
    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ]);
  return { key, cert };
}

async function startServer({ key, cert }) {
  const port = await freePort();
  const dataDir = join(work, "vault-data");
  server = spawn(process.execPath, [cli, "serve", "--port", String(port), "--data", dataDir, "--tls-cert", cert, "--tls-key", key], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((done, fail) => {
    server.once("exit", (code) => fail(new Error(`server exited early (${code})`)));
    server.stdout.on("data", (chunk) => String(chunk).includes("listening") && done());
  });
  return { url: `https://127.0.0.1:${port}`, dataDir };
}

async function proof(bw, env, url, dataDir, { email, password, kdf }) {
  const bwEnv = { ...env, BW_PASSWORD: password, BITWARDENCLI_APPDATA_DIR: join(work, `appdata-${kdf}`) };
  const bwRun = async (args, session) => {
    const { stdout } = await run(bw, [...args, "--nointeraction"], { env: { ...bwEnv, ...(session ? { BW_SESSION: session } : {}) } });
    return stdout.trim();
  };
  const json = async (args, session) => JSON.parse(await bwRun(args, session));

  await run(process.execPath, [cli, "register", "--server", url, "--email", email, "--kdf", kdf], {
    env: { ...bwEnv, ACRYLMICROVMTS_PASSWORD: password },
  });
  step(`[${kdf}] account registered with \`acrylmicrovmts register\``);

  await bwRun(["config", "server", url]);
  let session = await bwRun(["login", email, "--passwordenv", "BW_PASSWORD", "--raw"]);
  assert.ok(session.length > 20);
  step(`[${kdf}] bw config server + bw login`);

  await bwRun(["sync"], session);
  assert.deepEqual(await json(["list", "items"], session), []);
  step(`[${kdf}] bw sync (empty vault)`);

  const folder = await json(["create", "folder", b64({ name: "Work" })], session);
  assert.equal(folder.name, "Work");
  step(`[${kdf}] folder created (name decrypts to "Work")`);

  const template = await json(["get", "template", "item"], session);
  const item = {
    ...template,
    type: 1,
    name: "GitHub",
    notes: "my notes",
    folderId: folder.id,
    login: { username: "octocat", password: "hunter2-plain", uris: [{ match: null, uri: "https://github.com" }] },
  };
  const created = await json(["create", "item", b64(item)], session);
  assert.equal(created.name, "GitHub");
  step(`[${kdf}] item created`);

  const listed = await json(["list", "items"], session);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].login.password, "hunter2-plain");
  assert.equal(listed[0].folderId, folder.id);
  step(`[${kdf}] item listed, decrypted by the client`);

  const edited = await json(["edit", "item", created.id, b64({ ...created, name: "GitHub (work)", login: { ...created.login, password: "changed-pw" } })], session);
  assert.equal(edited.name, "GitHub (work)");
  assert.equal(await bwRun(["get", "password", created.id], session), "changed-pw");
  step(`[${kdf}] item edited`);

  const renamed = await json(["edit", "folder", folder.id, b64({ name: "Work 2" })], session);
  assert.equal(renamed.name, "Work 2");
  step(`[${kdf}] folder renamed`);

  await bwRun(["delete", "item", created.id], session);
  assert.equal((await json(["list", "items"], session)).length, 0);
  assert.equal((await json(["list", "items", "--trash"], session)).length, 1);
  await bwRun(["restore", "item", created.id], session);
  assert.equal((await json(["list", "items"], session)).length, 1);
  step(`[${kdf}] item deleted to trash and restored`);

  const second = await json(["create", "item", b64({ ...template, type: 2, name: "Wi-Fi note", notes: "secret passphrase", login: null, secureNote: { type: 0 } })], session);
  await bwRun(["delete", "item", second.id, "--permanent"], session);
  assert.equal((await json(["list", "items"], session)).length, 1);
  step(`[${kdf}] second item created and deleted permanently`);

  // The server's file holds ciphertext only.
  const stored = readFileSync(join(dataDir, "vault.json"), "utf8");
  for (const plain of ["GitHub", "octocat", "hunter2-plain", "changed-pw", "my notes", "Wi-Fi note", "secret passphrase", "Work 2"]) {
    assert.ok(!stored.includes(plain), `plaintext "${plain}" found in vault.json`);
  }
  step(`[${kdf}] vault.json holds no plaintext`);

  await bwRun(["logout"]);
  session = await bwRun(["login", email, "--passwordenv", "BW_PASSWORD", "--raw"]);
  await bwRun(["sync"], session);
  const again = await json(["list", "items"], session);
  assert.equal(again.length, 1);
  assert.equal(again[0].name, "GitHub (work)");
  assert.equal(again[0].login.password, "changed-pw");
  assert.equal(again[0].folderId, folder.id);
  const folders = await json(["list", "folders"], session);
  assert.ok(folders.some((entry) => entry.name === "Work 2"));
  step(`[${kdf}] logout, login again: the item and folder are there`);

  await bwRun(["delete", "folder", folder.id], session);
  await bwRun(["sync", "--force"], session);
  assert.ok(!(await json(["list", "items"], session))[0].folderId);
  step(`[${kdf}] folder deleted, its item moved out of it`);
  await bwRun(["logout"]);
}

try {
  const bw = await installBw();
  const tls = await selfSignedCert();
  const { url, dataDir } = await startServer(tls);
  const env = { ...process.env, NODE_EXTRA_CA_CERTS: tls.cert };
  step(`server up at ${url}`);
  await proof(bw, env, url, dataDir, { email: "argon@example.com", password: "correct horse battery staple", kdf: "argon2id" });
  await proof(bw, env, url, dataDir, { email: "pbkdf2@example.com", password: "another long passphrase", kdf: "pbkdf2" });
  console.log("\nPASS: the official Bitwarden CLI works against the vault server");
} catch (error) {
  console.error("\nFAIL:", error instanceof Error ? (error.stdout ? `${error.message}\n${error.stdout}\n${error.stderr}` : error.stack) : error);
  process.exitCode = 1;
} finally {
  server?.kill();
  rmSync(work, { recursive: true, force: true });
}
