#!/usr/bin/env node
/**
 * acrylmicrovmts - run the vault server, and create an account on it.
 *
 *   acrylmicrovmts serve    --port 8087 --data ./vault-data [--host 127.0.0.1]
 *                           [--tls-cert cert.pem --tls-key key.pem] [--no-registration] [--verbose]
 *   acrylmicrovmts register --server https://vault.example --email you@example.com [--kdf argon2id|pbkdf2]
 *                           (password from $ACRYLMICROVMTS_PASSWORD or the first line of stdin)
 *
 * The Bitwarden apps and CLI only talk https, so put the server behind a TLS proxy
 * or pass --tls-cert and --tls-key.
 */

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { DEFAULT_KDF, createAccountMaterial, serveVault } from "./vault/index.js";

const usage = `usage:
  acrylmicrovmts serve --port 8087 --data ./vault-data [--host 127.0.0.1] [--tls-cert F --tls-key F] [--no-registration] [--verbose]
  acrylmicrovmts register --server URL --email ADDRESS [--kdf argon2id|pbkdf2]   (password: $ACRYLMICROVMTS_PASSWORD or first line of stdin)`;

async function readPassword(): Promise<string> {
  const fromEnv = process.env.ACRYLMICROVMTS_PASSWORD;
  if (fromEnv) return fromEnv;
  return readFileSync(0, "utf8").split("\n")[0] ?? "";
}

async function main(): Promise<number> {
  const [command, ...rest] = process.argv.slice(2);
  const { values } = parseArgs({
    args: rest,
    options: {
      port: { type: "string", default: "8087" },
      host: { type: "string", default: "127.0.0.1" },
      data: { type: "string", default: "./vault-data" },
      "tls-cert": { type: "string" },
      "tls-key": { type: "string" },
      "no-registration": { type: "boolean", default: false },
      verbose: { type: "boolean", default: false },
      server: { type: "string" },
      email: { type: "string" },
      kdf: { type: "string", default: "argon2id" },
    },
  });

  if (command === "serve") {
    const cert = values["tls-cert"];
    const key = values["tls-key"];
    if (Boolean(cert) !== Boolean(key)) throw new Error("--tls-cert and --tls-key go together");
    const server = await serveVault({
      dataDir: values.data,
      port: Number(values.port),
      host: values.host,
      allowRegistration: !values["no-registration"],
      log: values.verbose ? (line) => console.log(line) : undefined,
      tls: cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined,
    });
    const scheme = cert ? "https" : "http";
    console.log(`vault listening on ${scheme}://${values.host}:${Number(values.port)} (data: ${values.data})`);
    const stop = () => server.close(() => process.exit(0));
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return -1;
  }

  if (command === "register") {
    if (!values.server || !values.email) throw new Error("--server and --email are required");
    const password = await readPassword();
    if (password.length < 8) throw new Error("the master password needs at least 8 characters");
    if (values.kdf !== "argon2id" && values.kdf !== "pbkdf2") throw new Error("--kdf is argon2id or pbkdf2");
    const account = await createAccountMaterial({
      email: values.email,
      password,
      kdf: values.kdf === "pbkdf2" ? { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null } : DEFAULT_KDF,
    });
    const response = await fetch(new URL("/identity/accounts/register", values.server), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(account.registration),
    });
    if (!response.ok) throw new Error(`register failed: ${response.status} ${await response.text()}`);
    console.log(`account created for ${values.email}`);
    return 0;
  }

  console.error(usage);
  return 2;
}

main().then(
  (code) => {
    if (code >= 0) process.exit(code);
  },
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  },
);
