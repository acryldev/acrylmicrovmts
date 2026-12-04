#!/usr/bin/env node
/**
 * acrylmicrovmts - run the vault server, and create an account on it.
 *
 *   acrylmicrovmts serve    --port 8087 --data ./vault-data [--host 127.0.0.1]
 *                           [--tls-cert cert.pem --tls-key key.pem] [--no-registration] [--verbose] [--quiet]
 *   acrylmicrovmts register --server https://vault.example --email you@example.com [--kdf argon2id|pbkdf2]
 *                           (password from $ACRYLMICROVMTS_PASSWORD or the first line of stdin)
 *
 * The Bitwarden apps and CLI only talk https, so put the server behind a TLS proxy
 * or pass --tls-cert and --tls-key.
 */

import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { DEFAULT_KDF, createVaultAccount, serveVault } from "./vault/index.js";

const require = createRequire(import.meta.url);
const { version } = require("../package.json") as { version: string };

export const usage = `acrylmicrovmts ${version} - a vault server that works with the Bitwarden apps (stores only encrypted data)

usage: acrylmicrovmts <command> [options]

commands:
  serve       run the vault server
                --port 8087  --data ./vault-data  [--host 127.0.0.1]
                [--tls-cert FILE --tls-key FILE]  (the Bitwarden apps need https)
                [--no-registration]  [--verbose]  [--quiet]
  register    create an account on a running server
                --server URL  --email ADDRESS  [--kdf argon2id|pbkdf2]
                (password: $ACRYLMICROVMTS_PASSWORD or the first line of stdin)
  help        show this help (also --help, -h)
  version     print the version (also --version, -v)

guide: https://github.com/acryldev/acrylmicrovmts/blob/main/docs/vault-server.md`;

export interface Io {
  out: (line: string) => void;
  err: (line: string) => void;
}

const consoleIo: Io = {
  out: (line) => console.log(line),
  err: (line) => console.error(line),
};

/** What `serve` prints below its listening line: what this is, and the commands that come next. */
export function startupInstructions(input: {
  url: string;
  tls: boolean;
  registration: boolean;
  port: number;
  dataDir: string;
}): string[] {
  const lines = [
    "",
    "acrylmicrovmts: a vault server that works with the Bitwarden apps. It stores only encrypted data.",
    "Prototype: use test entries only.",
    `Open ${input.url} in a browser for the same steps.`,
    "",
  ];

  if (!input.tls) {
    lines.push(
      "The Bitwarden apps and CLI need https, even on localhost. Make a certificate for this machine:",
      '  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout vault-key.pem -out vault-cert.pem \\',
      '    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"',
      `  then start with: acrylmicrovmts serve --port ${input.port} --data ${input.dataDir} --tls-cert vault-cert.pem --tls-key vault-key.pem`,
      "",
    );
  }

  if (input.registration)
    lines.push(
      `register:       ACRYLMICROVMTS_PASSWORD='a long passphrase' acrylmicrovmts register --server ${input.url} --email you@example.com`,
    );
  else lines.push("Registration is closed (--no-registration): no new account can be made.");

  lines.push(`Bitwarden CLI:  bw config server ${input.url}`);
  return lines;
}

async function readPassword(): Promise<string> {
  const fromEnv = process.env.ACRYLMICROVMTS_PASSWORD;
  if (fromEnv) return fromEnv;
  return readFileSync(0, "utf8").split("\n")[0] ?? "";
}

/** Runs one command line. Returns the exit code; `serve` returns -1 while the server runs. */
export async function main(argv: string[] = process.argv.slice(2), io: Io = consoleIo): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h") || argv[0] === "help") {
    io.out(usage);
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-v") || argv[0] === "version") {
    io.out(version);
    return 0;
  }

  const [command, ...rest] = argv;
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
      quiet: { type: "boolean", default: false },
      server: { type: "string" },
      email: { type: "string" },
      kdf: { type: "string", default: "argon2id" },
    },
  });

  if (command === "serve") {
    const cert = values["tls-cert"];
    const key = values["tls-key"];
    if (Boolean(cert) !== Boolean(key)) throw new Error("--tls-cert and --tls-key go together");
    const allowRegistration = !values["no-registration"];
    const server = await serveVault({
      dataDir: values.data,
      port: Number(values.port),
      host: values.host,
      allowRegistration,
      version,
      log: values.verbose ? (line) => io.out(line) : undefined,
      tls: cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined,
    });
    const scheme = cert ? "https" : "http";
    const url = `${scheme}://${values.host}:${Number(values.port)}`;
    io.out(`vault listening on ${url} (data: ${values.data})`);
    if (!values.quiet)
      for (const line of startupInstructions({
        url,
        tls: Boolean(cert),
        registration: allowRegistration,
        port: Number(values.port),
        dataDir: values.data,
      }))
        io.out(line);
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
    const { serverKey } = await createVaultAccount({
      server: values.server,
      email: values.email,
      password,
      kdf: values.kdf === "pbkdf2" ? { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null } : DEFAULT_KDF,
    });
    io.out(`account created for ${values.email} (Bitwarden apps and OPAQUE)\nOPAQUE server key to pin: ${serverKey}`);
    return 0;
  }

  io.err(usage);
  return 2;
}

// npm runs the CLI through a symlink (node_modules/.bin), so compare the real path, not the path it was started by
const isEntry = process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;

if (isEntry)
  main().then(
    (code) => {
      if (code >= 0) process.exit(code);
    },
    (error: unknown) => {
      console.error(error instanceof Error ? error.message : error);
      process.exit(1);
    },
  );
