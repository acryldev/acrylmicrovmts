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
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import {
  initBrokerState,
  loadBrokerKeys,
  loadBrokerPolicy,
  startBrokerService,
  verifyBrokerAudit,
} from "./broker/node.js";
import { mintAgentToken } from "./broker/token.js";
import { runMcpServer } from "./mcp.js";
import { uninstall, up } from "./install.js";
import { DEFAULT_KDF, createVaultAccount, loginVault, serveVault } from "./vault/index.js";

const require = createRequire(import.meta.url);
const { version } = require("../package.json") as { version: string };

export const usage = `acrylmicrovmts ${version} - a vault server that works with the Bitwarden apps (stores only encrypted data)

usage: acrylmicrovmts <command> [options]

commands:
  up          install and start the vault + broker user services
                [--home DIR] [--instance NAME] [--policy FILE]
                [--vault-port N] [--broker-port N] [--no-tailscale]
                prints the URL and one-time setup code
  uninstall   stop and remove the user services
                [--home DIR] [--instance NAME] [--keep-data]
  mcp         run the agent MCP server on stdio
                (ACRYL_BROKER_URL, ACRYL_AGENT_TOKEN / --token)
  serve       run the vault server
                --port 8087  --data ./vault-data  [--host 127.0.0.1]
                [--home DIR] [--broker-url URL] [--web-dir DIR]
                [--tls-cert FILE --tls-key FILE]  (the Bitwarden apps need https)
                [--no-registration]  [--verbose]  [--quiet]
  register    create an account on a running server
                --server URL  --email ADDRESS  [--kdf argon2id|pbkdf2]
                [--broker-state DIR]  wrap the user key for that broker at enrollment
                (password: $ACRYLMICROVMTS_PASSWORD or the first line of stdin)
  broker      run and manage the agent credential broker
                init --state DIR [--policy FILE]
                enroll --server URL --email ADDRESS --broker-state DIR
                import --server URL --email ADDRESS --secret NAME --scope SCOPE
                       --source FILE [--field FIELD]
                token --state DIR --agent ID --vault-id ID --services LIST [--ttl SECONDS]
                serve --state DIR --vault-data DIR [--host 127.0.0.1] [--port 14322]
                verify-audit --state DIR
                (password: $ACRYLMICROVMTS_PASSWORD or the first line of stdin)
  help        show this help (also --help, -h)
  version     print the version (also --version, -v)

guide: https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md`;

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
  if (command === "broker") return await brokerMain(rest, io);
  if (command === "up") return await upMain(rest, io);
  if (command === "uninstall") return uninstallMain(rest, io);
  if (command === "mcp") return await mcpMain(rest, io);
  const { values } = parseArgs({
    args: rest,
    options: {
      port: { type: "string", default: "8087" },
      host: { type: "string", default: "127.0.0.1" },
      data: { type: "string", default: "./vault-data" },
      home: { type: "string" },
      "broker-state": { type: "string" },
      "broker-url": { type: "string" },
      "setup-file": { type: "string" },
      "web-dir": { type: "string" },
      "tls-cert": { type: "string" },
      "tls-key": { type: "string" },
      "no-registration": { type: "boolean", default: false },
      "local-first-run": { type: "boolean", default: false },
      "pairing-token-file": { type: "string" },
      isolation: { type: "string" },
      "isolation-reason": { type: "string" },
      "agent-access": { type: "string", default: "on" },
      "mcp-command": { type: "string" },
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
    const home = values.home === undefined ? undefined : resolve(values.home);
    const dataDir = home === undefined ? values.data : join(home, "vault");
    const brokerStateDir = values["broker-state"] ?? (home === undefined ? undefined : join(home, "broker"));
    const brokerUrl = values["broker-url"] ?? "http://127.0.0.1:14322";
    const setupFile = values["setup-file"] ?? (home === undefined ? undefined : join(dataDir, "setup.json"));
    const server = await serveVault({
      dataDir,
      port: Number(values.port),
      host: values.host,
      allowRegistration,
      version,
      log: values.verbose ? (line) => io.out(line) : undefined,
      tls: cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined,
      ...(values["web-dir"] === undefined ? {} : { webDir: values["web-dir"] }),
      ...(brokerStateDir === undefined ? {} : { brokerStateDir }),
      brokerUrl,
      ...(setupFile === undefined ? {} : { setupFile }),
      ...(values["local-first-run"] ? { localFirstRun: true } : {}),
      ...(values["pairing-token-file"] === undefined ? {} : { pairingTokenFile: values["pairing-token-file"] }),
      ...(values.isolation === "microvm" || values.isolation === "process"
        ? {
            isolation: {
              mode: values.isolation,
              ...(values["isolation-reason"] === undefined ? {} : { reason: values["isolation-reason"] }),
            },
          }
        : {}),
      agentAccess: values["agent-access"] !== "off",
      ...(values["mcp-command"] === undefined ? {} : { mcpCommand: values["mcp-command"] }),
    });
    const scheme = cert ? "https" : "http";
    const url = `${scheme}://${values.host}:${Number(values.port)}`;
    io.out(`vault listening on ${url} (data: ${dataDir})`);
    if (!values.quiet)
      for (const line of startupInstructions({
        url,
        tls: Boolean(cert),
        registration: allowRegistration,
        port: Number(values.port),
        dataDir,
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
    const brokerPublicKey =
      values["broker-state"] === undefined
        ? undefined
        : loadBrokerKeys(values["broker-state"]).brokerEncryption.publicKey;
    const { serverKey } = await createVaultAccount({
      server: values.server,
      email: values.email,
      password,
      kdf: values.kdf === "pbkdf2" ? { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null } : DEFAULT_KDF,
      ...(brokerPublicKey === undefined ? {} : { brokerPublicKey }),
    });
    io.out(
      `account created for ${values.email} (Bitwarden apps and OPAQUE)${brokerPublicKey === undefined ? "" : ", broker enrolled"}\nOPAQUE server key to pin: ${serverKey}`,
    );
    return 0;
  }

  io.err(usage);
  return 2;
}


const upUsage = `usage: acrylmicrovmts up [options]

Installs and starts the vault and broker user services, creates state if needed,
sets TLS (Tailscale when available, otherwise local) and prints the URL and a
one-time setup code.

options:
  --home DIR             state and runtime directory (default ~/.local/share/acrylmicrovmts)
  --instance NAME        namespace the service units (for side-by-side installs)
  --policy FILE          broker policy file copied on a fresh install
  --vault-port N         vault loopback port (a free port is picked if taken)
  --broker-port N        broker loopback port
  --public-url URL       URL to print when an external proxy provides TLS
  --tls-cert FILE --tls-key FILE  use existing certificate files
  --no-tailscale         skip Tailscale certificate/serve detection
  --remove-after-claim FILE  delete this legacy master-password file after a claim
`;

const uninstallUsage = `usage: acrylmicrovmts uninstall [options]

Stops and removes the vault and broker user services.

options:
  --home DIR       state and runtime directory (default ~/.local/share/acrylmicrovmts)
  --instance NAME  namespace the service units
  --keep-data      keep the vault and broker state files
`;

const mcpUsage = `usage: acrylmicrovmts mcp [--broker-url URL] [--token TOKEN]

Runs the agent MCP server on stdio. Env: ACRYL_BROKER_URL (default
http://127.0.0.1:14322) and ACRYL_AGENT_TOKEN. Tools: list_services,
call_service, request_access.`;

async function upMain(args: string[], io: Io): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    io.out(upUsage);
    return 0;
  }
  const { values } = parseArgs({
    args,
    options: {
      home: { type: "string" },
      instance: { type: "string" },
      policy: { type: "string" },
      "vault-port": { type: "string" },
      "broker-port": { type: "string" },
      "public-url": { type: "string" },
      "tls-cert": { type: "string" },
      "tls-key": { type: "string" },
      "no-tailscale": { type: "boolean", default: false },
      "remove-after-claim": { type: "string", multiple: true, default: [] },
      "unit-dir": { type: "string" },
    },
  });
  const result = await up({
    ...(values.home === undefined ? {} : { home: resolve(values.home) }),
    ...(values.instance === undefined ? {} : { instance: values.instance }),
    ...(values.policy === undefined ? {} : { policyFile: resolve(values.policy) }),
    ...(values["vault-port"] === undefined ? {} : { vaultPort: Number(values["vault-port"]) }),
    ...(values["broker-port"] === undefined ? {} : { brokerPort: Number(values["broker-port"]) }),
    ...(values["public-url"] === undefined ? {} : { publicUrl: values["public-url"] }),
    ...(values["tls-cert"] === undefined ? {} : { tlsCert: values["tls-cert"] }),
    ...(values["tls-key"] === undefined ? {} : { tlsKey: values["tls-key"] }),
    ...(values["no-tailscale"] ? { noTailscale: true } : {}),
    ...(values["remove-after-claim"].length > 0
      ? { removeAfterClaim: values["remove-after-claim"].map((file) => resolve(file)) }
      : {}),
    ...(values["unit-dir"] === undefined ? {} : { unitDir: resolve(values["unit-dir"]) }),
  });
  io.out("acrylmicrovmts is ready.");
  io.out(`Open: ${result.url}`);
  io.out(`Setup code: ${result.setupCode}`);
  io.out(
    result.setupMode === "create"
      ? "Enter the one-time setup code on the page to create your vault. It works once and expires in 30 minutes."
      : "Enter the one-time setup code on the page to set your master password. It works once and expires in 30 minutes.",
  );
  return 0;
}

function uninstallMain(args: string[], io: Io): number {
  if (args.includes("--help") || args.includes("-h")) {
    io.out(uninstallUsage);
    return 0;
  }
  const { values } = parseArgs({
    args,
    options: {
      home: { type: "string" },
      instance: { type: "string" },
      "keep-data": { type: "boolean", default: false },
      "unit-dir": { type: "string" },
    },
  });
  const homeArg = values.home === undefined ? undefined : resolve(values.home);
  uninstall({
    ...(homeArg === undefined ? {} : { home: homeArg }),
    ...(values.instance === undefined ? {} : { instance: values.instance }),
    ...(values["keep-data"] ? { keepData: true } : {}),
    ...(values["unit-dir"] === undefined ? {} : { unitDir: resolve(values["unit-dir"]) }),
  });
  io.out(values["keep-data"] ? "acrylmicrovmts services removed; data kept." : "acrylmicrovmts uninstalled.");
  return 0;
}

async function mcpMain(args: string[], io: Io): Promise<number> {
  if (args.includes("--help") || args.includes("-h")) {
    io.out(mcpUsage);
    return 0;
  }
  const { values } = parseArgs({
    args,
    options: {
      "broker-url": { type: "string" },
      token: { type: "string" },
    },
  });
  const brokerUrl = values["broker-url"] ?? process.env.ACRYL_BROKER_URL ?? "http://127.0.0.1:14322";
  const token = values.token ?? process.env.ACRYL_AGENT_TOKEN ?? "";
  await runMcpServer({ brokerUrl, token, version });
  return 0;
}

const brokerUsage = `usage: acrylmicrovmts broker <command> [options]

commands:
  init          create broker keys and optionally copy a policy
                  --state DIR  [--policy FILE]
  enroll        wrap an existing vault account's user key for the broker
                  --server URL --email ADDRESS --broker-state DIR
  import        encrypt a credential from a local file into a vault login item
                  --server URL --email ADDRESS --secret NAME --scope SCOPE
                  --source FILE [--field FIELD]
  token         mint a short-lived agent token
                  --state DIR --agent ID --vault-id ID --services LIST [--ttl SECONDS]
  serve         run the loopback broker service
                  --state DIR --vault-data DIR [--host 127.0.0.1] [--port 14322] [--inside-vm]
  verify-audit  verify the signed audit log offline
                  --state DIR

The broker binds 127.0.0.1 only. Credentials are never printed.`;

async function brokerMain(args: string[], io: Io): Promise<number> {
  if (args.includes("--help") || args.includes("-h") || args.length === 0) {
    io.out(brokerUsage);
    return args.length === 0 ? 2 : 0;
  }
  const [subcommand, ...rest] = args;
  const { values } = parseArgs({
    args: rest,
    options: {
      state: { type: "string" },
      policy: { type: "string" },
      server: { type: "string" },
      email: { type: "string" },
      "broker-state": { type: "string" },
      secret: { type: "string" },
      scope: { type: "string" },
      source: { type: "string" },
      field: { type: "string" },
      agent: { type: "string" },
      "vault-id": { type: "string" },
      services: { type: "string" },
      ttl: { type: "string", default: "300" },
      "vault-data": { type: "string" },
      host: { type: "string", default: "127.0.0.1" },
      port: { type: "string", default: "14322" },
      "inside-vm": { type: "boolean", default: false },
    },
  });

  if (subcommand === "init") {
    if (!values.state) throw new Error("--state is required");
    const keys = initBrokerState(values.state, values.policy === undefined ? {} : { policyFile: values.policy });
    io.out(`broker state initialized at ${values.state}`);
    io.out(`broker public key: ${keys.brokerEncryption.publicKey}`);
    return 0;
  }

  if (subcommand === "enroll") {
    if (!values.server || !values.email || !values["broker-state"]) {
      throw new Error("--server, --email and --broker-state are required");
    }
    const brokerPublicKey = loadBrokerKeys(values["broker-state"]).brokerEncryption.publicKey;
    const password = await readPassword();
    if (password.length < 8) throw new Error("the master password needs at least 8 characters");
    const session = await loginVault({ server: values.server, email: values.email, password });
    await session.enrollBroker(brokerPublicKey);
    io.out(`broker enrolled for ${values.email}`);
    return 0;
  }

  if (subcommand === "import") {
    if (!values.server || !values.email || !values.secret || !values.scope || !values.source) {
      throw new Error("--server, --email, --secret, --scope and --source are required");
    }
    const password = await readPassword();
    if (password.length < 8) throw new Error("the master password needs at least 8 characters");
    const raw = readFileSync(values.source, "utf8");
    let credential: string;
    if (values.field !== undefined) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw) as unknown;
      } catch {
        throw new Error(`--field needs a JSON source file: ${values.source}`);
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new Error(`--field needs a JSON object in ${values.source}`);
      }
      const value = (parsed as Record<string, unknown>)[values.field];
      if (typeof value !== "string" || value.length === 0) {
        throw new Error(`field ${values.field} is missing or empty in ${values.source}`);
      }
      credential = value;
    } else {
      credential = raw.trim();
      if (credential.length === 0) throw new Error(`source file is empty: ${values.source}`);
    }
    const session = await loginVault({ server: values.server, email: values.email, password });
    const item = await session.createLogin({
      name: values.secret,
      password: credential,
      fields: [{ name: "broker_scope", value: values.scope }],
    });
    io.out(`imported ${values.secret} for ${values.scope} (item ${item.id})`);
    return 0;
  }

  if (subcommand === "token") {
    if (!values.state || !values.agent || !values["vault-id"] || !values.services) {
      throw new Error("--state, --agent, --vault-id and --services are required");
    }
    const keys = loadBrokerKeys(values.state);
    const services = values.services
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry !== "");
    if (services.length === 0) throw new Error("--services needs at least one service id");
    const ttl = Number(values.ttl);
    if (!Number.isFinite(ttl) || ttl <= 0) throw new Error("--ttl must be a positive number of seconds");
    const { token } = mintAgentToken({
      agentId: values.agent,
      vaultId: values["vault-id"],
      services,
      signer: { publicKey: keys.orchestrator.publicKey, privateKey: keys.orchestrator.privateKey },
      ttlMs: ttl * 1000,
    });
    io.out(token);
    return 0;
  }

  if (subcommand === "serve") {
    if (!values.state || !values["vault-data"]) throw new Error("--state and --vault-data are required");
    const vmWildcard = values["inside-vm"] === true && values.host === "0.0.0.0";
    if (values.host !== "127.0.0.1" && !vmWildcard) throw new Error("the broker binds 127.0.0.1 only");
    loadBrokerPolicy(values.state);
    const service = await startBrokerService({
      stateDir: values.state,
      vaultFile: join(values["vault-data"], "vault.json"),
      host: values.host,
      port: Number(values.port),
      ...(vmWildcard ? { allowNonLoopback: true } : {}),
    });
    io.out(`broker listening on ${service.url} (state: ${values.state})`);
    const stop = () => {
      void service.close().then(() => process.exit(0));
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return -1;
  }

  if (subcommand === "verify-audit") {
    if (!values.state) throw new Error("--state is required");
    const { events, verdict } = verifyBrokerAudit(values.state);
    if (verdict.ok) {
      io.out(`audit ok: ${events} event${events === 1 ? "" : "s"}`);
      return 0;
    }
    io.err(`audit invalid at index ${verdict.index}: ${verdict.reason}`);
    return 1;
  }

  io.err(brokerUsage);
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
