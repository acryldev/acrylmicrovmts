/**
 * Runs inside the ACRYL microVM: starts the vault HTTPS server and the broker
 * on the guest's fixed ports. The host publishes both on its own loopback and
 * mounts the app-data home at /data.
 */

import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";

const CLI = "/opt/acrylmicrovmts/node_modules/acrylmicrovmts/dist/cli.js";
const VAULT_PORT = 18443;
const BROKER_PORT = 14322;
let config = { hostBrokerUrl: "", mcpCommand: "", agentAccess: false };
try {
  config = JSON.parse(readFileSync("/data/microvm.json", "utf8"));
} catch {
  // defaults below keep the services usable without the file
}
const hostBrokerUrl = config.hostBrokerUrl || `http://127.0.0.1:${BROKER_PORT}`;
const mcpCommand = config.mcpCommand || "";
const agentAccess = config.agentAccess === true;
const node = process.execPath;

let stopping = false;
const children = new Set();

function log(line) {
  try {
    mkdirSync("/data/logs", { recursive: true });
    appendFileSync("/data/logs/guest.log", `${new Date().toISOString()} ${line}\n`);
  } catch {
    // logging must never stop the services
  }
}

function start(name, args, env = {}) {
  const child = spawn(node, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  children.add(child);
  const write = (chunk) => log(`${name}: ${chunk.toString().trimEnd()}`);
  child.stdout.on("data", write);
  child.stderr.on("data", write);
  child.once("error", (error) => log(`${name} spawn failed: ${error.message}`));
  child.once("exit", (code, signal) => {
    children.delete(child);
    if (stopping) return;
    log(`${name} exited (${code ?? signal ?? "?"}); restarting`);
    setTimeout(() => {
      if (!stopping) start(name, args, env);
    }, 2000);
  });
  return child;
}

function shutdown() {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    try {
      child.kill("SIGTERM");
    } catch {
      // already gone
    }
  }
  setTimeout(() => {
    for (const child of children) {
      try {
        child.kill("SIGKILL");
      } catch {
        // already gone
      }
    }
    process.exit(0);
  }, 1500).unref();
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

const vaultArgs = [
  CLI,
  "serve",
  "--host",
  "0.0.0.0",
  "--port",
  String(VAULT_PORT),
  "--home",
  "/data",
  "--no-registration",
  "--local-first-run",
  "--tls-cert",
  "/data/tls/cert.pem",
  "--tls-key",
  "/data/tls/key.pem",
  "--pairing-token-file",
  "/data/pairing-token",
  "--isolation",
  "microvm",
  "--agent-access",
  agentAccess ? "on" : "off",
  "--broker-url",
  hostBrokerUrl,
  ...(mcpCommand ? ["--mcp-command", mcpCommand] : []),
  "--quiet",
];
const brokerArgs = [
  CLI,
  "broker",
  "serve",
  "--state",
  "/data/broker",
  "--vault-data",
  "/data/vault",
  "--host",
  "0.0.0.0",
  "--port",
  String(BROKER_PORT),
  "--inside-vm",
];

start("vault", vaultArgs);
if (agentAccess) start("broker", brokerArgs, { NODE_EXTRA_CA_CERTS: "/data/tls/ca.pem" });
