/**
 * Broker state on disk: the broker encryption key pair, the orchestrator and audit
 * signing keys, the service policy and the append-only signed audit log.
 *
 * The directory is 0700 and its files 0600. No credential plaintext is ever
 * written here: the vault keeps ciphertext, and the broker decrypts one item at
 * request time.
 */

import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

import { verifyAuditLog, type AuditEvent } from "../audit.js";
import { randomBytes, signSeedKeypair, type Signer } from "../crypto.js";
import { generateBrokerKeyPair, type BrokerKeyPair } from "../vault/broker-key.js";
import { assertPolicyIsSane } from "./policy.js";
import type { BrokerPolicy } from "./types.js";

export type BrokerKeys = {
  readonly version: 1;
  readonly brokerEncryption: BrokerKeyPair;
  readonly orchestrator: Signer;
  readonly audit: Signer;
};

const KEYS_FILE = "keys.json";
const POLICY_FILE = "policy.json";
const AUDIT_FILE = "audit.jsonl";

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isSigner = (value: unknown): value is Signer =>
  isObject(value) && typeof value.publicKey === "string" && typeof value.privateKey === "string";

const ensureDir = (stateDir: string): void => {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
};

const writePrivate = (file: string, text: string): void => {
  writeFileSync(file, text, { mode: 0o600 });
};

export function brokerKeysFile(stateDir: string): string {
  return join(stateDir, KEYS_FILE);
}

export function brokerPolicyFile(stateDir: string): string {
  return join(stateDir, POLICY_FILE);
}

export function brokerAuditFile(stateDir: string): string {
  return join(stateDir, AUDIT_FILE);
}

/** Create broker keys once and optionally copy a validated policy into the state directory. */
export function initBrokerState(stateDir: string, options: { policyFile?: string } = {}): BrokerKeys {
  ensureDir(stateDir);
  const keysFile = brokerKeysFile(stateDir);
  if (existsSync(keysFile)) throw new Error(`broker state already exists at ${keysFile}`);
  const keys: BrokerKeys = {
    version: 1,
    brokerEncryption: generateBrokerKeyPair(),
    orchestrator: signSeedKeypair(randomBytes(32)),
    audit: signSeedKeypair(randomBytes(32)),
  };
  if (options.policyFile !== undefined) {
    const policy = parsePolicy(readFileSync(options.policyFile, "utf8"), options.policyFile);
    writePrivate(brokerPolicyFile(stateDir), `${JSON.stringify(policy, null, 2)}\n`);
  }
  writePrivate(keysFile, `${JSON.stringify(keys, null, 2)}\n`);
  return keys;
}

export function loadBrokerKeys(stateDir: string): BrokerKeys {
  const file = brokerKeysFile(stateDir);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8")) as unknown;
  } catch (error) {
    throw new Error(`cannot read broker keys at ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!isObject(parsed) || parsed.version !== 1 || !isObject(parsed.brokerEncryption) || !isSigner(parsed.orchestrator) || !isSigner(parsed.audit)) {
    throw new Error(`broker keys at ${file} are invalid`);
  }
  const broker = parsed.brokerEncryption;
  if (typeof broker.publicKey !== "string" || typeof broker.privateKey !== "string") {
    throw new Error(`broker keys at ${file} are invalid`);
  }
  return {
    version: 1,
    brokerEncryption: { publicKey: broker.publicKey, privateKey: broker.privateKey },
    orchestrator: { publicKey: parsed.orchestrator.publicKey, privateKey: parsed.orchestrator.privateKey },
    audit: { publicKey: parsed.audit.publicKey, privateKey: parsed.audit.privateKey },
  };
}

function parsePolicy(text: string, source: string): BrokerPolicy {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`policy ${source} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!isObject(parsed) || !Array.isArray(parsed.services)) {
    throw new Error(`policy ${source} needs a services array`);
  }
  for (const service of parsed.services) {
    if (!isObject(service)) throw new Error(`policy ${source} has a service that is not an object`);
  }
  const policy = parsed as unknown as BrokerPolicy;
  assertPolicyIsSane(policy);
  return policy;
}

export function loadBrokerPolicy(stateDir: string): BrokerPolicy {
  const file = brokerPolicyFile(stateDir);
  return parsePolicy(readFileSync(file, "utf8"), file);
}

export function loadBrokerAudit(stateDir: string, keys: BrokerKeys): AuditEvent[] {
  const file = brokerAuditFile(stateDir);
  if (!existsSync(file)) return [];
  const events = readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line, index) => {
      try {
        return JSON.parse(line) as AuditEvent;
      } catch {
        throw new Error(`audit record ${index + 1} in ${file} is not valid JSON`);
      }
    });
  const verdict = verifyAuditLog({ events, allowedAuthors: [keys.audit.publicKey] });
  if (!verdict.ok) throw new Error(`audit log is invalid at index ${verdict.index}: ${verdict.reason}`);
  return events;
}

/** Append one signed audit event as one line, durably on disk before the caller answers. */
export function appendBrokerAudit(stateDir: string, event: AuditEvent): void {
  ensureDir(stateDir);
  const fd = openSync(brokerAuditFile(stateDir), "a", 0o600);
  try {
    writeSync(fd, `${JSON.stringify(event)}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function verifyBrokerAudit(stateDir: string): { events: number; verdict: { ok: true } | { ok: false; index: number; reason: string } } {
  const keys = loadBrokerKeys(stateDir);
  const file = brokerAuditFile(stateDir);
  if (!existsSync(file)) return { events: 0, verdict: { ok: true } };
  const events = readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line, index) => {
      try {
        return JSON.parse(line) as AuditEvent;
      } catch {
        throw new Error(`audit record ${index + 1} in ${file} is not valid JSON`);
      }
    });
  return { events: events.length, verdict: verifyAuditLog({ events, allowedAuthors: [keys.audit.publicKey] }) };
}
