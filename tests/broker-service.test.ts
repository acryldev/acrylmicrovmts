import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  AgentBroker,
  assertAllowed,
  BitwardenVaultCredentialStore,
  errorCode,
  generateBrokerKeyPair,
  initBrokerState,
  loadBrokerKeys,
  mintAgentToken,
  startBrokerService,
  unwrapUserKeyFromBroker,
  verifyAuditLog,
  verifyBrokerAudit,
} from "../src/broker/node.js";
import { createVaultAccount, createVaultServer, FileVaultStore, loginVault, newServerSecrets } from "../src/vault/index.js";
import type { BrokerPolicy, FetchLike } from "../src/broker/types.js";
import type { AuditEvent } from "../src/audit.js";

const cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) await fn();
});

const temp = (name: string): string => {
  const dir = mkdtempSync(join(tmpdir(), `acrylmicrovmts-${name}-`));
  cleanup.push(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
};

const PBKDF2 = { kdf: 0 as const, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null };
const EMAIL = "owner@z370n.local";
const PASSWORD = "a long proof master password";
const SECRET = "coolify-secret-value-0123456789";

async function vaultWorld(brokerEncryption = generateBrokerKeyPair()) {
  const dataDir = temp("vault");
  const store = new FileVaultStore(dataDir);
  const server = createVaultServer({ store, secrets: await newServerSecrets() });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  await createVaultAccount({
    server: base,
    email: EMAIL,
    password: PASSWORD,
    kdf: PBKDF2,
    brokerPublicKey: brokerEncryption.publicKey,
  });
  const session = await loginVault({ server: base, email: EMAIL, password: PASSWORD });
  const item = await session.createLogin({
    name: "coolify-api-token",
    password: SECRET,
    fields: [{ name: "broker_scope", value: "coolify/z370n" }],
  });
  return { dataDir, vaultFile: join(dataDir, "vault.json"), store, brokerEncryption, session, item };
}

const policy = (): BrokerPolicy => ({
  services: [
    {
      id: "coolify-read",
      label: "Coolify read",
      hosts: ["192.168.178.33"],
      ports: [8000],
      methods: ["GET"],
      pathPrefixes: ["/api/v1/applications"],
      secretId: "coolify-api-token",
      secretScope: "coolify/z370n",
      injectHeader: "authorization",
      injectPrefix: "Bearer ",
      placeholder: "__coolify_token__",
      stripResponseHeaders: [],
    },
  ],
});

function tokenFor(stateDir: string, services = ["coolify-read"]): string {
  const keys = loadBrokerKeys(stateDir);
  return mintAgentToken({
    agentId: "z370n/agent-one",
    vaultId: EMAIL,
    services,
    signer: { publicKey: keys.orchestrator.publicKey, privateKey: keys.orchestrator.privateKey },
    ttlMs: 5 * 60 * 1000,
  }).token;
}

async function callBroker(url: string, body: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const response = await fetch(`${url}/v1/call`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, json: (await response.json()) as Record<string, unknown> };
}

describe("broker scope policy", () => {
  it("enforces the allowed port before the vault is opened", async () => {
    const service = policy().services[0]!;
    expect(() => assertAllowed({ service, method: "GET", pathname: "/api/v1/applications", port: 8000 })).not.toThrow();
    expect(() => assertAllowed({ service, method: "GET", pathname: "/api/v1/applications", port: 8001 })).toThrow(/port 8001/);
  });

  it("refuses a port outside the rule in AgentBroker.handle", async () => {
    const world = await vaultWorld();
    const stateDir = temp("state");
    initBrokerState(stateDir, {});
    const keys = loadBrokerKeys(stateDir);
    let fetched = false;
    const broker = new AgentBroker({
      tokenPublicKey: keys.orchestrator.publicKey,
      auditSigner: keys.audit,
      store: new BitwardenVaultCredentialStore({
        vaultFile: world.vaultFile,
        brokerPrivateKey: world.brokerEncryption.privateKey,
      }),
      policy: policy(),
      fetch: async () => {
        fetched = true;
        return { status: 200, headers: {}, text: "{}" };
      },
    });
    let code: string | undefined;
    try {
      await broker.handle({
        url: "http://192.168.178.33:8001/api/v1/applications",
        method: "GET",
        agentToken: tokenFor(stateDir),
      });
    } catch (error) {
      code = errorCode(error);
    }
    expect(code).toBe("E903");
    expect(fetched).toBe(false);
  });
});

describe("the vault credential store", () => {
  it("reads the broker-sealed user key and sees an owner edit on the next resolve", async () => {
    const world = await vaultWorld();
    const record = world.store.getUserByEmail(EMAIL)!;
    expect(record.brokerKey).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
    expect(unwrapUserKeyFromBroker(record.brokerKey!, world.brokerEncryption.privateKey).length).toBe(64);

    const credentials = new BitwardenVaultCredentialStore({
      vaultFile: world.vaultFile,
      brokerPrivateKey: world.brokerEncryption.privateKey,
    });
    const params = { vaultId: EMAIL, secretId: "coolify-api-token", expectedScope: "coolify/z370n" };
    expect(await credentials.resolve(params)).toBe(SECRET);

    const updated = "edited-in-bitwarden-9876543210";
    await world.session.updateLoginPassword(world.item.id, updated);
    expect(await credentials.resolve(params)).toBe(updated);
  });

  it("refuses a wrong scope", async () => {
    const world = await vaultWorld();
    const credentials = new BitwardenVaultCredentialStore({
      vaultFile: world.vaultFile,
      brokerPrivateKey: world.brokerEncryption.privateKey,
    });
    let code: string | undefined;
    try {
      await credentials.resolve({ vaultId: EMAIL, secretId: "coolify-api-token", expectedScope: "another/scope" });
    } catch (error) {
      code = errorCode(error);
    }
    expect(code).toBe("E906");
  });
});

describe("the broker HTTP service", () => {
  it("allows the read, refuses PATCH with a readable reason, persists and verifies the audit chain", async () => {
    const stateDir = temp("broker-state");
    const policyFile = join(temp("policy"), "policy.json");
    writeFileSync(policyFile, JSON.stringify(policy()));
    initBrokerState(stateDir, { policyFile });
    const keysBeforeStart = loadBrokerKeys(stateDir);
    const world = await vaultWorld(keysBeforeStart.brokerEncryption);
    const calls: Array<{ url: string; method: string; headers: Record<string, string> }> = [];
    const fakeFetch: FetchLike = async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers });
      return {
        status: 200,
        headers: { "content-type": "application/json", authorization: `Bearer ${SECRET}` },
        text: JSON.stringify({ applications: [{ name: "webboxes" }], echoed: init.headers.authorization }),
      };
    };
    const service = await startBrokerService({
      stateDir,
      vaultFile: world.vaultFile,
      port: 0,
      fetch: fakeFetch,
    });
    cleanup.push(() => service.close());
    const token = tokenFor(stateDir);

    const allowed = await callBroker(service.url, {
      agentToken: token,
      url: "http://192.168.178.33:8000/api/v1/applications",
      method: "GET",
      headers: { accept: "application/json", authorization: "__coolify_token__" },
    });
    expect(allowed.status).toBe(200);
    expect(allowed.json.ok).toBe(true);
    expect(allowed.json.status).toBe(200);
    expect(allowed.json.body).toContain("[redacted]");
    expect(JSON.stringify(allowed.json)).not.toContain(SECRET);
    expect(calls[0]?.headers.authorization).toBe(`Bearer ${SECRET}`);
    expect(calls[0]?.url).toBe("http://192.168.178.33:8000/api/v1/applications");

    const refused = await callBroker(service.url, {
      agentToken: token,
      url: "http://192.168.178.33:8000/api/v1/applications/abc",
      method: "PATCH",
      body: "{}",
    });
    expect(refused.status).toBe(403);
    expect(refused.json).toMatchObject({ ok: false, code: "E903" });
    expect(String(refused.json.message)).toContain("PATCH /api/v1/applications/abc is not allowed for coolify-read");
    expect(calls).toHaveLength(1);

    const scopedOut = await callBroker(service.url, {
      agentToken: tokenFor(stateDir, ["another-service"]),
      url: "http://192.168.178.33:8000/api/v1/applications",
      method: "GET",
    });
    expect(scopedOut.status).toBe(401);
    expect(scopedOut.json).toMatchObject({ ok: false, code: "E904" });
    expect(calls).toHaveLength(1);

    const auditFile = join(stateDir, "audit.jsonl");
    const events = readFileSync(auditFile, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as AuditEvent);
    expect(events.map((event) => event.body.type)).toEqual(["secret.used", "secret.denied", "secret.denied"]);
    expect(JSON.stringify(events)).not.toContain(SECRET);
    const keys = loadBrokerKeys(stateDir);
    expect(verifyAuditLog({ events, allowedAuthors: [keys.audit.publicKey] })).toEqual({ ok: true });
    expect(verifyBrokerAudit(stateDir)).toMatchObject({ events: 3, verdict: { ok: true } });

    await service.close();
    const restarted = await startBrokerService({
      stateDir,
      vaultFile: world.vaultFile,
      port: 0,
      fetch: fakeFetch,
    });
    cleanup.push(() => restarted.close());
    const afterRestart = await callBroker(restarted.url, {
      agentToken: tokenFor(stateDir),
      url: "http://192.168.178.33:8000/api/v1/applications",
      method: "GET",
    });
    expect(afterRestart.status).toBe(200);
    expect(verifyBrokerAudit(stateDir)).toMatchObject({ events: 4, verdict: { ok: true } });
  });

  it("refuses a non-loopback bind", async () => {
    const stateDir = temp("broker-state");
    const policyFile = join(temp("policy"), "policy.json");
    writeFileSync(policyFile, JSON.stringify(policy()));
    initBrokerState(stateDir, { policyFile });
    await expect(
      startBrokerService({ stateDir, vaultFile: join(temp("vault"), "vault.json"), host: "0.0.0.0", port: 0 }),
    ).rejects.toThrow("binds 127.0.0.1 only");
  });
});
