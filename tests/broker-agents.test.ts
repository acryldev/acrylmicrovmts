import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  AgentBroker,
  initBrokerState,
  listRequests,
  loadBrokerKeys,
  mintAgentToken,
  startBrokerService,
  verifyBrokerAudit,
} from "../src/broker/node.js";
import { handleMcpMessage } from "../src/mcp.js";
import {
  activityView,
  connectAgent,
  createVaultAccount,
  createVaultServer,
  decideRequestView,
  listAgentsView,
  loadServerSecrets,
  loginVault,
  newServerSecrets,
  revokeAgentView,
  FileVaultStore,
  type KdfSettings,
} from "../src/vault/index.js";

const cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) await fn();
});

function temp(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), `acrylmicrovmts-${name}-`));
  cleanup.push(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  return dir;
}

const PBKDF2: KdfSettings = { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null };
const EMAIL = "owner@example.com";
const PASSWORD = "a long proof master password";

const service = (id: string, host: string, path: string, secretScope = "echo/test") => ({
  id,
  label: `${id === "echo-read" ? "Echo test" : id === "other-read" ? "Other" : "Third"} read`,
  hosts: [host],
  ports: [28099],
  methods: ["GET"],
  pathPrefixes: [path],
  secretId: "echo-token",
  secretScope,
  injectHeader: "authorization",
  injectPrefix: "Bearer ",
  placeholder: "__echo_token__",
});

async function world() {
  const dataDir = temp("agents-vault");
  const stateDir = temp("agents-broker");
  const policyFile = join(stateDir, "policy-src.json");
  const services = [
    service("echo-read", "127.0.0.1", "/hello"),
    service("other-read", "127.0.0.2", "/other"),
    service("third-read", "127.0.0.3", "/third"),
  ];
  writeFileSync(policyFile, JSON.stringify({ services }));
  const keys = initBrokerState(stateDir, { policyFile });
  const server = createVaultServer({
    store: new FileVaultStore(dataDir),
    secrets: await newServerSecrets(),
    allowRegistration: true,
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  await createVaultAccount({
    server: base,
    email: EMAIL,
    password: PASSWORD,
    kdf: PBKDF2,
    brokerPublicKey: keys.brokerEncryption.publicKey,
  });
  const session = await loginVault({ server: base, email: EMAIL, password: PASSWORD });
  await session.createLogin({
    name: "echo-token",
    password: "secret-value",
    fields: [{ name: "broker_scope", value: "echo/test" }],
  });
  const broker = await startBrokerService({
    stateDir,
    vaultFile: join(dataDir, "vault.json"),
    port: 0,
    fetch: async (url, init) => ({
      status: 200,
      headers: { "content-type": "application/json", authorization: init.headers.authorization ?? "" },
      text: JSON.stringify({ url, injected: init.headers.authorization === "Bearer secret-value" }),
    }),
  });
  cleanup.push(() => broker.close());
  const saved = JSON.parse(readFileSync(join(dataDir, "vault.json"), "utf8")) as { users: Array<{ id: string }> };
  const vaultId = saved.users[0]!.id;
  return { stateDir, broker, vaultId };
}

async function brokerFetch(base: string, path: string, init: RequestInit & { token?: string } = {}) {
  const response = await fetch(base + path, {
    ...init,
    headers: {
      ...(init.body === undefined ? {} : { "content-type": "application/json" }),
      ...(init.headers as Record<string, string> | undefined),
      ...(init.token ? { authorization: `Bearer ${init.token}` } : {}),
    },
  });
  return { status: response.status, json: (await response.json()) as Record<string, any> };
}

describe("registered agents and access requests", () => {
  it("lists allowed services, approves a request on the next call, denies another and revokes immediately", async () => {
    const w = await world();
    const connected = connectAgent({
      stateDir: w.stateDir,
      brokerUrl: w.broker.url,
      vaultId: w.vaultId,
      agentId: "all0e/topbar-timing",
      services: ["echo-read"],
    });
    const token = connected.token;

    const listed = await brokerFetch(w.broker.url, "/v1/services", { token });
    expect(listed.status).toBe(200);
    expect(listed.json.services.map((entry: { id: string }) => entry.id)).toEqual(["echo-read"]);
    expect(listed.json.services[0]).toMatchObject({
      plainName: "Echo test",
      verb: "read",
      baseUrl: "http://127.0.0.1:28099",
    });

    const firstCall = await brokerFetch(w.broker.url, "/v1/call", {
      method: "POST",
      body: JSON.stringify({
        agentToken: token,
        url: "http://127.0.0.1:28099/hello",
        method: "GET",
        headers: { authorization: "__echo_token__" },
      }),
    });
    expect(firstCall.status).toBe(200);
    expect(firstCall.json.ok).toBe(true);
    expect(firstCall.json.headers.authorization).toBeUndefined();
    expect(firstCall.json.body).toContain('"injected":true');

    const requested = await brokerFetch(w.broker.url, "/v1/request", {
      method: "POST",
      token,
      body: JSON.stringify({ serviceId: "other-read", reason: "Need the other endpoint" }),
    });
    expect(requested.status).toBe(200);
    expect(requested.json.status).toBe("pending");
    const pendingId = String(requested.json.id);
    const pending = listRequests(w.stateDir);
    expect(pending).toHaveLength(1);
    expect(pending[0]).toMatchObject({ agentId: "all0e/topbar-timing", serviceId: "other-read", status: "pending" });
    expect(listAgentsView(w.stateDir).requests).toHaveLength(1);

    // The same token already works for the newly approved scope.
    const approved = decideRequestView(w.stateDir, pendingId, "approved");
    expect(approved.agent?.services).toEqual(["echo-read", "other-read"]);
    expect(listAgentsView(w.stateDir).requests).toHaveLength(0);
    const secondCall = await brokerFetch(w.broker.url, "/v1/call", {
      method: "POST",
      body: JSON.stringify({
        agentToken: token,
        url: "http://127.0.0.2:28099/other",
        method: "GET",
      }),
    });
    expect(secondCall.status).toBe(200);
    expect(secondCall.json.decision.serviceId).toBe("other-read");
    expect((await brokerFetch(w.broker.url, "/v1/services", { token })).json.services).toHaveLength(2);

    const thirdRequest = await brokerFetch(w.broker.url, "/v1/request", {
      method: "POST",
      token,
      body: JSON.stringify({ serviceId: "third-read" }),
    });
    expect(thirdRequest.status).toBe(200);
    decideRequestView(w.stateDir, String(thirdRequest.json.id), "denied");
    const deniedCall = await brokerFetch(w.broker.url, "/v1/call", {
      method: "POST",
      body: JSON.stringify({
        agentToken: token,
        url: "http://127.0.0.3:28099/third",
        method: "GET",
      }),
    });
    expect(deniedCall.status).toBe(401);
    expect(deniedCall.json.code).toBe("E904");

    const unknown = await brokerFetch(w.broker.url, "/v1/request", {
      method: "POST",
      token,
      body: JSON.stringify({ serviceId: "not-a-service" }),
    });
    expect(unknown.status).toBe(403);
    expect(unknown.json.code).toBe("E902");

    revokeAgentView(w.stateDir, "all0e/topbar-timing");
    const afterRevoke = await brokerFetch(w.broker.url, "/v1/call", {
      method: "POST",
      body: JSON.stringify({ agentToken: token, url: "http://127.0.0.1:28099/hello", method: "GET" }),
    });
    expect(afterRevoke.status).toBe(401);
    expect(afterRevoke.json.code).toBe("E904");
    const servicesAfterRevoke = await brokerFetch(w.broker.url, "/v1/services", { token });
    expect(servicesAfterRevoke.status).toBe(401);

    const audit = verifyBrokerAudit(w.stateDir);
    expect(audit.verdict).toEqual({ ok: true });
    expect(audit.events).toBeGreaterThanOrEqual(4);
    const activity = activityView(w.stateDir);
    expect(activity.verified).toBe(true);
    expect(activity.events.some((row) => row.summary === "agent all0e/topbar-timing read Echo test")).toBe(true);
    expect(activity.events.some((row) => row.summary === "agent all0e/topbar-timing read Other")).toBe(true);
    expect(activity.events.some((row) => row.summary === "agent all0e/topbar-timing was refused GET /hello")).toBe(true);
    expect(activity.events.some((row) => row.type === "access.requested")).toBe(true);
  });

  it("serves a no-secret local health scope without opening the vault", async () => {
    const stateDir = temp("nosecret-broker");
    const keys = initBrokerState(stateDir, {});
    let resolved = false;
    const broker = new AgentBroker({
      tokenPublicKey: keys.orchestrator.publicKey,
      auditSigner: keys.audit,
      store: {
        resolve: async () => {
          resolved = true;
          throw new Error("the vault must not be opened for a no-secret scope");
        },
      },
      policy: {
        services: [
          {
            id: "vault-status",
            label: "Vault status read",
            hosts: ["127.0.0.1"],
            ports: [18443],
            methods: ["GET"],
            pathPrefixes: ["/api/alive"],
            protocol: "https",
          },
        ],
      },
      fetch: async (url, init) => ({
        status: 200,
        headers: { "content-type": "application/json" },
        text: JSON.stringify({ url, auth: init.headers.authorization ?? null }),
      }),
    });
    const token = mintAgentToken({
      agentId: "desktop-agent",
      vaultId: "owner",
      services: ["vault-status"],
      signer: keys.orchestrator,
    }).token;
    const result = await broker.handle({ url: "https://127.0.0.1:18443/api/alive", method: "GET", agentToken: token });
    expect(result.status).toBe(200);
    expect(result.decision).toMatchObject({ serviceId: "vault-status", injected: false });
    expect(JSON.parse(result.body).auth).toBeNull();
    expect(resolved).toBe(false);
  });

  it("serves MCP tools over the broker", async () => {
    const w = await world();
    const connected = connectAgent({
      stateDir: w.stateDir,
      brokerUrl: w.broker.url,
      vaultId: w.vaultId,
      agentId: "mcp/test",
      services: ["echo-read"],
    });
    const options = { brokerUrl: w.broker.url, token: connected.token, version: "test" };
    const init = await handleMcpMessage(options, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18" },
    });
    expect(init?.result).toMatchObject({ serverInfo: { name: "acrylmicrovmts" } });
    const tools = await handleMcpMessage(options, { jsonrpc: "2.0", id: 2, method: "tools/list" });
    expect((tools?.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name)).toEqual([
      "list_services",
      "call_service",
      "request_access",
    ]);
    const listed = await handleMcpMessage(options, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_services", arguments: {} },
    });
    expect((listed?.result as { content: Array<{ text: string }> }).content[0]!.text).toContain("echo-read");
    const called = await handleMcpMessage(options, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "call_service", arguments: { serviceId: "echo-read", path: "/hello" } },
    });
    const calledText = (called?.result as { content: Array<{ text: string }> }).content[0]!.text;
    expect(calledText).toContain('"injected": true');
    const refused = await handleMcpMessage(options, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "call_service", arguments: { serviceId: "other-read", path: "/other" } },
    });
    expect((refused?.result as { isError?: boolean }).isError).toBe(true);
  });
});
