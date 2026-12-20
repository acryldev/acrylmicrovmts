import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { initBrokerState, loadBrokerKeys } from "../src/broker/node.js";
import { up, uninstall, systemdBrokerUnit, systemdVaultUnit, loadConfig } from "../src/install.js";
import {
  FileVaultStore,
  createAccountMaterial,
  createSetupState,
  createVaultAccount,
  createVaultServer,
  decryptCipherData,
  decryptString,
  deriveMasterKey,
  loadServerSecrets,
  loginVault,
  masterPasswordHash,
  masterPasswordMaterial,
  newServerSecrets,
  readSetupState,
  stretchMasterKey,
  unwrapClaimUserKey,
  unwrapUserKeyFromBroker,
  wrapUserKeyForBroker,
  type KdfSettings,
  type VaultServerOptions,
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
const CODE = "ABCD-EFGH-JKLM-NPQR";
type Json = Record<string, any>;

async function startServer(options: Partial<VaultServerOptions> & { dataDir: string }) {
  const dataDir = options.dataDir;
  const server = createVaultServer({
    allowRegistration: false,
    ...options,
    store: new FileVaultStore(dataDir),
    secrets: await loadServerSecrets(dataDir),
    dataDir,
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(() => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }));
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

async function call(base: string, method: string, path: string, body?: unknown, token?: string) {
  const response = await fetch(base + path, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  return { status: response.status, json: (text ? JSON.parse(text) : {}) as Json };
}

async function passwordLogin(base: string, email: string, password: string, kdf: KdfSettings = PBKDF2) {
  const masterKey = await deriveMasterKey(password, email, kdf);
  return call(base, "POST", "/identity/connect/token", {
    grant_type: "password",
    username: email,
    password: masterPasswordHash(masterKey, password),
    deviceIdentifier: "test-device",
  });
}

function policyFile(dir: string, services: unknown[]): string {
  const file = join(dir, "policy.json");
  writeFileSync(file, JSON.stringify({ services }, null, 2));
  return file;
}

const echoService = {
  id: "echo-read",
  label: "Echo test read",
  hosts: ["127.0.0.1"],
  ports: [28099],
  methods: ["GET"],
  pathPrefixes: ["/hello"],
  secretId: "echo-token",
  secretScope: "echo/test",
  injectHeader: "authorization",
  injectPrefix: "Bearer ",
  placeholder: "__echo_token__",
};

describe("first-run setup", () => {
  it("creates a fresh account only with the setup code, wraps the broker key and closes setup", async () => {
    const dataDir = temp("setup-vault");
    const brokerDir = temp("setup-broker");
    const keys = initBrokerState(brokerDir, {});
    const setupFile = join(dataDir, "setup.json");
    createSetupState(setupFile, { code: CODE, mode: "create" });
    const { base } = await startServer({ dataDir, setupFile, brokerStateDir: brokerDir, brokerUrl: "http://127.0.0.1:14322" });

    const info = await call(base, "GET", "/api/setup");
    expect(info.json.state).toBe("create");
    expect(info.json.requiresSetupCode).toBe(true);
    expect(info.json.brokerPublicKey).toBe(keys.brokerEncryption.publicKey);

    const account = await createAccountMaterial({ email: "fresh@example.com", password: "fresh master password", kdf: PBKDF2 });
    const brokerKey = wrapUserKeyForBroker(account.userKey, keys.brokerEncryption.publicKey);
    const wrong = await call(base, "POST", "/api/setup/create", { setupCode: "WRONG", ...account.registration, brokerKey });
    expect(wrong.status).toBe(403);
    const missingBroker = await call(base, "POST", "/api/setup/create", { setupCode: CODE, ...account.registration });
    expect(missingBroker.status).toBe(400);
    const created = await call(base, "POST", "/api/setup/create", { setupCode: CODE, ...account.registration, brokerKey });
    expect(created.status).toBe(200);
    expect(existsSync(setupFile)).toBe(false);

    const after = await call(base, "GET", "/api/setup");
    expect(after.json.state).toBe("login");
    const register = await call(base, "POST", "/identity/accounts/register", account.registration);
    expect(register.status).toBe(403);

    const login = await passwordLogin(base, "fresh@example.com", "fresh master password");
    expect(login.status).toBe(200);
    const userKey = decryptString(login.json.Key, stretchMasterKey(await deriveMasterKey("fresh master password", "fresh@example.com", PBKDF2)));
    expect(userKey.equals(account.userKey)).toBe(true);
    const saved = JSON.parse(readFileSync(join(dataDir, "vault.json"), "utf8")) as { users: Array<Record<string, string>> };
    expect(unwrapUserKeyFromBroker(saved.users[0]!.brokerKey!, keys.brokerEncryption.privateKey).equals(account.userKey)).toBe(true);
  });

  it("expires the one-time setup code after its short lifetime and reports the expired state", async () => {
    const dataDir = temp("setup-expired");
    const brokerDir = temp("setup-expired-broker");
    initBrokerState(brokerDir, {});
    const setupFile = join(dataDir, "setup.json");
    createSetupState(setupFile, { code: CODE, mode: "create", ttlMs: 1000, now: new Date(Date.now() - 5000) });
    const { base } = await startServer({ dataDir, setupFile, brokerStateDir: brokerDir });
    const info = await call(base, "GET", "/api/setup");
    expect(info.json).toMatchObject({ state: "expired", mode: "create" });
    const account = await createAccountMaterial({ email: "late@example.com", password: "late master password", kdf: PBKDF2 });
    const created = await call(base, "POST", "/api/setup/create", { setupCode: CODE, ...account.registration });
    expect(created.status).toBe(403);
    expect(created.json.message).toMatch(/expired/i);
  });

  it("opens desktop local first-run without a setup code and pairs an agent on loopback", async () => {
    const dataDir = temp("desktop-vault");
    const brokerDir = temp("desktop-broker");
    const keys = initBrokerState(brokerDir, {
      policyFile: policyFile(brokerDir, [
        {
          id: "vault-status",
          label: "Vault status read",
          hosts: ["127.0.0.1"],
          ports: [18443],
          methods: ["GET"],
          pathPrefixes: ["/api/alive"],
          protocol: "https",
        },
      ]),
    });
    const pairingFile = join(temp("desktop-pairing"), "pairing-token");
    writeFileSync(pairingFile, "pair-token-123456\n", { mode: 0o600 });
    const { base } = await startServer({
      dataDir,
      setupFile: join(dataDir, "setup.json"),
      brokerStateDir: brokerDir,
      brokerUrl: "http://127.0.0.1:14322",
      allowRegistration: false,
      localFirstRun: true,
      pairingTokenFile: pairingFile,
      isolation: { mode: "process", reason: "MicroVM isolation is off for this test." },
    });
    const info = await call(base, "GET", "/api/setup");
    expect(info.json).toMatchObject({ state: "create", requiresSetupCode: false, brokerPublicKey: keys.brokerEncryption.publicKey });
    const register = await call(base, "POST", "/identity/accounts/register", {});
    expect(register.status).toBe(403);

    expect((await call(base, "GET", "/local/status")).status).toBe(401);
    expect((await call(base, "GET", "/local/status", undefined, "wrong")).status).toBe(401);
    const pairGet = async (path: string, body?: unknown) => {
      const response = await fetch(base + path, {
        method: body === undefined ? "GET" : "POST",
        headers: { "x-acryl-pairing": "pair-token-123456", ...(body === undefined ? {} : { "content-type": "application/json" }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { status: response.status, json: (await response.json()) as Json };
    };
    const before = await pairGet("/local/status");
    expect(before.json).toEqual({ vaultCreated: false, agentAccess: true, isolation: { mode: "process", reason: "MicroVM isolation is off for this test." } });
    const early = await pairGet("/local/agent", { agentId: "desktop-agent" });
    expect(early.status).toBe(409);
    expect(early.json.message).toMatch(/create the vault/i);

    const account = await createAccountMaterial({ email: "desktop@example.com", password: "desktop master password", kdf: PBKDF2 });
    const brokerKey = wrapUserKeyForBroker(account.userKey, keys.brokerEncryption.publicKey);
    const created = await call(base, "POST", "/api/setup/create", { ...account.registration, brokerKey });
    expect(created.status).toBe(200);
    const second = await call(base, "POST", "/api/setup/create", { ...account.registration, brokerKey });
    expect(second.status).toBe(403);
    const after = await pairGet("/local/status");
    expect(after.json.vaultCreated).toBe(true);
    const paired = await pairGet("/local/agent", { agentId: "desktop-agent" });
    expect(paired.status).toBe(200);
    expect(paired.json.agent).toMatchObject({ agentId: "desktop-agent", services: ["vault-status"] });
    expect(paired.json.oneLine).toContain("ACRYL_AGENT_TOKEN='");
    expect(paired.json.oneLine).toContain("npx acrylmicrovmts mcp");
    const agents = JSON.parse(readFileSync(join(brokerDir, "agents.json"), "utf8")) as { agents: Array<{ agentId: string; tokenHash: string }> };
    expect(agents.agents[0]?.agentId).toBe("desktop-agent");
    expect(agents.agents[0]?.tokenHash).not.toBe(paired.json.token);
  });

  it("keeps agent access off and refuses pairing until the desktop switch is on", async () => {
    const dataDir = temp("desktop-off-vault");
    const brokerDir = temp("desktop-off-broker");
    initBrokerState(brokerDir, {});
    const pairingFile = join(temp("desktop-off-pairing"), "pairing-token");
    writeFileSync(pairingFile, "pair-token-off-123456\n", { mode: 0o600 });
    const { base } = await startServer({
      dataDir,
      setupFile: join(dataDir, "setup.json"),
      brokerStateDir: brokerDir,
      brokerUrl: "http://127.0.0.1:14322",
      allowRegistration: false,
      localFirstRun: true,
      pairingTokenFile: pairingFile,
      agentAccess: false,
    });
    const header = { "x-acryl-pairing": "pair-token-off-123456" };
    const info = await fetch(base + "/api/setup").then((r) => r.json());
    expect(info).toMatchObject({ state: "create", requiresSetupCode: false });
    const status = await fetch(base + "/local/status", { headers: header }).then((r) => r.json());
    expect(status).toMatchObject({ vaultCreated: false, agentAccess: false });
    const agent = await fetch(base + "/local/agent", {
      method: "POST",
      headers: { ...header, "content-type": "application/json" },
      body: JSON.stringify({ agentId: "desktop-agent" }),
    });
    expect(agent.status).toBe(403);
    expect((await agent.json() as Json).message).toMatch(/Let AI agents use selected keys/);
  });

  it("claims an existing account with the setup code, keeps the items and deletes the legacy password file", async () => {
    const dataDir = temp("claim-vault");
    const brokerDir = temp("claim-broker");
    const keys = initBrokerState(brokerDir, {});
    const setupFile = join(dataDir, "setup.json");
    const first = await startServer({ dataDir, allowRegistration: true });
    await createVaultAccount({
      server: first.base,
      email: "owner@example.com",
      password: "old master password",
      kdf: PBKDF2,
      brokerPublicKey: keys.brokerEncryption.publicKey,
    });
    const session = await loginVault({ server: first.base, email: "owner@example.com", password: "old master password" });
    await session.createLogin({
      name: "echo-token",
      password: "secret-value",
      fields: [{ name: "broker_scope", value: "echo/test" }],
    });
    const saved = JSON.parse(readFileSync(join(dataDir, "vault.json"), "utf8")) as { users: Array<Record<string, any>> };
    const user = saved.users[0]!;
    const userKey = unwrapUserKeyFromBroker(user.brokerKey!, keys.brokerEncryption.privateKey);
    const legacyFile = join(temp("legacy"), "vault-master-password");
    writeFileSync(legacyFile, "old master password\n", { mode: 0o600 });
    createSetupState(setupFile, { code: CODE, mode: "claim", userId: user.id!, userKey, removeAfterClaim: [legacyFile] });

    const second = await startServer({ dataDir, setupFile, brokerStateDir: brokerDir, allowRegistration: false });
    const info = await call(second.base, "GET", "/api/setup");
    expect(info.json).toMatchObject({ state: "claim", requiresSetupCode: true, email: "owner@example.com" });
    const wrong = await call(second.base, "POST", "/api/setup/claim/start", { setupCode: "NOPE" });
    expect(wrong.status).toBe(403);
    const started = await call(second.base, "POST", "/api/setup/claim/start", { setupCode: CODE });
    expect(started.status).toBe(200);
    expect(unwrapClaimUserKey(started.json.claimKey, CODE).equals(userKey)).toBe(true);

    const material = await masterPasswordMaterial({
      email: "owner@example.com",
      password: "new master password",
      userKey,
      kdf: PBKDF2,
    });
    const { masterPasswordHash, key, ...materialKdf } = material;
    const claimed = await call(second.base, "POST", "/api/setup/claim", {
      setupCode: CODE,
      masterPasswordHash,
      key,
      ...materialKdf,
    });
    expect(claimed.status).toBe(200);
    expect(existsSync(setupFile)).toBe(false);
    expect(existsSync(legacyFile)).toBe(false);
    expect((await call(second.base, "POST", "/api/setup/claim/start", { setupCode: CODE })).status).toBe(403);
    expect((await passwordLogin(second.base, "owner@example.com", "old master password")).status).toBe(400);
    const login = await passwordLogin(second.base, "owner@example.com", "new master password");
    expect(login.status).toBe(200);
    const newKey = decryptString(login.json.Key, stretchMasterKey(await deriveMasterKey("new master password", "owner@example.com", PBKDF2)));
    expect(newKey.equals(userKey)).toBe(true);
    const sync = await call(second.base, "GET", "/api/sync", undefined, login.json.access_token);
    const cipher = sync.json.ciphers[0] as Record<string, unknown>;
    const data = decryptCipherData(cipher, newKey);
    expect(data.name).toBe("echo-token");
    expect((data.login as Json).password).toBe("secret-value");
  });
});

describe("owner admin API", () => {
  async function world() {
    const dataDir = temp("admin-vault");
    const brokerDir = temp("admin-broker");
    const keys = initBrokerState(brokerDir, { policyFile: policyFile(brokerDir, [echoService]) });
    const { base } = await startServer({ dataDir, allowRegistration: true, brokerStateDir: brokerDir, brokerUrl: "http://127.0.0.1:14322" });
    await createVaultAccount({
      server: base,
      email: "owner@example.com",
      password: "owner master password",
      kdf: PBKDF2,
      brokerPublicKey: keys.brokerEncryption.publicKey,
    });
    const session = await loginVault({ server: base, email: "owner@example.com", password: "owner master password" });
    await session.createLogin({ name: "echo-token", password: "secret-value", fields: [{ name: "broker_scope", value: "echo/test" }] });
    const login = await passwordLogin(base, "owner@example.com", "owner master password");
    return { dataDir, brokerDir, base, token: login.json.access_token as string };
  }

  it("lists scopes, connects an agent (token shown once), revokes it and backs up encrypted state", async () => {
    const w = await world();
    expect((await call(w.base, "GET", "/api/admin/agents")).status).toBe(401);
    const before = await call(w.base, "GET", "/api/admin/agents", undefined, w.token);
    expect(before.status).toBe(200);
    expect(before.json.brokerUrl).toBe("http://127.0.0.1:14322");
    expect(before.json.services).toEqual([
      { id: "echo-read", plainName: "Echo test", verb: "read", label: "Echo test read", description: "Read Echo test (GET /hello on 127.0.0.1:28099)" },
    ]);

    const created = await call(w.base, "POST", "/api/admin/agents", {
      agentId: "all0e/topbar-timing",
      services: ["echo-read"],
    }, w.token);
    expect(created.status).toBe(200);
    expect(created.json.agent).toMatchObject({ agentId: "all0e/topbar-timing", services: ["echo-read"], revokedAt: null });
    expect(created.json.oneLine).toContain("ACRYL_BROKER_URL='http://127.0.0.1:14322'");
    expect(created.json.oneLine).toContain("ACRYL_AGENT_TOKEN='");
    expect(created.json.oneLine).toContain("npx acrylmicrovmts mcp");
    const agentsFile = join(w.brokerDir, "agents.json");
    expect(statSync(agentsFile).mode & 0o777).toBe(0o600);
    const stored = readFileSync(agentsFile, "utf8");
    expect(stored).not.toContain(created.json.token);
    expect(stored).toContain("all0e/topbar-timing");

    const listed = await call(w.base, "GET", "/api/admin/agents", undefined, w.token);
    expect(listed.json.agents).toHaveLength(1);
    expect(listed.json.agents[0].scopes[0]).toMatchObject({ id: "echo-read", plainName: "Echo test", verb: "read" });
    expect(listed.json.agents[0].lastUsedAt).toBeNull();

    const revoked = await call(w.base, "POST", `/api/admin/agents/${encodeURIComponent("all0e/topbar-timing")}/revoke`, {}, w.token);
    expect(revoked.status).toBe(200);
    expect(revoked.json.agent.revokedAt).toBeTruthy();
    const listedAfter = await call(w.base, "GET", "/api/admin/agents", undefined, w.token);
    expect(listedAfter.json.agents[0].revokedAt).toBeTruthy();

    const activity = await call(w.base, "GET", "/api/admin/activity", undefined, w.token);
    expect(activity.status).toBe(200);
    expect(activity.json).toMatchObject({ verified: true, count: 0, events: [] });

    const backup = await call(w.base, "GET", "/api/admin/backup", undefined, w.token);
    expect(backup.status).toBe(200);
    expect(Object.keys(backup.json.files)).toEqual(
      expect.arrayContaining(["vault/vault.json", "vault/secrets.json", "broker/keys.json", "broker/policy.json", "broker/agents.json"]),
    );
    expect(JSON.stringify(backup.json.files)).not.toContain("secret-value");
  });

  it("rejects invalid agent inputs", async () => {
    const w = await world();
    const badName = await call(w.base, "POST", "/api/admin/agents", { agentId: "bad name!", services: ["echo-read"] }, w.token);
    expect(badName.status).toBe(400);
    const noServices = await call(w.base, "POST", "/api/admin/agents", { agentId: "agent", services: [] }, w.token);
    expect(noServices.status).toBe(400);
    const unknown = await call(w.base, "POST", "/api/admin/agents", { agentId: "agent", services: ["missing"] }, w.token);
    expect(unknown.status).toBe(400);
  });
});

describe("one-command install helpers", () => {
  it("prepares a fresh home, stages the runtime, writes a setup code hash and uninstalls cleanly", async () => {
    const home = temp("home");
    const policy = policyFile(temp("policy"), [echoService]);
    const result = await up({
      home,
      policyFile: policy,
      vaultPort: 28123,
      brokerPort: 28124,
      serviceMode: "none",
      noTailscale: true,
    });
    expect(result.setupMode).toBe("create");
    expect(result.setupCode).toMatch(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){4}$/);
    expect(result.url).toBe("https://127.0.0.1:28123");
    expect(loadConfig(home)).toMatchObject({ vaultPort: 28123, brokerPort: 28124, brokerUrl: "http://127.0.0.1:28124" });
    const setup = readSetupState(join(home, "vault", "setup.json"))!;
    expect(setup.mode).toBe("create");
    expect(JSON.stringify(setup)).not.toContain(result.setupCode);
    expect(existsSync(join(home, "broker", "keys.json"))).toBe(true);
    expect(existsSync(join(home, "broker", "policy.json"))).toBe(true);
    expect(existsSync(join(home, "app", "dist", "cli.js"))).toBe(true);
    expect(existsSync(join(home, "app", "dist", "web", "index.html"))).toBe(true);
    expect(existsSync(join(home, "app", "node_modules", "@serenity-kit", "opaque", "package.json"))).toBe(true);
    const vaultUnit = systemdVaultUnit({
      node: process.execPath,
      home,
      vaultPort: 28123,
      brokerUrl: "http://127.0.0.1:28124",
      certFile: join(home, "tls", "cert.pem"),
      keyFile: join(home, "tls", "key.pem"),
    });
    expect(vaultUnit).toContain("Restart=on-failure");
    expect(vaultUnit).toContain("--host 127.0.0.1 --port 28123");
    expect(vaultUnit).toContain("--no-registration");
    const brokerUnit = systemdBrokerUnit({ node: process.execPath, home, brokerPort: 28124 });
    expect(brokerUnit).toContain("--host 127.0.0.1 --port 28124");
    expect(brokerUnit).toContain("acrylmicrovmts-vault.service");

    uninstall({ home, serviceMode: "none", keepData: true });
    expect(existsSync(home)).toBe(true);
    uninstall({ home, serviceMode: "none" });
    expect(existsSync(home)).toBe(false);
  });

  it("switches an existing broker-enrolled vault to claim mode", async () => {
    const home = temp("claim-home");
    const policy = policyFile(temp("claim-policy"), [echoService]);
    const first = await up({ home, policyFile: policy, vaultPort: 28125, brokerPort: 28126, serviceMode: "none", noTailscale: true });
    const brokerPublicKey = loadBrokerKeys(join(home, "broker")).brokerEncryption.publicKey;
    const server = await startServer({
      dataDir: join(home, "vault"),
      setupFile: first.setupFile,
      brokerStateDir: join(home, "broker"),
      allowRegistration: true,
    });
    await createVaultAccount({
      server: server.base,
      email: "owner@example.com",
      password: "existing master password",
      kdf: PBKDF2,
      brokerPublicKey,
    });
    const legacy = join(temp("legacy-claim"), "vault-master-password");
    writeFileSync(legacy, "existing master password\n", { mode: 0o600 });
    const second = await up({
      home,
      serviceMode: "none",
      noTailscale: true,
      removeAfterClaim: [legacy],
      vaultPort: 28125,
      brokerPort: 28126,
    });
    expect(second.setupMode).toBe("claim");
    const state = readSetupState(second.setupFile)!;
    expect(state.mode).toBe("claim");
    expect(state.removeAfterClaim).toEqual([legacy]);
    expect(state.claim?.key).toMatch(/^2\./);
  });
});
