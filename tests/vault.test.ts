import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  DEFAULT_KDF,
  FileVaultStore,
  MemoryVaultStore,
  createAccountMaterial,
  createVaultServer,
  decryptString,
  deriveMasterKey,
  encryptString,
  loadServerSecrets,
  newServerSecrets,
  serveVault,
  splitUserKey,
  stretchMasterKey,
  type KdfSettings,
} from "../src/vault/index.js";

const PBKDF2: KdfSettings = { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null };
const clock = { now: new Date("2026-12-04T10:00:00.000Z") };

type Json = Record<string, any>;

async function start(options: { allowRegistration?: boolean } = {}) {
  const store = new MemoryVaultStore();
  const server = createVaultServer({ store, secrets: await newServerSecrets(), now: () => clock.now, ...options });
  return new Promise<{ base: string; store: MemoryVaultStore; stop: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        base: `http://127.0.0.1:${port}`,
        store,
        stop: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

async function call(base: string, method: string, path: string, body?: unknown, token?: string) {
  const form = body instanceof URLSearchParams;
  const response = await fetch(base + path, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": form ? "application/x-www-form-urlencoded" : "application/json" }),
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : form ? body.toString() : JSON.stringify(body),
  });
  return { status: response.status, json: (await response.json().catch(() => null)) as Json | null };
}

const password = (email: string, hash: string, extra: Record<string, string> = {}) =>
  new URLSearchParams({
    grant_type: "password",
    username: email,
    password: hash,
    scope: "api offline_access",
    client_id: "cli",
    deviceIdentifier: "device-1",
    deviceType: "8",
    deviceName: "test",
    ...extra,
  });

describe("account kit", () => {
  it("wraps the user key under the stretched master key, for both KDFs", async () => {
    for (const kdf of [PBKDF2, DEFAULT_KDF]) {
      const account = await createAccountMaterial({ email: " Me@Example.COM ", password: "a long password", kdf });
      const reg = account.registration as Json;
      expect(reg.email).toBe("me@example.com");
      const masterKey = await deriveMasterKey("a long password", "me@example.com", kdf);
      expect(decryptString(reg.key, stretchMasterKey(masterKey)).equals(account.userKey)).toBe(true);
      const privateKey = decryptString(reg.keys.encryptedPrivateKey, splitUserKey(account.userKey));
      expect(privateKey.length).toBeGreaterThan(1000);
    }
  });

  it("rejects a tampered EncString", () => {
    const key = stretchMasterKey(Buffer.alloc(32, 7));
    const enc = encryptString("secret", key);
    expect(decryptString(enc, key).toString()).toBe("secret");
    const parts = enc.split("|");
    parts[1] = Buffer.alloc(16, 1).toString("base64");
    expect(() => decryptString(parts.join("|"), key)).toThrow(/MAC/);
  });
});

describe("vault server", () => {
  let base = "";
  let store: MemoryVaultStore;
  let stop: () => Promise<void>;
  let token = "";
  let refresh = "";
  let tokenReply: Json;
  const email = "alice@example.com";
  const userKeyOf: { key?: Buffer } = {};
  let masterHash = "";

  beforeAll(async () => {
    ({ base, store, stop } = await start());
  });
  afterAll(async () => {
    await stop();
  });

  it("answers config and alive without a token", async () => {
    expect((await call(base, "GET", "/api/config")).json?.object).toBe("config");
    expect((await call(base, "GET", "/alive")).status).toBe(200);
  });

  it("prelogin returns the default KDF for strangers, in both shapes", async () => {
    const legacy = await call(base, "POST", "/identity/accounts/prelogin", { email: "nobody@example.com" });
    expect(legacy.json).toMatchObject({ kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 });
    const modern = await call(base, "POST", "/identity/accounts/prelogin/password", { email: " Nobody@Example.com" });
    expect(modern.json).toMatchObject({
      kdfSettings: { kdfType: 1, iterations: 3, memory: 64, parallelism: 4 },
      salt: "nobody@example.com",
    });
  });

  it("registers an account and stores no master password hash", async () => {
    const account = await createAccountMaterial({ email, password: "correct horse battery", kdf: PBKDF2 });
    userKeyOf.key = account.userKey;
    masterHash = account.masterPasswordHash;
    const response = await call(base, "POST", "/identity/accounts/register", account.registration);
    expect(response.status).toBe(200);
    const user = store.getUserByEmail(email)!;
    expect(user.passwordVerifier.startsWith("scrypt$")).toBe(true);
    expect(JSON.stringify(user)).not.toContain(masterHash);
    // prelogin now reports this account's own KDF
    const pre = await call(base, "POST", "/identity/accounts/prelogin", { email });
    expect(pre.json).toMatchObject({ kdf: 0, kdfIterations: 600_000 });
  });

  it("refuses a duplicate, a weak KDF, and keys not made by a client", async () => {
    const again = await createAccountMaterial({ email, password: "another password", kdf: PBKDF2 });
    expect((await call(base, "POST", "/api/accounts/register", again.registration)).status).toBe(400);

    const weak = await createAccountMaterial({
      email: "weak@example.com",
      password: "another password",
      kdf: { ...PBKDF2, kdfIterations: 1000 },
    });
    expect((await call(base, "POST", "/api/accounts/register", weak.registration)).json?.message).toMatch(/600000/);

    const fresh = await createAccountMaterial({ email: "bad@example.com", password: "another password", kdf: PBKDF2 });
    const plainKey = { ...fresh.registration, key: "not an enc string" };
    expect((await call(base, "POST", "/api/accounts/register", plainKey)).status).toBe(400);
  });

  it("logs in with the password grant and hands back the wrapped keys", async () => {
    const response = await call(base, "POST", "/identity/connect/token", password(email, masterHash));
    expect(response.status).toBe(200);
    tokenReply = response.json!;
    token = tokenReply.access_token;
    refresh = tokenReply.refresh_token;
    expect(tokenReply.token_type).toBe("Bearer");
    expect(tokenReply.AccountKeys.publicKeyEncryptionKeyPair.wrappedPrivateKey).toBe(tokenReply.PrivateKey);
    const masterKey = await deriveMasterKey("correct horse battery", email, PBKDF2);
    expect(decryptString(tokenReply.Key, stretchMasterKey(masterKey)).equals(userKeyOf.key!)).toBe(true);
    expect(tokenReply.UserDecryptionOptions.MasterPasswordUnlock).toMatchObject({
      Salt: email,
      MasterKeyEncryptedUserKey: tokenReply.Key,
    });
    expect(JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString())).toMatchObject({
      sub: store.getUserByEmail(email)!.id,
      email,
    });
  });

  it("gives the same answer for a wrong password and an unknown account", async () => {
    const wrong = await call(base, "POST", "/identity/connect/token", password(email, "AAAA"));
    const unknown = await call(base, "POST", "/identity/connect/token", password("ghost@example.com", "AAAA"));
    expect(wrong.status).toBe(400);
    expect(wrong.json).toEqual(unknown.json);
    expect(wrong.json?.error).toBe("invalid_grant");
  });

  it("refreshes with the refresh token, and refuses a made-up one", async () => {
    const ok = await call(
      base,
      "POST",
      "/identity/connect/token",
      new URLSearchParams({ grant_type: "refresh_token", refresh_token: refresh, client_id: "cli" }),
    );
    expect(ok.status).toBe(200);
    expect(ok.json?.refresh_token).toBe(refresh);
    expect(ok.json?.access_token).toBeTruthy();
    const bad = await call(
      base,
      "POST",
      "/identity/connect/token",
      new URLSearchParams({ grant_type: "refresh_token", refresh_token: "nope" }),
    );
    expect(bad.status).toBe(400);
    expect((await call(base, "POST", "/identity/connect/token", new URLSearchParams({ grant_type: "x" }))).status).toBe(400);
  });

  it("needs a valid token for the api", async () => {
    expect((await call(base, "GET", "/api/sync")).status).toBe(401);
    expect((await call(base, "GET", "/api/sync", undefined, token + "x")).status).toBe(401);
    const [h, b] = token.split(".");
    const forged = `${h}.${Buffer.from(JSON.stringify({ sub: "x", exp: 9999999999 })).toString("base64url")}.${token.split(".")[2]}`;
    expect(b).toBeTruthy();
    expect((await call(base, "GET", "/api/sync", undefined, forged)).status).toBe(401);
  });

  it("serves the profile and a revision date", async () => {
    const profile = await call(base, "GET", "/api/accounts/profile", undefined, token);
    expect(profile.json).toMatchObject({ object: "profile", email, key: tokenReply.Key, premium: false });
    const revision = await call(base, "GET", "/api/accounts/revision-date", undefined, token);
    expect(revision.json).toBe(Date.parse(store.getUserByEmail(email)!.revisionDate));
  });

  let folderId = "";
  it("creates, renames and lists folders; the name must be an EncString", async () => {
    const name = encryptString("Work", splitUserKey(userKeyOf.key!));
    const created = await call(base, "POST", "/api/folders", { name }, token);
    expect(created.json).toMatchObject({ object: "folder", name });
    folderId = created.json!.id;
    expect((await call(base, "POST", "/api/folders", { name: "Plain" }, token)).status).toBe(400);

    clock.now = new Date("2026-12-04T10:01:00.000Z");
    const name2 = encryptString("Work 2", splitUserKey(userKeyOf.key!));
    const renamed = await call(base, "PUT", `/api/folders/${folderId}`, { name: name2 }, token);
    expect(renamed.json).toMatchObject({ id: folderId, name: name2, revisionDate: "2026-12-04T10:01:00.000Z" });
    expect((await call(base, "GET", "/api/folders", undefined, token)).json?.data).toHaveLength(1);
    expect((await call(base, "PUT", `/api/folders/${crypto.randomUUID()}`, { name: name2 }, token)).status).toBe(404);
  });

  let cipherId = "";
  const userKey = () => splitUserKey(userKeyOf.key!);
  const loginItem = (name: string, extra: Json = {}) => ({
    type: 1,
    name: encryptString(name, userKey()),
    notes: null,
    favorite: false,
    folderId: null,
    reprompt: 0,
    login: {
      username: encryptString("user", userKey()),
      password: encryptString("hunter2", userKey()),
      uris: [{ uri: encryptString("https://example.com", userKey()), match: null }],
    },
    ...extra,
  });

  it("creates a cipher and returns it as the client sent it, plus server fields", async () => {
    const item = loginItem("GitHub", { folderId });
    const created = await call(base, "POST", "/api/ciphers", item, token);
    expect(created.status).toBe(200);
    cipherId = created.json!.id;
    expect(created.json).toMatchObject({
      object: "cipher",
      type: 1,
      name: item.name,
      login: item.login,
      folderId,
      organizationId: null,
      deletedDate: null,
      edit: true,
    });
    // Stored as the client's ciphertext, never decrypted or reshaped.
    const stored = store.getCipher(store.getUserByEmail(email)!.id, cipherId)!;
    expect(stored.data.name).toBe(item.name);
    expect(JSON.stringify(stored)).not.toContain("hunter2");
  });

  it("refuses plaintext names, notes, unknown folders, bad types and organizations", async () => {
    const post = (extra: Json) => call(base, "POST", "/api/ciphers", { ...loginItem("x"), ...extra }, token);
    expect((await post({ name: "Plain name" })).status).toBe(400);
    expect((await post({ notes: "plain notes" })).status).toBe(400);
    expect((await post({ folderId: crypto.randomUUID() })).status).toBe(400);
    expect((await post({ type: 9 })).status).toBe(400);
    expect((await post({ organizationId: crypto.randomUUID() })).status).toBe(400);
  });

  it("syncs the folders and ciphers", async () => {
    const sync = await call(base, "GET", "/api/sync?excludeDomains=true", undefined, token);
    expect(sync.json).toMatchObject({ object: "sync", collections: [], policies: [], sends: [], domains: null });
    expect(sync.json!.folders).toHaveLength(1);
    expect(sync.json!.ciphers).toHaveLength(1);
    expect(sync.json!.profile.email).toBe(email);
  });

  it("updates a cipher, and refuses an update based on an old revision", async () => {
    clock.now = new Date("2026-12-04T10:05:00.000Z");
    const before = (await call(base, "GET", `/api/ciphers/${cipherId}`, undefined, token)).json!;
    const updated = await call(
      base,
      "PUT",
      `/api/ciphers/${cipherId}`,
      { ...loginItem("GitHub 2"), lastKnownRevisionDate: before.revisionDate },
      token,
    );
    expect(updated.status).toBe(200);
    expect(updated.json).toMatchObject({
      id: cipherId,
      folderId: null,
      creationDate: before.creationDate,
      revisionDate: "2026-12-04T10:05:00.000Z",
    });
    const stale = await call(
      base,
      "PUT",
      `/api/ciphers/${cipherId}`,
      { ...loginItem("GitHub 3"), lastKnownRevisionDate: before.revisionDate },
      token,
    );
    expect(stale.status).toBe(400);
    expect(stale.json?.message).toMatch(/out of date/);
  });

  it("soft-deletes, restores, then deletes permanently", async () => {
    expect((await call(base, "PUT", `/api/ciphers/${cipherId}/delete`, {}, token)).status).toBe(200);
    expect((await call(base, "GET", `/api/ciphers/${cipherId}`, undefined, token)).json?.deletedDate).toBeTruthy();
    expect((await call(base, "PUT", `/api/ciphers/${cipherId}/restore`, {}, token)).json?.deletedDate).toBeNull();
    expect((await call(base, "DELETE", `/api/ciphers/${cipherId}`, undefined, token)).status).toBe(200);
    expect((await call(base, "GET", `/api/ciphers/${cipherId}`, undefined, token)).status).toBe(404);
    expect((await call(base, "DELETE", `/api/ciphers/${cipherId}`, undefined, token)).status).toBe(404);
  });

  it("clears folderId on items when their folder is deleted", async () => {
    const created = await call(base, "POST", "/api/ciphers", loginItem("In folder", { folderId }), token);
    expect((await call(base, "DELETE", `/api/folders/${folderId}`, undefined, token)).status).toBe(200);
    expect((await call(base, "GET", `/api/ciphers/${created.json!.id}`, undefined, token)).json?.folderId).toBeNull();
    expect((await call(base, "GET", "/api/folders", undefined, token)).json?.data).toHaveLength(0);
  });

  it("keeps one account's items from another account", async () => {
    const bob = await createAccountMaterial({ email: "bob@example.com", password: "bob password 1", kdf: PBKDF2 });
    await call(base, "POST", "/identity/accounts/register", bob.registration);
    const login = await call(base, "POST", "/identity/connect/token", password("bob@example.com", bob.masterPasswordHash));
    const bobToken = login.json!.access_token;
    const mine = await call(base, "POST", "/api/ciphers", loginItem("Alice only"), token);
    expect((await call(base, "GET", `/api/ciphers/${mine.json!.id}`, undefined, bobToken)).status).toBe(404);
    expect((await call(base, "DELETE", `/api/ciphers/${mine.json!.id}`, undefined, bobToken)).status).toBe(404);
    expect((await call(base, "GET", "/api/sync", undefined, bobToken)).json?.ciphers).toHaveLength(0);
  });

  it("rejects an expired access token", async () => {
    clock.now = new Date("2026-12-04T12:00:00.000Z");
    expect((await call(base, "GET", "/api/sync", undefined, token)).status).toBe(401);
    // the refresh token still works and mints a fresh one
    const again = await call(
      base,
      "POST",
      "/identity/connect/token",
      new URLSearchParams({ grant_type: "refresh_token", refresh_token: refresh }),
    );
    expect((await call(base, "GET", "/api/sync", undefined, again.json!.access_token)).status).toBe(200);
  });

  it("slows a guesser down after repeated failures", async () => {
    let last = 0;
    for (let i = 0; i < 12; i++) {
      last = (await call(base, "POST", "/identity/connect/token", password("guess@example.com", "AAAA"))).status;
    }
    expect(last).toBe(429);
  });

  it("answers 404 for unknown paths and 405 for the wrong method", async () => {
    expect((await call(base, "GET", "/api/nothing", undefined, token)).status).toBe(404);
    expect((await call(base, "PATCH", "/api/sync", {}, token)).status).toBe(405);
  });

  it("can have registration switched off", async () => {
    const closed = await start({ allowRegistration: false });
    const account = await createAccountMaterial({ email: "x@example.com", password: "closed password", kdf: PBKDF2 });
    expect((await call(closed.base, "POST", "/identity/accounts/register", account.registration)).status).toBe(403);
    await closed.stop();
  });
});

describe("file store and serveVault", () => {
  it("keeps accounts and items across a restart, with the secrets in a private file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-test-"));
    try {
      let server = await serveVault({ dataDir: dir, port: 0 });
      let base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const account = await createAccountMaterial({ email: "carol@example.com", password: "carol password", kdf: PBKDF2 });
      await call(base, "POST", "/identity/accounts/register", account.registration);
      const login = await call(base, "POST", "/identity/connect/token", password("carol@example.com", account.masterPasswordHash));
      const item = {
        type: 2,
        name: encryptString("Note", splitUserKey(account.userKey)),
        secureNote: { type: 0 },
      };
      const created = await call(base, "POST", "/api/ciphers", item, login.json!.access_token);
      expect(created.status).toBe(200);
      await new Promise((done) => server.close(done));

      server = await serveVault({ dataDir: dir, port: 0 });
      base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      // the same secrets are loaded, so the old refresh token and verifier still work
      const again = await call(base, "POST", "/identity/connect/token", password("carol@example.com", account.masterPasswordHash));
      expect(again.status).toBe(200);
      const sync = await call(base, "GET", "/api/sync", undefined, again.json!.access_token);
      expect(sync.json!.ciphers[0]).toMatchObject({ id: created.json!.id, type: 2, name: item.name });
      const refreshed = await call(
        base,
        "POST",
        "/identity/connect/token",
        new URLSearchParams({ grant_type: "refresh_token", refresh_token: login.json!.refresh_token }),
      );
      expect(refreshed.status).toBe(200);
      await new Promise((done) => server.close(done));

      const vault = readFileSync(join(dir, "vault.json"), "utf8");
      expect(vault).not.toContain(account.masterPasswordHash);
      expect(vault).not.toContain(login.json!.refresh_token);
      expect(statSync(join(dir, "secrets.json")).mode & 0o077).toBe(0);
      expect(statSync(join(dir, "vault.json")).mode & 0o077).toBe(0);
      expect((await loadServerSecrets(dir)).pepper.length).toBe(32);
      expect(new FileVaultStore(dir).getUserByEmail("carol@example.com")).toBeTruthy();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
