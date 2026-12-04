import { createHmac, pbkdf2Sync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expand } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  MemoryVaultStore,
  VaultClientError,
  createAccountMaterial,
  createVaultAccount,
  createVaultServer,
  decryptString,
  deriveMasterKey,
  encryptString,
  loadServerSecrets,
  loginVault,
  masterPasswordHash,
  newServerSecrets,
  splitUserKey,
  stretchMasterKey,
  unwrapUserKeyWithExportKey,
  wrapUserKeyWithExportKey,
  type KdfSettings,
} from "../src/vault/index.js";

const PBKDF2: KdfSettings = { kdf: 0, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null };
type Json = Record<string, any>;

describe("key derivation (Bitwarden's documented scheme)", () => {
  it("PBKDF2-HMAC-SHA256 matches the published vector", async () => {
    // "password" / "salt" / 1 iteration: the widely published PBKDF2-HMAC-SHA256 vector.
    const key = await deriveMasterKey("password", "SALT", { kdf: 0, kdfIterations: 1, kdfMemory: null, kdfParallelism: null });
    expect(key.toString("hex")).toBe("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
  });

  it("HKDF-Expand matches RFC 5869 test case 1", () => {
    const prk = Buffer.from("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", "hex");
    const info = Buffer.from("f0f1f2f3f4f5f6f7f8f9", "hex");
    expect(Buffer.from(expand(sha256, prk, info, 42)).toString("hex")).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });

  it("stretches the master key as HKDF-Expand with the labels enc and mac", async () => {
    const masterKey = await deriveMasterKey("a long password", "me@example.com", PBKDF2);
    const stretched = stretchMasterKey(masterKey);
    // One 32-byte block of HKDF-Expand is HMAC(prk, info || 0x01), computed here without HKDF.
    const block = (label: string) => createHmac("sha256", masterKey).update(Buffer.concat([Buffer.from(label), Buffer.from([1])])).digest();
    expect(stretched.enc.equals(block("enc"))).toBe(true);
    expect(stretched.mac.equals(block("mac"))).toBe(true);
  });

  it("the master password hash is one more PBKDF2 round with the password as salt", async () => {
    const masterKey = await deriveMasterKey("a long password", "me@example.com", PBKDF2);
    expect(masterPasswordHash(masterKey, "a long password")).toBe(pbkdf2Sync(masterKey, "a long password", 1, 32, "sha256").toString("base64"));
  });

  it("EncString type 2 is iv|ciphertext|HMAC(iv||ciphertext), and a changed byte is refused", () => {
    const key = splitUserKey(Buffer.alloc(64, 7));
    const enc = encryptString("hello", key);
    const [iv, data, mac] = enc.slice(2).split("|").map((part) => Buffer.from(part, "base64"));
    expect(enc.startsWith("2.")).toBe(true);
    expect(iv!.length).toBe(16);
    expect(mac!.equals(createHmac("sha256", key.mac).update(iv!).update(data!).digest())).toBe(true);
    expect(decryptString(enc, key).toString()).toBe("hello");
    expect(() => decryptString(enc, splitUserKey(Buffer.alloc(64, 8)))).toThrow();
    const flipped = Buffer.from(data!);
    flipped[0]! ^= 1;
    expect(() => decryptString(`2.${iv!.toString("base64")}|${flipped.toString("base64")}|${mac!.toString("base64")}`, key)).toThrow(/MAC/);
  });

  it("the OPAQUE wrapping opens only with the export key it was made under", () => {
    const userKey = Buffer.alloc(64, 3);
    const exportKey = Buffer.alloc(64, 9).toString("base64url");
    const wrapped = wrapUserKeyWithExportKey(userKey, exportKey);
    expect(wrapped).toMatch(/^2\./);
    expect(unwrapUserKeyWithExportKey(wrapped, exportKey).equals(userKey)).toBe(true);
    expect(() => unwrapUserKeyWithExportKey(wrapped, Buffer.alloc(64, 10).toString("base64url"))).toThrow();
  });
});

describe("two logins, one vault", () => {
  const clock = { now: new Date("2026-12-04T10:00:00.000Z") };
  let base = "";
  let store: MemoryVaultStore;
  let stop: () => Promise<void>;

  const call = async (method: string, path: string, body?: unknown, token?: string) => {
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
  };

  /** What a Bitwarden app does: derive from the password, log in with the hash, unwrap the user key. */
  const bitwardenLogin = async (email: string, password: string, kdf: KdfSettings = PBKDF2) => {
    const masterKey = await deriveMasterKey(password, email, kdf);
    const reply = await call("POST", "/identity/connect/token", new URLSearchParams({
      grant_type: "password", username: email, password: masterPasswordHash(masterKey, password),
      scope: "api offline_access", client_id: "cli", deviceIdentifier: "bw-device", deviceType: "8", deviceName: "test",
    }));
    if (reply.status !== 200) return { status: reply.status, token: "", userKey: undefined };
    return { status: 200, token: reply.json!.access_token as string, userKey: decryptString(reply.json!.Key, stretchMasterKey(masterKey)) };
  };

  beforeAll(async () => {
    store = new MemoryVaultStore();
    const server = createVaultServer({ store, secrets: await newServerSecrets(), now: () => clock.now });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    stop = () => new Promise((done) => server.close(() => done()));
  });
  afterAll(() => stop());

  it("one call creates an account both logins open, with the same user key", async () => {
    await createVaultAccount({ server: base, email: "Dana@Example.com", password: "dana master password", kdf: PBKDF2 });
    const bw = await bitwardenLogin("dana@example.com", "dana master password");
    const session = await loginVault({ server: base, email: "dana@example.com", password: "dana master password" });
    expect(bw.status).toBe(200);
    expect(session.userKey.equals(bw.userKey!)).toBe(true);
    const record = store.getUserByEmail("dana@example.com")!;
    expect(record.opaqueRecord).toBeTruthy();
    expect(record.opaqueKey).toMatch(/^2\./);
  });

  it("our client reads an item a Bitwarden app wrote, and the app reads ours", async () => {
    const bw = await bitwardenLogin("dana@example.com", "dana master password");
    const key = splitUserKey(bw.userKey!);
    const written = await call("POST", "/api/ciphers", {
      type: 1, folderId: null, favorite: false, reprompt: 0,
      name: encryptString("From the app", key), notes: encryptString("app note", key),
      login: { username: encryptString("octocat", key), password: encryptString("app-secret", key), totp: null, uris: [{ uri: encryptString("https://github.com", key), match: null }] },
    }, bw.token);
    expect(written.status).toBe(200);

    const session = await loginVault({ server: base, email: "dana@example.com", password: "dana master password" });
    const seen = (await session.items()).find((item) => item.id === written.json!.id)!;
    expect(seen).toMatchObject({ name: "From the app", notes: "app note", login: { username: "octocat", password: "app-secret", uris: ["https://github.com"] } });

    const folderId = await session.createFolder("Work");
    const made = await session.createLogin({ name: "From our client", username: "dana", password: "client-secret", uri: "https://example.org", folderId });
    const back = (await call("GET", `/api/ciphers/${made.id}`, undefined, bw.token)).json!;
    expect(decryptString(back.name, key).toString()).toBe("From our client");
    expect(decryptString(back.login.password, key).toString()).toBe("client-secret");
    const bwFolders = (await call("GET", "/api/folders", undefined, bw.token)).json!.data as Json[];
    expect(decryptString(bwFolders.find((f) => f.id === folderId)!.name, key).toString()).toBe("Work");
    expect((await session.folders()).map((f) => f.name)).toContain("Work");
  });

  it("opens an item that is encrypted under its own item key", async () => {
    const bw = await bitwardenLogin("dana@example.com", "dana master password");
    const itemKey = Buffer.alloc(64, 5);
    const item = splitUserKey(itemKey);
    const written = await call("POST", "/api/ciphers", {
      type: 2, folderId: null, favorite: false, reprompt: 0, secureNote: { type: 0 },
      key: encryptString(itemKey, splitUserKey(bw.userKey!)),
      name: encryptString("Keyed note", item), notes: encryptString("under the item key", item),
    }, bw.token);
    const session = await loginVault({ server: base, email: "dana@example.com", password: "dana master password" });
    expect(await session.item(written.json!.id)).toMatchObject({ name: "Keyed note", notes: "under the item key" });
  });

  it("refuses a wrong password, an unknown account and an account without OPAQUE the same way", async () => {
    const account = await createAccountMaterial({ email: "bw-only@example.com", password: "bitwarden only", kdf: PBKDF2 });
    expect((await call("POST", "/identity/accounts/register", account.registration)).status).toBe(200);
    const failures = await Promise.all([
      loginVault({ server: base, email: "dana@example.com", password: "wrong password" }).catch((e) => e),
      loginVault({ server: base, email: "nobody@example.com", password: "whatever password" }).catch((e) => e),
      loginVault({ server: base, email: "bw-only@example.com", password: "bitwarden only" }).catch((e) => e),
    ]);
    for (const error of failures) {
      expect(error).toBeInstanceOf(VaultClientError);
      expect(error.message).toBe("Username or password is incorrect. Try again.");
    }
  });

  it("login/finish is single use and expires", async () => {
    const { clientStartLogin, clientFinishLogin } = await import("../src/index.js");
    const { serverKey } = (await call("GET", "/identity/opaque/server-key")).json as Json as { serverKey: string };
    const attempt = async () => {
      const start = await clientStartLogin({ password: "dana master password" });
      const started = (await call("POST", "/identity/opaque/login/start", { email: "dana@example.com", startLoginRequest: start.startLoginRequest })).json!;
      const finish = (await clientFinishLogin({ password: "dana master password", clientLoginState: start.clientLoginState, loginResponse: started.loginResponse, pinnedServerKey: serverKey }))!;
      return { loginId: started.loginId, finishLoginRequest: finish.finishLoginRequest };
    };
    const first = await attempt();
    expect((await call("POST", "/identity/opaque/login/finish", first)).status).toBe(200);
    expect((await call("POST", "/identity/opaque/login/finish", first)).status).toBe(400);
    const late = await attempt();
    clock.now = new Date(clock.now.getTime() + 61_000);
    expect((await call("POST", "/identity/opaque/login/finish", late)).status).toBe(400);
  });

  it("a client that pins another server key refuses to register", async () => {
    const other = await createVaultServerKey();
    await expect(createVaultAccount({ server: base, email: "pin@example.com", password: "pinned password", kdf: PBKDF2, pinnedServerKey: other })).rejects.toThrow(/pinned/);
    expect(store.getUserByEmail("pin@example.com")).toBeUndefined();
  });

  it("stores no password, export key or plaintext user key", async () => {
    const bw = await bitwardenLogin("dana@example.com", "dana master password");
    const stored = JSON.stringify([...store.listCiphers(store.getUserByEmail("dana@example.com")!.id), store.getUserByEmail("dana@example.com")]);
    expect(stored).not.toContain("dana master password");
    expect(stored).not.toContain(bw.userKey!.toString("base64"));
    expect(stored).not.toContain("client-secret");
  });

  it("changes the master password for both logins, keeps the items and signs the old tokens out", async () => {
    const session = await loginVault({ server: base, email: "dana@example.com", password: "dana master password" });
    const oldBw = await bitwardenLogin("dana@example.com", "dana master password");
    const before = (await session.items()).length;

    await expect(session.changeMasterPassword({ currentPassword: "not the password", newPassword: "dana new password" })).rejects.toThrow(/current master password/);
    await session.changeMasterPassword({ currentPassword: "dana master password", newPassword: "dana new password" });

    expect((await call("GET", "/api/sync", undefined, oldBw.token)).status).toBe(401);
    expect((await bitwardenLogin("dana@example.com", "dana master password")).status).toBe(400);
    await expect(loginVault({ server: base, email: "dana@example.com", password: "dana master password" })).rejects.toBeInstanceOf(VaultClientError);

    const bw = await bitwardenLogin("dana@example.com", "dana new password");
    const again = await loginVault({ server: base, email: "dana@example.com", password: "dana new password" });
    expect(bw.userKey!.equals(session.userKey)).toBe(true);
    expect(again.userKey.equals(session.userKey)).toBe(true);
    expect((await again.items()).length).toBe(before);
  });

  it("refuses the apps' own change-password routes, with a clear message", async () => {
    const bw = await bitwardenLogin("dana@example.com", "dana new password");
    for (const path of ["/api/accounts/password", "/api/accounts/kdf", "/api/accounts/key"]) {
      const reply = await call("POST", path, {}, bw.token);
      expect(reply.status).toBe(400);
      expect(reply.json!.message).toMatch(/Change the master password with the acrylmicrovmts client/);
    }
  });

  it("slows a guesser down after repeated failed OPAQUE logins", async () => {
    await createVaultAccount({ server: base, email: "locked@example.com", password: "locked password", kdf: PBKDF2 });
    const { clientStartLogin, clientFinishLogin } = await import("../src/index.js");
    const serverKey = (await call("GET", "/identity/opaque/server-key")).json!.serverKey as string;
    for (let i = 0; i < 10; i += 1) {
      const start = await clientStartLogin({ password: "wrong" });
      const started = (await call("POST", "/identity/opaque/login/start", { email: "locked@example.com", startLoginRequest: start.startLoginRequest })).json!;
      const finish = await clientFinishLogin({ password: "wrong", clientLoginState: start.clientLoginState, loginResponse: started.loginResponse, pinnedServerKey: serverKey });
      expect(finish).toBeNull();
      // a client that cannot finish never reaches the server's finish step, so a forged finish is what counts
      await call("POST", "/identity/opaque/login/finish", { loginId: started.loginId, finishLoginRequest: "AAAA" });
    }
    const start = await clientStartLogin({ password: "locked password" });
    const blocked = await call("POST", "/identity/opaque/login/start", { email: "locked@example.com", startLoginRequest: start.startLoginRequest });
    expect(blocked.status).toBe(429);
  });
});

describe("secrets file", () => {
  it("adds the OPAQUE setup to a phase P1 secrets.json and keeps the pepper", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-secrets-"));
    try {
      writeFileSync(join(dir, "secrets.json"), JSON.stringify({ pepper: Buffer.alloc(32, 1).toString("base64"), tokenKey: Buffer.alloc(32, 2).toString("base64") }));
      const upgraded = await loadServerSecrets(dir);
      expect(upgraded.pepper.equals(Buffer.alloc(32, 1))).toBe(true);
      expect(upgraded.opaqueSetup.length).toBeGreaterThan(10);
      expect(JSON.parse(readFileSync(join(dir, "secrets.json"), "utf8")).opaqueSetup).toBe(upgraded.opaqueSetup);
      expect((await loadServerSecrets(dir)).opaqueSetup).toBe(upgraded.opaqueSetup);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

async function createVaultServerKey(): Promise<string> {
  const { serverCreateSetup, serverGetPublicKey } = await import("../src/index.js");
  return serverGetPublicKey(await serverCreateSetup());
}
