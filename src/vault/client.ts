/**
 * Our own client for the vault server (spec 001, P2): one master password opens the
 * same vault the Bitwarden apps open.
 *
 *   createVaultAccount  OPAQUE registration + the Bitwarden registration in one call.
 *                       The user key is wrapped twice: under the stretched master key
 *                       (what the apps unlock) and under the OPAQUE export key.
 *   loginVault          OPAQUE login (the server learns nothing about the password),
 *                       unwraps the user key, and returns a session that reads and
 *                       writes the same items the apps do.
 *
 * Items are Bitwarden "ciphers": every sensitive string is an EncString (type 2,
 * AES-256-CBC + HMAC-SHA256) under the user key, or under the cipher's own key when it
 * carries one (`key`).
 */

import { randomBytes } from "node:crypto";

import {
  clientFinishLogin,
  clientFinishRegistration,
  clientStartLogin,
  clientStartRegistration,
} from "../opaque.js";
import {
  createAccountMaterial,
  decryptString,
  encryptString,
  masterPasswordMaterial,
  normalizeEmail,
  splitUserKey,
  unwrapUserKeyWithExportKey,
  wrapUserKeyWithExportKey,
  type StretchedKey,
} from "./account-kit.js";
import { wrapUserKeyForBroker } from "./broker-key.js";
import type { KdfSettings } from "./store.js";

export class VaultClientError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

type Json = Record<string, unknown>;

export interface VaultConnection {
  /** Base URL of the vault server. */
  server: string;
  /** Pins the OPAQUE server key. Without it the key is fetched on first use (trust on first use). */
  pinnedServerKey?: string;
  fetch?: typeof fetch;
}

async function call(conn: VaultConnection, method: string, path: string, body?: unknown, token?: string): Promise<Json> {
  const response = await (conn.fetch ?? fetch)(new URL(path, conn.server), {
    method,
    headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  const json = (text ? JSON.parse(text) : {}) as Json;
  if (!response.ok) throw new VaultClientError(response.status, String(json.message ?? json.error_description ?? response.statusText));
  return json;
}

const serverKeyOf = async (conn: VaultConnection) =>
  conn.pinnedServerKey ?? String((await call(conn, "GET", "/identity/opaque/server-key")).serverKey);

/** The OPAQUE half of registering a password: returns what the server stores and what only we keep. */
async function opaqueRegistration(conn: VaultConnection, email: string, password: string) {
  const serverKey = await serverKeyOf(conn);
  const start = await clientStartRegistration({ password });
  const { registrationResponse } = await call(conn, "POST", "/identity/opaque/register/start", {
    email,
    registrationRequest: start.registrationRequest,
  });
  const finish = await clientFinishRegistration({
    password,
    clientRegistrationState: start.clientRegistrationState,
    registrationResponse: String(registrationResponse),
    pinnedServerKey: serverKey,
  });
  return { serverKey, registrationRecord: finish.registrationRecord, exportKey: finish.exportKey };
}

/**
 * Creates an account that both the Bitwarden apps (master password hash) and this
 * client (OPAQUE) can log in to. Returns the OPAQUE server key to pin for later logins.
 */
export async function createVaultAccount(
  params: VaultConnection & { email: string; password: string; name?: string; kdf?: KdfSettings; brokerPublicKey?: string },
): Promise<{ serverKey: string }> {
  const email = normalizeEmail(params.email);
  const account = await createAccountMaterial({ email, password: params.password, name: params.name, kdf: params.kdf });
  const opaque = await opaqueRegistration(params, email, params.password);
  const brokerKey = params.brokerPublicKey === undefined ? undefined : wrapUserKeyForBroker(account.userKey, params.brokerPublicKey);
  await call(params, "POST", "/identity/accounts/register", {
    ...account.registration,
    opaque: { registrationRecord: opaque.registrationRecord, key: wrapUserKeyWithExportKey(account.userKey, opaque.exportKey) },
    ...(brokerKey === undefined ? {} : { brokerKey }),
  });
  return { serverKey: opaque.serverKey };
}

/** Logs in with OPAQUE. Rejects with a `VaultClientError` for a wrong password or an account without OPAQUE. */
export async function loginVault(params: VaultConnection & { email: string; password: string; deviceIdentifier?: string }): Promise<VaultSession> {
  const email = normalizeEmail(params.email);
  const serverKey = await serverKeyOf(params);
  const start = await clientStartLogin({ password: params.password });
  const started = await call(params, "POST", "/identity/opaque/login/start", { email, startLoginRequest: start.startLoginRequest });
  const finish = await clientFinishLogin({
    password: params.password,
    clientLoginState: start.clientLoginState,
    loginResponse: String(started.loginResponse),
    pinnedServerKey: serverKey,
  });
  // A wrong password, an unknown email and an account without OPAQUE all end here, alike.
  if (!finish) throw new VaultClientError(400, "Username or password is incorrect. Try again.");
  const tokens = await call(params, "POST", "/identity/opaque/login/finish", {
    loginId: started.loginId,
    finishLoginRequest: finish.finishLoginRequest,
    deviceIdentifier: params.deviceIdentifier ?? `acrylmicrovmts-${randomBytes(4).toString("hex")}`,
  });
  const userKey = unwrapUserKeyWithExportKey(String(tokens.OpaqueKey), finish.exportKey);
  return new VaultSession(params, email, serverKey, String(tokens.access_token), userKey);
}

export interface VaultItem {
  id: string;
  type: number;
  folderId: string | null;
  deletedDate: string | null;
  /** The cipher with every EncString decrypted, in the apps' own JSON shape. */
  data: Json;
  name: string;
  notes: string | null;
  login?: { username: string | null; password: string | null; uris: string[] };
}

export interface NewLogin {
  name: string;
  username?: string;
  password?: string;
  uri?: string;
  notes?: string;
  folderId?: string;
  /** Custom text fields stored encrypted with the login, such as `broker_scope`. */
  fields?: Array<{ name: string; value: string; type?: number }>;
}

export class VaultSession {
  constructor(
    private readonly conn: VaultConnection,
    readonly email: string,
    /** The OPAQUE server key this session talked to; pin it for later logins. */
    readonly serverKey: string,
    private accessToken: string,
    /** The account key. Hold it only as long as the session. */
    readonly userKey: Buffer,
  ) {}

  private api(method: string, path: string, body?: unknown) {
    return call(this.conn, method, path, body, this.accessToken);
  }

  /** Every item, decrypted. */
  async items(): Promise<VaultItem[]> {
    const sync = await this.api("GET", "/api/sync");
    return (sync.ciphers as Json[]).map((cipher) => this.open(cipher));
  }

  async item(id: string): Promise<VaultItem> {
    return this.open(await this.api("GET", `/api/ciphers/${id}`));
  }

  async folders(): Promise<Array<{ id: string; name: string }>> {
    const { data } = (await this.api("GET", "/api/folders")) as { data: Json[] };
    return data.map((folder) => ({ id: String(folder.id), name: decryptString(String(folder.name), splitUserKey(this.userKey)).toString("utf8") }));
  }

  async createFolder(name: string): Promise<string> {
    const folder = await this.api("POST", "/api/folders", { name: encryptString(name, splitUserKey(this.userKey)) });
    return String(folder.id);
  }

  async createLogin(item: NewLogin): Promise<VaultItem> {
    const key = splitUserKey(this.userKey);
    const enc = (value: string | undefined) => (value === undefined ? null : encryptString(value, key));
    const created = await this.api("POST", "/api/ciphers", {
      type: 1,
      folderId: item.folderId ?? null,
      favorite: false,
      reprompt: 0,
      name: enc(item.name),
      notes: enc(item.notes),
      login: {
        username: enc(item.username),
        password: enc(item.password),
        totp: null,
        uris: item.uri === undefined ? null : [{ uri: enc(item.uri), match: null }],
      },
      fields:
        item.fields === undefined
          ? null
          : item.fields.map((field) => ({ type: field.type ?? 0, name: enc(field.name), value: enc(field.value) })),
    });
    return this.open(created);
  }

  /** Re-wrap the user key for the broker at enrollment. */
  async enrollBroker(brokerPublicKey: string): Promise<void> {
    await this.api("POST", "/api/accounts/broker-key", { brokerKey: wrapUserKeyForBroker(this.userKey, brokerPublicKey) });
  }

  /** Change a login item's password, keeping every other encrypted field as it is. */
  async updateLoginPassword(id: string, password: string): Promise<VaultItem> {
    const cipher = await this.api("GET", `/api/ciphers/${id}`);
    const login = cipher.login as Json | null;
    if (!login) throw new VaultClientError(400, "Item is not a login.");
    const updated = await this.api("PUT", `/api/ciphers/${id}`, {
      ...cipher,
      login: { ...login, password: encryptString(password, splitUserKey(this.userKey)) },
    });
    return this.open(updated);
  }

  async deleteItem(id: string): Promise<void> {
    await this.api("DELETE", `/api/ciphers/${id}`);
  }

  /**
   * Changes the master password for both logins at once: the Bitwarden hash and wrapped
   * key, and the OPAQUE record and wrapped key. The user key stays, so no item is
   * re-encrypted. Every other session is signed out; log in again afterwards.
   */
  async changeMasterPassword(params: { currentPassword: string; newPassword: string; kdf?: KdfSettings }): Promise<void> {
    const prelogin = (await call(this.conn, "POST", "/identity/accounts/prelogin", { email: this.email })) as unknown as KdfSettings;
    const current = await masterPasswordMaterial({ email: this.email, password: params.currentPassword, userKey: this.userKey, kdf: prelogin });
    const next = await masterPasswordMaterial({ email: this.email, password: params.newPassword, userKey: this.userKey, kdf: params.kdf ?? prelogin });
    const opaque = await opaqueRegistration({ ...this.conn, pinnedServerKey: this.serverKey }, this.email, params.newPassword);
    await this.api("POST", "/api/accounts/opaque/password", {
      currentMasterPasswordHash: current.masterPasswordHash,
      newMasterPasswordHash: next.masterPasswordHash,
      key: next.key,
      kdf: next.kdf,
      kdfIterations: next.kdfIterations,
      kdfMemory: next.kdfMemory,
      kdfParallelism: next.kdfParallelism,
      opaque: { registrationRecord: opaque.registrationRecord, key: wrapUserKeyWithExportKey(this.userKey, opaque.exportKey) },
    });
  }

  private open(cipher: Json): VaultItem {
    const data = decryptCipherData(cipher, this.userKey);
    const login = data.login as Json | null;
    return {
      id: String(cipher.id),
      type: Number(cipher.type),
      folderId: (cipher.folderId as string | null) ?? null,
      deletedDate: (cipher.deletedDate as string | null) ?? null,
      data,
      name: String(data.name),
      notes: (data.notes as string | null) ?? null,
      login: login
        ? {
            username: (login.username as string | null) ?? null,
            password: (login.password as string | null) ?? null,
            uris: ((login.uris as Json[] | null) ?? []).map((entry) => String(entry.uri)),
          }
        : undefined,
    };
  }
}

/** Decrypt one cipher's data with the account user key (a cipher with its own key uses that under the user key). */
export function decryptCipherData(cipher: Record<string, unknown>, userKey: Buffer): Json {
  const key =
    typeof cipher.key === "string"
      ? splitUserKey(decryptString(cipher.key, splitUserKey(userKey)))
      : splitUserKey(userKey);
  return decryptDeep(cipher, key) as Json;
}

const ENC_STRING_2 = /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/;
const OTHER_ENC_STRING = /^[0-9]+\.[A-Za-z0-9+/=_-]+(\|[A-Za-z0-9+/=_-]*)+$/;

/** Decrypts every EncString in a cipher's JSON, leaving everything else (ids, dates, `key`) as it is. */
function decryptDeep(value: unknown, key: StretchedKey, field = ""): unknown {
  if (typeof value === "string") {
    if (field === "key") return value;
    if (ENC_STRING_2.test(value)) return decryptString(value, key).toString("utf8");
    if (OTHER_ENC_STRING.test(value)) throw new Error(`unsupported EncString type "${value.split(".")[0]}"`);
    return value;
  }
  if (Array.isArray(value)) return value.map((entry) => decryptDeep(entry, key, field));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, decryptDeep(entry, key, name)]));
  }
  return value;
}
