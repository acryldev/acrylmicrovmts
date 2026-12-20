/**
 * The vault server: the HTTP API the Bitwarden apps speak, written from Bitwarden's
 * public documentation and from the requests the official clients send (spec 001,
 * ADR-014). It is plain `node:http`, no framework, no webboxes.ai code.
 *
 * What it knows: ids, dates, KDF settings, EncStrings. What it never does: decrypt.
 * A cipher is stored as the client's own JSON; the server checks only its envelope
 * (type, a well-formed encrypted name, an existing folder).
 *
 * Paths follow the single-host self-hosted layout: `/api/...` and `/identity/...`.
 */

import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, statSync, unlinkSync } from "node:fs";
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { serverCreateRegistrationResponse, serverFinishLogin, serverGetPublicKey, serverStartLogin } from "../opaque.js";
import { loadBrokerKeys } from "../broker/state.js";
import {
  AdminError,
  activityView,
  backupBundle,
  connectAgent,
  decideRequestView,
  listAgentsView,
  revokeAgentView,
} from "./admin.js";
import {
  checkVerifier,
  makeVerifier,
  sha256Base64,
  type ServerSecrets,
} from "./secrets.js";
import { consumeSetupState, readSetupState, setupIsExpired, verifySetupCode, type SetupState } from "./setup.js";
import { DEFAULT_KDF, type CipherRecord, type FolderRecord, type KdfSettings, type UserRecord, type VaultStore } from "./store.js";

const ACCESS_TOKEN_SECONDS = 3600;
const REFRESH_TOKEN_SECONDS = 90 * 24 * 3600;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
const OPAQUE_ATTEMPT_MS = 60 * 1000;

export interface VaultServerOptions {
  store: VaultStore;
  secrets: ServerSecrets;
  /** When false, POST register answers 403. Default true. */
  allowRegistration?: boolean;
  /** Present both to serve https directly; otherwise put a TLS proxy in front. */
  tls?: { cert: string | Buffer; key: string | Buffer };
  now?: () => Date;
  /** One line per request: method, path, status. Never bodies or headers. */
  log?: (line: string) => void;
  /** What the landing page and the startup block call this build. */
  version?: string;
  /** Built web client directory (defaults to dist/web beside the compiled server). */
  webDir?: string;
  /** Broker state directory; enables the admin API and the setup page's broker public key. */
  brokerStateDir?: string;
  /** Broker loopback URL shown in the Connect-agent one-liner. */
  brokerUrl?: string;
  /** Vault data directory included in encrypted backups. */
  dataDir?: string;
  /** One-time setup/claim state file. */
  setupFile?: string;
  /** Desktop local mode: allow creating the first account without a setup code, then close setup. */
  localFirstRun?: boolean;
  /** Desktop local pairing token file (0600); enables /local/status and /local/agent on loopback. */
  pairingTokenFile?: string;
  /** Isolation status the desktop app reports through /local/status. */
  isolation?: { mode: "microvm" | "process"; reason?: string };
  /** Desktop agent access: false keeps the broker closed and refuses agent pairing. Defaults to true. */
  agentAccess?: boolean;
  /** Command shown after the token in the Connect-agent one-liner (desktop app: its bundled MCP entry). */
  mcpCommand?: string;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

type Json = Record<string, unknown>;
interface Ctx {
  /** Set on authenticated routes only. */
  user: UserRecord;
  params: string[];
  query: URLSearchParams;
  body: Json;
  req: IncomingMessage;
}
type Handler = (ctx: Ctx) => Promise<unknown> | unknown;

const ENC_STRING = /^[0-9]+\.[A-Za-z0-9+/=_-]+(\|[A-Za-z0-9+/=_-]*)*$/;
const isEncString = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 100_000 && ENC_STRING.test(value);
const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Keys the server owns; never taken from a client body into a stored cipher. */
const SERVER_OWNED = [
  "id",
  "object",
  "organizationId",
  "collectionIds",
  "revisionDate",
  "creationDate",
  "deletedDate",
  "archivedDate",
  "edit",
  "viewPassword",
  "permissions",
  "attachments",
  "lastKnownRevisionDate",
  "organizationUseTotp",
];

const b64url = (buffer: Buffer) => buffer.toString("base64url");

export function createVaultServer(options: VaultServerOptions): Server {
  const { store, secrets } = options;
  const now = options.now ?? (() => new Date());
  const allowRegistration = options.allowRegistration ?? true;
  const version = options.version ?? "dev";
  const failures = new Map<string, { count: number; resetAt: number }>();
  /** Single-use OPAQUE login states, by login id. They hold the pending session key, so they never leave memory. */
  const opaqueAttempts = new Map<string, { email: string; state: string; expiresAt: number }>();
  const setupFile = options.setupFile ?? (options.dataDir ? join(options.dataDir, "setup.json") : undefined);
  const brokerUrl = options.brokerUrl ?? "http://127.0.0.1:14322";

  const loadSetup = (): SetupState | undefined => (setupFile ? readSetupState(setupFile) : undefined);
  const brokerPublicKey = (): string | undefined => {
    if (!options.brokerStateDir) return undefined;
    try {
      return loadBrokerKeys(options.brokerStateDir).brokerEncryption.publicKey;
    } catch {
      return undefined;
    }
  };
  const requireSetupCode = (body: Json, mode: SetupState["mode"]): SetupState => {
    assertNotLocked("__setup__");
    const state = loadSetup();
    if (!state) throw new HttpError(403, "Setup is not open.");
    if (state.mode !== mode) {
      throw new HttpError(409, mode === "create" ? "This vault already has an account." : "This vault has no account to claim.");
    }
    if (setupIsExpired(state, now())) {
      throw new HttpError(403, "Setup code has expired. Run the install command again for a new code.");
    }
    const code = typeof body.setupCode === "string" ? body.setupCode : "";
    if (!verifySetupCode(state, code)) {
      recordFailure("__setup__");
      throw new HttpError(403, "Setup code is incorrect.");
    }
    failures.delete("__setup__");
    return state;
  };
  const adminAction = <T>(action: () => T): T => {
    try {
      return action();
    } catch (error) {
      if (error instanceof AdminError) throw new HttpError(error.status, error.message);
      throw error;
    }
  };

  const assertNotLocked = (email: string) => {
    const gate = failures.get(email);
    if (gate && gate.resetAt > now().getTime() && gate.count >= LOGIN_MAX_FAILURES) {
      throw new HttpError(429, "Too many failed attempts. Try again later.");
    }
  };
  const recordFailure = (email: string) => {
    const gate = failures.get(email);
    const fresh = gate && gate.resetAt > now().getTime() ? gate : { count: 0, resetAt: now().getTime() + LOGIN_WINDOW_MS };
    failures.set(email, { count: fresh.count + 1, resetAt: fresh.resetAt });
    if (failures.size > 10_000) {
      for (const [key, entry] of failures) if (entry.resetAt <= now().getTime()) failures.delete(key);
    }
  };

  // ---- tokens -------------------------------------------------------------------

  const sign = (payload: Json): string => {
    const head = b64url(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })));
    const body = b64url(Buffer.from(JSON.stringify(payload)));
    const mac = createHmac("sha256", secrets.tokenKey).update(`${head}.${body}`).digest();
    return `${head}.${body}.${b64url(mac)}`;
  };

  const verify = (token: string): Json | undefined => {
    const [head, body, mac] = token.split(".");
    if (!head || !body || !mac) return undefined;
    const expected = createHmac("sha256", secrets.tokenKey).update(`${head}.${body}`).digest();
    const given = Buffer.from(mac, "base64url");
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return undefined;
    try {
      const claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Json;
      return typeof claims.exp === "number" && claims.exp * 1000 > now().getTime() ? claims : undefined;
    } catch {
      return undefined;
    }
  };

  const issueTokens = (user: UserRecord, deviceIdentifier: string, existingRefresh?: string) => {
    const seconds = Math.floor(now().getTime() / 1000);
    const accessToken = sign({
      nbf: seconds - 1,
      iat: seconds,
      exp: seconds + ACCESS_TOKEN_SECONDS,
      iss: "acrylmicrovmts",
      sub: user.id,
      premium: false,
      name: user.name ?? user.email,
      email: user.email,
      email_verified: true,
      sstamp: user.securityStamp,
      device: deviceIdentifier,
      scope: ["api", "offline_access"],
      amr: ["Application"],
    });
    let refreshToken = existingRefresh;
    if (!refreshToken) {
      refreshToken = b64url(randomBytes(32));
      store.putRefresh({
        tokenHash: sha256Base64(refreshToken),
        userId: user.id,
        deviceIdentifier,
        expiresAt: now().getTime() + REFRESH_TOKEN_SECONDS * 1000,
      });
    }
    return {
      access_token: accessToken,
      expires_in: ACCESS_TOKEN_SECONDS,
      token_type: "Bearer",
      refresh_token: refreshToken,
      Key: user.key,
      PrivateKey: user.encryptedPrivateKey,
      AccountKeys: accountKeys(user),
      Kdf: user.kdf,
      KdfIterations: user.kdfIterations,
      KdfMemory: user.kdfMemory,
      KdfParallelism: user.kdfParallelism,
      ResetMasterPassword: false,
      ForcePasswordReset: false,
      MasterPasswordPolicy: null,
      scope: "api offline_access",
      unofficialServer: true,
      UserDecryptionOptions: {
        HasMasterPassword: true,
        MasterPasswordUnlock: {
          Salt: user.email,
          Kdf: {
            KdfType: user.kdf,
            Iterations: user.kdfIterations,
            Memory: user.kdfMemory,
            Parallelism: user.kdfParallelism,
          },
          MasterKeyEncryptedUserKey: user.key,
        },
        Object: "userDecryptionOptions",
      },
    };
  };

  /** The account's key pair in the shape the apps read their crypto state from (a V1 account). */
  const accountKeys = (user: UserRecord): Json => ({
    publicKeyEncryptionKeyPair: { publicKey: user.publicKey, wrappedPrivateKey: user.encryptedPrivateKey },
  });

  const authenticate = (req: IncomingMessage): UserRecord => {
    const header = req.headers.authorization ?? "";
    const claims = header.startsWith("Bearer ") ? verify(header.slice(7)) : undefined;
    const user = claims && typeof claims.sub === "string" ? store.getUserById(claims.sub) : undefined;
    if (!user || claims?.sstamp !== user.securityStamp) throw new HttpError(401, "Unauthorized.");
    return user;
  };

  const touch = (user: UserRecord, at: string) => store.updateUser({ ...user, revisionDate: at });

  // ---- json shapes --------------------------------------------------------------

  const profileJson = (user: UserRecord): Json => ({
    object: "profile",
    id: user.id,
    name: user.name,
    email: user.email,
    emailVerified: true,
    premium: false,
    premiumFromOrganization: false,
    usesKeyConnector: false,
    masterPasswordHint: user.masterPasswordHint,
    culture: "en-US",
    twoFactorEnabled: false,
    key: user.key,
    privateKey: user.encryptedPrivateKey,
    accountKeys: accountKeys(user),
    securityStamp: user.securityStamp,
    forcePasswordReset: false,
    avatarColor: null,
    creationDate: user.creationDate,
    organizations: [],
    providers: [],
    providerOrganizations: [],
  });

  const cipherJson = (cipher: CipherRecord): Json => ({
    notes: null,
    favorite: false,
    folderId: null,
    login: null,
    card: null,
    identity: null,
    secureNote: null,
    sshKey: null,
    fields: null,
    passwordHistory: null,
    reprompt: 0,
    key: null,
    ...cipher.data,
    object: "cipher",
    id: cipher.id,
    organizationId: null,
    attachments: null,
    organizationUseTotp: false,
    revisionDate: cipher.revisionDate,
    creationDate: cipher.creationDate,
    deletedDate: cipher.deletedDate,
    archivedDate: null,
    edit: true,
    viewPassword: true,
    permissions: { delete: true, restore: true },
    collectionIds: [],
  });

  const folderJson = (folder: FolderRecord): Json => ({
    object: "folder",
    id: folder.id,
    name: folder.name,
    revisionDate: folder.revisionDate,
  });

  // ---- validation ---------------------------------------------------------------

  const requireString = (body: Json, field: string, max = 1000): string => {
    const value = body[field];
    if (typeof value !== "string" || value.length === 0 || value.length > max) {
      throw new HttpError(400, `${field} is required.`);
    }
    return value;
  };

  const kdfFromBody = (body: Json): KdfSettings => {
    const kdf = body.kdf ?? 0;
    const iterations = body.kdfIterations;
    if (kdf === 0) {
      if (typeof iterations !== "number" || !Number.isInteger(iterations) || iterations < 600_000 || iterations > 10_000_000) {
        throw new HttpError(400, "PBKDF2 needs at least 600000 iterations.");
      }
      return { kdf: 0, kdfIterations: iterations, kdfMemory: null, kdfParallelism: null };
    }
    const memory = body.kdfMemory;
    const parallelism = body.kdfParallelism;
    const ok = (v: unknown, lo: number, hi: number) => typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi;
    if (kdf !== 1 || !ok(iterations, 2, 20) || !ok(memory, 15, 1024) || !ok(parallelism, 1, 16)) {
      throw new HttpError(400, "KDF settings are below the minimum.");
    }
    return { kdf: 1, kdfIterations: iterations as number, kdfMemory: memory as number, kdfParallelism: parallelism as number };
  };

  const writeCipher = (user: UserRecord, body: Json, existing?: CipherRecord): CipherRecord => {
    if (body.organizationId != null) throw new HttpError(400, "Organizations are not supported yet.");
    const type = body.type;
    if (typeof type !== "number" || !Number.isInteger(type) || type < 1 || type > 5) {
      throw new HttpError(400, "type is invalid.");
    }
    if (!isEncString(body.name)) throw new HttpError(400, "name must be encrypted by the client.");
    if (body.notes != null && !isEncString(body.notes)) throw new HttpError(400, "notes must be encrypted by the client.");
    const folderId = body.folderId ?? null;
    if (folderId !== null && (typeof folderId !== "string" || !store.getFolder(user.id, folderId))) {
      throw new HttpError(400, "folderId is not one of your folders.");
    }
    if (existing && typeof body.lastKnownRevisionDate === "string") {
      const known = Date.parse(body.lastKnownRevisionDate);
      if (!Number.isNaN(known) && Date.parse(existing.revisionDate) - known > 1000) {
        throw new HttpError(400, "The cipher you are updating is out of date. Sync and try again.");
      }
    }
    const data: Json = {};
    for (const [field, value] of Object.entries(body)) if (!SERVER_OWNED.includes(field)) data[field] = value;
    data.folderId = folderId;
    const at = now().toISOString();
    return {
      id: existing?.id ?? randomUUID(),
      userId: user.id,
      data,
      creationDate: existing?.creationDate ?? at,
      revisionDate: at,
      deletedDate: existing?.deletedDate ?? null,
    };
  };

  const ownCipher = (user: UserRecord, id: string | undefined): CipherRecord => {
    const cipher = id ? store.getCipher(user.id, id) : undefined;
    if (!cipher) throw new HttpError(404, "Cipher not found.");
    return cipher;
  };

  const ownFolder = (user: UserRecord, id: string | undefined): FolderRecord => {
    const folder = id ? store.getFolder(user.id, id) : undefined;
    if (!folder) throw new HttpError(404, "Folder not found.");
    return folder;
  };

  const saveCipher = (user: UserRecord, cipher: CipherRecord): Json => {
    store.putCipher(cipher);
    touch(user, cipher.revisionDate);
    return cipherJson(cipher);
  };

  const encryptedFolderName = (body: Json): string => {
    if (!isEncString(body.name)) throw new HttpError(400, "name must be encrypted by the client.");
    return body.name;
  };

  // ---- routes -------------------------------------------------------------------

  const routes: Array<[string, RegExp, Handler, boolean]> = [];
  const route = (method: string, pattern: string, handler: Handler, auth = true) => {
    const regex = new RegExp(`^${pattern.replace(/:id/g, "([0-9a-fA-F-]{36})").replace(/:key/g, "([^/]+)")}$`);
    routes.push([method, regex, handler, auth]);
  };

  route("GET", "/alive", () => now().toISOString(), false);
  route("GET", "/api/alive", () => now().toISOString(), false);
  route("GET", "/api/config", () => ({
    object: "config",
    version: "2026.11.0",
    gitHash: "acrylmicrovmts",
    server: null,
    environment: { cloudRegion: null, vault: null, api: null, identity: null, notifications: null, sso: null },
    featureStates: {},
  }), false);

  const preloginKdf = (body: Json) => {
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    return { email, kdf: store.getUserByEmail(email) ?? DEFAULT_KDF };
  };
  route("POST", "/identity/accounts/prelogin", ({ body }) => {
    const { kdf } = preloginKdf(body);
    return { kdf: kdf.kdf, kdfIterations: kdf.kdfIterations, kdfMemory: kdf.kdfMemory, kdfParallelism: kdf.kdfParallelism };
  }, false);
  // The newer shape: the KDF settings in a sub-object, and the salt the client must use.
  route("POST", "/identity/accounts/prelogin/password", ({ body }) => {
    const { email, kdf } = preloginKdf(body);
    return {
      kdfSettings: {
        kdfType: kdf.kdf,
        iterations: kdf.kdfIterations,
        memory: kdf.kdfMemory,
        parallelism: kdf.kdfParallelism,
      },
      salt: email,
    };
  }, false);

  /** The optional OPAQUE half of an account: a registration record and the user key wrapped under its export key. */
  const opaqueFromBody = (body: Json): { opaqueRecord?: string; opaqueKey?: string } => {
    if (body.opaque === undefined) return {};
    const opaque = isObject(body.opaque) ? body.opaque : {};
    if (typeof opaque.registrationRecord !== "string" || opaque.registrationRecord.length > 4000 || !isEncString(opaque.key)) {
      throw new HttpError(400, "opaque needs a registrationRecord and a key produced by the client.");
    }
    return { opaqueRecord: opaque.registrationRecord, opaqueKey: opaque.key };
  };

  const brokerKeyFromBody = (body: Json): string | undefined => {
    if (body.brokerKey === undefined) return undefined;
    if (typeof body.brokerKey !== "string" || body.brokerKey.length === 0 || body.brokerKey.length > 4096 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body.brokerKey)) {
      throw new HttpError(400, "brokerKey must be a base64 string produced by the client.");
    }
    return body.brokerKey;
  };

  const newUserFromBody = async (body: Json): Promise<UserRecord> => {
    const email = requireString(body, "email", 256).trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) throw new HttpError(400, "email is invalid.");
    const masterPasswordHash = requireString(body, "masterPasswordHash", 1000);
    const keys = isObject(body.keys) ? body.keys : {};
    if (!isEncString(body.key) || !isEncString(keys.encryptedPrivateKey) || typeof keys.publicKey !== "string") {
      throw new HttpError(400, "key and keys must be produced by the client.");
    }
    const kdf = kdfFromBody(body);
    const opaque = opaqueFromBody(body);
    const brokerKey = brokerKeyFromBody(body);
    const at = now().toISOString();
    const user: UserRecord = {
      ...opaque,
      ...(brokerKey === undefined ? {} : { brokerKey }),
      id: randomUUID(),
      email,
      name: typeof body.name === "string" ? body.name.slice(0, 256) : null,
      passwordVerifier: await makeVerifier(secrets.pepper, masterPasswordHash),
      masterPasswordHint: typeof body.masterPasswordHint === "string" ? body.masterPasswordHint.slice(0, 50) : null,
      key: body.key,
      publicKey: keys.publicKey,
      encryptedPrivateKey: keys.encryptedPrivateKey,
      securityStamp: randomUUID(),
      creationDate: at,
      revisionDate: at,
      ...kdf,
    };
    if (store.getUserByEmail(email)) throw new HttpError(400, "Email is already taken.");
    return user;
  };

  const register: Handler = async ({ body }) => {
    if (!allowRegistration) throw new HttpError(403, "Registration is disabled on this server.");
    store.insertUser(await newUserFromBody(body));
    return {};
  };
  route("POST", "/identity/accounts/register", register, false);
  route("POST", "/api/accounts/register", register, false);

  // ---- first-run setup and legacy claim ---------------------------------------

  route("GET", "/api/setup", () => {
    const state = loadSetup();
    const publicKey = brokerPublicKey();
    if (state) {
      if (setupIsExpired(state, now())) return { state: "expired", mode: state.mode };
      if (state.mode === "create") {
        return {
          state: "create",
          requiresSetupCode: true,
          ...(publicKey === undefined ? {} : { brokerPublicKey: publicKey }),
        };
      }
      const user = store.getUserById(state.claim?.userId ?? "");
      if (!user) return { state: "login" };
      return { state: "claim", requiresSetupCode: true, email: user.email };
    }
    if (store.listUsers().length === 0 && (allowRegistration || options.localFirstRun === true)) {
      return {
        state: "create",
        requiresSetupCode: false,
        ...(publicKey === undefined ? {} : { brokerPublicKey: publicKey }),
      };
    }
    return { state: "login" };
  }, false);

  route("POST", "/api/setup/create", async ({ body }) => {
    const state = loadSetup();
    if (state) requireSetupCode(body, "create");
    else if (options.localFirstRun === true) {
      if (store.listUsers().length > 0) throw new HttpError(403, "This vault already has an account.");
    } else if (store.listUsers().length > 0 || !allowRegistration) throw new HttpError(403, "Setup is not open.");
    const user = await newUserFromBody(body);
    if (brokerPublicKey() !== undefined && user.brokerKey === undefined) {
      throw new HttpError(400, "brokerKey is required for this server.");
    }
    store.insertUser(user);
    if (state && setupFile) consumeSetupState(setupFile);
    return {};
  }, false);

  route("POST", "/api/setup/claim/start", ({ body }) => {
    const state = requireSetupCode(body, "claim");
    const user = store.getUserById(state.claim?.userId ?? "");
    if (!user) throw new HttpError(404, "Account not found.");
    return { userId: user.id, email: user.email, claimKey: state.claim!.key };
  }, false);

  route("POST", "/api/setup/claim", async ({ body }) => {
    const state = requireSetupCode(body, "claim");
    const user = store.getUserById(state.claim?.userId ?? "");
    if (!user) throw new HttpError(404, "Account not found.");
    const newHash = requireString(body, "masterPasswordHash", 1000);
    if (!isEncString(body.key)) throw new HttpError(400, "key must be produced by the client.");
    const kdf = kdfFromBody(body);
    const opaque = opaqueFromBody(body);
    const at = now().toISOString();
    const next: UserRecord = {
      ...user,
      ...kdf,
      key: body.key,
      passwordVerifier: await makeVerifier(secrets.pepper, newHash),
      securityStamp: randomUUID(),
      revisionDate: at,
    };
    if (opaque.opaqueRecord && opaque.opaqueKey) {
      next.opaqueRecord = opaque.opaqueRecord;
      next.opaqueKey = opaque.opaqueKey;
    } else {
      delete next.opaqueRecord;
      delete next.opaqueKey;
    }
    store.updateUser(next);
    store.removeRefreshForUser(user.id);
    for (const file of state.removeAfterClaim ?? []) {
      try {
        unlinkSync(file);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          throw new HttpError(500, "Could not remove the legacy master password file.");
        }
      }
    }
    if (setupFile) consumeSetupState(setupFile);
    return {};
  }, false);

  // ---- desktop local pairing (loopback + 0600 pairing token only) --------------

  const requireLocalPairing = (req: IncomingMessage) => {
    const file = options.pairingTokenFile;
    if (file === undefined) throw new HttpError(404, "Local pairing is not enabled.");
    const isLoopback = (value: string | undefined) => value === "127.0.0.1" || value === "::1" || value === "::ffff:127.0.0.1" || value === "localhost" || value === "[::1]";
    const remote = req.socket.remoteAddress ?? "";
    // A loopback-published microVM forward reaches the guest from its gateway, so
    // also accept a loopback Host header; the pairing token is still required.
    let hostOk = false;
    try {
      hostOk = isLoopback(new URL(`http://${req.headers.host ?? ""}`).hostname);
    } catch {
      hostOk = false;
    }
    if (!isLoopback(remote) && !hostOk) {
      throw new HttpError(403, "Local pairing is available on this computer only.");
    }
    let expected = "";
    try {
      expected = readFileSync(file, "utf8").trim();
    } catch {
      throw new HttpError(503, "Local pairing is not ready yet.");
    }
    const header = req.headers["x-acryl-pairing"];
    const given = typeof header === "string" ? header.trim() : "";
    const a = Buffer.from(given);
    const b = Buffer.from(expected);
    if (expected === "" || a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new HttpError(401, "Pairing token is missing or incorrect.");
    }
  };

  if (options.pairingTokenFile !== undefined) {
    const agentAccessEnabled = () => options.agentAccess !== false;

    route("GET", "/local/status", ({ req }) => {
      requireLocalPairing(req);
      return {
        vaultCreated: store.listUsers().length > 0,
        agentAccess: agentAccessEnabled(),
        isolation: options.isolation ?? { mode: "process" },
      };
    }, false);

    route("POST", "/local/agent", ({ req, body }) => {
      requireLocalPairing(req);
      if (!agentAccessEnabled()) {
        throw new HttpError(403, 'Turn on "Let AI agents use selected keys" in Settings first.');
      }
      if (!options.brokerStateDir) throw new HttpError(503, "Broker state is not configured.");
      const users = store.listUsers();
      if (users.length === 0) {
        throw new HttpError(409, "Ask the user to create the vault in the browser first.");
      }
      const user = users[0]!;
      const agentId = typeof body.agentId === "string" && body.agentId.trim() !== "" ? body.agentId.trim() : "desktop-agent";
      let services: string[];
      if (body.services === undefined) services = ["vault-status"];
      else if (Array.isArray(body.services) && body.services.every((entry) => typeof entry === "string")) {
        services = body.services as string[];
      } else {
        throw new HttpError(400, "services must be a list of scope ids.");
      }
      const ttlDays = typeof body.ttlDays === "number" ? body.ttlDays : undefined;
      return adminAction(() =>
        connectAgent({
          stateDir: options.brokerStateDir!,
          brokerUrl,
          vaultId: user.id,
          agentId,
          services,
          ...(ttlDays === undefined ? {} : { ttlDays }),
          ...(options.mcpCommand === undefined ? {} : { mcpCommand: options.mcpCommand }),
          now: now(),
        }),
      );
    }, false);
  }

  route("POST", "/api/accounts/broker-key", ({ user, body }) => {
    const brokerKey = brokerKeyFromBody(body);
    if (brokerKey === undefined) throw new HttpError(400, "brokerKey is required.");
    store.updateUser({ ...user, brokerKey, revisionDate: now().toISOString() });
    return {};
  });

  // ---- OPAQUE login for our own clients (spec 001, P2) --------------------------
  // The server learns nothing about the password; the client ends with the export key
  // that unwraps `opaqueKey`, and the same access tokens as the password grant.

  const opaqueString = (body: Json, field: string) => requireString(body, field, 4000);

  route("GET", "/identity/opaque/server-key", async () => ({ serverKey: await serverGetPublicKey(secrets.opaqueSetup) }), false);

  // Stateless, so it needs no account and keeps nothing; `register` (above) is what stores a record.
  route("POST", "/identity/opaque/register/start", async ({ body }) =>
    serverCreateRegistrationResponse({
      serverSetup: secrets.opaqueSetup,
      userIdentifier: requireString(body, "email", 256).trim().toLowerCase(),
      registrationRequest: opaqueString(body, "registrationRequest"),
    }), false);

  route("POST", "/identity/opaque/login/start", async ({ body }) => {
    const email = requireString(body, "email", 256).trim().toLowerCase();
    assertNotLocked(email);
    // No account, or an account without OPAQUE, gets the same dummy answer as a wrong password would.
    const started = await serverStartLogin({
      serverSetup: secrets.opaqueSetup,
      registrationRecord: store.getUserByEmail(email)?.opaqueRecord ?? null,
      startLoginRequest: opaqueString(body, "startLoginRequest"),
      userIdentifier: email,
    });
    const loginId = randomUUID();
    const at = now().getTime();
    for (const [id, attempt] of opaqueAttempts) if (attempt.expiresAt <= at) opaqueAttempts.delete(id);
    opaqueAttempts.set(loginId, { email, state: started.serverLoginState, expiresAt: at + OPAQUE_ATTEMPT_MS });
    return { loginId, loginResponse: started.loginResponse };
  }, false);

  route("POST", "/identity/opaque/login/finish", async ({ body }) => {
    const loginId = requireString(body, "loginId", 100);
    const attempt = opaqueAttempts.get(loginId);
    opaqueAttempts.delete(loginId);
    if (!attempt || attempt.expiresAt <= now().getTime()) throw tokenError("Login attempt expired. Try again.");
    assertNotLocked(attempt.email);
    const user = store.getUserByEmail(attempt.email);
    try {
      await serverFinishLogin({ serverLoginState: attempt.state, finishLoginRequest: opaqueString(body, "finishLoginRequest") });
    } catch {
      recordFailure(attempt.email);
      throw tokenError("Username or password is incorrect. Try again.");
    }
    if (!user?.opaqueKey) throw tokenError("Username or password is incorrect. Try again.");
    failures.delete(attempt.email);
    const device = String(body.deviceIdentifier ?? "unknown").slice(0, 100);
    return { ...issueTokens(user, device), OpaqueKey: user.opaqueKey };
  }, false);

  // Changing the master password is allowed from our client only: it re-wraps both
  // the Bitwarden key and the OPAQUE key. The apps' own change routes are refused,
  // because they would leave the OPAQUE login on the old password.
  route("POST", "/api/accounts/opaque/password", async ({ user, body }) => {
    if (!(await checkVerifier(secrets.pepper, String(body.currentMasterPasswordHash ?? ""), user.passwordVerifier))) {
      throw new HttpError(400, "The current master password is incorrect.");
    }
    const kdf = kdfFromBody(body);
    const opaque = opaqueFromBody(body);
    const newHash = requireString(body, "newMasterPasswordHash", 1000);
    if (!isEncString(body.key) || !opaque.opaqueRecord) throw new HttpError(400, "key and opaque must be produced by the client.");
    const at = now().toISOString();
    store.updateUser({
      ...user,
      ...kdf,
      ...opaque,
      key: body.key,
      passwordVerifier: await makeVerifier(secrets.pepper, newHash),
      securityStamp: randomUUID(),
      revisionDate: at,
    });
    store.removeRefreshForUser(user.id);
    return {};
  });
  const refuseChange: Handler = () => {
    throw new HttpError(
      400,
      "Change the master password with the acrylmicrovmts client. Changing it from another app would leave the OPAQUE login on the old password.",
    );
  };
  for (const path of ["/api/accounts/password", "/api/accounts/kdf", "/api/accounts/key", "/api/accounts/key-management/rotate-user-account-keys"]) {
    route("POST", path, refuseChange);
  }

  const tokenError = (message: string) =>
    new HttpError(400, message, {
      error: "invalid_grant",
      error_description: "invalid_username_or_password",
      ErrorModel: { Message: message, Object: "error" },
    });

  route("POST", "/identity/connect/token", async ({ body }) => {
    const grant = body.grant_type;
    if (grant === "password") {
      const email = String(body.username ?? "").trim().toLowerCase();
      const hash = String(body.password ?? "");
      assertNotLocked(email);
      const user = store.getUserByEmail(email);
      if (!(await checkVerifier(secrets.pepper, hash, user?.passwordVerifier)) || !user) {
        recordFailure(email);
        throw tokenError("Username or password is incorrect. Try again.");
      }
      failures.delete(email);
      const device = String(body.deviceIdentifier ?? "unknown").slice(0, 100);
      return issueTokens(user, device);
    }
    if (grant === "refresh_token") {
      const token = String(body.refresh_token ?? "");
      const record = store.getRefresh(sha256Base64(token));
      const user = record && record.expiresAt > now().getTime() ? store.getUserById(record.userId) : undefined;
      if (!record || !user) {
        throw new HttpError(400, "Refresh token is invalid.", { error: "invalid_grant" });
      }
      // Sliding expiry: the token stays valid while the device keeps using it.
      store.putRefresh({ ...record, expiresAt: now().getTime() + REFRESH_TOKEN_SECONDS * 1000 });
      return issueTokens(user, record.deviceIdentifier, token);
    }
    throw new HttpError(400, "unsupported_grant_type", { error: "unsupported_grant_type" });
  }, false);

  route("GET", "/api/accounts/profile", ({ user }) => profileJson(user));
  route("GET", "/api/accounts/revision-date", ({ user }) => Date.parse(user.revisionDate));

  route("GET", "/api/sync", ({ user, query }) => {
    return {
      object: "sync",
      profile: profileJson(user),
      folders: store.listFolders(user.id).map(folderJson),
      collections: [],
      ciphers: store.listCiphers(user.id).map(cipherJson),
      domains:
        query.get("excludeDomains") === "true"
          ? null
          : { object: "domains", equivalentDomains: null, globalEquivalentDomains: [] },
      policies: [],
      sends: [],
    };
  });

  const createCipher: Handler = ({ user, body }) => saveCipher(user, writeCipher(user, isObject(body.cipher) ? body.cipher : body));
  route("POST", "/api/ciphers", createCipher);
  route("POST", "/api/ciphers/create", createCipher);
  route("GET", "/api/ciphers/:id", ({ user, params }) => cipherJson(ownCipher(user, params[0])));
  const updateCipher: Handler = ({ user, params, body }) =>
    saveCipher(user, writeCipher(user, body, ownCipher(user, params[0])));
  route("PUT", "/api/ciphers/:id", updateCipher);
  route("POST", "/api/ciphers/:id", updateCipher);
  route("PUT", "/api/ciphers/:id/partial", ({ user, params, body }) => {
    const cipher = ownCipher(user, params[0]);
    const merged = { ...cipher.data, folderId: body.folderId ?? null, favorite: body.favorite === true };
    return saveCipher(user, writeCipher(user, merged, cipher));
  });
  const softDelete: Handler = ({ user, params }) => {
    const cipher = ownCipher(user, params[0]);
    const at = now().toISOString();
    saveCipher(user, { ...cipher, deletedDate: at, revisionDate: at });
    return {};
  };
  route("PUT", "/api/ciphers/:id/delete", softDelete);
  route("POST", "/api/ciphers/:id/delete", softDelete);
  route("PUT", "/api/ciphers/:id/restore", ({ user, params }) => {
    const cipher = ownCipher(user, params[0]);
    return saveCipher(user, { ...cipher, deletedDate: null, revisionDate: now().toISOString() });
  });
  const hardDelete: Handler = ({ user, params }) => {
    const cipher = ownCipher(user, params[0]);
    store.removeCipher(user.id, cipher.id);
    touch(user, now().toISOString());
    return {};
  };
  route("DELETE", "/api/ciphers/:id", hardDelete);
  route("POST", "/api/ciphers/:id/delete-permanently", hardDelete);

  route("GET", "/api/folders", ({ user }) => ({
    object: "list",
    data: store.listFolders(user.id).map(folderJson),
    continuationToken: null,
  }));
  route("GET", "/api/folders/:id", ({ user, params }) => folderJson(ownFolder(user, params[0])));
  route("POST", "/api/folders", ({ user, body }) => {
    const at = now().toISOString();
    const folder = { id: randomUUID(), userId: user.id, name: encryptedFolderName(body), revisionDate: at };
    store.putFolder(folder);
    touch(user, at);
    return folderJson(folder);
  });
  const updateFolder: Handler = ({ user, params, body }) => {
    const folder = ownFolder(user, params[0]);
    const at = now().toISOString();
    const next = { ...folder, name: encryptedFolderName(body), revisionDate: at };
    store.putFolder(next);
    touch(user, at);
    return folderJson(next);
  };
  route("PUT", "/api/folders/:id", updateFolder);
  route("POST", "/api/folders/:id", updateFolder);
  route("DELETE", "/api/folders/:id", ({ user, params }) => {
    const folder = ownFolder(user, params[0]);
    store.removeFolder(user.id, folder.id);
    touch(user, now().toISOString());
    return {};
  });

  // ---- owner admin API for the web client ---------------------------------------

  route("GET", "/api/admin/agents", () => {
    if (!options.brokerStateDir) return { agents: [], requests: [], services: [], brokerUrl };
    return { ...listAgentsView(options.brokerStateDir), brokerUrl };
  });

  route("POST", "/api/admin/agents", ({ user, body }) => {
    if (options.agentAccess === false) {
      throw new HttpError(403, 'Turn on "Let AI agents use selected keys" in Settings first.');
    }
    if (!options.brokerStateDir) throw new HttpError(503, "Broker state is not configured.");
    const agentId = requireString(body, "agentId", 100);
    if (!Array.isArray(body.services) || body.services.some((entry) => typeof entry !== "string")) {
      throw new HttpError(400, "services must be a list of scope ids.");
    }
    const ttlDays = typeof body.ttlDays === "number" ? body.ttlDays : undefined;
    return adminAction(() =>
      connectAgent({
        stateDir: options.brokerStateDir!,
        brokerUrl,
        vaultId: user.id,
        agentId,
        services: body.services as string[],
        ...(ttlDays === undefined ? {} : { ttlDays }),
        ...(options.mcpCommand === undefined ? {} : { mcpCommand: options.mcpCommand }),
        now: now(),
      }),
    );
  });

  route("POST", "/api/admin/agents/:key/revoke", ({ params }) => {
    if (!options.brokerStateDir) throw new HttpError(503, "Broker state is not configured.");
    let agentId: string;
    try {
      agentId = decodeURIComponent(params[0] ?? "");
    } catch {
      throw new HttpError(400, "Agent id is invalid.");
    }
    return { agent: adminAction(() => revokeAgentView(options.brokerStateDir!, agentId, now())) };
  });

  route("POST", "/api/admin/requests/:id/approve", ({ params }) => {
    if (!options.brokerStateDir) throw new HttpError(503, "Broker state is not configured.");
    return adminAction(() => decideRequestView(options.brokerStateDir!, params[0]!, "approved"));
  });
  route("POST", "/api/admin/requests/:id/deny", ({ params }) => {
    if (!options.brokerStateDir) throw new HttpError(503, "Broker state is not configured.");
    return adminAction(() => decideRequestView(options.brokerStateDir!, params[0]!, "denied"));
  });

  route("GET", "/api/admin/activity", () => {
    if (!options.brokerStateDir) return { verified: true, count: 0, events: [], verdict: { ok: true } };
    return activityView(options.brokerStateDir);
  });

  route("GET", "/api/admin/backup", () =>
    backupBundle({
      ...(options.dataDir === undefined ? {} : { vaultDataDir: options.dataDir }),
      ...(options.brokerStateDir === undefined ? {} : { brokerStateDir: options.brokerStateDir }),
      now: now(),
    }),
  );

  // Newer apps tell the server the id (no key material) of the user key they unlocked.
  // The id is not needed to serve a vault, so it is checked and acknowledged.
  route("POST", "/api/accounts/key-management/user-key-id", ({ body }) => {
    if (typeof body.userKeyId !== "string" || !/^[0-9a-f]{32}$/.test(body.userKeyId)) {
      throw new HttpError(400, "userKeyId is invalid.");
    }
    return {};
  });
  // The clients report usage events; this server keeps none.
  route("POST", "/events/collect", () => ({}), false);

  // ---- http ---------------------------------------------------------------------

  const readBody = async (req: IncomingMessage): Promise<Json> => {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, "Request body is too large.");
      chunks.push(chunk as Buffer);
    }
    const text = Buffer.concat(chunks).toString("utf8");
    if (!text) return {};
    const type = String(req.headers["content-type"] ?? "");
    if (type.includes("application/x-www-form-urlencoded")) {
      return Object.fromEntries(new URLSearchParams(text));
    }
    try {
      const parsed: unknown = JSON.parse(text);
      return isObject(parsed) ? parsed : {};
    } catch {
      throw new HttpError(400, "Body is not valid JSON.");
    }
  };

  const webDir = options.webDir ?? resolve(fileURLToPath(new URL(".", import.meta.url)), "../web");
  const webRoot = resolve(webDir);
  const WEB_CSP =
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
  const MIME: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".woff2": "font/woff2",
    ".wasm": "application/wasm",
  };
  const safeWebFile = (rawPath: string): string | undefined => {
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawPath);
    } catch {
      return undefined;
    }
    if (decoded.includes("\0")) return undefined;
    const full = resolve(webRoot, decoded.replace(/^\/+/, ""));
    if (full !== webRoot && !full.startsWith(`${webRoot}${sep}`)) return undefined;
    return full;
  };
  const sendWeb = (req: IncomingMessage, res: ServerResponse, rawPath: string) => {
    const clean = rawPath.replace(/\/+$/, "") || "/";
    const fileRequest = clean.startsWith("/assets/") || extname(clean) !== "";
    if (fileRequest) {
      const file = safeWebFile(clean);
      if (file && existsSync(file) && statSync(file).isFile()) {
        const data = readFileSync(file);
        const type = MIME[extname(file).toLowerCase()] ?? "application/octet-stream";
        const isHtml = type.startsWith("text/html");
        res.writeHead(200, {
          "content-type": type,
          "cache-control": clean.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
          "x-content-type-options": "nosniff",
          ...(isHtml ? { "content-security-policy": WEB_CSP, "referrer-policy": "no-referrer" } : {}),
        });
        res.end(req.method === "HEAD" ? undefined : data);
        options.log?.(`${req.method} ${clean} 200`);
        return;
      }
      throw new HttpError(404, "Not found.");
    }
    const indexFile = join(webRoot, "index.html");
    if (existsSync(indexFile)) {
      const data = readFileSync(indexFile);
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": WEB_CSP,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      });
      res.end(req.method === "HEAD" ? undefined : data);
      options.log?.(`${req.method} ${clean} 200`);
      return;
    }
    const fallback = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>acrylmicrovmts</title></head><body><main><h1>acrylmicrovmts</h1><p>The web client has not been built in this checkout. Run <code>npm run build</code>.</p></main></body></html>`;
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    res.end(req.method === "HEAD" ? undefined : fallback);
    options.log?.(`${req.method} ${clean} 200`);
  };

  const send = (res: ServerResponse, status: number, payload: unknown) => {
    const text = JSON.stringify(payload);
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    res.end(text);
  };

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    res.setHeader("access-control-allow-origin", "*");
    res.setHeader("access-control-allow-methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.setHeader("access-control-allow-headers", "*, Authorization");
    if (req.method === "OPTIONS") {
      res.writeHead(204).end();
      return;
    }
    try {
      const url = new URL(req.url ?? "/", "http://vault.local");
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const hit = routes.find(([method, regex]) => method === req.method && regex.test(path));
      if (!hit) {
        const known = routes.some(([, regex]) => regex.test(path));
        if (known) throw new HttpError(405, "Not found.");
        if ((req.method === "GET" || req.method === "HEAD") && !/^\/(api|identity|events|alive)(\/|$)/.test(path)) {
          sendWeb(req, res, url.pathname);
          return;
        }
        throw new HttpError(404, "Not found.");
      }
      const [, regex, handler, auth] = hit;
      const user = auth ? authenticate(req) : (undefined as unknown as UserRecord);
      const body = req.method === "GET" || req.method === "DELETE" ? {} : await readBody(req);
      const result = await handler({ user, params: (regex.exec(path) ?? []).slice(1), query: url.searchParams, body, req });
      send(res, 200, result);
      options.log?.(`${req.method} ${path} 200`);
    } catch (error) {
      options.log?.(`${req.method} ${req.url?.split("?")[0]} ${error instanceof HttpError ? error.status : 500}`);
      if (error instanceof HttpError) {
        send(res, error.status, { message: error.message, validationErrors: null, object: "error", ...error.extra });
      } else {
        send(res, 500, { message: "Internal error.", object: "error" });
      }
    }
  };

  const listener = (req: IncomingMessage, res: ServerResponse) => void handle(req, res);
  return options.tls
    ? createHttpsServer({ cert: options.tls.cert, key: options.tls.key }, listener)
    : createHttpServer(listener);
}
