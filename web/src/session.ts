/** Client-side vault session: login, setup/claim, sync, and encrypted item writes. */

import { ApiError, api } from "./api.js";
import {
  b64decode,
  b64encode,
  createAccountMaterialBrowser,
  decryptBytes,
  decryptCipherData,
  decryptText,
  DEFAULT_KDF,
  deriveMasterKey,
  encryptText,
  masterPasswordHash,
  masterPasswordMaterial,
  normalizeEmail,
  splitUserKey,
  stretchMasterKey,
  unwrapClaimUserKey,
  wrapUserKeyForBrokerBrowser,
  type KdfSettings,
} from "./crypto.js";
import { opaqueRegistrationForUser } from "./opaque.js";

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export interface ItemField {
  name: string;
  value: string;
  type: number;
}

export interface ItemView {
  id: string;
  raw: Json;
  name: string;
  username: string;
  password: string;
  uri: string;
  notes: string;
  folderId: string | null;
  favorite: boolean;
  scope: string;
  fields: ItemField[];
  revisionDate: string;
}

export interface FolderView {
  id: string;
  name: string;
  raw: Json;
}

export interface ItemInput {
  name: string;
  username?: string;
  password?: string;
  uri?: string;
  notes?: string;
  folderId?: string | null;
  scope?: string;
}

export interface SetupInfo {
  state: "create" | "claim" | "login" | "expired";
  requiresSetupCode?: boolean;
  email?: string;
  brokerPublicKey?: string;
}

export function kdfFromPrelogin(prelogin: Json): KdfSettings {
  return {
    kdf: Number(prelogin.kdf) === 0 ? 0 : 1,
    kdfIterations: Number(prelogin.kdfIterations ?? 3),
    kdfMemory: prelogin.kdfMemory == null ? null : Number(prelogin.kdfMemory),
    kdfParallelism: prelogin.kdfParallelism == null ? null : Number(prelogin.kdfParallelism),
  };
}

export class VaultSession {
  private itemsById = new Map<string, ItemView>();

  private constructor(
    readonly email: string,
    public userId: string,
    readonly kdf: KdfSettings,
    readonly userKey: Uint8Array,
    readonly accessToken: string,
    readonly serverKey: string,
    private readonly opaqueRegistration?: { registrationRecord: string; key: string },
  ) {}

  get items(): ItemView[] {
    return [...this.itemsById.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  item(id: string): ItemView | undefined {
    return this.itemsById.get(id);
  }

  static async getSetup(): Promise<SetupInfo> {
    return (await api.setup()) as unknown as SetupInfo;
  }

  static async login(emailInput: string, password: string): Promise<VaultSession> {
    const email = normalizeEmail(emailInput);
    const kdf = kdfFromPrelogin(await api.prelogin(email));
    const masterKey = await deriveMasterKey(password, email, kdf);
    const hash = await masterPasswordHash(masterKey, password);
    const tokens = await api.login(email, hash);
    if (typeof tokens.Key !== "string") throw new Error("The server did not return the vault key.");
    const userKey = await decryptBytes(tokens.Key, stretchMasterKey(masterKey));
    if (userKey.length !== 64) throw new Error("The vault key could not be opened.");
    const session = new VaultSession(
      email,
      "",
      kdf,
      userKey,
      String(tokens.access_token ?? ""),
      String(tokens.serverKey ?? ""),
    );
    await session.refresh();
    return session;
  }

  static async resume(saved: { accessToken: string; email: string; userId: string; kdf: KdfSettings; userKey: string }): Promise<VaultSession> {
    const session = new VaultSession(
      saved.email,
      saved.userId,
      saved.kdf,
      b64decode(saved.userKey),
      saved.accessToken,
      "",
    );
    await session.refresh();
    return session;
  }

  serialize() {
    return {
      accessToken: this.accessToken,
      email: this.email,
      userId: this.userId,
      kdf: this.kdf,
      userKey: b64encode(this.userKey),
    };
  }

  static async createVault(params: { setupCode: string; email: string; password: string; name?: string }): Promise<VaultSession> {
    const setup = await VaultSession.getSetup();
    if (setup.state !== "create") throw new Error("This vault already has an account.");
    const account = await createAccountMaterialBrowser({
      email: params.email,
      password: params.password,
      ...(params.name ? { name: params.name } : {}),
      kdf: DEFAULT_KDF,
    });
    const opaque = await opaqueRegistrationForUser(account.registration.email as string, params.password, account.userKey);
    const brokerKey =
      setup.brokerPublicKey !== undefined
        ? await wrapUserKeyForBrokerBrowser(account.userKey, setup.brokerPublicKey)
        : undefined;
    await api.setupCreate({
      ...(setup.requiresSetupCode === false ? {} : { setupCode: params.setupCode }),
      ...account.registration,
      opaque,
      ...(brokerKey === undefined ? {} : { brokerKey }),
    });
    return VaultSession.login(params.email, params.password);
  }

  static async claimVault(params: { setupCode: string; password: string }): Promise<VaultSession> {
    const start = await api.setupClaimStart(params.setupCode);
    const email = normalizeEmail(String(start.email ?? ""));
    const userKey = await unwrapClaimUserKey(String(start.claimKey ?? ""), params.setupCode);
    const kdf = kdfFromPrelogin(await api.prelogin(email));
    const material = await masterPasswordMaterial({ email, password: params.password, userKey, kdf });
    const opaque = await opaqueRegistrationForUser(email, params.password, userKey);
    await api.setupClaim({
      setupCode: params.setupCode,
      masterPasswordHash: material.masterPasswordHash,
      key: material.key,
      ...material.kdf,
      opaque,
    });
    return VaultSession.login(email, params.password);
  }

  async refresh(): Promise<void> {
    const sync = await api.sync(this.accessToken);
    if (isObject(sync.profile) && typeof sync.profile.id === "string") {
      this.userId = sync.profile.id;
    }
    const rawFolders = Array.isArray(sync.folders) ? sync.folders.filter(isObject) : [];
    const key = splitUserKey(this.userKey);
    await Promise.all(
      rawFolders.map(async (folder) => {
        if (typeof folder.name === "string") (folder as { _name?: string })._name = await decryptText(folder.name, key);
      }),
    );
    this.folders = rawFolders
      .map((raw) => ({ id: String(raw.id), name: String((raw as { _name?: string })._name ?? "Folder"), raw }))
      .sort((a, b) => a.name.localeCompare(b.name));
    const rawCiphers = Array.isArray(sync.ciphers) ? sync.ciphers.filter(isObject) : [];
    const items = await Promise.all(rawCiphers.map((raw) => this.openItem(raw)));
    this.itemsById = new Map(items.map((item) => [item.id, item]));
  }

  folders: FolderView[] = [];

  private async openItem(raw: Json): Promise<ItemView> {
    const data = await decryptCipherData(raw, this.userKey);
    const login = isObject(data.login) ? data.login : {};
    const rawFields = Array.isArray(data.fields) ? data.fields.filter(isObject) : [];
    const fields: ItemField[] = rawFields.map((field) => ({
      name: String(field.name ?? ""),
      value: String(field.value ?? ""),
      type: typeof field.type === "number" ? field.type : 0,
    }));
    const uris = Array.isArray(login.uris) ? login.uris.filter(isObject) : [];
    return {
      id: String(raw.id),
      raw,
      name: String(data.name ?? ""),
      username: typeof login.username === "string" ? login.username : "",
      password: typeof login.password === "string" ? login.password : "",
      uri: typeof uris[0]?.uri === "string" ? String(uris[0].uri) : "",
      notes: typeof data.notes === "string" ? data.notes : "",
      folderId: typeof raw.folderId === "string" ? raw.folderId : null,
      favorite: data.favorite === true,
      scope: fields.find((field) => field.name === "broker_scope")?.value ?? "",
      fields,
      revisionDate: String(raw.revisionDate ?? ""),
    };
  }

  private key() {
    return splitUserKey(this.userKey);
  }

  private async fieldList(scope: string | undefined, existing: ItemField[]): Promise<Array<{ name: string; value: string; type: number }>> {
    const fields = existing.filter((field) => field.name !== "broker_scope").map((field) => ({ ...field }));
    if (scope !== undefined && scope.trim() !== "") fields.push({ name: "broker_scope", value: scope.trim(), type: 0 });
    return Promise.all(
      fields.map(async (field) => ({
        type: field.type,
        name: await encryptText(field.name, this.key()),
        value: await encryptText(field.value, this.key()),
      })),
    );
  }

  async createItem(input: ItemInput): Promise<void> {
    const key = this.key();
    const enc = async (value: string | undefined) => (value === undefined || value === "" ? null : encryptText(value, key));
    const fields = await this.fieldList(input.scope, []);
    await api.createCipher(this.accessToken, {
      type: 1,
      favorite: false,
      folderId: input.folderId ?? null,
      reprompt: 0,
      name: await encryptText(input.name, key),
      notes: await enc(input.notes),
      login: {
        username: await enc(input.username),
        password: await enc(input.password),
        totp: null,
        uris: input.uri ? [{ uri: await encryptText(input.uri, key), match: null }] : null,
      },
      fields: fields.length === 0 ? null : fields,
    });
    await this.refresh();
  }

  async updateItem(id: string, input: ItemInput): Promise<void> {
    const existing = this.item(id);
    if (!existing) throw new Error("Item not found.");
    const key = this.key();
    const enc = async (value: string | undefined) => (value === undefined || value === "" ? null : encryptText(value, key));
    const rawCipher = await api.getCipher(this.accessToken, id);
    const existingLogin = isObject(rawCipher.login) ? rawCipher.login : {};
    const fields = await this.fieldList(input.scope, existing.fields);
    await api.updateCipher(this.accessToken, id, {
      ...rawCipher,
      name: await encryptText(input.name, key),
      notes: await enc(input.notes),
      folderId: input.folderId ?? null,
      login: {
        ...existingLogin,
        username: await enc(input.username),
        password: await enc(input.password),
        totp: typeof existingLogin.totp === "string" ? existingLogin.totp : null,
        uris: input.uri ? [{ uri: await encryptText(input.uri, key), match: null }] : null,
      },
      fields: fields.length === 0 ? null : fields,
      lastKnownRevisionDate: rawCipher.revisionDate,
    });
    await this.refresh();
  }

  async deleteItem(id: string): Promise<void> {
    await api.deleteCipher(this.accessToken, id);
    await this.refresh();
  }

  async createFolder(name: string): Promise<void> {
    if (name.trim() === "") throw new Error("Folder name is required.");
    await api.createFolder(this.accessToken, await encryptText(name.trim(), this.key()));
    await this.refresh();
  }

  async renameFolder(id: string, name: string): Promise<void> {
    if (name.trim() === "") throw new Error("Folder name is required.");
    await api.renameFolder(this.accessToken, id, await encryptText(name.trim(), this.key()));
    await this.refresh();
  }

  async deleteFolder(id: string): Promise<void> {
    await api.deleteFolder(this.accessToken, id);
    await this.refresh();
  }

  async changeMasterPassword(currentPassword: string, newPassword: string): Promise<void> {
    const email = normalizeEmail(this.email);
    const currentMasterKey = await deriveMasterKey(currentPassword, email, this.kdf);
    const currentMasterPasswordHash = await masterPasswordHash(currentMasterKey, currentPassword);
    const material = await masterPasswordMaterial({
      email,
      password: newPassword,
      userKey: this.userKey,
      kdf: this.kdf,
    });
    const opaque = await opaqueRegistrationForUser(email, newPassword, this.userKey);
    await api.changeMasterPassword(this.accessToken, {
      currentMasterPasswordHash,
      newMasterPasswordHash: material.masterPasswordHash,
      key: material.key,
      ...material.kdf,
      opaque,
    });
  }
}

export const isAuthError = (error: unknown): boolean => error instanceof ApiError && error.status === 401;
