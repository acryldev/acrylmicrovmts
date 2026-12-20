/**
 * Storage behind the vault server.
 *
 * The server never decrypts anything it stores. A cipher's `data` is the JSON the
 * client sent, with every sensitive field already an EncString; the store keeps it
 * as an opaque object next to the ids and dates the server owns.
 *
 * `VaultStore` is the seam. `MemoryVaultStore` is for tests; `FileVaultStore` keeps
 * one JSON file and rewrites it atomically (temp file + rename) on every change.
 *
 * shortcut: the whole file is rewritten per change and one process owns it, which
 * is right for a personal or family vault (hundreds to a few thousand items);
 * upgrade to node:sqlite behind this same interface for more.
 */

import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export interface KdfSettings {
  /** 0 = PBKDF2-SHA256, 1 = Argon2id (Bitwarden's numbering). */
  kdf: 0 | 1;
  kdfIterations: number;
  /** Argon2id only, in MB. */
  kdfMemory: number | null;
  /** Argon2id only. */
  kdfParallelism: number | null;
}

/** Argon2id, 64 MB, 3 passes: what new accounts get unless the client says otherwise. */
export const DEFAULT_KDF: KdfSettings = { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 };

export interface UserRecord extends KdfSettings {
  id: string;
  email: string;
  name: string | null;
  /** Server-side hash of the client's master password hash. Never the hash itself. */
  passwordVerifier: string;
  masterPasswordHint: string | null;
  /** The user key, as an EncString under the stretched master key. */
  key: string;
  /** OPAQUE registration record (RFC 9807): lets our own clients log in without the server learning the password. */
  opaqueRecord?: string;
  /** The same user key, as an EncString under a key derived from the OPAQUE export key. */
  opaqueKey?: string;
  /** The same user key wrapped for the broker public key at enrollment; opaque to the server. */
  brokerKey?: string;
  publicKey: string;
  /** The RSA private key, as an EncString under the user key. */
  encryptedPrivateKey: string;
  /** Changes when the password changes; every access token carries it. */
  securityStamp: string;
  creationDate: string;
  /** Moves on every write; the clients compare it to decide whether to sync. */
  revisionDate: string;
}

export interface CipherRecord {
  id: string;
  userId: string;
  /** The client's JSON, opaque to the server. */
  data: Record<string, unknown>;
  creationDate: string;
  revisionDate: string;
  deletedDate: string | null;
}

export interface FolderRecord {
  id: string;
  userId: string;
  /** An EncString. */
  name: string;
  revisionDate: string;
}

export interface RefreshRecord {
  /** SHA-256 of the token; the token itself is never stored. */
  tokenHash: string;
  userId: string;
  deviceIdentifier: string;
  expiresAt: number;
}

export interface VaultStore {
  listUsers(): UserRecord[];
  getUserByEmail(email: string): UserRecord | undefined;
  getUserById(id: string): UserRecord | undefined;
  /** Fails if the email is taken. */
  insertUser(user: UserRecord): void;
  updateUser(user: UserRecord): void;

  listCiphers(userId: string): CipherRecord[];
  getCipher(userId: string, id: string): CipherRecord | undefined;
  putCipher(cipher: CipherRecord): void;
  removeCipher(userId: string, id: string): boolean;

  listFolders(userId: string): FolderRecord[];
  getFolder(userId: string, id: string): FolderRecord | undefined;
  putFolder(folder: FolderRecord): void;
  /** Removes the folder and clears `folderId` on the ciphers that were in it. */
  removeFolder(userId: string, id: string): boolean;

  getRefresh(tokenHash: string): RefreshRecord | undefined;
  putRefresh(record: RefreshRecord): void;
  removeRefresh(tokenHash: string): void;
  removeRefreshForUser(userId: string): void;
}

interface Snapshot {
  version: 1;
  users: UserRecord[];
  ciphers: CipherRecord[];
  folders: FolderRecord[];
  refresh: RefreshRecord[];
}

const key = (userId: string, id: string) => `${userId}/${id}`;

export class MemoryVaultStore implements VaultStore {
  protected users = new Map<string, UserRecord>();
  protected ciphers = new Map<string, CipherRecord>();
  protected folders = new Map<string, FolderRecord>();
  protected refresh = new Map<string, RefreshRecord>();

  /** Called after every mutation. */
  protected changed(): void {}

  listUsers() {
    return [...this.users.values()];
  }
  getUserByEmail(email: string) {
    for (const user of this.users.values()) if (user.email === email) return user;
    return undefined;
  }
  getUserById(id: string) {
    return this.users.get(id);
  }
  insertUser(user: UserRecord) {
    if (this.getUserByEmail(user.email)) throw new Error("email taken");
    this.users.set(user.id, user);
    this.changed();
  }
  updateUser(user: UserRecord) {
    this.users.set(user.id, user);
    this.changed();
  }

  listCiphers(userId: string) {
    return [...this.ciphers.values()].filter((c) => c.userId === userId);
  }
  getCipher(userId: string, id: string) {
    return this.ciphers.get(key(userId, id));
  }
  putCipher(cipher: CipherRecord) {
    this.ciphers.set(key(cipher.userId, cipher.id), cipher);
    this.changed();
  }
  removeCipher(userId: string, id: string) {
    const removed = this.ciphers.delete(key(userId, id));
    if (removed) this.changed();
    return removed;
  }

  listFolders(userId: string) {
    return [...this.folders.values()].filter((f) => f.userId === userId);
  }
  getFolder(userId: string, id: string) {
    return this.folders.get(key(userId, id));
  }
  putFolder(folder: FolderRecord) {
    this.folders.set(key(folder.userId, folder.id), folder);
    this.changed();
  }
  removeFolder(userId: string, id: string) {
    const removed = this.folders.delete(key(userId, id));
    if (!removed) return false;
    const now = new Date().toISOString();
    for (const cipher of this.listCiphers(userId)) {
      if (cipher.data.folderId === id) {
        this.ciphers.set(key(userId, cipher.id), {
          ...cipher,
          data: { ...cipher.data, folderId: null },
          revisionDate: now,
        });
      }
    }
    this.changed();
    return true;
  }

  getRefresh(tokenHash: string) {
    return this.refresh.get(tokenHash);
  }
  putRefresh(record: RefreshRecord) {
    this.refresh.set(record.tokenHash, record);
    this.changed();
  }
  removeRefresh(tokenHash: string) {
    if (this.refresh.delete(tokenHash)) this.changed();
  }
  removeRefreshForUser(userId: string) {
    for (const [hash, record] of this.refresh) if (record.userId === userId) this.refresh.delete(hash);
    this.changed();
  }

  protected snapshot(): Snapshot {
    return {
      version: 1,
      users: [...this.users.values()],
      ciphers: [...this.ciphers.values()],
      folders: [...this.folders.values()],
      refresh: [...this.refresh.values()],
    };
  }

  protected load(snapshot: Snapshot): void {
    for (const u of snapshot.users) this.users.set(u.id, u);
    for (const c of snapshot.ciphers) this.ciphers.set(key(c.userId, c.id), c);
    for (const f of snapshot.folders) this.folders.set(key(f.userId, f.id), f);
    for (const r of snapshot.refresh) this.refresh.set(r.tokenHash, r);
  }
}

export class FileVaultStore extends MemoryVaultStore {
  private readonly file: string;

  constructor(dataDir: string) {
    super();
    this.file = join(dataDir, "vault.json");
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    try {
      this.load(JSON.parse(readFileSync(this.file, "utf8")) as Snapshot);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }

  protected override changed(): void {
    const temp = `${this.file}.tmp`;
    writeFileSync(temp, JSON.stringify(this.snapshot()), { mode: 0o600 });
    renameSync(temp, this.file);
  }
}
