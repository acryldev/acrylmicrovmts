/**
 * Client-side account creation for the vault server, in Node.
 *
 * The Bitwarden apps derive everything from the master password on the device. The
 * server sees only the master password hash, the encrypted user key and the key
 * pair. This is the same derivation, so a self-hoster can create an account with
 * `acrylmicrovmts register` before any app can (the official CLI has no register
 * command), and the tests can act as a client.
 *
 *   masterKey   = KDF(password, salt = email)            PBKDF2-SHA256 or Argon2id
 *   authHash    = PBKDF2-SHA256(masterKey, password, 1)  what the server verifies
 *   stretched   = HKDF-Expand(masterKey, "enc" / "mac")  two 32-byte keys
 *   userKey     = 64 random bytes, stored as an EncString under `stretched`
 *   EncString 2 = "2.<iv>|<AES-256-CBC ciphertext>|<HMAC-SHA256(iv || ciphertext)>"
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { argon2idAsync } from "@noble/hashes/argon2";
import { expand } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

import { DEFAULT_KDF, type KdfSettings } from "./store.js";

export type { KdfSettings };

const normalizeEmail = (email: string) => email.trim().toLowerCase();

export async function deriveMasterKey(password: string, email: string, kdf: KdfSettings): Promise<Buffer> {
  const salt = normalizeEmail(email);
  if (kdf.kdf === 0) return pbkdf2Sync(password, salt, kdf.kdfIterations, 32, "sha256");
  const digest = createHash("sha256").update(salt).digest();
  const key = await argon2idAsync(password, digest, {
    t: kdf.kdfIterations,
    m: (kdf.kdfMemory ?? 64) * 1024,
    p: kdf.kdfParallelism ?? 4,
    dkLen: 32,
  });
  return Buffer.from(key);
}

export const masterPasswordHash = (masterKey: Buffer, password: string): string =>
  pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64");

export interface StretchedKey {
  enc: Buffer;
  mac: Buffer;
}

export const stretchMasterKey = (masterKey: Buffer): StretchedKey => ({
  enc: Buffer.from(expand(sha256, masterKey, "enc", 32)),
  mac: Buffer.from(expand(sha256, masterKey, "mac", 32)),
});

export const splitUserKey = (userKey: Buffer): StretchedKey => ({
  enc: userKey.subarray(0, 32),
  mac: userKey.subarray(32, 64),
});

export function encryptString(plaintext: Buffer | string, key: StretchedKey): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.enc, iv);
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const mac = createHmac("sha256", key.mac).update(iv).update(data).digest();
  return `2.${iv.toString("base64")}|${data.toString("base64")}|${mac.toString("base64")}`;
}

export function decryptString(encString: string, key: StretchedKey): Buffer {
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(encString);
  if (!match) throw new Error("not a type-2 EncString");
  const [iv, data, mac] = [match[1]!, match[2]!, match[3]!].map((part) => Buffer.from(part, "base64")) as [Buffer, Buffer, Buffer];
  const expected = createHmac("sha256", key.mac).update(iv).update(data).digest();
  if (expected.length !== mac.length || !timingSafeEqual(expected, mac)) throw new Error("EncString MAC mismatch");
  const decipher = createDecipheriv("aes-256-cbc", key.enc, iv);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export interface NewAccount {
  /** The body of POST /identity/accounts/register. */
  registration: Record<string, unknown>;
  /** What the client logs in with. */
  masterPasswordHash: string;
  userKey: Buffer;
}

export async function createAccountMaterial(params: {
  email: string;
  password: string;
  name?: string;
  kdf?: KdfSettings;
}): Promise<NewAccount> {
  const kdf = params.kdf ?? DEFAULT_KDF;
  const masterKey = await deriveMasterKey(params.password, params.email, kdf);
  const userKey = randomBytes(64);
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const hash = masterPasswordHash(masterKey, params.password);
  return {
    masterPasswordHash: hash,
    userKey,
    registration: {
      name: params.name ?? null,
      email: normalizeEmail(params.email),
      masterPasswordHash: hash,
      masterPasswordHint: null,
      key: encryptString(userKey, stretchMasterKey(masterKey)),
      keys: {
        publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
        encryptedPrivateKey: encryptString(privateKey.export({ type: "pkcs8", format: "der" }), splitUserKey(userKey)),
      },
      ...kdf,
    },
  };
}
