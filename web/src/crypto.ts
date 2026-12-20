/**
 * Zero-knowledge vault cryptography in the browser: the same formats as the
 * Bitwarden apps and our Node client.
 *
 * PBKDF2-SHA256 / Argon2id -> master key -> HKDF-Expand enc/mac keys -> type-2
 * EncStrings (AES-256-CBC + HMAC-SHA256). RSA-2048 OAEP keys for the account
 * key pair and the broker envelope. Nothing here leaves the tab.
 */

import { argon2idAsync } from "@noble/hashes/argon2";
import { expand, hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

export interface KdfSettings {
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

export const DEFAULT_KDF: KdfSettings = { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 };

export interface StretchedKey {
  enc: Uint8Array;
  mac: Uint8Array;
}

type Json = Record<string, unknown>;

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
/** TypeScript's DOM lib wants ArrayBuffer-backed views; our bytes are always plain ArrayBuffers. */
const bs = (bytes: Uint8Array): BufferSource => bytes as unknown as BufferSource;

export const normalizeEmail = (email: string): string => email.trim().toLowerCase();
export const normalizeSetupCode = (code: string): string => code.toUpperCase().replace(/[^A-Z0-9]/g, "");

export function b64encode(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x2000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function b64decode(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function b64urlDecode(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return b64decode(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export async function deriveMasterKey(password: string, email: string, kdf: KdfSettings): Promise<Uint8Array> {
  const salt = normalizeEmail(email);
  if (kdf.kdf === 0) {
    const key = await subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: encoder.encode(salt), iterations: kdf.kdfIterations },
      key,
      256,
    );
    return new Uint8Array(bits);
  }
  const digest = sha256(encoder.encode(salt));
  const key = await argon2idAsync(password, digest, {
    t: kdf.kdfIterations,
    m: (kdf.kdfMemory ?? 64) * 1024,
    p: kdf.kdfParallelism ?? 4,
    dkLen: 32,
  });
  return new Uint8Array(key);
}

export async function masterPasswordHash(masterKey: Uint8Array, password: string): Promise<string> {
  const key = await subtle.importKey("raw", bs(masterKey), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: encoder.encode(password), iterations: 1 },
    key,
    256,
  );
  return b64encode(new Uint8Array(bits));
}

export function stretchMasterKey(masterKey: Uint8Array): StretchedKey {
  return {
    enc: new Uint8Array(expand(sha256, masterKey, encoder.encode("enc"), 32)),
    mac: new Uint8Array(expand(sha256, masterKey, encoder.encode("mac"), 32)),
  };
}

export function splitUserKey(userKey: Uint8Array): StretchedKey {
  return { enc: userKey.subarray(0, 32), mac: userKey.subarray(32, 64) };
}

export async function encryptBytes(plaintext: Uint8Array, key: StretchedKey): Promise<string> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const aes = await subtle.importKey("raw", bs(key.enc), { name: "AES-CBC" }, false, ["encrypt"]);
  const ciphertext = new Uint8Array(await subtle.encrypt({ name: "AES-CBC", iv: bs(iv) }, aes, bs(plaintext)));
  const hmac = await subtle.importKey("raw", bs(key.mac), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await subtle.sign("HMAC", hmac, bs(concatBytes(iv, ciphertext))));
  return `2.${b64encode(iv)}|${b64encode(ciphertext)}|${b64encode(mac)}`;
}

export async function decryptBytes(encString: string, key: StretchedKey): Promise<Uint8Array> {
  const match = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(encString);
  if (!match) throw new Error("not a type-2 EncString");
  const iv = b64decode(match[1]!);
  const ciphertext = b64decode(match[2]!);
  const mac = b64decode(match[3]!);
  const hmac = await subtle.importKey("raw", bs(key.mac), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = new Uint8Array(await subtle.sign("HMAC", hmac, bs(concatBytes(iv, ciphertext))));
  if (!timingSafeEqual(expected, mac)) throw new Error("EncString MAC mismatch");
  const aes = await subtle.importKey("raw", bs(key.enc), { name: "AES-CBC" }, false, ["decrypt"]);
  return new Uint8Array(await subtle.decrypt({ name: "AES-CBC", iv: bs(iv) }, aes, bs(ciphertext)));
}

export const encryptText = (text: string, key: StretchedKey): Promise<string> => encryptBytes(encoder.encode(text), key);
export const decryptText = async (encString: string, key: StretchedKey): Promise<string> =>
  decoder.decode(await decryptBytes(encString, key));

const ENC_STRING_2 = /^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/;
const OTHER_ENC_STRING = /^[0-9]+\.[A-Za-z0-9+/=_-]+(\|[A-Za-z0-9+/=_-]*)+$/;

async function decryptDeep(value: unknown, key: StretchedKey, field = ""): Promise<unknown> {
  if (typeof value === "string") {
    if (field === "key") return value;
    if (ENC_STRING_2.test(value)) return decryptText(value, key);
    if (OTHER_ENC_STRING.test(value)) throw new Error(`unsupported EncString type "${value.split(".")[0]}"`);
    return value;
  }
  if (Array.isArray(value)) return Promise.all(value.map((entry) => decryptDeep(entry, key, field)));
  if (value && typeof value === "object") {
    const entries = await Promise.all(
      Object.entries(value as Json).map(async ([name, entry]) => [name, await decryptDeep(entry, key, name)] as const),
    );
    return Object.fromEntries(entries);
  }
  return value;
}

export async function decryptCipherData(cipher: Json, userKey: Uint8Array): Promise<Json> {
  const key =
    typeof cipher.key === "string"
      ? splitUserKey(await decryptBytes(cipher.key, splitUserKey(userKey)))
      : splitUserKey(userKey);
  return (await decryptDeep(cipher, key)) as Json;
}

export async function masterPasswordMaterial(params: {
  email: string;
  password: string;
  userKey: Uint8Array;
  kdf: KdfSettings;
}): Promise<{ masterPasswordHash: string; key: string; kdf: KdfSettings }> {
  const masterKey = await deriveMasterKey(params.password, params.email, params.kdf);
  const hash = await masterPasswordHash(masterKey, params.password);
  const key = await encryptBytes(params.userKey, stretchMasterKey(masterKey));
  return { masterPasswordHash: hash, key, kdf: params.kdf };
}

export interface BrowserAccountMaterial {
  userKey: Uint8Array;
  masterKey: Uint8Array;
  masterPasswordHash: string;
  registration: Record<string, unknown>;
}

export async function createAccountMaterialBrowser(params: {
  email: string;
  password: string;
  name?: string;
  kdf?: KdfSettings;
}): Promise<BrowserAccountMaterial> {
  const kdf = params.kdf ?? DEFAULT_KDF;
  const email = normalizeEmail(params.email);
  const userKey = globalThis.crypto.getRandomValues(new Uint8Array(64));
  const masterKey = await deriveMasterKey(params.password, email, kdf);
  const hash = await masterPasswordHash(masterKey, params.password);
  const wrapped = await encryptBytes(userKey, stretchMasterKey(masterKey));
  const rsa = await subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const publicKey = b64encode(new Uint8Array(await subtle.exportKey("spki", rsa.publicKey)));
  const privateKey = new Uint8Array(await subtle.exportKey("pkcs8", rsa.privateKey));
  const encryptedPrivateKey = await encryptBytes(privateKey, splitUserKey(userKey));
  return {
    userKey,
    masterKey,
    masterPasswordHash: hash,
    registration: {
      name: params.name ?? null,
      email,
      masterPasswordHash: hash,
      masterPasswordHint: null,
      key: wrapped,
      keys: { publicKey, encryptedPrivateKey },
      ...kdf,
    },
  };
}

export async function wrapUserKeyForBrokerBrowser(userKey: Uint8Array, brokerPublicKey: string): Promise<string> {
  const publicKey = await subtle.importKey(
    "spki",
    bs(b64decode(brokerPublicKey)),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const ciphertext = await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, bs(userKey));
  return b64encode(new Uint8Array(ciphertext));
}

export function setupClaimKey(code: string): StretchedKey {
  const normalized = normalizeSetupCode(code);
  return {
    enc: sha256(encoder.encode(`acrylmicrovmts setup claim v1 enc\0${normalized}`)),
    mac: sha256(encoder.encode(`acrylmicrovmts setup claim v1 mac\0${normalized}`)),
  };
}

export async function unwrapClaimUserKey(claimKey: string, code: string): Promise<Uint8Array> {
  return decryptBytes(claimKey, setupClaimKey(code));
}

export async function wrapUserKeyWithExportKeyBrowser(userKey: Uint8Array, exportKey: string): Promise<string> {
  const raw = hkdf(sha256, b64urlDecode(exportKey), undefined, encoder.encode("acrylmicrovmts vault user key v1"), 64);
  return encryptBytes(userKey, splitUserKey(new Uint8Array(raw)));
}

/** Bitwarden client login: standard password grant. */
export async function loginWithPassword(params: {
  serverKey: string;
  email: string;
  password: string;
  kdf: KdfSettings;
  accessToken: string;
  encryptedUserKey: string;
}): Promise<{ masterKey: Uint8Array; userKey: Uint8Array }> {
  const masterKey = await deriveMasterKey(params.password, params.email, params.kdf);
  const userKey = await decryptBytes(params.encryptedUserKey, stretchMasterKey(masterKey));
  if (userKey.length !== 64) throw new Error("The vault key could not be opened.");
  return { masterKey, userKey };
}
