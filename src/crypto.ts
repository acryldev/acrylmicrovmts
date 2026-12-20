/**
 * Primitives. The only module allowed to touch cryptography.
 *
 * Rules (docs/operators/decisions.md, ADR-001):
 *   - Nothing here implements a primitive. Everything delegates to libsodium,
 *     except HKDF-SHA256 which comes from @noble/hashes (libsodium's HKDF is
 *     behind an `_unstable_` API and its argument order is easy to get wrong).
 *   - Binary values cross every boundary as base64url without padding.
 *   - Anything hashed or signed is RFC 8785-canonicalized first.
 *   - Signatures cover `{ v, ctx, payload }`, never `ctx + payload`, so no
 *     domain context can be a prefix of another and a version slot exists.
 */

import canonicalize from "canonicalize";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import sodium from "libsodium-wrappers-sumo";

import { fail } from "./errors.js";

await sodium.ready;

export { sodium };

/** Base64url without padding. One encoding everywhere. */
export function toB64(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function fromB64(value: string): Uint8Array {
  return sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function randomBytes(length: number): Uint8Array {
  return sodium.randombytes_buf(length);
}

/**
 * Identifier: 24 random bytes -> 32 base64url characters.
 *
 * Random rather than sequential on purpose: ids appear in public metadata and
 * must not leak creation order.
 */
export function generateId(): string {
  return toB64(randomBytes(24));
}

/**
 * RFC 8785 canonical JSON, encoded as base64url.
 *
 * Throws rather than returning a partially-canonical string: a silent fallback
 * here would produce signatures that verify against the wrong bytes.
 */
export function canonicalizeAndToB64(value: unknown): string {
  const canonical = canonicalize(value);
  if (typeof canonical !== "string") {
    fail("E806", "value cannot be canonicalized");
  }
  return toB64(sodium.from_string(canonical));
}

/** BLAKE2b-256. 32 bytes, base64url. One size everywhere (ADR-002). */
export function hash(value: string | Uint8Array): string {
  const bytes = typeof value === "string" ? sodium.from_string(value) : value;
  return toB64(sodium.crypto_generichash(32, bytes, null));
}

/**
 * Hash of an arbitrary JSON value: canonicalize first, then BLAKE2b-256.
 *
 * Two objects with the same members in a different order hash identically; that
 * is the point of RFC 8785 and the reason nothing here relies on `JSON.stringify`
 * property order.
 */
export function hashObject(value: unknown): string {
  const canonical = canonicalize(value);
  if (typeof canonical !== "string") fail("E806", "value cannot be canonicalized");
  return hash(sodium.from_string(canonical));
}

// ---------------------------------------------------------------------------
// Signed envelopes
// ---------------------------------------------------------------------------

/**
 * Closed set of signature domains. Adding one is a protocol change.
 *
 * The `v` byte in the signed object is what allows a future `v: 2` without
 * reinterpreting old signatures.
 */
export const DOMAINS = [
  "chain/user",
  "chain/workspace",
  "chain/document",
  "chain/invitation",
  "proof/member-devices",
  "relay/snapshot",
  "relay/update",
  "relay/ephemeral",
  "relay/ephemeral-proof",
  "key/device-bind",
  "doc/title",
  "doc/folder",
  "doc/comment",
  "auth/session-token",
  "audit/event",
  "broker/token",
] as const;

export type DomainContext = (typeof DOMAINS)[number];

/** A device that can sign: Ed25519 public key plus its private counterpart. */
export type Signer = { publicKey: string; privateKey: string };

export type SignedObject = {
  v: 1;
  ctx: DomainContext;
  payload: Record<string, unknown>;
};

function signedBytes(ctx: DomainContext, payload: Record<string, unknown>): Uint8Array {
  const canonical = canonicalize({ v: 1, ctx, payload });
  if (typeof canonical !== "string") {
    fail("E806", "signed payload cannot be canonicalized");
  }
  return sodium.from_string(canonical);
}

export function signEnvelope(
  ctx: DomainContext,
  payload: Record<string, unknown>,
  privateKey: string | Uint8Array,
): string {
  const key = typeof privateKey === "string" ? fromB64(privateKey) : privateKey;
  return toB64(sodium.crypto_sign_detached(signedBytes(ctx, payload), key));
}

export function verifyEnvelope(
  ctx: DomainContext,
  payload: Record<string, unknown>,
  signature: string,
  publicKey: string | Uint8Array,
): boolean {
  try {
    const key = typeof publicKey === "string" ? fromB64(publicKey) : publicKey;
    return sodium.crypto_sign_verify_detached(fromB64(signature), signedBytes(ctx, payload), key);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Symmetric encryption
// ---------------------------------------------------------------------------

export type AeadBox = { ciphertext: string; nonce: string };

/**
 * XChaCha20-Poly1305-IETF, 24-byte random nonce, `aad` bound into the tag.
 *
 * The reference implementation prefixes a 32-byte HMAC "robustness tag" so that
 * garbage fails before the AEAD runs. We leave it out by default: it is
 * redundant with Poly1305 and doubles the tag-key surface (ADR-003).
 */
export function encryptAead(
  message: string | Uint8Array,
  aad: string,
  key: string | Uint8Array,
): AeadBox {
  const k = typeof key === "string" ? fromB64(key) : key;
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    message,
    aad,
    null,
    nonce,
    k,
  );
  return { ciphertext: toB64(ciphertext), nonce: toB64(nonce) };
}

export function decryptAead(
  box: AeadBox,
  aad: string,
  key: string | Uint8Array,
): Uint8Array {
  const k = typeof key === "string" ? fromB64(key) : key;
  try {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      fromB64(box.ciphertext),
      aad,
      fromB64(box.nonce),
      k,
    );
  } catch {
    return fail("E702", "AEAD authentication failed", true);
  }
}

// ---------------------------------------------------------------------------
// Asymmetric encryption (key wrapping)
// ---------------------------------------------------------------------------

export type Box = { ciphertext: string; nonce: string };

export function boxEncrypt(
  plaintext: Uint8Array,
  receiverPublicKey: string | Uint8Array,
  senderPrivateKey: string | Uint8Array,
  nonce?: Uint8Array,
): Box {
  const pk = typeof receiverPublicKey === "string" ? fromB64(receiverPublicKey) : receiverPublicKey;
  const sk = typeof senderPrivateKey === "string" ? fromB64(senderPrivateKey) : senderPrivateKey;
  const n = nonce ?? sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
  const ciphertext = sodium.crypto_box_easy(plaintext, n, pk, sk);
  return { ciphertext: toB64(ciphertext), nonce: toB64(n) };
}

export function boxDecrypt(
  box: Box,
  senderPublicKey: string | Uint8Array,
  receiverPrivateKey: string | Uint8Array,
): Uint8Array {
  const pk = typeof senderPublicKey === "string" ? fromB64(senderPublicKey) : senderPublicKey;
  const sk = typeof receiverPrivateKey === "string" ? fromB64(receiverPrivateKey) : receiverPrivateKey;
  try {
    return sodium.crypto_box_open_easy(fromB64(box.ciphertext), fromB64(box.nonce), pk, sk);
  } catch {
    return fail("E505", "asymmetric decryption failed", true);
  }
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

/**
 * Key-derivation contexts. The set is closed and validated so that a typo
 * cannot silently produce a different-but-stable key.
 */
export const KDF_CONTEXTS = [
  "m_device",
  "folder__",
  "snapshot",
  "doctitle",
  "comment_",
  "wsinvite",
  "vault",
  "session_datetime",
  "session_token",
] as const;

export type KeyDerivationContext = (typeof KDF_CONTEXTS)[number];

/** 16 random bytes, base64url. Doubles as the HKDF salt and as public metadata. */
export function createSubkeyId(): string {
  return toB64(randomBytes(16));
}

/**
 * HKDF-SHA256 with the `subkeyId` as **salt** and the context as **info**.
 *
 *   prk = HKDF-Extract(salt = subkeyId, ikm = key)
 *   out = HKDF-Expand(prk, info = context, L = 32)
 *
 * Getting salt/info the wrong way round still produces stable keys, which is
 * why tests cross-check this against Node's own `hkdfSync` and against a
 * hand-written extract/expand. A browser build swaps this one call for
 * WebCrypto's HKDF or @noble/hashes; the bytes are identical.
 */
export function kdf(
  key: string | Uint8Array,
  context: KeyDerivationContext,
  subkeyId: string = createSubkeyId(),
): { key: string; subkeyId: string } {
  const ikm = typeof key === "string" ? fromB64(key) : key;
  const salt = fromB64(subkeyId);
  const derived = hkdfSha256(ikm, salt, sodium.from_string(context), 32);
  return { key: toB64(derived), subkeyId };
}

export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  return new Uint8Array(hkdf(sha256, ikm, salt, info, length));
}

/** Fresh Ed25519 seed (32 bytes), for capability keys. */
export function signSeed(): Uint8Array {
  return randomBytes(sodium.crypto_sign_SEEDBYTES);
}

/** Ed25519 keypair from a seed — how invitation capabilities are re-derived. */
export function signSeedKeypair(seed: Uint8Array): { publicKey: string; privateKey: string } {
  const pair = sodium.crypto_sign_seed_keypair(seed);
  return { publicKey: toB64(pair.publicKey), privateKey: toB64(pair.privateKey) };
}

/** Constant: the main-device envelope always uses this salt. */
export const MAIN_DEVICE_SUBKEY_ID = toB64(new Uint8Array(16));

/** Constant: the vault key-encryption key always uses this salt. */
export const VAULT_SUBKEY_ID = toB64(new Uint8Array(16).fill(7));

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && sodium.memcmp(a, b);
}

/** SHA-256, for deterministic non-secret derivations (subkey ids, fingerprints). */
export function sha256Bytes(input: string | Uint8Array): Uint8Array {
  const bytes = typeof input === "string" ? sodium.from_string(input) : input;
  return new Uint8Array(sodium.crypto_hash_sha256(bytes));
}

/** Concatenate byte arrays; the byte-layout code in `keyring.ts` is built on this. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
