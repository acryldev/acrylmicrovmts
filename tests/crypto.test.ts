import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  canonicalizeAndToB64,
  createSubkeyId,
  decryptAead,
  encryptAead,
  errorCode,
  fromB64,
  generateId,
  hash,
  hashObject,
  kdf,
  signEnvelope,
  signSeedKeypair,
  toB64,
  verifyEnvelope,
} from "../src/index.js";

/** Independent HKDF-SHA256 (RFC 5869) so the kdf test does not trust itself. */
function manualHkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Buffer {
  const prk = createHmac("sha256", salt).update(ikm).digest();
  let previous = Buffer.alloc(0);
  let output = Buffer.alloc(0);
  let counter = 1;
  while (output.length < length) {
    previous = createHmac("sha256", prk)
      .update(Buffer.concat([previous, info, Buffer.from([counter])]))
      .digest();
    output = Buffer.concat([output, previous]);
    counter += 1;
  }
  return output.subarray(0, length);
}

function flipFirstByte(bytes: Uint8Array): Uint8Array {
  const copy = new Uint8Array(bytes);
  copy[0] = (copy[0] ?? 0) ^ 0xff;
  return copy;
}

function catchError(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  return undefined;
}

describe("encoding and ids", () => {
  it("round-trips base64url without padding", () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252]);
    const encoded = toB64(bytes);
    expect(encoded).not.toContain("=");
    expect(encoded).not.toMatch(/[+/]/);
    expect(Array.from(fromB64(encoded))).toEqual(Array.from(bytes));
  });

  it("generates 32-character identifiers from 24 random bytes", () => {
    const id = generateId();
    expect(id).toHaveLength(32);
    expect(fromB64(id)).toHaveLength(24);
    expect(generateId()).not.toBe(id);
  });
});

describe("hashing", () => {
  it("is BLAKE2b-256 encoded as base64url", () => {
    expect(fromB64(hash("hello"))).toHaveLength(32);
  });

  it("ignores property order through canonicalization", () => {
    expect(hashObject({ b: 1, a: 2 })).toBe(hashObject({ a: 2, b: 1 }));
    expect(hashObject({ a: 1 })).not.toBe(hashObject({ a: 2 }));
  });

  it("throws instead of hashing a value that cannot be canonicalized", () => {
    expect(() => hashObject({ bad: BigInt(1) })).toThrow();
  });
});

describe("kdf", () => {
  it("matches an independent HKDF-SHA256 implementation", () => {
    const key = toB64(new Uint8Array(32).fill(9));
    const subkeyId = createSubkeyId();
    const derived = kdf(key, "snapshot", subkeyId);
    const expected = manualHkdf(fromB64(key), fromB64(subkeyId), Buffer.from("snapshot"), 32);
    expect(Array.from(fromB64(derived.key))).toEqual(Array.from(new Uint8Array(expected)));
  });

  it("is sensitive to the context and to the subkey id", () => {
    const key = toB64(new Uint8Array(32).fill(3));
    const id = createSubkeyId();
    expect(kdf(key, "snapshot", id).key).not.toBe(kdf(key, "doctitle", id).key);
    expect(kdf(key, "snapshot", id).key).not.toBe(kdf(key, "snapshot", createSubkeyId()).key);
  });

  it("is deterministic for a fixed (key, context, subkeyId)", () => {
    const key = toB64(new Uint8Array(32).fill(4));
    const id = createSubkeyId();
    expect(kdf(key, "vault", id).key).toBe(kdf(key, "vault", id).key);
  });

  it("reports the subkey id it used", () => {
    const id = createSubkeyId();
    expect(kdf(toB64(new Uint8Array(32)), "m_device", id).subkeyId).toBe(id);
  });
});

describe("aead", () => {
  const key = toB64(new Uint8Array(32).fill(5));

  it("round-trips", () => {
    const box = encryptAead("secret", "aad", key);
    expect(new TextDecoder().decode(decryptAead(box, "aad", key))).toBe("secret");
  });

  it("rejects a flipped ciphertext byte", () => {
    const box = encryptAead("secret", "aad", key);
    const flipped = { ...box, ciphertext: toB64(flipFirstByte(fromB64(box.ciphertext))) };
    expect(errorCode(catchError(() => decryptAead(flipped, "aad", key)))).toBe("E702");
  });

  it("rejects a flipped nonce", () => {
    const box = encryptAead("secret", "aad", key);
    const otherNonce = { ...box, nonce: toB64(flipFirstByte(fromB64(box.nonce))) };
    expect(errorCode(catchError(() => decryptAead(otherNonce, "aad", key)))).toBe("E702");
  });

  it("rejects a different aad", () => {
    const box = encryptAead("secret", "aad", key);
    expect(errorCode(catchError(() => decryptAead(box, "other aad", key)))).toBe("E702");
  });

  it("uses a fresh nonce per message", () => {
    expect(encryptAead("x", "", key).nonce).not.toBe(encryptAead("x", "", key).nonce);
  });
});

describe("signed envelopes", () => {
  const signer = signSeedKeypair(new Uint8Array(32).fill(7));
  const other = signSeedKeypair(new Uint8Array(32).fill(8));

  it("verifies for the right key, context and payload", () => {
    const signature = signEnvelope("doc/title", { a: 1 }, signer.privateKey);
    expect(verifyEnvelope("doc/title", { a: 1 }, signature, signer.publicKey)).toBe(true);
  });

  it("rejects a different domain context", () => {
    const signature = signEnvelope("doc/title", { a: 1 }, signer.privateKey);
    expect(verifyEnvelope("doc/folder", { a: 1 }, signature, signer.publicKey)).toBe(false);
  });

  it("rejects a tampered payload", () => {
    const signature = signEnvelope("doc/title", { a: 1 }, signer.privateKey);
    expect(verifyEnvelope("doc/title", { a: 2 }, signature, signer.publicKey)).toBe(false);
  });

  it("rejects another signer", () => {
    const signature = signEnvelope("doc/title", { a: 1 }, signer.privateKey);
    expect(verifyEnvelope("doc/title", { a: 1 }, signature, other.publicKey)).toBe(false);
  });

  it("canonicalizes the payload before signing", () => {
    expect(canonicalizeAndToB64({ b: 1, a: 2 })).toBe(canonicalizeAndToB64({ a: 2, b: 1 }));
  });
});
