/**
 * Server-side secrets, kept apart from the database.
 *
 * - `pepper` is mixed into the stored verifier of the client's master password
 *   hash, so a stolen vault.json alone does not allow offline guessing.
 * - `tokenKey` signs the short-lived access tokens (HS256).
 *
 * `loadServerSecrets(dir)` keeps them in `secrets.json` (mode 0600) in the data
 * directory; a host that has a better place (a KMS, an env var) passes its own.
 */

import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface ServerSecrets {
  pepper: Buffer;
  tokenKey: Buffer;
}

export function newServerSecrets(): ServerSecrets {
  return { pepper: randomBytes(32), tokenKey: randomBytes(32) };
}

export function loadServerSecrets(dataDir: string): ServerSecrets {
  const file = join(dataDir, "secrets.json");
  if (existsSync(file)) {
    const raw = JSON.parse(readFileSync(file, "utf8")) as { pepper: string; tokenKey: string };
    return { pepper: Buffer.from(raw.pepper, "base64"), tokenKey: Buffer.from(raw.tokenKey, "base64") };
  }
  const secrets = newServerSecrets();
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  writeFileSync(
    file,
    JSON.stringify({ pepper: secrets.pepper.toString("base64"), tokenKey: secrets.tokenKey.toString("base64") }),
    { mode: 0o600 },
  );
  return secrets;
}

const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;

function scryptAsync(input: Buffer, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) =>
    scrypt(input, salt, 32, SCRYPT, (error, key) => (error ? reject(error) : resolve(key))),
  );
}

const peppered = (pepper: Buffer, masterPasswordHash: string) =>
  createHmac("sha256", pepper).update(masterPasswordHash).digest();

/** `scrypt$<salt>$<hash>`: all that is kept of the master password hash. */
export async function makeVerifier(pepper: Buffer, masterPasswordHash: string): Promise<string> {
  const salt = randomBytes(16);
  const hash = await scryptAsync(peppered(pepper, masterPasswordHash), salt);
  return `scrypt$${salt.toString("base64")}$${hash.toString("base64")}`;
}

/** Constant-time check. With no stored verifier it still spends the same time. */
export async function checkVerifier(
  pepper: Buffer,
  masterPasswordHash: string,
  verifier: string | undefined,
): Promise<boolean> {
  const [scheme, salt, hash] = (verifier ?? "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").split("$");
  if (scheme !== "scrypt" || !salt || !hash) return false;
  const actual = await scryptAsync(peppered(pepper, masterPasswordHash), Buffer.from(salt, "base64"));
  const expected = Buffer.from(hash, "base64");
  return verifier !== undefined && expected.length === actual.length && timingSafeEqual(actual, expected);
}

export const sha256Base64 = (value: string) => createHash("sha256").update(value).digest("base64");
