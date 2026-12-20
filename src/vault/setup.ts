/**
 * First-run setup and legacy-account claim state.
 *
 * A fresh server starts with a one-time setup code printed by the installer. The
 * person creates the vault in the browser with that code. An existing account
 * (for example the z370n vault before the web client existed) can be claimed the
 * same way: its user key is unwrapped from `brokerKey` during migration and
 * sealed under a key derived from the setup code, so the browser can unwrap it,
 * pick a new master password and re-wrap it without anyone reading the old one.
 *
 * The setup file holds only the code hash and, while a claim is pending, the
 * sealed user key. It is consumed (removed) after a successful create or claim.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

import { decryptString, encryptString, type StretchedKey } from "./account-kit.js";

export type SetupMode = "create" | "claim";

export interface SetupState {
  version: 1;
  mode: SetupMode;
  codeHash: string;
  createdAt: string;
  expiresAt: string;
  claim?: { userId: string; key: string };
  removeAfterClaim?: string[];
}

export const SETUP_CODE_TTL_MS = 30 * 60 * 1000;

export function setupIsExpired(state: Pick<SetupState, "expiresAt">, now = new Date()): boolean {
  const expiresAt = Date.parse(state.expiresAt);
  return !Number.isFinite(expiresAt) || expiresAt <= now.getTime();
}

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** High-entropy, human-typable one-time code: 20 symbols = 100 bits, grouped as XXXX-XXXX-XXXX-XXXX-XXXX. */
export function generateSetupCode(): string {
  const bytes = randomBytes(20);
  let raw = "";
  for (const byte of bytes) raw += ALPHABET[byte & 31];
  return raw.match(/.{1,4}/g)!.join("-");
}

export function normalizeSetupCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function hashSetupCode(code: string): string {
  return createHash("sha256").update(normalizeSetupCode(code)).digest("base64");
}

export function verifySetupCode(state: Pick<SetupState, "codeHash">, code: string): boolean {
  const expected = Buffer.from(state.codeHash, "base64");
  const actual = Buffer.from(hashSetupCode(code), "base64");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/** The key the browser also derives from the setup code to unwrap the claim envelope. */
export function setupClaimKey(code: string): StretchedKey {
  const normalized = normalizeSetupCode(code);
  const enc = createHash("sha256").update(`acrylmicrovmts setup claim v1 enc\0${normalized}`).digest();
  const mac = createHash("sha256").update(`acrylmicrovmts setup claim v1 mac\0${normalized}`).digest();
  return { enc, mac };
}

export function wrapClaimUserKey(userKey: Buffer, code: string): string {
  return encryptString(userKey, setupClaimKey(code));
}

export function unwrapClaimUserKey(claimKey: string, code: string): Buffer {
  return decryptString(claimKey, setupClaimKey(code));
}

export function setupFileFor(vaultDataDir: string): string {
  return `${vaultDataDir}/setup.json`;
}

export function readSetupState(file: string): SetupState | undefined {
  if (!existsSync(file)) return undefined;
  const parsed: unknown = JSON.parse(readFileSync(file, "utf8"));
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    (parsed as { version?: unknown }).version !== 1 ||
    ((parsed as { mode?: unknown }).mode !== "create" && (parsed as { mode?: unknown }).mode !== "claim") ||
    typeof (parsed as { codeHash?: unknown }).codeHash !== "string" ||
    typeof (parsed as { expiresAt?: unknown }).expiresAt !== "string"
  ) {
    throw new Error(`setup state at ${file} is invalid`);
  }
  const state = parsed as SetupState;
  if (state.mode === "claim") {
    if (!state.claim || typeof state.claim.userId !== "string" || typeof state.claim.key !== "string") {
      throw new Error(`setup state at ${file} has no claim envelope`);
    }
  }
  return state;
}

export function writeSetupState(file: string, state: SetupState): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.tmp`;
  writeFileSync(temp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, file);
}

export function createSetupState(
  file: string,
  params: { code: string; mode: "create"; now?: Date; ttlMs?: number },
): SetupState;
export function createSetupState(
  file: string,
  params: {
    code: string;
    mode: "claim";
    userId: string;
    userKey: Buffer;
    removeAfterClaim?: string[];
    now?: Date;
    ttlMs?: number;
  },
): SetupState;
export function createSetupState(
  file: string,
  params:
    | { code: string; mode: "create"; now?: Date; ttlMs?: number }
    | {
        code: string;
        mode: "claim";
        userId: string;
        userKey: Buffer;
        removeAfterClaim?: string[];
        now?: Date;
        ttlMs?: number;
      },
): SetupState {
  const now = params.now ?? new Date();
  const state: SetupState = {
    version: 1,
    mode: params.mode,
    codeHash: hashSetupCode(params.code),
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + (params.ttlMs ?? SETUP_CODE_TTL_MS)).toISOString(),
    ...(params.mode === "claim"
      ? {
          claim: { userId: params.userId, key: wrapClaimUserKey(params.userKey, params.code) },
          ...(params.removeAfterClaim && params.removeAfterClaim.length > 0
            ? { removeAfterClaim: [...params.removeAfterClaim] }
            : {}),
        }
      : {}),
  };
  writeSetupState(file, state);
  return state;
}

export function consumeSetupState(file: string): void {
  if (existsSync(file)) unlinkSync(file);
}
