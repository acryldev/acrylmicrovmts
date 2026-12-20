/**
 * OPAQUE (RFC 9807) integration.
 *
 * We do not implement the PAKE. This module is an adapter plus the policy that
 * the protocol does not enforce on its own:
 *
 *   - pin the server static key on BOTH registration and login
 *   - return a dummy response for unknown users (no account enumeration)
 *   - keep key stretching client-side, in a worker, with a fixed policy
 *   - single-use, short-lived serverLoginState
 *   - derive per-request session credentials instead of a bearer token
 *
 * Only this module may import `@serenity-kit/opaque`.
 */

import * as opaqueClient from "@serenity-kit/opaque";

import { fail } from "./errors.js";
import { fromB64, kdf, toB64 } from "./crypto.js";

export type Identifiers = { client?: string; server?: string };

/** Argon2id parameters. See docs/operators/protocol.md §7 for the cost table. */
export type KeyStretchingPreset = "memory-constrained" | "rfc-recommended";

export type RegistrationStartResult = {
  clientRegistrationState: string;
  registrationRequest: string;
};

export type RegistrationFinishResult = {
  registrationRecord: string;
  exportKey: string;
  serverStaticPublicKey: string;
};

export type LoginStartResult = { clientLoginState: string; startLoginRequest: string };

export type LoginFinishResult = {
  finishLoginRequest: string;
  sessionKey: string;
  exportKey: string;
  serverStaticPublicKey: string;
};

let readyPromise: Promise<void> | undefined;

/** WASM init. Gate the UI on this; every function below awaits it. */
export function ready(): Promise<void> {
  if (!readyPromise) {
    readyPromise = opaqueClient.ready;
  }
  return readyPromise;
}

async function opaque() {
  await ready();
  return opaqueClient;
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

export async function clientStartRegistration(params: {
  password: string;
}): Promise<RegistrationStartResult> {
  const lib = await opaque();
  return lib.client.startRegistration({ password: params.password });
}

/**
 * Completes registration and returns the client-only `exportKey`.
 *
 * `pinnedServerKey` is mandatory here: registration is where a substituted
 * server would otherwise capture the password and silently fix the OPAQUE
 * setup to one it controls.
 */
export async function clientFinishRegistration(params: {
  password: string;
  clientRegistrationState: string;
  registrationResponse: string;
  pinnedServerKey: string;
  identifiers?: Identifiers;
  keyStretching?: KeyStretchingPreset;
}): Promise<RegistrationFinishResult> {
  const lib = await opaque();
  const result = lib.client.finishRegistration({
    password: params.password,
    clientRegistrationState: params.clientRegistrationState,
    registrationResponse: params.registrationResponse,
    ...(params.identifiers ? { identifiers: params.identifiers } : {}),
    ...(params.keyStretching ? { keyStretching: params.keyStretching } : {}),
  });
  assertPinnedServerKey(result.serverStaticPublicKey, params.pinnedServerKey);
  return result;
}

export async function clientStartLogin(params: { password: string }): Promise<LoginStartResult> {
  const lib = await opaque();
  return lib.client.startLogin({ password: params.password });
}

/**
 * Returns `null` on any client-detected failure (wrong password, identifier
 * mismatch, wrong server key, tampered envelope). Never throws for those: a
 * thrown error with a finer-grained reason would be a local oracle.
 */
export async function clientFinishLogin(params: {
  password: string;
  clientLoginState: string;
  loginResponse: string;
  pinnedServerKey: string;
  identifiers?: Identifiers;
  keyStretching?: KeyStretchingPreset;
}): Promise<LoginFinishResult | null> {
  const lib = await opaque();
  const result = lib.client.finishLogin({
    password: params.password,
    clientLoginState: params.clientLoginState,
    loginResponse: params.loginResponse,
    ...(params.identifiers ? { identifiers: params.identifiers } : {}),
    ...(params.keyStretching ? { keyStretching: params.keyStretching } : {}),
  });
  if (!result) return null;
  assertPinnedServerKey(result.serverStaticPublicKey, params.pinnedServerKey);
  return result;
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export async function serverCreateSetup(): Promise<string> {
  const lib = await opaque();
  return lib.server.createSetup();
}

export async function serverGetPublicKey(serverSetup: string): Promise<string> {
  const lib = await opaque();
  return lib.server.getPublicKey(serverSetup);
}

export async function serverCreateRegistrationResponse(params: {
  serverSetup: string;
  userIdentifier: string;
  registrationRequest: string;
  identifiers?: Identifiers;
}): Promise<{ registrationResponse: string }> {
  const lib = await opaque();
  return lib.server.createRegistrationResponse({
    serverSetup: params.serverSetup,
    userIdentifier: params.userIdentifier,
    registrationRequest: params.registrationRequest,
    ...(params.identifiers ? { identifiers: params.identifiers } : {}),
  });
}

/**
 * Starts a login. Pass `registrationRecord: null` for an unknown user to get a
 * dummy response of the same shape; the caller must return it and must not
 * reveal which branch ran.
 */
export async function serverStartLogin(params: {
  serverSetup: string;
  registrationRecord: string | null | undefined;
  startLoginRequest: string;
  userIdentifier: string;
  identifiers?: Identifiers;
}): Promise<{ serverLoginState: string; loginResponse: string }> {
  const lib = await opaque();
  return lib.server.startLogin({
    serverSetup: params.serverSetup,
    registrationRecord: params.registrationRecord,
    startLoginRequest: params.startLoginRequest,
    userIdentifier: params.userIdentifier,
    ...(params.identifiers ? { identifiers: params.identifiers } : {}),
  });
}

export async function serverFinishLogin(params: {
  serverLoginState: string;
  finishLoginRequest: string;
  identifiers?: Identifiers;
}): Promise<{ sessionKey: string }> {
  const lib = await opaque();
  return lib.server.finishLogin({
    serverLoginState: params.serverLoginState,
    finishLoginRequest: params.finishLoginRequest,
    ...(params.identifiers ? { identifiers: params.identifiers } : {}),
  });
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/** Constant-time-ish comparison of the pinned server key. Throws E601. */
export function assertPinnedServerKey(actual: string, pinned: string): void {
  const a = fromB64(actual);
  const b = fromB64(pinned);
  if (a.length !== b.length) fail("E601", "OPAQUE server static public key is not the pinned one");
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  if (diff !== 0) fail("E601", "OPAQUE server static public key is not the pinned one");
}

/** Opaque form of session credentials. See docs/operators/protocol.md §8. */
export const SESSION_TOKEN_SUBKEY_ID = toB64(new Uint8Array(16).fill(1));

export type IssuedSession = { sessionToken: string; expiresAt: string };

/**
 * Server side, after `serverFinishLogin`.
 *
 * `sessionKey` is known to the server, so it must not be used to encrypt data.
 * It is used only to mint a per-request credential that cannot be replayed
 * outside a short window.
 */
export function issueSession(params: {
  sessionKey: string;
  now?: Date;
  ttlMs?: number;
}): IssuedSession {
  const now = params.now ?? new Date();
  const ttlMs = params.ttlMs ?? 1000 * 60 * 60 * 24 * 30;
  const { key: sessionToken } = kdf(params.sessionKey, "session_token", SESSION_TOKEN_SUBKEY_ID);
  return { sessionToken, expiresAt: new Date(now.getTime() + ttlMs).toISOString() };
}

/**
 * Client side, per request.
 *
 *   authorization = sessionToken | isoDate | HKDF(sessionKey, "session_datetime", b64(isoDate))
 *
 * The timestamp is the HKDF salt, so each request carries a fresh, unlinkable
 * credential and a captured header is useless after `windowMs`.
 */
export function deriveSessionAuthorization(params: {
  sessionKey: string;
  now?: Date;
}): { authorization: string; sessionToken: string } {
  const datetime = (params.now ?? new Date()).toISOString();
  const { key: sessionToken } = kdf(params.sessionKey, "session_token", SESSION_TOKEN_SUBKEY_ID);
  const { key: datetimeSubkey } = kdf(
    params.sessionKey,
    "session_datetime",
    toB64(new TextEncoder().encode(datetime)),
  );
  return { authorization: `${sessionToken}|${datetime}|${datetimeSubkey}`, sessionToken };
}

/**
 * Server side, per request. Recomputes the datetime subkey from the stored
 * session key and requires the timestamp to be inside `windowMs` of `now`.
 */
export function verifySessionAuthorization(params: {
  authorization: string;
  sessionKey: string;
  now?: Date;
  windowMs?: number;
}): { sessionToken: string } {
  const windowMs = params.windowMs ?? 1000 * 60 * 5;
  const parts = params.authorization.split("|");
  if (parts.length !== 3) fail("E603", "malformed session authorization");
  const [sessionToken, datetime, datetimeSubkey] = parts as [string, string, string];

  const timestamp = Date.parse(datetime);
  if (Number.isNaN(timestamp)) fail("E603", "malformed session datetime");

  const now = (params.now ?? new Date()).getTime();
  if (timestamp > now + windowMs || timestamp < now - windowMs) {
    fail("E603", "session authorization is outside the accepted window");
  }

  const { key: expected } = kdf(
    params.sessionKey,
    "session_datetime",
    toB64(new TextEncoder().encode(datetime)),
  );
  if (expected !== datetimeSubkey) fail("E603", "session authorization does not verify");

  const { key: expectedToken } = kdf(params.sessionKey, "session_token", SESSION_TOKEN_SUBKEY_ID);
  if (expectedToken !== sessionToken) fail("E603", "session token does not match");

  return { sessionToken };
}
