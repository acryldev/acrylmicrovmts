/**
 * Relay wire format: snapshots, updates and ephemeral messages.
 *
 * Three rules make the format tamper-evident without the server understanding it:
 *
 *   1. `aad` is the canonicalized public metadata, base64url-encoded. The same
 *      string is the AEAD associated data *and* the `publicData` field inside the
 *      signature. So a server cannot move a ciphertext to another document,
 *      another snapshot or another clock without breaking both.
 *   2. The signature covers `{ nonce, ciphertext, publicData }`, so the public
 *      metadata itself is authenticated by the author.
 *   3. Snapshots carry a rolling `parentSnapshotProof` and a per-writer clock
 *      table, which is what lets an offline client verify a gap and detect a fork.
 */

import { z } from "zod";

import {
  canonicalizeAndToB64,
  decryptAead,
  encryptAead,
  fromB64,
  generateId,
  hash,
  signEnvelope,
  sodium,
  toB64,
  verifyEnvelope,
  type DomainContext,
  type Signer,
} from "../crypto.js";
import { fail } from "../errors.js";

export const SNAPSHOT_DOMAIN = "relay/snapshot";
export const UPDATE_DOMAIN = "relay/update";
export const EPHEMERAL_DOMAIN = "relay/ephemeral";
export const EPHEMERAL_PROOF_DOMAIN = "relay/ephemeral-proof";


export const UpdateClocks = z.record(z.string(), z.number());
export type UpdateClocks = z.infer<typeof UpdateClocks>;

export type ProofChainEntry = {
  snapshotId: string;
  snapshotCiphertextHash: string;
  parentSnapshotProof: string;
};

export type SnapshotInfo = ProofChainEntry & { updateClocks: UpdateClocks };

// ---------------------------------------------------------------------------
// Public data
// ---------------------------------------------------------------------------

export type SnapshotPublicData = {
  docId: string;
  pubKey: string;
  snapshotId: string;
  /** Present when the app tracks key rotation; the server refuses stale values. */
  workspaceKeyId?: string;
  parentSnapshotId: string;
  /** Empty string for an initial snapshot. */
  parentSnapshotProof: string;
  parentSnapshotUpdateClocks: UpdateClocks;
};

export type UpdatePublicData = {
  docId: string;
  pubKey: string;
  refSnapshotId: string;
  clock: number;
};

export type EphemeralPublicData = { docId: string; pubKey: string };

export type Sealed = { ciphertext: string; nonce: string; signature: string };
export type SnapshotMessage = Sealed & { publicData: SnapshotPublicData };
export type UpdateMessage = Sealed & { publicData: UpdatePublicData };
export type EphemeralMessage = Sealed & { publicData: EphemeralPublicData };

function seal(params: {
  content: string;
  aad: string;
  key: string;
  signer: Signer;
  domain: DomainContext;
}): Sealed {
  const box = encryptAead(params.content, params.aad, params.key);
  const signature = signEnvelope(
    params.domain,
    { nonce: box.nonce, ciphertext: box.ciphertext, publicData: params.aad },
    params.signer.privateKey,
  );
  return { ciphertext: box.ciphertext, nonce: box.nonce, signature };
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

/**
 * Rolling proof over the previous snapshot:
 *
 *   proof(n) = hash({ grandParentProof, parentSnapshotId, parentSnapshotCiphertextHash })
 *
 * A client that has been offline for N snapshots verifies the gap from N short
 * chain entries, without downloading the snapshots themselves.
 */
export function createParentSnapshotProof(params: {
  grandParentSnapshotProof: string;
  parentSnapshotId: string;
  parentSnapshotCiphertextHash: string;
}): string {
  return hash(
    canonicalizeAndToB64({
      grandParentSnapshotProof: params.grandParentSnapshotProof,
      parentSnapshotId: params.parentSnapshotId,
      parentSnapshotCiphertextHash: params.parentSnapshotCiphertextHash,
    }),
  );
}

export function createInitialSnapshot(params: {
  content: string;
  key: string;
  signer: Signer;
  docId: string;
  snapshotId: string;
  publicData?: Partial<SnapshotPublicData>;
  parentSnapshotUpdateClocks?: UpdateClocks;
}): SnapshotMessage {
  return createSnapshot({
    content: params.content,
    key: params.key,
    signer: params.signer,
    publicData: {
      docId: params.docId,
      pubKey: params.signer.publicKey,
      snapshotId: params.snapshotId,
      parentSnapshotId: "",
      parentSnapshotProof: "",
      parentSnapshotUpdateClocks: params.parentSnapshotUpdateClocks ?? {},
      ...params.publicData,
    },
    parentSnapshotCiphertextHash: "",
    grandParentSnapshotProof: "",
  });
}

export function createSnapshot(params: {
  content: string;
  key: string;
  signer: Signer;
  publicData: SnapshotPublicData;
  parentSnapshotCiphertextHash: string;
  grandParentSnapshotProof: string;
}): SnapshotMessage {
  const extended: SnapshotPublicData = {
    ...params.publicData,
    parentSnapshotUpdateClocks: { ...params.publicData.parentSnapshotUpdateClocks },
    parentSnapshotProof: createParentSnapshotProof({
      grandParentSnapshotProof: params.grandParentSnapshotProof,
      parentSnapshotId: params.publicData.parentSnapshotId,
      parentSnapshotCiphertextHash: params.parentSnapshotCiphertextHash,
    }),
  };
  const aad = canonicalizeAndToB64(extended);
  const sealed = seal({
    content: params.content,
    aad,
    key: params.key,
    signer: params.signer,
    domain: SNAPSHOT_DOMAIN,
  });
  return { ...sealed, publicData: extended };
}

export function isValidParentSnapshot(params: {
  snapshot: SnapshotMessage;
  parentSnapshotId: string;
  parentSnapshotCiphertextHash: string;
  grandParentSnapshotProof: string;
}): boolean {
  const expected = createParentSnapshotProof({
    grandParentSnapshotProof: params.grandParentSnapshotProof,
    parentSnapshotId: params.parentSnapshotId,
    parentSnapshotCiphertextHash: params.parentSnapshotCiphertextHash,
  });
  return (
    expected === params.snapshot.publicData.parentSnapshotProof &&
    params.parentSnapshotId === params.snapshot.publicData.parentSnapshotId
  );
}

/**
 * Verify that `proofChain` connects the trusted `known` entry to `current`.
 * Checks the two ends, then every interior link.
 */
export function isValidAncestorSnapshot(params: {
  known: ProofChainEntry;
  proofChain: ProofChainEntry[];
  current: SnapshotMessage;
}): boolean {
  const { known, proofChain, current } = params;
  const currentCiphertextHash = hash(current.ciphertext);

  if (
    known.snapshotId === current.publicData.snapshotId &&
    known.snapshotCiphertextHash === currentCiphertextHash &&
    known.parentSnapshotProof === current.publicData.parentSnapshotProof
  ) {
    return true;
  }

  if (proofChain.length === 0) return false;

  const firstExpected = createParentSnapshotProof({
    grandParentSnapshotProof: known.parentSnapshotProof,
    parentSnapshotId: known.snapshotId,
    parentSnapshotCiphertextHash: known.snapshotCiphertextHash,
  });
  if (proofChain[0]?.parentSnapshotProof !== firstExpected) return false;

  const last = proofChain[proofChain.length - 1];
  if (
    !last ||
    last.parentSnapshotProof !== current.publicData.parentSnapshotProof ||
    last.snapshotCiphertextHash !== currentCiphertextHash ||
    last.snapshotId !== current.publicData.snapshotId
  ) {
    return false;
  }

  for (let i = 0; i < proofChain.length - 1; i += 1) {
    const entry = proofChain[i] as ProofChainEntry;
    const next = proofChain[i + 1] as ProofChainEntry;
    const expected = createParentSnapshotProof({
      grandParentSnapshotProof: entry.parentSnapshotProof,
      parentSnapshotId: entry.snapshotId,
      parentSnapshotCiphertextHash: entry.snapshotCiphertextHash,
    });
    if (expected !== next.parentSnapshotProof) return false;
  }

  return true;
}

export function verifyAndDecryptSnapshot(params: {
  message: SnapshotMessage;
  key: string;
  docId: string;
  clientPublicKey: string;
  known?: ProofChainEntry;
  knownClock?: number;
  proofChain?: ProofChainEntry[];
}): { content: Uint8Array; info: SnapshotInfo } {
  const { message } = params;
  const publicData = message.publicData;
  const aad = canonicalizeAndToB64(publicData);

  const signatureOk = verifyEnvelope(
    SNAPSHOT_DOMAIN,
    { nonce: message.nonce, ciphertext: message.ciphertext, publicData: aad },
    message.signature,
    publicData.pubKey,
  );
  if (!signatureOk) fail("E111", "snapshot signature is invalid", true);

  if (publicData.docId !== params.docId) fail("E113", "snapshot is for another document", true);

  if (publicData.parentSnapshotId !== "") {
    if (!params.known) fail("E112", "snapshot has a parent but no trusted entry was supplied", true);
    const ok = params.proofChain?.length
      ? isValidAncestorSnapshot({
          known: params.known,
          proofChain: params.proofChain,
          current: message,
        })
      : isValidParentSnapshot({
          snapshot: message,
          parentSnapshotId: params.known.snapshotId,
          parentSnapshotCiphertextHash: params.known.snapshotCiphertextHash,
          grandParentSnapshotProof: params.known.parentSnapshotProof,
        });
    if (!ok) fail("E112", "snapshot is not a descendant of the known snapshot", true);
  }

  // The server must not replay an older clock for *this* client: that is how a
  // fork is hidden. Compare against what we already believe.
  if (params.knownClock !== undefined) {
    const seen = publicData.parentSnapshotUpdateClocks[params.clientPublicKey];
    const expected = seen ?? 0;
    if (expected !== params.knownClock && expected !== 0) {
      fail("E102", "snapshot reports an older clock for this client than we know", true);
    }
  }

  const content = decryptAead(
    { ciphertext: message.ciphertext, nonce: message.nonce },
    aad,
    params.key,
  );

  return {
    content,
    info: {
      snapshotId: publicData.snapshotId,
      snapshotCiphertextHash: hash(message.ciphertext),
      parentSnapshotProof: publicData.parentSnapshotProof,
      updateClocks: { ...publicData.parentSnapshotUpdateClocks },
    },
  };
}

// ---------------------------------------------------------------------------
// Updates
// ---------------------------------------------------------------------------

export function createUpdate(params: {
  content: string;
  key: string;
  signer: Signer;
  publicData: Omit<UpdatePublicData, "clock">;
  clock: number;
}): UpdateMessage {
  const publicData: UpdatePublicData = { ...params.publicData, clock: params.clock };
  Object.freeze(publicData);
  const aad = canonicalizeAndToB64(publicData);
  const sealed = seal({
    content: params.content,
    aad,
    key: params.key,
    signer: params.signer,
    domain: UPDATE_DOMAIN,
  });
  return { ...sealed, publicData };
}

export function verifyAndDecryptUpdate(params: {
  message: UpdateMessage;
  key: string;
  activeSnapshotId: string;
  currentClock: number;
}): { content: Uint8Array; clock: number } {
  const { message } = params;
  const aad = canonicalizeAndToB64(message.publicData);

  const signatureOk = verifyEnvelope(
    UPDATE_DOMAIN,
    { nonce: message.nonce, ciphertext: message.ciphertext, publicData: aad },
    message.signature,
    message.publicData.pubKey,
  );
  if (!signatureOk) fail("E212", "update signature is invalid");

  if (message.publicData.refSnapshotId !== params.activeSnapshotId) {
    fail("E213", "update references another snapshot");
  }
  if (message.publicData.clock <= params.currentClock) {
    fail("E214", `replayed update clock ${message.publicData.clock}`);
  }
  if (message.publicData.clock !== params.currentClock + 1) {
    fail("E202", `update clock jumped from ${params.currentClock} to ${message.publicData.clock}`, true);
  }

  const content = decryptAead(
    { ciphertext: message.ciphertext, nonce: message.nonce },
    aad,
    params.key,
  );
  return { content, clock: message.publicData.clock };
}

export function compareUpdateClocks(
  a: UpdateClocks,
  b: UpdateClocks,
): { equal: boolean; missing: Record<string, number> } {
  const missing: Record<string, number> = {};
  for (const [key, value] of Object.entries(a)) {
    if (b[key] !== value) missing[key] = value;
  }
  for (const key of Object.keys(b)) {
    if (!(key in a)) missing[key] = 0;
  }
  return { equal: Object.keys(missing).length === 0, missing };
}

// ---------------------------------------------------------------------------
// Ephemeral (presence, cursors, agent activity)
// ---------------------------------------------------------------------------

export const MESSAGE_TYPES = {
  initialize: 1,
  proofAndRequestProof: 2,
  proof: 3,
  message: 4,
} as const;

export type MessageType = keyof typeof MESSAGE_TYPES;

export type ValidSessions = Record<string, { sessionId: string; sessionCounter: number }>;

export type EphemeralSession = { id: string; counter: number; validSessions: ValidSessions };

/**
 * Presence sessions are cheap and disposable.
 *
 * The starting counter is random rather than 0 so that an observer cannot tell
 * how long a peer has been connected, and so a fresh session cannot be replayed
 * against a previous one.
 */
export function createEphemeralSession(): EphemeralSession {
  return {
    id: generateId(),
    counter: sodium.randombytes_uniform(2_147_483_647),
    validSessions: {},
  };
}

function uint32LE(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) fail("E806", "counter is not a safe integer");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

function readUint32LE(bytes: Uint8Array): number {
  return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, true);
}

export function createEphemeralMessageProof(params: {
  remoteSessionId: string;
  currentSessionId: string;
  signer: Signer;
}): string {
  return signEnvelope(
    EPHEMERAL_PROOF_DOMAIN,
    { remoteSessionId: params.remoteSessionId, currentSessionId: params.currentSessionId },
    params.signer.privateKey,
  );
}

/** Proof messages carry the raw signature bytes, not its base64 text. */
export function ephemeralProofContent(proof: string): Uint8Array {
  return fromB64(proof);
}

/**
 * Plaintext layout: `[type 1][sessionId 24][counter 4 LE][content]`.
 *
 * The type and the session live *inside* the ciphertext: presence leaks nothing to
 * the relay, and a replayed message is rejected by the counter.
 */
export function createEphemeralMessage(params: {
  content: string | Uint8Array;
  type: MessageType;
  publicData: EphemeralPublicData;
  key: string;
  signer: Signer;
  sessionId: string;
  sessionCounter: number;
}): EphemeralMessage {
  const content =
    typeof params.content === "string" ? new TextEncoder().encode(params.content) : params.content;
  const body = new Uint8Array(1 + 24 + 4 + content.length);
  body[0] = MESSAGE_TYPES[params.type];
  body.set(fromB64(params.sessionId), 1);
  body.set(uint32LE(params.sessionCounter), 25);
  body.set(content, 29);

  const aad = canonicalizeAndToB64(params.publicData);
  const box = encryptAead(body, aad, params.key);
  const signature = signEnvelope(
    EPHEMERAL_DOMAIN,
    { nonce: box.nonce, ciphertext: box.ciphertext, publicData: aad },
    params.signer.privateKey,
  );
  return { ...box, signature, publicData: params.publicData };
}

export type EphemeralResult = {
  content?: Uint8Array;
  proof?: string;
  requestProof?: boolean;
  validSessions: ValidSessions;
  error?: string;
};

/**
 * The presence handshake. Returns a reply to send (a proof, or a proof plus a
 * request for one) and the updated session table. Every failure is non-fatal by
 * design: presence must never take a document down.
 */
export function verifyAndDecryptEphemeralMessage(params: {
  message: EphemeralMessage;
  key: string;
  docId: string;
  session: EphemeralSession;
  signer: Signer;
}): EphemeralResult {
  const { message, session } = params;
  const aad = canonicalizeAndToB64(message.publicData);
  const validSessions: ValidSessions = { ...session.validSessions };

  const signatureOk = verifyEnvelope(
    EPHEMERAL_DOMAIN,
    { nonce: message.nonce, ciphertext: message.ciphertext, publicData: aad },
    message.signature,
    message.publicData.pubKey,
  );
  if (!signatureOk) return { validSessions, error: "E308" };

  if (message.publicData.docId !== params.docId) return { validSessions, error: "E306" };

  let body: Uint8Array;
  try {
    body = decryptAead({ ciphertext: message.ciphertext, nonce: message.nonce }, aad, params.key);
  } catch {
    return { validSessions, error: "E301" };
  }

  if (body.length < 29) return { validSessions, error: "E307" };

  const type = body[0] as number;
  const sessionId = toB64(body.slice(1, 25));
  const counter = readUint32LE(body.slice(25, 29));
  const content = body.slice(29);
  const authorPublicKey = message.publicData.pubKey;
  const known = validSessions[authorPublicKey];

  if (type === MESSAGE_TYPES.initialize) {
    return {
      proof: createEphemeralMessageProof({
        remoteSessionId: sessionId,
        currentSessionId: session.id,
        signer: params.signer,
      }),
      requestProof: true,
      validSessions,
    };
  }

  if (type === MESSAGE_TYPES.proof || type === MESSAGE_TYPES.proofAndRequestProof) {
    const ok = verifyEnvelope(
      EPHEMERAL_PROOF_DOMAIN,
      { remoteSessionId: session.id, currentSessionId: sessionId },
      toB64(content),
      authorPublicKey,
    );
    if (!ok) return { validSessions, error: "E302" };

    validSessions[authorPublicKey] = { sessionId, sessionCounter: counter };
    return {
      ...(type === MESSAGE_TYPES.proofAndRequestProof
        ? {
            proof: createEphemeralMessageProof({
              remoteSessionId: sessionId,
              currentSessionId: session.id,
              signer: params.signer,
            }),
          }
        : {}),
      requestProof: false,
      validSessions,
    };
  }

  if (type === MESSAGE_TYPES.message) {
    if (!known || known.sessionId !== sessionId) {
      return {
        proof: createEphemeralMessageProof({
          remoteSessionId: sessionId,
          currentSessionId: session.id,
          signer: params.signer,
        }),
        requestProof: true,
        validSessions,
        error: "E302",
      };
    }
    if (known.sessionCounter >= counter) return { validSessions, error: "E303" };
    validSessions[authorPublicKey] = { sessionId, sessionCounter: counter };
    return { content, validSessions };
  }

  return { validSessions, error: "E305" };
}
