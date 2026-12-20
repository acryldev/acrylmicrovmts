/**
 * Keys. Everything that turns one secret into many, and everything that wraps a
 * key for somebody else.
 *
 * Two ideas in here carry most of the design:
 *
 *   1. **Derive, don't distribute.** Only one secret per device is ever wrapped
 *      (the workspace key). Every other key — folder, snapshot, title, comment —
 *      is derived along a *trace* that is published as plain metadata. Anyone who
 *      can unwrap the workspace key can replay the trace (docs/operators/key-hierarchy.md).
 *
 *   2. **A box names its own contents.** The decrypted key-box plaintext begins
 *      with a domain byte, a version byte and the two ids it was minted for, and
 *      every one of them is checked after decryption. libsodium already
 *      authenticates the box; these bytes prove *which* box the server handed us.
 */

import {
  MAIN_DEVICE_SUBKEY_ID,
  VAULT_SUBKEY_ID,
  boxDecrypt,
  boxEncrypt,
  canonicalizeAndToB64,
  concatBytes,
  createSubkeyId,
  decryptAead,
  encryptAead,
  fromB64,
  generateId,
  kdf,
  randomBytes,
  sha256Bytes,
  sodium,
  signEnvelope,
  toB64,
  verifyEnvelope,
  type AeadBox,
  type Box,
  type KeyDerivationContext,
} from "./crypto.js";
import { fail } from "./errors.js";

export const ID_BYTES = 24;
export const KEY_BYTES = 32;

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

export type DeviceKind = "user" | "share-document";

export type DeviceKeys = {
  /** Ed25519 — identity, signs chain events. */
  signingPublicKey: string;
  signingPrivateKey: string;
  /** X25519 — key receipt, receives wrapped keys. */
  encryptionPublicKey: string;
  encryptionPrivateKey: string;
  /** Binds the encryption key to the signing key so a server cannot swap it. */
  encryptionPublicKeySignature: string;
};

export type Device = DeviceKeys & { kind: DeviceKind; createdAt: string };

export function createDevice(kind: DeviceKind): Device {
  const signing = signKeypair();
  const encryption = boxKeypair();
  const encryptionPublicKeySignature = signEnvelope(
    "key/device-bind",
    { encryptionPublicKey: encryption.publicKey, kind },
    signing.privateKey,
  );
  return {
    kind,
    signingPublicKey: signing.publicKey,
    signingPrivateKey: signing.privateKey,
    encryptionPublicKey: encryption.publicKey,
    encryptionPrivateKey: encryption.privateKey,
    encryptionPublicKeySignature,
    createdAt: new Date().toISOString(),
  };
}

function signKeypair(): { publicKey: string; privateKey: string } {
  const pair = sodium.crypto_sign_keypair();
  return { publicKey: toB64(pair.publicKey), privateKey: toB64(pair.privateKey) };
}

function boxKeypair(): { publicKey: string; privateKey: string } {
  const pair = sodium.crypto_box_keypair();
  return { publicKey: toB64(pair.publicKey), privateKey: toB64(pair.privateKey) };
}

export function verifyDevice(params: {
  kind: DeviceKind;
  signingPublicKey: string;
  encryptionPublicKey: string;
  encryptionPublicKeySignature: string;
}): void {
  const ok = verifyEnvelope(
    "key/device-bind",
    { encryptionPublicKey: params.encryptionPublicKey, kind: params.kind },
    params.encryptionPublicKeySignature,
    params.signingPublicKey,
  );
  if (!ok) fail("E505", "device encryptionPublicKey signature is invalid");
}

// ---------------------------------------------------------------------------
// Main-device envelope
// ---------------------------------------------------------------------------

/**
 * The one secret the whole account hangs on.
 *
 *   KEK = HKDF(exportKey, info="m_device", salt = 16 zero bytes)
 *   ciphertext = secretbox(JSON(device), nonce, KEK)
 *
 * The fixed salt is deliberate: the same password on a new device must derive
 * the same KEK. The server stores only `{ciphertext, nonce}`.
 */
export function createAndEncryptMainDevice(exportKey: string): {
  device: Device;
  ciphertext: string;
  nonce: string;
} {
  const device = createDevice("user");
  const { key: kek } = kdf(exportKey, "m_device", MAIN_DEVICE_SUBKEY_ID);
  const plaintext = JSON.stringify({
    kind: device.kind,
    signingPublicKey: device.signingPublicKey,
    signingPrivateKey: device.signingPrivateKey,
    encryptionPublicKey: device.encryptionPublicKey,
    encryptionPrivateKey: device.encryptionPrivateKey,
    encryptionPublicKeySignature: device.encryptionPublicKeySignature,
    createdAt: device.createdAt,
  });
  const box = encryptAead(plaintext, "m_device/v1", kek);
  return { device, ciphertext: box.ciphertext, nonce: box.nonce };
}

export function decryptMainDevice(params: {
  ciphertext: string;
  nonce: string;
  exportKey: string;
}): Device {
  const { key: kek } = kdf(params.exportKey, "m_device", MAIN_DEVICE_SUBKEY_ID);
  const bytes = decryptAead(
    { ciphertext: params.ciphertext, nonce: params.nonce },
    "m_device/v1",
    kek,
  );
  return JSON.parse(new TextDecoder().decode(bytes)) as Device;
}

// ---------------------------------------------------------------------------
// Workspace keys
// ---------------------------------------------------------------------------

const WORKSPACE_BOX_DOMAIN = 0;
const WORKSPACE_BOX_VERSION = 0;
const SNAPSHOT_BOX_DOMAIN = 1;
const SNAPSHOT_BOX_VERSION = 0;

export function createWorkspaceKey(): string {
  return toB64(randomBytes(KEY_BYTES));
}

export type KeyBox = { ciphertext: string; nonce: string };

function idBytes(value: string, field: string): Uint8Array {
  const bytes = fromB64(value);
  if (bytes.length !== ID_BYTES) fail("E806", `${field} must be ${ID_BYTES} bytes`);
  return bytes;
}

/**
 * Plaintext, exactly 82 bytes (docs/operators/protocol.md §6):
 *
 *   [domain 0x00][version 0x00][workspaceId 24][workspaceKeyId 24][key 32]
 */
export function encryptWorkspaceKeyForDevice(params: {
  workspaceKey: string;
  workspaceId: string;
  workspaceKeyId: string;
  receiverEncryptionPublicKey: string;
  senderEncryptionPrivateKey: string;
  nonce?: Uint8Array;
}): KeyBox {
  const plaintext = concatBytes(
    new Uint8Array([WORKSPACE_BOX_DOMAIN, WORKSPACE_BOX_VERSION]),
    idBytes(params.workspaceId, "workspaceId"),
    idBytes(params.workspaceKeyId, "workspaceKeyId"),
    fromB64(params.workspaceKey),
  );
  return boxEncrypt(
    plaintext,
    params.receiverEncryptionPublicKey,
    params.senderEncryptionPrivateKey,
    params.nonce,
  );
}

export function decryptWorkspaceKey(params: {
  box: KeyBox;
  workspaceId: string;
  workspaceKeyId: string;
  senderEncryptionPublicKey: string;
  receiverEncryptionPrivateKey: string;
}): string {
  const plaintext = boxDecrypt(
    params.box,
    params.senderEncryptionPublicKey,
    params.receiverEncryptionPrivateKey,
  );

  if (plaintext[0] !== WORKSPACE_BOX_DOMAIN) {
    fail("E501", "workspace key box: wrong domain context", true);
  }
  if (plaintext[1] !== WORKSPACE_BOX_VERSION) {
    fail("E502", "workspace key box: wrong version", true);
  }
  const workspaceId = plaintext.slice(2, 2 + ID_BYTES);
  if (toB64(workspaceId) !== params.workspaceId) {
    fail("E503", "workspace key box was minted for another workspace", true);
  }
  const workspaceKeyId = plaintext.slice(2 + ID_BYTES, 2 + ID_BYTES * 2);
  if (toB64(workspaceKeyId) !== params.workspaceKeyId) {
    fail("E504", "workspace key box was minted for another rotation", true);
  }
  const key = plaintext.slice(2 + ID_BYTES * 2);
  if (key.length !== KEY_BYTES) fail("E505", "workspace key box: wrong key length", true);
  return toB64(key);
}

export function createAndEncryptWorkspaceKeyForDevice(params: {
  workspaceId: string;
  workspaceKeyId: string;
  receiverEncryptionPublicKey: string;
  senderEncryptionPrivateKey: string;
  nonce?: Uint8Array;
}): { workspaceKey: string } & KeyBox {
  const workspaceKey = createWorkspaceKey();
  const box = encryptWorkspaceKeyForDevice({ ...params, workspaceKey });
  return { workspaceKey, ...box };
}

// ---------------------------------------------------------------------------
// Snapshot key boxes (capability links)
// ---------------------------------------------------------------------------

/**
 * Plaintext, exactly 82 bytes, and deliberately ordered differently from the
 * workspace box: `[0x01][0x00][documentId 24][snapshotId 24][key 32]`.
 */
export function encryptSnapshotKeyForDevice(params: {
  snapshotKey: string;
  documentId: string;
  snapshotId: string;
  receiverEncryptionPublicKey: string;
  senderEncryptionPrivateKey: string;
  nonce?: Uint8Array;
}): KeyBox {
  const plaintext = concatBytes(
    new Uint8Array([SNAPSHOT_BOX_DOMAIN, SNAPSHOT_BOX_VERSION]),
    idBytes(params.documentId, "documentId"),
    idBytes(params.snapshotId, "snapshotId"),
    fromB64(params.snapshotKey),
  );
  return boxEncrypt(
    plaintext,
    params.receiverEncryptionPublicKey,
    params.senderEncryptionPrivateKey,
    params.nonce,
  );
}

export function decryptSnapshotKey(params: {
  box: KeyBox;
  documentId: string;
  snapshotId: string;
  senderEncryptionPublicKey: string;
  receiverEncryptionPrivateKey: string;
}): string {
  const plaintext = boxDecrypt(
    params.box,
    params.senderEncryptionPublicKey,
    params.receiverEncryptionPrivateKey,
  );
  if (plaintext[0] !== SNAPSHOT_BOX_DOMAIN) fail("E505", "snapshot key box: wrong domain", true);
  if (plaintext[1] !== SNAPSHOT_BOX_VERSION) fail("E505", "snapshot key box: wrong version", true);
  const documentId = plaintext.slice(2, 2 + ID_BYTES);
  if (toB64(documentId) !== params.documentId) fail("E505", "snapshot key box: wrong document");
  const snapshotId = plaintext.slice(2 + ID_BYTES, 2 + ID_BYTES * 2);
  if (toB64(snapshotId) !== params.snapshotId) fail("E505", "snapshot key box: wrong snapshot");
  const key = plaintext.slice(2 + ID_BYTES * 2);
  if (key.length !== KEY_BYTES) fail("E505", "snapshot key box: wrong key length");
  return toB64(key);
}

// ---------------------------------------------------------------------------
// Derivation trace
// ---------------------------------------------------------------------------

export type TraceEntry = {
  entryId: string;
  subkeyId: string;
  parentId: string | null;
  context: KeyDerivationContext;
};

export type KeyDerivationTrace = { workspaceKeyId: string; trace: TraceEntry[] };
export type KeyDerivationTraceWithKeys = {
  workspaceKeyId: string;
  trace: (TraceEntry & { key: string })[];
};

/** Derive a child key with a fresh subkey id and produce the trace entry for it. */
export function deriveNext(
  parentKey: string,
  context: KeyDerivationContext,
  entryId: string = generateId(),
  parentId: string | null = null,
): { key: string; entry: TraceEntry } {
  const { key, subkeyId } = kdf(parentKey, context);
  return { key, entry: { entryId, subkeyId, parentId, context } };
}

/** Re-derive a child key for a known trace entry. Deterministic. */
export function deriveFrom(
  parentKey: string,
  entry: Pick<TraceEntry, "context" | "subkeyId">,
): string {
  return kdf(parentKey, entry.context, entry.subkeyId).key;
}

/**
 * Unwrap the workspace key for `activeDevice`, then replay the trace.
 *
 * Resolution is by `entryId`, never by array position: the reference
 * implementation reads `trace[len-2]` in one function and `trace[len-1]` in
 * another, which is stable only as long as nobody appends to the trace.
 */
export function deriveKeysFromKeyDerivationTrace(params: {
  trace: KeyDerivationTrace;
  workspaceId: string;
  workspaceKeyBox: KeyBox & { creatorEncryptionPublicKey: string };
  activeDevice: DeviceKeys;
}): KeyDerivationTraceWithKeys {
  const workspaceKey = decryptWorkspaceKey({
    box: params.workspaceKeyBox,
    workspaceId: params.workspaceId,
    workspaceKeyId: params.trace.workspaceKeyId,
    senderEncryptionPublicKey: params.workspaceKeyBox.creatorEncryptionPublicKey,
    receiverEncryptionPrivateKey: params.activeDevice.encryptionPrivateKey,
  });

  const byId = new Map<string, string>();
  const resolved: (TraceEntry & { key: string })[] = [];

  for (const entry of params.trace.trace) {
    const parentKey = entry.parentId === null ? workspaceKey : byId.get(entry.parentId);
    if (parentKey === undefined) {
      fail("E506", `trace entry ${entry.entryId} references an unresolved parent`);
    }
    const key = deriveFrom(parentKey, entry);
    byId.set(entry.entryId, key);
    resolved.push({ ...entry, key });
  }

  return { workspaceKeyId: params.trace.workspaceKeyId, trace: resolved };
}

/** Build a trace chain from the workspace key: e.g. folder → snapshot → title. */
export function buildTrace(params: {
  workspaceKeyId: string;
  workspaceKey: string;
  steps: { context: KeyDerivationContext; entryId?: string }[];
}): { trace: KeyDerivationTrace; key: string; entryIds: string[] } {
  const trace: TraceEntry[] = [];
  const entryIds: string[] = [];
  let parentKey = params.workspaceKey;
  let parentId: string | null = null;

  for (const step of params.steps) {
    const entryId = step.entryId ?? generateId();
    const derived = deriveNext(parentKey, step.context, entryId, parentId);
    trace.push(derived.entry);
    entryIds.push(entryId);
    parentKey = derived.key;
    parentId = entryId;
  }

  return { trace: { workspaceKeyId: params.workspaceKeyId, trace }, key: parentKey, entryIds };
}

// ---------------------------------------------------------------------------
// Vault: the product feature built on all of the above
// ---------------------------------------------------------------------------

/** AAD for a secret. Every component is checked implicitly by the AEAD tag. */
export type SecretMeta = {
  tenantId: string;
  scope: string;
  contentType: string;
};

function secretSubkeyId(secretId: string, version: number): string {
  return toB64(sha256Bytes(`${secretId}:${version}`).slice(0, 16));
}

function secretAad(secretId: string, version: number, meta: SecretMeta): string {
  return canonicalizeAndToB64({
    v: 1,
    purpose: "vault/secret",
    tenantId: meta.tenantId,
    scope: meta.scope,
    contentType: meta.contentType,
    secretId,
    version,
  });
}

export function createVaultMasterKey(): string {
  return toB64(randomBytes(KEY_BYTES));
}

/** The KEK is derived from `exportKey`; the master key is only ever wrapped. */
export function deriveVaultKek(exportKey: string): string {
  return kdf(exportKey, "vault", VAULT_SUBKEY_ID).key;
}

export function wrapMasterKey(params: { masterKey: string; kek: string }): AeadBox {
  return encryptAead(params.masterKey, "vault/mk/v1", params.kek);
}

export function unwrapMasterKey(params: { box: AeadBox; kek: string }): string {
  const bytes = decryptAead(params.box, "vault/mk/v1", params.kek);
  const masterKey = new TextDecoder().decode(bytes);
  if (fromB64(masterKey).length !== KEY_BYTES) fail("E701", "unwrapped master key is malformed");
  return masterKey;
}

export function deriveSecretKey(params: {
  masterKey: string;
  secretId: string;
  version: number;
}): string {
  return kdf(params.masterKey, "vault", secretSubkeyId(params.secretId, params.version)).key;
}

export function encryptSecret(params: {
  plaintext: string;
  masterKey: string;
  secretId: string;
  version: number;
  meta: SecretMeta;
}): AeadBox {
  const key = deriveSecretKey(params);
  return encryptAead(params.plaintext, secretAad(params.secretId, params.version, params.meta), key);
}

export function decryptSecret(params: {
  box: AeadBox;
  masterKey: string;
  secretId: string;
  version: number;
  meta: SecretMeta;
}): string {
  const key = deriveSecretKey(params);
  const bytes = decryptAead(
    params.box,
    secretAad(params.secretId, params.version, params.meta),
    key,
  );
  return new TextDecoder().decode(bytes);
}

// ---- recovery ----

/**
 * A recovery key is 32 random bytes, shown once.
 *
 * Losing the password without this is data loss, by design: the server cannot
 * reset a password it never knew.
 */
export function createRecoveryKey(): string {
  return toB64(randomBytes(KEY_BYTES));
}

export function createRecoveryLockbox(params: {
  masterKey: string;
  recoveryKey: string;
}): AeadBox {
  const key = kdf(params.recoveryKey, "vault", VAULT_SUBKEY_ID).key;
  return encryptAead(params.masterKey, "vault/recovery/v1", key);
}

export function openRecoveryLockbox(params: {
  box: AeadBox;
  recoveryKey: string;
}): string {
  const key = kdf(params.recoveryKey, "vault", VAULT_SUBKEY_ID).key;
  const bytes = decryptAead(params.box, "vault/recovery/v1", key);
  const masterKey = new TextDecoder().decode(bytes);
  if (fromB64(masterKey).length !== KEY_BYTES) fail("E701", "recovery lockbox is malformed");
  return masterKey;
}

// ---- device wrapper (web reload / new device without the password) ----

/** Self-box the master key to this device, so a reload does not need the KEK. */
export function createDeviceWrapper(params: {
  masterKey: string;
  deviceEncryptionPublicKey: string;
  deviceEncryptionPrivateKey: string;
}): Box {
  return boxEncrypt(
    fromB64(params.masterKey),
    params.deviceEncryptionPublicKey,
    params.deviceEncryptionPrivateKey,
  );
}

export function openDeviceWrapper(params: {
  box: Box;
  deviceEncryptionPublicKey: string;
  deviceEncryptionPrivateKey: string;
}): string {
  const bytes = boxDecrypt(
    params.box,
    params.deviceEncryptionPublicKey,
    params.deviceEncryptionPrivateKey,
  );
  return toB64(bytes);
}

// ---------------------------------------------------------------------------
// Content helpers
// ---------------------------------------------------------------------------

export type SealedContent = { ciphertext: string; nonce: string; signature: string };

/** Encrypt with a derived key, then sign the envelope with the author's device. */
export function sealContent(params: {
  plaintext: string;
  key: string;
  aad: string;
  signingPrivateKey: string;
  domain: "doc/title" | "doc/folder" | "doc/comment";
}): SealedContent {
  const box = encryptAead(params.plaintext, params.aad, params.key);
  const signature = signEnvelope(
    params.domain,
    { ciphertext: box.ciphertext, nonce: box.nonce, aad: params.aad },
    params.signingPrivateKey,
  );
  return { ciphertext: box.ciphertext, nonce: box.nonce, signature };
}

export function openContent(params: {
  sealed: SealedContent;
  key: string;
  aad: string;
  signingPublicKey: string;
  domain: "doc/title" | "doc/folder" | "doc/comment";
}): string {
  const ok = verifyEnvelope(
    params.domain,
    { ciphertext: params.sealed.ciphertext, nonce: params.sealed.nonce, aad: params.aad },
    params.sealed.signature,
    params.signingPublicKey,
  );
  if (!ok) fail("E505", "content signature is invalid", true);
  const bytes = decryptAead(
    { ciphertext: params.sealed.ciphertext, nonce: params.sealed.nonce },
    params.aad,
    params.key,
  );
  return new TextDecoder().decode(bytes);
}
