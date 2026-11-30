/**
 * Capability links.
 *
 * A share link is not a permission flag on a document; it is a *virtual device* on
 * the document chain plus a secret carried in the URL fragment.
 *
 *   https://app.example/s/<documentId>/<token>#key=<shareDeviceKey>
 *
 * Browsers never transmit the fragment, so the server cannot open the link even
 * though it stores everything else. Revocation is a chain event plus a key
 * rotation, not a row update.
 *
 * What the server stores per link: token, role, the secretbox-encrypted virtual
 * device, and one snapshot key box per snapshot. No plaintext, no key.
 */

import { decryptAead, encryptAead, randomBytes, toB64 } from "./crypto.js";
import { fail } from "./errors.js";
import {
  createDevice,
  decryptSnapshotKey,
  encryptSnapshotKeyForDevice,
  verifyDevice,
  type Device,
} from "./keyring.js";
import type { ShareDeviceBox } from "./relay/port.js";

export type ShareRole = "EDITOR" | "COMMENTER" | "VIEWER";

export type ShareLinkRecord = {
  token: string;
  documentId: string;
  role: ShareRole;
  deviceSigningPublicKey: string;
  /** Public halves only: the server never needs a private key. */
  deviceEncryptionPublicKey: string;
  ownerEncryptionPublicKey: string;
  deviceSecretBoxCiphertext: string;
  deviceSecretBoxNonce: string;
  /** Server-side session credential for this link; never given to the visitor. */
  websocketSessionKey: string;
};

export type ShareDeviceSecretBox = { ciphertext: string; nonce: string };

export type CreatedShareLink = {
  shareDevice: Device;
  /** Put this in the URL fragment; never store it next to the record. */
  shareDeviceKey: string;
  deviceSecretBox: ShareDeviceSecretBox;
  role: ShareRole;
};

/** Mint the virtual device and wrap it under a fresh secretbox key. */
export function createShareDevice(params: { role: ShareRole }): CreatedShareLink {
  const shareDevice = createDevice("share-document");
  const shareDeviceKey = toB64(randomBytes(32));
  const plaintext = JSON.stringify({
    kind: shareDevice.kind,
    signingPublicKey: shareDevice.signingPublicKey,
    signingPrivateKey: shareDevice.signingPrivateKey,
    encryptionPublicKey: shareDevice.encryptionPublicKey,
    encryptionPrivateKey: shareDevice.encryptionPrivateKey,
    encryptionPublicKeySignature: shareDevice.encryptionPublicKeySignature,
    createdAt: shareDevice.createdAt,
  });
  const box = encryptAead(plaintext, "share/device/v1", shareDeviceKey);
  return {
    shareDevice,
    shareDeviceKey,
    deviceSecretBox: { ciphertext: box.ciphertext, nonce: box.nonce },
    role: params.role,
  };
}

/** Open a link: recover the virtual device from the fragment key. */
export function openShareDevice(params: {
  deviceSecretBox: ShareDeviceSecretBox;
  shareDeviceKey: string;
}): Device {
  const bytes = decryptAead(
    { ciphertext: params.deviceSecretBox.ciphertext, nonce: params.deviceSecretBox.nonce },
    "share/device/v1",
    params.shareDeviceKey,
  );
  const device = JSON.parse(new TextDecoder().decode(bytes)) as Device;
  verifyDevice({
    kind: "share-document",
    signingPublicKey: device.signingPublicKey,
    encryptionPublicKey: device.encryptionPublicKey,
    encryptionPublicKeySignature: device.encryptionPublicKeySignature,
  });
  return device;
}

export function buildShareUrl(params: {
  origin: string;
  documentId: string;
  token: string;
  shareDeviceKey: string;
}): string {
  const base = params.origin.replace(/\/$/, "");
  return `${base}/s/${params.documentId}/${params.token}#key=${params.shareDeviceKey}`;
}

/** Parse a pasted link without trusting it: validates shape, extracts the parts. */
export function parseShareUrl(url: string): {
  documentId: string;
  token: string;
  shareDeviceKey: string;
} {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    fail("E806", "share link is not a valid URL");
  }
  const match = /\/s\/([^/]+)\/([^/]+)$/.exec(parsed.pathname);
  const fragment = new URLSearchParams(parsed.hash.replace(/^#/, ""));
  const shareDeviceKey = fragment.get("key");
  if (!match || !shareDeviceKey) fail("E806", "share link is missing its token or key");
  return { documentId: match[1] as string, token: match[2] as string, shareDeviceKey };
}

/**
 * One box per snapshot, minted by the owner's device for the virtual device.
 *
 * A visitor is not a member and cannot derive the snapshot key from the workspace
 * key, so every snapshot has to carry a box for every live share device.
 */
export function createShareSnapshotKeyBox(params: {
  shareDevice: Pick<Device, "signingPublicKey" | "encryptionPublicKey">;
  ownerDevice: Device;
  documentId: string;
  snapshotId: string;
  snapshotKey: string;
}): ShareDeviceBox {
  const box = encryptSnapshotKeyForDevice({
    snapshotKey: params.snapshotKey,
    documentId: params.documentId,
    snapshotId: params.snapshotId,
    receiverEncryptionPublicKey: params.shareDevice.encryptionPublicKey,
    senderEncryptionPrivateKey: params.ownerDevice.encryptionPrivateKey,
  });
  return {
    deviceSigningPublicKey: params.shareDevice.signingPublicKey,
    ciphertext: box.ciphertext,
    nonce: box.nonce,
  };
}

export function openShareSnapshotKeyBox(params: {
  box: ShareDeviceBox;
  shareDevice: Device;
  ownerEncryptionPublicKey: string;
  documentId: string;
  snapshotId: string;
}): string {
  return decryptSnapshotKey({
    box: { ciphertext: params.box.ciphertext, nonce: params.box.nonce },
    documentId: params.documentId,
    snapshotId: params.snapshotId,
    senderEncryptionPublicKey: params.ownerEncryptionPublicKey,
    receiverEncryptionPrivateKey: params.shareDevice.encryptionPrivateKey,
  });
}
