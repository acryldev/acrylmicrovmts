/**
 * Document chain: the share devices attached to one document.
 *
 * This is what makes a capability link revocable. A share link is a *virtual
 * device* on this chain; removing it from the chain (and forcing a new snapshot)
 * removes read access without touching any other reader.
 */

import { z } from "zod";

import { fail } from "../errors.js";
import { createChainEngine, type ChainEvent, type ChainState, type Signer } from "../chain.js";
import { verifyDevice } from "../keyring.js";

export const DOCUMENT_CHAIN_VERSION = 0;

export const DocumentShareRole = z.enum(["EDITOR", "COMMENTER", "VIEWER"]);
export type DocumentShareRole = z.infer<typeof DocumentShareRole>;

const Version = z.number().int().nonnegative();

export const CreateDocumentTransaction = z.object({
  type: z.literal("create"),
  id: z.string(),
  prevEventHash: z.null(),
  version: Version,
});

export const AddShareDeviceTransaction = z.object({
  type: z.literal("add-share-document-device"),
  signingPublicKey: z.string(),
  encryptionPublicKey: z.string(),
  encryptionPublicKeySignature: z.string(),
  role: DocumentShareRole,
  expiresAt: z.string().datetime().optional(),
  prevEventHash: z.string(),
  version: Version,
});

export const RemoveShareDeviceTransaction = z.object({
  type: z.literal("remove-share-document-device"),
  signingPublicKey: z.string(),
  prevEventHash: z.string(),
  version: Version,
});

export const DocumentTransaction = z.discriminatedUnion("type", [
  CreateDocumentTransaction,
  AddShareDeviceTransaction,
  RemoveShareDeviceTransaction,
]);

export type DocumentTransaction = z.infer<typeof DocumentTransaction>;

export type ShareDeviceInfo = {
  encryptionPublicKey: string;
  role: DocumentShareRole;
  expiresAt?: string;
};

export type DocumentChainState = ChainState & {
  id: string;
  devices: Record<string, ShareDeviceInfo>;
  removedDevices: Record<string, ShareDeviceInfo>;
};

export const documentChain = createChainEngine<DocumentTransaction, DocumentChainState>({
  ctx: "chain/document",
  version: DOCUMENT_CHAIN_VERSION,
  transaction: DocumentTransaction,
  isCreate: (tx) => tx.type === "create",

  assert: (tx, state, authors) => {
    if (tx.type === "create") {
      if (authors.length !== 1) fail("E401", "create must be signed by exactly one device");
      return;
    }
    if (state === undefined) fail("E401", "update event without a create event");

    if (tx.type === "add-share-document-device") {
      if (tx.signingPublicKey in state.devices) fail("E416", "share device already exists");
      verifyDevice({
        kind: "share-document",
        signingPublicKey: tx.signingPublicKey,
        encryptionPublicKey: tx.encryptionPublicKey,
        encryptionPublicKeySignature: tx.encryptionPublicKeySignature,
      });
      return;
    }

    if (!(tx.signingPublicKey in state.devices)) fail("E417", "share device does not exist");
  },

  apply: (tx, state) => {
    if (tx.type === "create") {
      return { id: tx.id, devices: {}, removedDevices: {} };
    }
    if (state === undefined) fail("E401", "update event without a create event");

    const next: Omit<DocumentChainState, keyof ChainState> = {
      ...state,
      devices: { ...state.devices },
      removedDevices: { ...state.removedDevices },
    };

    if (tx.type === "add-share-document-device") {
      next.devices[tx.signingPublicKey] = {
        encryptionPublicKey: tx.encryptionPublicKey,
        role: tx.role,
        ...(tx.expiresAt ? { expiresAt: tx.expiresAt } : {}),
      };
    } else {
      const info = next.devices[tx.signingPublicKey];
      if (!info) fail("E417", "share device does not exist");
      next.removedDevices[tx.signingPublicKey] = info;
      delete next.devices[tx.signingPublicKey];
    }

    return next;
  },
});

export function createDocumentChain(params: {
  signer: Signer;
  documentId: string;
}): ChainEvent<DocumentTransaction> {
  return documentChain.makeEvent(
    {
      type: "create",
      id: params.documentId,
      prevEventHash: null,
      version: DOCUMENT_CHAIN_VERSION,
    },
    [params.signer],
  );
}

export function addShareDocumentDevice(params: {
  signers: Signer[];
  prevEventHash: string;
  device: {
    signingPublicKey: string;
    encryptionPublicKey: string;
    encryptionPublicKeySignature: string;
  };
  role: DocumentShareRole;
  expiresAt?: string;
}): ChainEvent<DocumentTransaction> {
  return documentChain.makeEvent(
    {
      type: "add-share-document-device",
      signingPublicKey: params.device.signingPublicKey,
      encryptionPublicKey: params.device.encryptionPublicKey,
      encryptionPublicKeySignature: params.device.encryptionPublicKeySignature,
      role: params.role,
      ...(params.expiresAt ? { expiresAt: params.expiresAt } : {}),
      prevEventHash: params.prevEventHash,
      version: DOCUMENT_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function removeShareDocumentDevice(params: {
  signers: Signer[];
  prevEventHash: string;
  signingPublicKey: string;
}): ChainEvent<DocumentTransaction> {
  return documentChain.makeEvent(
    {
      type: "remove-share-document-device",
      signingPublicKey: params.signingPublicKey,
      prevEventHash: params.prevEventHash,
      version: DOCUMENT_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function resolveDocumentChainState(params: {
  events: unknown[];
  knownVersion?: number;
}): {
  currentState: DocumentChainState;
  statePerEvent: Record<string, DocumentChainState>;
} {
  return documentChain.resolveState({
    rawEvents: params.events,
    ...(params.knownVersion !== undefined ? { knownVersion: params.knownVersion } : {}),
  });
}
