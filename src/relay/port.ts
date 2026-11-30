/**
 * The relay, as a client sees it.
 *
 * The in-process server and the WebSocket transport both implement this, so the
 * sync client does not care which one it talks to. Everything is async because a
 * network is; the in-memory implementation just resolves immediately.
 *
 * Authorization is *not* the client's business: the caller passes the derived
 * session credential and the server decides. That keeps one permission model
 * instead of two.
 */

import type {
  EphemeralMessage,
  ProofChainEntry,
  SnapshotMessage,
  UpdateMessage,
} from "./format.js";

export type GetDocumentResultLike = {
  snapshot?: SnapshotMessage;
  snapshotProofChain: ProofChainEntry[];
  updates: UpdateMessage[];
};

export type AccessAction =
  | "read"
  | "write-snapshot"
  | "write-update"
  | "send-ephemeral-message";

export type RelayEvent =
  | { type: "snapshot"; snapshot: SnapshotMessage }
  | { type: "update"; update: UpdateMessage }
  | { type: "ephemeral"; message: EphemeralMessage };

export type RelayConnectionStatus = "connecting" | "connected" | "reconnecting" | "closed";

/** One key box per active share device, minted when a snapshot is taken. */
export type ShareDeviceBox = {
  deviceSigningPublicKey: string;
  ciphertext: string;
  nonce: string;
};

export type GetDocumentParams = {
  documentId: string;
  knownSnapshotId?: string;
  knownSnapshotUpdateClocks?: Record<string, number>;
  mode?: "complete" | "delta";
  authorization?: string;
};

export type RelayPort = {
  getDocument(params: GetDocumentParams): Promise<GetDocumentResultLike>;

  createSnapshot(params: {
    snapshot: SnapshotMessage;
    /**
     * Required when the document has share links: the server checks that the set
     * matches exactly, so a writer cannot silently drop a reader's key box.
     */
    shareDeviceBoxes?: ShareDeviceBox[];
    authorization?: string;
  }): Promise<SnapshotMessage>;

  createUpdate(params: {
    update: UpdateMessage;
    authorization?: string;
  }): Promise<UpdateMessage>;

  sendEphemeral(params: {
    message: EphemeralMessage;
    authorization?: string;
  }): Promise<void>;

  /** Live broadcast. The sender does not receive its own message. */
  subscribe(documentId: string, listener: (event: RelayEvent) => void): () => void;

  /** Optional: current key generation, when the transport can tell us. */
  workspaceKeyId?(documentId: string): string | undefined;

  /** Optional: transport lifecycle, for reconnect handling in the client. */
  onStatus?(listener: (status: RelayConnectionStatus) => void): () => void;

  close?(): void;
};

export type { ProofChainEntry, SnapshotMessage, UpdateMessage };
