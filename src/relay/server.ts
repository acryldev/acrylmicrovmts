/**
 * Reference relay server, in memory.
 *
 * The point of this file is not the storage: it is the *gates*. The server cannot
 * read a byte of content, but it can still enforce, structurally:
 *
 *   - signatures on every message (a client cannot use the store as a blob dump)
 *   - one active snapshot per document, and updates only against it
 *   - per-writer clocks, strictly +1 (no gaps, no replays)
 *   - the workspace-key generation (writes under a rotated key are refused)
 *   - that a new snapshot accounts for every update the server already holds
 *
 * A production relay swaps the Map for Postgres and keeps this file's shape.
 */

import { canonicalizeAndToB64, hash, verifyEnvelope } from "../crypto.js";
import { fail } from "../errors.js";
import {
  SNAPSHOT_DOMAIN,
  UPDATE_DOMAIN,
  compareUpdateClocks,
  createParentSnapshotProof,
  type EphemeralMessage,
  type ProofChainEntry,
  type SnapshotMessage,
  type UpdateClocks,
  type UpdateMessage,
} from "./format.js";

export type DocumentRecord = {
  id: string;
  workspaceId: string;
  /** Current key generation. Bumped by rotation; older writes are refused. */
  workspaceKeyId: string;
  activeSnapshotId?: string;
  requiresSnapshot: boolean;
  snapshots: SnapshotMessage[];
  updates: UpdateMessage[];
  clocks: UpdateClocks;
};

export type RelayEvent =
  | { type: "snapshot"; snapshot: SnapshotMessage }
  | { type: "update"; update: UpdateMessage }
  | { type: "ephemeral"; message: EphemeralMessage };

export type AccessAction = "read" | "write-snapshot" | "write-update" | "send-ephemeral-message";

export type AuthorizeFn = (params: {
  documentId: string;
  action: AccessAction;
  publicKey?: string;
  authorization?: string;
}) => boolean;

export type GetDocumentResult = {
  snapshot?: SnapshotMessage;
  snapshotProofChain: ProofChainEntry[];
  updates: UpdateMessage[];
};

function verifyMessageSignature(
  domain: "relay/snapshot" | "relay/update",
  message: SnapshotMessage | UpdateMessage,
  aad: string,
): void {
  const ok = verifyEnvelope(
    domain,
    { nonce: message.nonce, ciphertext: message.ciphertext, publicData: aad },
    message.signature,
    message.publicData.pubKey,
  );
  if (!ok) fail(domain === SNAPSHOT_DOMAIN ? "E111" : "E212", "message signature is invalid", true);
}

export class InMemoryRelayServer {
  readonly documents = new Map<string, DocumentRecord>();
  private readonly subscribers = new Map<string, Set<(event: RelayEvent) => void>>();
  private readonly authorize: AuthorizeFn;

  constructor(params: { authorize: AuthorizeFn }) {
    this.authorize = params.authorize;
  }

  // -- storage ------------------------------------------------------------

  registerDocument(params: {
    documentId: string;
    workspaceId: string;
    workspaceKeyId: string;
  }): DocumentRecord {
    const record: DocumentRecord = {
      id: params.documentId,
      workspaceId: params.workspaceId,
      workspaceKeyId: params.workspaceKeyId,
      requiresSnapshot: false,
      snapshots: [],
      updates: [],
      clocks: {},
    };
    this.documents.set(record.id, record);
    return record;
  }

  document(documentId: string): DocumentRecord {
    const doc = this.documents.get(documentId);
    if (!doc) fail("E807", "document not found");
    return doc;
  }

  /** Called after a member was removed: existing writers must re-snapshot. */
  rotateWorkspaceKey(params: { documentId: string; workspaceKeyId: string }): void {
    const doc = this.document(params.documentId);
    doc.workspaceKeyId = params.workspaceKeyId;
    doc.requiresSnapshot = true;
  }

  // -- the two write gates ------------------------------------------------

  createSnapshot(params: { snapshot: SnapshotMessage }): SnapshotMessage {
    const { snapshot } = params;
    const doc = this.document(snapshot.publicData.docId);

    verifyMessageSignature(SNAPSHOT_DOMAIN, snapshot, canonicalizeAndToB64(snapshot.publicData));

    // Gate 1: the client must be writing under the current key generation.
    if (snapshot.publicData.workspaceKeyId !== undefined &&
        snapshot.publicData.workspaceKeyId !== doc.workspaceKeyId) {
      fail("E802", "workspace key was rotated; a new snapshot is required", false);
    }

    // Gate 2: a snapshot is either the first one or a direct child.
    if (snapshot.publicData.parentSnapshotId !== "" &&
        snapshot.publicData.parentSnapshotId !== doc.activeSnapshotId) {
      fail("E803", "snapshot is based on an outdated snapshot");
    }

    // Gate 3: it must account for everything the server already holds.
    if (doc.activeSnapshotId !== undefined) {
      const comparison = compareUpdateClocks(doc.clocks, snapshot.publicData.parentSnapshotUpdateClocks);
      if (!comparison.equal) fail("E804", "snapshot does not include the latest updates");
    }

    doc.snapshots.push(snapshot);
    doc.activeSnapshotId = snapshot.publicData.snapshotId;
    doc.requiresSnapshot = false;
    doc.clocks = { ...snapshot.publicData.parentSnapshotUpdateClocks };

    this.emit(doc.id, { type: "snapshot", snapshot });
    return snapshot;
  }

  createUpdate(params: { update: UpdateMessage }): UpdateMessage {
    const { update } = params;
    const doc = this.document(update.publicData.docId);

    verifyMessageSignature(UPDATE_DOMAIN, update, canonicalizeAndToB64(update.publicData));

    if (doc.requiresSnapshot) {
      fail("E802", "workspace key was rotated; a new snapshot is required");
    }
    if (update.publicData.refSnapshotId !== doc.activeSnapshotId) {
      fail("E803", "update references an outdated snapshot");
    }

    // `clocks[writer]` counts how many updates that writer has had accepted.
    // The next acceptable value is therefore count + 1, which is also what the
    // client derives from the snapshot's clock table.
    const seen = doc.clocks[update.publicData.pubKey] ?? 0;
    const expected = seen + 1;
    if (update.publicData.clock !== expected) {
      fail("E805", `update clock ${update.publicData.clock} does not follow ${expected}`);
    }

    doc.updates.push(update);
    doc.clocks[update.publicData.pubKey] = update.publicData.clock;

    this.emit(doc.id, { type: "update", update });
    return update;
  }

  // -- the two read gates -------------------------------------------------

  getDocument(params: {
    documentId: string;
    knownSnapshotId?: string;
    knownSnapshotUpdateClocks?: UpdateClocks;
    mode?: "complete" | "delta";
  }): GetDocumentResult {
    const doc = this.document(params.documentId);
    const snapshot = doc.snapshots.find((entry) => entry.publicData.snapshotId === doc.activeSnapshotId);

    const snapshotProofChain: ProofChainEntry[] = [];
    if (snapshot && params.knownSnapshotId) {
      const from = doc.snapshots.findIndex(
        (entry) => entry.publicData.snapshotId === params.knownSnapshotId,
      );
      if (from >= 0) {
        for (const entry of doc.snapshots.slice(from + 1)) {
          snapshotProofChain.push({
            snapshotId: entry.publicData.snapshotId,
            snapshotCiphertextHash: hash(entry.ciphertext),
            parentSnapshotProof: entry.publicData.parentSnapshotProof,
          });
        }
      }
    }

    const updates = doc.updates.filter(
      (entry) => entry.publicData.refSnapshotId === snapshot?.publicData.snapshotId,
    );

    return {
      ...(snapshot ? { snapshot } : {}),
      snapshotProofChain,
      updates,
    };
  }

  hasAccess(params: {
    documentId: string;
    action: AccessAction;
    publicKey?: string;
    authorization?: string;
  }): boolean {
    return this.authorize(params);
  }

  /** Present for API parity; a production relay implements the filter per session. */
  hasBroadcastAccess(params: { documentId: string; authorizations: string[] }): boolean[] {
    return params.authorizations.map(() => true);
  }

  // -- broadcast ----------------------------------------------------------

  subscribe(documentId: string, listener: (event: RelayEvent) => void): () => void {
    const set = this.subscribers.get(documentId) ?? new Set();
    set.add(listener);
    this.subscribers.set(documentId, set);
    return () => set.delete(listener);
  }

  private emit(documentId: string, event: RelayEvent): void {
    // Iterate over a copy: a listener may re-subscribe while handling the event
    // (for example a client that reloads on a new snapshot), and mutating a Set
    // during iteration would re-visit the same listener forever.
    for (const listener of [...(this.subscribers.get(documentId) ?? [])]) listener(event);
  }
}
