/**
 * Reference relay, in memory.
 *
 * The point of this file is not the storage: it is the *gates*. The server cannot
 * read a byte of content, but it can still enforce, structurally:
 *
 *   - signatures on every message (a client cannot use the store as a blob dump)
 *   - one active snapshot per document, and updates only against it
 *   - per-writer clocks, strictly +1 (no gaps, no replays)
 *   - the workspace-key generation (writes under a rotated key are refused)
 *   - that a new snapshot accounts for every update the server already holds
 *   - that a new snapshot carries a key box for every live share device
 *
 * A production relay swaps the Map for Postgres and keeps this file's shape.
 */

import { canonicalizeAndToB64, hash, verifyEnvelope } from "../crypto.js";
import { fail } from "../errors.js";
import {
  SNAPSHOT_DOMAIN,
  UPDATE_DOMAIN,
  compareUpdateClocks,
  type EphemeralMessage,
  type SnapshotMessage,
  type UpdateClocks,
  type UpdateMessage,
} from "./format.js";
import type {
  AccessAction,
  GetDocumentParams,
  GetDocumentResultLike,
  RelayConnectionStatus,
  RelayEvent,
  RelayPort,
  ShareDeviceBox,
} from "./port.js";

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
  /** Live capability links: the set of share-device keys allowed to read. */
  shareDevices: Set<string>;
  /** Per-snapshot key boxes, one per share device. */
  shareBoxes: Map<string, ShareDeviceBox[]>;
};

export type AuthorizeFn = (params: {
  documentId: string;
  action: AccessAction;
  publicKey?: string;
  authorization?: string;
}) => boolean;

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

export class InMemoryRelayServer implements RelayPort {
  readonly documents = new Map<string, DocumentRecord>();
  private readonly subscribers = new Map<string, Set<(event: RelayEvent) => void>>();
  private readonly statusListeners = new Set<(status: RelayConnectionStatus) => void>();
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
      shareDevices: new Set(),
      shareBoxes: new Map(),
    };
    this.documents.set(record.id, record);
    this.emitStatus("connected");
    return record;
  }

  document(documentId: string): DocumentRecord {
    const doc = this.documents.get(documentId);
    if (!doc) fail("E807", "document not found");
    return doc;
  }

  workspaceKeyId(documentId: string): string | undefined {
    return this.documents.get(documentId)?.workspaceKeyId;
  }

  /** Called after a member was removed: existing writers must re-snapshot. */
  rotateWorkspaceKey(params: { documentId: string; workspaceKeyId: string }): void {
    const doc = this.document(params.documentId);
    doc.workspaceKeyId = params.workspaceKeyId;
    doc.requiresSnapshot = true;
  }

  /** Keep the relay's expectation in sync with the control plane's links. */
  setShareDevices(documentId: string, deviceSigningPublicKeys: string[]): void {
    const doc = this.document(documentId);
    doc.shareDevices = new Set(deviceSigningPublicKeys);
  }

  snapshotKeyBoxes(documentId: string, snapshotId: string): ShareDeviceBox[] {
    return this.document(documentId).shareBoxes.get(snapshotId) ?? [];
  }

  // -- access -------------------------------------------------------------

  private requireAccess(documentId: string, action: AccessAction, authorization?: string): void {
    if (!this.authorize({ documentId, action, authorization })) {
      fail("E801", `not authorized for ${action}`, false);
    }
  }

  // -- the two write gates ------------------------------------------------

  async createSnapshot(params: {
    snapshot: SnapshotMessage;
    shareDeviceBoxes?: ShareDeviceBox[];
    authorization?: string;
  }): Promise<SnapshotMessage> {
    const { snapshot } = params;
    this.requireAccess(snapshot.publicData.docId, "write-snapshot", params.authorization);
    const doc = this.document(snapshot.publicData.docId);

    verifyMessageSignature(SNAPSHOT_DOMAIN, snapshot, canonicalizeAndToB64(snapshot.publicData));

    // Gate 1: the client must be writing under the current key generation.
    if (
      snapshot.publicData.workspaceKeyId !== undefined &&
      snapshot.publicData.workspaceKeyId !== doc.workspaceKeyId
    ) {
      fail("E802", "workspace key was rotated; a new snapshot is required", false);
    }

    // Gate 2: a snapshot is either the first one or a direct child.
    if (
      snapshot.publicData.parentSnapshotId !== "" &&
      snapshot.publicData.parentSnapshotId !== doc.activeSnapshotId
    ) {
      fail("E803", "snapshot is based on an outdated snapshot");
    }

    // Gate 3: it must account for everything the server already holds.
    if (doc.activeSnapshotId !== undefined) {
      const comparison = compareUpdateClocks(doc.clocks, snapshot.publicData.parentSnapshotUpdateClocks);
      if (!comparison.equal) fail("E804", "snapshot does not include the latest updates");
    }

    // Gate 4: every live share device must get a box, and no extras.
    const submitted = new Set((params.shareDeviceBoxes ?? []).map((box) => box.deviceSigningPublicKey));
    if (doc.shareDevices.size > 0) {
      if (submitted.size !== doc.shareDevices.size) {
        fail("E806", "snapshot must carry one key box per share device");
      }
      for (const device of doc.shareDevices) {
        if (!submitted.has(device)) fail("E806", `snapshot is missing a key box for ${device}`);
      }
    } else if (submitted.size > 0) {
      fail("E806", "snapshot carries key boxes for share devices that do not exist");
    }

    doc.snapshots.push(snapshot);
    doc.activeSnapshotId = snapshot.publicData.snapshotId;
    doc.requiresSnapshot = false;
    doc.clocks = { ...snapshot.publicData.parentSnapshotUpdateClocks };
    if (params.shareDeviceBoxes) {
      doc.shareBoxes.set(snapshot.publicData.snapshotId, params.shareDeviceBoxes);
    }

    this.emit(doc.id, { type: "snapshot", snapshot });
    return snapshot;
  }

  async createUpdate(params: {
    update: UpdateMessage;
    authorization?: string;
  }): Promise<UpdateMessage> {
    const { update } = params;
    this.requireAccess(update.publicData.docId, "write-update", params.authorization);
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

  // -- presence -----------------------------------------------------------

  async sendEphemeral(params: {
    message: EphemeralMessage;
    authorization?: string;
  }): Promise<void> {
    this.requireAccess(
      params.message.publicData.docId,
      "send-ephemeral-message",
      params.authorization,
    );
    this.emit(params.message.publicData.docId, { type: "ephemeral", message: params.message });
  }

  // -- reads --------------------------------------------------------------

  async getDocument(params: GetDocumentParams): Promise<GetDocumentResultLike> {
    this.requireAccess(params.documentId, "read", params.authorization);
    return this.load(params);
  }

  private load(params: GetDocumentParams): GetDocumentResultLike {
    const doc = this.document(params.documentId);
    const snapshot = doc.snapshots.find(
      (entry) => entry.publicData.snapshotId === doc.activeSnapshotId,
    );

    const snapshotProofChain: GetDocumentResultLike["snapshotProofChain"] = [];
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

  onStatus(listener: (status: RelayConnectionStatus) => void): () => void {
    this.statusListeners.add(listener);
    listener("connected");
    return () => this.statusListeners.delete(listener);
  }

  close(): void {
    this.emitStatus("closed");
    this.subscribers.clear();
    this.statusListeners.clear();
  }

  private emitStatus(status: RelayConnectionStatus): void {
    for (const listener of [...this.statusListeners]) listener(status);
  }

  private emit(documentId: string, event: RelayEvent): void {
    // Iterate over a copy: a listener may re-subscribe while handling the event
    // (for example a client that reloads on a new snapshot), and mutating a Set
    // during iteration would re-visit the same listener forever.
    for (const listener of [...(this.subscribers.get(documentId) ?? [])]) listener(event);
  }
}
