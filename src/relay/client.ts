/**
 * Reference sync client.
 *
 * Deliberately small and synchronous where it can be: the interesting part is the
 * *order of operations*, not a state-chart library. The invariants it enforces are
 * the ones a production client must also enforce:
 *
 *   - load the active snapshot, verify it, then apply its updates in clock order
 *   - send our own updates with a strictly increasing per-writer clock
 *   - take a snapshot when the policy says so (too many updates, or the
 *     member-devices proof changed), carrying every update we have seen
 *   - on a rotation, discard the old snapshot key and take a fresh snapshot
 *
 * Payloads are opaque strings here. A CRDT plugs in at `onContent` / `append`.
 */

import { generateId, hash, type Signer } from "../crypto.js";
import { E2EEError, fail } from "../errors.js";
import {
  compareUpdateClocks,
  createInitialSnapshot,
  createSnapshot as buildSnapshot,
  createUpdate,
  verifyAndDecryptSnapshot,
  verifyAndDecryptUpdate,
  type ProofChainEntry,
  type SnapshotInfo,
  type SnapshotMessage,
  type UpdateClocks,
  type UpdateMessage,
} from "./format.js";
import type { InMemoryRelayServer } from "./server.js";


export type SyncClientOptions = {
  relay: InMemoryRelayServer;
  documentId: string;
  workspaceId: string;
  workspaceKeyId: string;
  snapshotKey: string;
  signer: Signer;
  /** Derived session credential, recomputed per request in real clients. */
  authorization: string;
  /** Server-side authorization for this session. */
  authorize: (params: {
    documentId: string;
    action: "read" | "write-snapshot" | "write-update" | "send-ephemeral-message";
    publicKey?: string;
    authorization?: string;
  }) => boolean;
  /** Policy hook: called before every send with the current counters. */
  shouldSendSnapshot?: (info: { activeSnapshotId: string | null; snapshotUpdatesCount: number }) => boolean;
  onContent?: (content: string, origin: "snapshot" | "update") => void;
  onError?: (error: E2EEError) => void;
};

export type SyncState = {
  loaded: boolean;
  activeSnapshotId: string | null;
  snapshotUpdatesCount: number;
  clocks: UpdateClocks;
  pending: number;
  sentSnapshots: number;
  sentUpdates: number;
};

export class SyncClient {
  private readonly options: SyncClientOptions;
  private activeSnapshot?: SnapshotMessage;
  private snapshotInfo?: SnapshotInfo;
  private proofChain: ProofChainEntry[] = [];
  private pending: string[] = [];
  private unsubscribe?: () => void;
  private state: SyncState;

  constructor(options: SyncClientOptions) {
    this.options = options;
    this.state = {
      loaded: false,
      activeSnapshotId: null,
      snapshotUpdatesCount: 0,
      clocks: {},
      pending: 0,
      sentSnapshots: 0,
      sentUpdates: 0,
    };
  }

  get documentId(): string {
    return this.options.documentId;
  }

  getState(): SyncState {
    return { ...this.state, clocks: { ...this.state.clocks } };
  }

  // -- read path ----------------------------------------------------------

  /** Load or refresh the document. `delta` resumes from what we already know. */
  async load(mode: "complete" | "delta" = "complete"): Promise<void> {
    const doc = this.options.relay.document(this.options.documentId);
    if (!this.options.authorize({ documentId: doc.id, action: "read", authorization: this.options.authorization })) {
      fail("E801", "not authorized to read this document");
    }

    const result = this.options.relay.getDocument({
      documentId: this.options.documentId,
      ...(this.state.activeSnapshotId ? { knownSnapshotId: this.state.activeSnapshotId } : {}),
      ...(mode === "delta" ? { mode } : { mode }),
    });

    if (result.snapshot && result.snapshot.publicData.snapshotId !== this.state.activeSnapshotId) {
      this.acceptSnapshot(result.snapshot, result.snapshotProofChain);
    }

    for (const update of result.updates) this.applyRemoteUpdate(update);

    this.state.loaded = true;
    this.subscribe();

    if (this.pending.length > 0) await this.flush();
  }

  private acceptSnapshot(snapshot: SnapshotMessage, proofChain: ProofChainEntry[]): void {
    const verified = verifyAndDecryptSnapshot({
      message: snapshot,
      key: this.options.snapshotKey,
      docId: this.options.documentId,
      clientPublicKey: this.options.signer.publicKey,
      ...(this.snapshotInfo ? { known: this.snapshotInfo } : {}),
      ...(this.snapshotInfo ? { knownClock: this.snapshotInfo.updateClocks[this.options.signer.publicKey] ?? 0 } : {}),
      ...(proofChain.length ? { proofChain } : {}),
    });

    this.activeSnapshot = snapshot;
    this.snapshotInfo = verified.info;
    this.proofChain = proofChain;
    this.state.activeSnapshotId = snapshot.publicData.snapshotId;
    this.state.clocks = { ...snapshot.publicData.parentSnapshotUpdateClocks };
    this.state.snapshotUpdatesCount = 0;

    this.options.onContent?.(new TextDecoder().decode(verified.content), "snapshot");
  }

  private applyRemoteUpdate(update: UpdateMessage): void {
    if (update.publicData.refSnapshotId !== this.state.activeSnapshotId) return;

    const pubKey = update.publicData.pubKey;
    const currentClock = this.state.clocks[pubKey] ?? 0;
    if (update.publicData.clock <= currentClock) return; // already applied

    try {
      const verified = verifyAndDecryptUpdate({
        message: update,
        key: this.options.snapshotKey,
        activeSnapshotId: this.state.activeSnapshotId ?? "",
        currentClock,
      });
      this.state.clocks[pubKey] = verified.clock;
      this.state.snapshotUpdatesCount += 1;
      this.options.onContent?.(new TextDecoder().decode(verified.content), "update");
    } catch (error) {
      this.report(error);
    }
  }

  // -- write path ---------------------------------------------------------

  /** Queue content and send it as one update (one clock tick). */
  async append(content: string): Promise<void> {
    this.pending.push(content);
    this.state.pending = this.pending.length;
    if (this.state.loaded) await this.flush();
  }

  private async flush(): Promise<void> {
    if (!this.options.authorize({ documentId: this.options.documentId, action: "write-update", authorization: this.options.authorization })) {
      return;
    }

    while (this.pending.length > 0) {
      const content = this.pending.shift() as string;
      this.state.pending = this.pending.length;

      if (this.shouldSnapshot()) {
        // A snapshot subsumes every pending change; put it back and snapshot.
        this.pending.unshift(content);
        this.state.pending = this.pending.length;
        await this.snapshot();
        return;
      }

      const clock = (this.state.clocks[this.options.signer.publicKey] ?? 0) + 1;
      const message = createUpdate({
        content,
        key: this.options.snapshotKey,
        signer: this.options.signer,
        publicData: {
          docId: this.options.documentId,
          pubKey: this.options.signer.publicKey,
          refSnapshotId: this.state.activeSnapshotId ?? "",
        },
        clock,
      });

      try {
        this.options.relay.createUpdate({ update: message });
        this.state.clocks[this.options.signer.publicKey] = clock;
        this.state.snapshotUpdatesCount += 1;
        this.state.sentUpdates += 1;
      } catch (error) {
        this.report(error);
        this.pending.unshift(content);
        this.state.pending = this.pending.length;
        if ((error as E2EEError).code === "E802") await this.snapshot();
        return;
      }
    }
  }

  private shouldSnapshot(): boolean {
    if (this.state.activeSnapshotId === null) return true;
    return (
      this.options.shouldSendSnapshot?.({
        activeSnapshotId: this.state.activeSnapshotId,
        snapshotUpdatesCount: this.state.snapshotUpdatesCount,
      }) ?? this.state.snapshotUpdatesCount > 100
    );
  }

  /**
   * Take a snapshot from the current key and mark it on the server.
   *
   * `parentSnapshotUpdateClocks` must be exactly what the server holds, otherwise
   * the server refuses (E804) rather than silently forking.
   */
  async snapshot(): Promise<void> {
    if (!this.options.authorize({ documentId: this.options.documentId, action: "write-snapshot", authorization: this.options.authorization })) {
      return;
    }

    const content = this.pending.join("");
    this.pending = [];
    this.state.pending = 0;

    const parent = this.activeSnapshot;
    const message: SnapshotMessage = parent
      ? buildSnapshot({
          content,
          key: this.options.snapshotKey,
          signer: this.options.signer,
          publicData: {
            docId: this.options.documentId,
            pubKey: this.options.signer.publicKey,
            snapshotId: nextId(),
            workspaceKeyId: this.options.workspaceKeyId,
            parentSnapshotId: parent.publicData.snapshotId,
            parentSnapshotProof: parent.publicData.parentSnapshotProof,
            // Copy: the message must not alias live client state, or a later
            // clock bump would mutate the signed public data of a stored message.
            parentSnapshotUpdateClocks: { ...this.state.clocks },
          },
          parentSnapshotCiphertextHash: hash(parent.ciphertext),
          grandParentSnapshotProof: parent.publicData.parentSnapshotProof,
        })
      : createInitialSnapshot({
          content,
          key: this.options.snapshotKey,
          signer: this.options.signer,
          docId: this.options.documentId,
          snapshotId: nextId(),
          parentSnapshotUpdateClocks: { ...this.state.clocks },
          publicData: { workspaceKeyId: this.options.workspaceKeyId },
        });

    try {
      this.options.relay.createSnapshot({ snapshot: message });
    } catch (error) {
      this.report(error);
      throw error;
    }

    this.activeSnapshot = message;
    this.snapshotInfo = {
      snapshotId: message.publicData.snapshotId,
      snapshotCiphertextHash: hash(message.ciphertext),
      parentSnapshotProof: message.publicData.parentSnapshotProof,
      updateClocks: { ...this.state.clocks },
    };
    this.state.activeSnapshotId = message.publicData.snapshotId;
    this.state.snapshotUpdatesCount = 0;
    this.state.sentSnapshots += 1;
  }

  /** Rotate to a new snapshot key after a membership change. */
  async rotateKey(params: { snapshotKey: string; workspaceKeyId: string }): Promise<void> {
    Object.assign(this.options, params);
    await this.snapshot();
  }

  // -- live updates -------------------------------------------------------

  private subscribe(): void {
    this.unsubscribe?.();
    this.unsubscribe = this.options.relay.subscribe(this.options.documentId, (event) => {
      if (event.type === "update" && event.update.publicData.pubKey !== this.options.signer.publicKey) {
        this.applyRemoteUpdate(event.update);
      }
      if (
        event.type === "snapshot" &&
        event.snapshot.publicData.pubKey !== this.options.signer.publicKey &&
        event.snapshot.publicData.snapshotId !== this.state.activeSnapshotId
      ) {
        // A snapshot from another writer starts a new epoch; reload it.
        void this.load("delta").catch((error) => this.report(error));
      }
    });
  }

  close(): void {
    this.unsubscribe?.();
    this.unsubscribe = undefined;
  }

  /** Server-side view of how many updates a snapshot must account for. */
  serverClockSnapshot(): UpdateClocks {
    return { ...this.options.relay.document(this.options.documentId).clocks };
  }

  assertServerAgrees(): void {
    const serverClocks = this.serverClockSnapshot();
    const mine = this.state.clocks;
    const comparison = compareUpdateClocks(serverClocks, mine);
    if (!comparison.equal) {
      fail("E804", "client and server disagree about update clocks", true);
    }
  }

  private report(error: unknown): void {
    if (error instanceof E2EEError) {
      this.options.onError?.(error);
    } else {
      this.options.onError?.(new E2EEError("E200", String(error)));
    }
  }
}

function nextId(): string {
  return generateId();
}
