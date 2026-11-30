/**
 * Reference sync client.
 *
 * Small and explicit on purpose: the interesting part is the *order of operations*,
 * not a state-chart library. The invariants it enforces are the ones a production
 * client must also enforce:
 *
 *   - load the active snapshot, verify it, then apply its updates in clock order
 *   - send our own updates with a strictly increasing per-writer clock
 *   - take a snapshot when the policy says so (too many updates, or the
 *     member-devices proof changed), carrying every update we have seen and a key
 *     box for every live share device
 *   - on a rotation, discard the old snapshot key and take a fresh snapshot
 *   - keep presence on a separate channel, with a session proof handshake
 *
 * Payloads are opaque strings here. A CRDT plugs in at `onContent` / `append`.
 */

import { generateId, hash, type Signer } from "../crypto.js";
import { E2EEError, fail } from "../errors.js";
import {
  compareUpdateClocks,
  createEphemeralSession,
  createEphemeralMessage,
  createInitialSnapshot,
  createSnapshot as buildSnapshot,
  createUpdate,
  ephemeralProofContent,
  verifyAndDecryptEphemeralMessage,
  verifyAndDecryptSnapshot,
  verifyAndDecryptUpdate,
  type EphemeralSession,
  type MessageType,
  type ProofChainEntry,
  type SnapshotInfo,
  type SnapshotMessage,
  type UpdateClocks,
  type UpdateMessage,
} from "./format.js";
import type { RelayConnectionStatus, RelayPort, ShareDeviceBox } from "./port.js";

export type SyncClientOptions = {
  relay: RelayPort;
  documentId: string;
  workspaceId: string;
  workspaceKeyId: string;
  /** Current snapshot key: the writer's key, not a historical one. */
  snapshotKey: string;
  signer: Signer;
  /** Derived session credential, recomputed per request in real clients. */
  authorization: string;
  /** Policy hook: called before every send with the current counters. */
  shouldSendSnapshot?: (info: {
    activeSnapshotId: string | null;
    snapshotUpdatesCount: number;
  }) => boolean;
  /** Required when the document has share links and this client writes snapshots. */
  shareDeviceBoxes?: (snapshotId: string) => ShareDeviceBox[];
  onContent?: (content: string, origin: "snapshot" | "update") => void;
  onEphemeral?: (params: {
    content: string;
    authorPublicKey: string;
    sessionId: string;
  }) => void;
  onStatus?: (status: RelayConnectionStatus) => void;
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
  sentEphemeral: number;
  presence: { sessionId: string; counter: number; peers: string[] };
};

export class SyncClient {
  private readonly options: SyncClientOptions;
  private activeSnapshot?: SnapshotMessage;
  private snapshotInfo?: SnapshotInfo;
  private proofChain: ProofChainEntry[] = [];
  private pending: string[] = [];
  private unsubscribe?: () => void;
  private unsubscribeStatus?: () => void;
  private session: EphemeralSession = createEphemeralSession();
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
      sentEphemeral: 0,
      presence: { sessionId: this.session.id, counter: this.session.counter, peers: [] },
    };
  }

  get documentId(): string {
    return this.options.documentId;
  }

  getState(): SyncState {
    return {
      ...this.state,
      clocks: { ...this.state.clocks },
      presence: { ...this.state.presence, peers: [...this.state.presence.peers] },
    };
  }

  // -- read path ----------------------------------------------------------

  /** Load or refresh the document. `delta` resumes from what we already know. */
  async load(mode: "complete" | "delta" = "complete"): Promise<void> {
    const result = await this.options.relay.getDocument({
      documentId: this.options.documentId,
      ...(this.state.activeSnapshotId ? { knownSnapshotId: this.state.activeSnapshotId } : {}),
      mode,
      authorization: this.options.authorization,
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
      ...(this.snapshotInfo
        ? { knownClock: this.snapshotInfo.updateClocks[this.options.signer.publicKey] ?? 0 }
        : {}),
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
        await this.options.relay.createUpdate({
          update: message,
          authorization: this.options.authorization,
        });
        this.state.clocks[this.options.signer.publicKey] = clock;
        this.state.snapshotUpdatesCount += 1;
        this.state.sentUpdates += 1;
      } catch (error) {
        this.report(error);
        this.pending.unshift(content);
        this.state.pending = this.pending.length;
        if ((error as E2EEError).code === "E802") {
          await this.snapshot();
          return;
        }
        // Authorization and signature failures are not transient: surface them
        // instead of retrying forever.
        if (["E801", "E403", "E404"].includes((error as E2EEError).code)) throw error;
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
   * the server refuses (E804) rather than silently forking. The clock table is
   * copied, never aliased: a later tick must not mutate stored signed data.
   */
  async snapshot(): Promise<void> {
    const content = this.pending.join("");
    this.pending = [];
    this.state.pending = 0;

    const parent = this.activeSnapshot;
    const snapshotId = generateId();
    const publicData = {
      docId: this.options.documentId,
      pubKey: this.options.signer.publicKey,
      snapshotId,
      workspaceKeyId: this.options.workspaceKeyId,
      parentSnapshotId: parent?.publicData.snapshotId ?? "",
      parentSnapshotProof: parent?.publicData.parentSnapshotProof ?? "",
      parentSnapshotUpdateClocks: { ...this.state.clocks },
    };

    const message: SnapshotMessage = parent
      ? buildSnapshot({
          content,
          key: this.options.snapshotKey,
          signer: this.options.signer,
          publicData,
          parentSnapshotCiphertextHash: hash(parent.ciphertext),
          grandParentSnapshotProof: parent.publicData.parentSnapshotProof,
        })
      : createInitialSnapshot({
          content,
          key: this.options.snapshotKey,
          signer: this.options.signer,
          docId: this.options.documentId,
          snapshotId,
          parentSnapshotUpdateClocks: { ...this.state.clocks },
          publicData: { workspaceKeyId: this.options.workspaceKeyId },
        });

    try {
      await this.options.relay.createSnapshot({
        snapshot: message,
        ...(this.options.shareDeviceBoxes
          ? { shareDeviceBoxes: this.options.shareDeviceBoxes(snapshotId) }
          : {}),
        authorization: this.options.authorization,
      });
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

  // -- presence -----------------------------------------------------------

  /**
   * Send presence. The first message from an unknown session triggers the proof
   * handshake on the receiving side, which replies with a proof of its own.
   */
  async sendEphemeral(content: string, type: MessageType = "message"): Promise<void> {
    this.session.counter += 1;
    const message = createEphemeralMessage({
      content,
      type,
      publicData: { docId: this.options.documentId, pubKey: this.options.signer.publicKey },
      key: this.options.snapshotKey,
      signer: this.options.signer,
      sessionId: this.session.id,
      sessionCounter: this.session.counter,
    });
    await this.options.relay.sendEphemeral({
      message,
      authorization: this.options.authorization,
    });
    this.state.sentEphemeral += 1;
    this.state.presence = {
      sessionId: this.session.id,
      counter: this.session.counter,
      peers: Object.keys(this.session.validSessions),
    };
  }

  private async replyProof(proof: string, requestProof: boolean): Promise<void> {
    this.session.counter += 1;
    const message = createEphemeralMessage({
      content: ephemeralProofContent(proof),
      type: requestProof ? "proofAndRequestProof" : "proof",
      publicData: { docId: this.options.documentId, pubKey: this.options.signer.publicKey },
      key: this.options.snapshotKey,
      signer: this.options.signer,
      sessionId: this.session.id,
      sessionCounter: this.session.counter,
    });
    await this.options.relay.sendEphemeral({
      message,
      authorization: this.options.authorization,
    });
    this.state.sentEphemeral += 1;
  }

  private handleEphemeral(message: Parameters<typeof verifyAndDecryptEphemeralMessage>[0]["message"]): void {
    if (message.publicData.pubKey === this.options.signer.publicKey) return;

    const result = verifyAndDecryptEphemeralMessage({
      message,
      key: this.options.snapshotKey,
      docId: this.options.documentId,
      session: this.session,
      signer: this.options.signer,
    });

    this.session = { ...this.session, validSessions: result.validSessions };
    this.state.presence = {
      sessionId: this.session.id,
      counter: this.session.counter,
      peers: Object.keys(result.validSessions),
    };

    if (result.error && result.error !== "E302" && result.error !== "E306") {
      this.report(new E2EEError(result.error as never, "ephemeral message rejected"));
    }

    if (result.content) {
      const author = message.publicData.pubKey;
      const sessionId = result.validSessions[author]?.sessionId ?? "";
      this.options.onEphemeral?.({
        content: new TextDecoder().decode(result.content),
        authorPublicKey: author,
        sessionId,
      });
    }

    if (result.proof) {
      void this.replyProof(result.proof, result.requestProof === true).catch((error) =>
        this.report(error),
      );
    }
  }

  // -- live updates -------------------------------------------------------

  private subscribe(): void {
    if (!this.unsubscribe) {
      this.unsubscribe = this.options.relay.subscribe(this.options.documentId, (event) => {
        if (event.type === "update" && event.update.publicData.pubKey !== this.options.signer.publicKey) {
          this.applyRemoteUpdate(event.update);
        }
        if (event.type === "ephemeral") this.handleEphemeral(event.message);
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

    if (!this.unsubscribeStatus && this.options.relay.onStatus) {
      this.unsubscribeStatus = this.options.relay.onStatus((status) => {
        this.options.onStatus?.(status);
        if (status === "connected" && this.state.loaded) {
          // Reconnected: catch up on whatever happened while we were away.
          void this.load("delta").catch((error) => this.report(error));
        }
      });
    }
  }

  close(): void {
    this.unsubscribe?.();
    this.unsubscribe = undefined;
    this.unsubscribeStatus?.();
    this.unsubscribeStatus = undefined;
    this.options.relay.close?.();
  }

  /**
   * Cross-check our clock table with the server's. Only available on transports
   * that expose the document record.
   */
  assertServerAgrees(serverClocks: UpdateClocks): void {
    const comparison = compareUpdateClocks(serverClocks, this.state.clocks);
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
