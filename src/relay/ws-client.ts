/**
 * WebSocket transport for the relay, as a `RelayPort`.
 *
 * Adds what a real network needs: request ids, a timeout per request, and
 * reconnect with backoff. It does not add any protocol logic — the frames carry
 * the same signed messages the in-process version carries.
 *
 * On reconnect the port reports `connected`; the sync client reacts by reloading
 * deltas, which is also how a client that slept through a snapshot catches up.
 */

import { WebSocket } from "ws";

import { E2EEError } from "../errors.js";
import type {
  GetDocumentParams,
  GetDocumentResultLike,
  RelayConnectionStatus,
  RelayEvent,
  RelayPort,
  ShareDeviceBox,
} from "./port.js";
import type {
  EphemeralMessage,
  ProofChainEntry,
  SnapshotMessage,
  UpdateMessage,
} from "./format.js";
import type { ClientFrame, ServerFrame } from "./ws-protocol.js";

export type WsRelayOptions = {
  url: string;
  documentId: string;
  /** Derived session credential; recomputed per request in a real client. */
  authorization: string;
  reconnect?: boolean;
  reconnectBaseMs?: number;
  requestTimeoutMs?: number;
};

type Pending = {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
};

export class WsRelayPort implements RelayPort {
  private readonly options: WsRelayOptions;
  private socket?: WebSocket;
  private opening?: Promise<void>;
  private readonly pending = new Map<string, Pending>();
  private readonly subscribers = new Set<(event: RelayEvent) => void>();
  private readonly statusListeners = new Set<(status: RelayConnectionStatus) => void>();
  private retries = 0;
  private closed = false;
  private nextId = 0;
  private status: RelayConnectionStatus = "closed";

  constructor(options: WsRelayOptions) {
    this.options = options;
  }

  // -- connection ---------------------------------------------------------

  connect(): Promise<void> {
    if (this.socket?.readyState === WebSocket.OPEN) return Promise.resolve();
    if (!this.opening) this.opening = this.open();
    return this.opening;
  }

  private open(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      this.setStatus(this.retries === 0 ? "connecting" : "reconnecting");
      const socket = new WebSocket(this.options.url);

      const onOpen = () => {
        this.socket = socket;
        this.retries = 0;
        this.setStatus("connected");
        resolve();
      };
      const onError = (error: Error) => {
        if (!this.socket) reject(error);
      };

      socket.once("open", onOpen);
      socket.on("error", onError);
      socket.on("message", (raw) => this.onFrame(raw.toString()));
      socket.on("close", () => {
        this.socket = undefined;
        this.opening = undefined;
        this.failPending(new E2EEError("E200", "relay connection closed"));
        if (this.closed || this.options.reconnect === false) {
          this.setStatus("closed");
          return;
        }
        this.scheduleReconnect();
      });
    });
  }

  private scheduleReconnect(): void {
    this.setStatus("reconnecting");
    const base = this.options.reconnectBaseMs ?? 200;
    const delay = Math.min(5000, base * 1.6 ** this.retries);
    this.retries += 1;
    setTimeout(() => {
      if (!this.closed) void this.connect().catch(() => undefined);
    }, delay);
  }

  private setStatus(status: RelayConnectionStatus): void {
    this.status = status;
    for (const listener of [...this.statusListeners]) listener(status);
  }

  getStatus(): RelayConnectionStatus {
    return this.status;
  }

  // -- frames -------------------------------------------------------------

  private onFrame(raw: string): void {
    let frame: ServerFrame;
    try {
      frame = JSON.parse(raw) as ServerFrame;
    } catch {
      return;
    }

    if (frame.type === "document" || frame.type === "acked") {
      const pending = this.pending.get(frame.id);
      if (!pending) return;
      this.pending.delete(frame.id);
      clearTimeout(pending.timer);
      pending.resolve(frame.type === "document" ? frame : undefined);
      return;
    }

    if (frame.type === "error") {
      const error = new E2EEError(frame.code as never, frame.message);
      if (frame.id) {
        const pending = this.pending.get(frame.id);
        if (pending) {
          this.pending.delete(frame.id);
          clearTimeout(pending.timer);
          pending.reject(error);
        }
      }
      return;
    }

    const event = this.toEvent(frame);
    if (!event) return;
    for (const subscriber of [...this.subscribers]) subscriber(event);
  }

  private toEvent(frame: ServerFrame): RelayEvent | undefined {
    if (frame.type === "snapshot") return { type: "snapshot", snapshot: frame.snapshot };
    if (frame.type === "update") return { type: "update", update: frame.update };
    if (frame.type === "ephemeral") return { type: "ephemeral", message: frame.message };
    return undefined;
  }

  private request<T>(frame: Record<string, unknown> & { type: ClientFrame["type"] }): Promise<T> {
    return this.connect().then(
      () =>
        new Promise<T>((resolve, reject) => {
          const id = `r${(this.nextId += 1)}`;
          const timeoutMs = this.options.requestTimeoutMs ?? 10_000;
          const timer = setTimeout(() => {
            this.pending.delete(id);
            reject(new E2EEError("E200", `relay request ${frame.type} timed out`));
          }, timeoutMs);
          this.pending.set(id, {
            resolve: (value) => resolve(value as T),
            reject,
            timer,
          });
          this.socket?.send(JSON.stringify({ ...frame, id, authorization: this.options.authorization }));
        }),
    );
  }

  private failPending(error: Error): void {
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      this.pending.delete(id);
      pending.reject(error);
    }
  }

  // -- RelayPort ----------------------------------------------------------

  async getDocument(params: GetDocumentParams): Promise<GetDocumentResultLike> {
    const frame = await this.request<{
      snapshot?: SnapshotMessage;
      snapshotProofChain: ProofChainEntry[];
      updates: UpdateMessage[];
    }>({
      type: "get-document",
      documentId: params.documentId,
      ...(params.knownSnapshotId ? { knownSnapshotId: params.knownSnapshotId } : {}),
      ...(params.mode ? { mode: params.mode } : {}),
    });
    return {
      ...(frame.snapshot ? { snapshot: frame.snapshot } : {}),
      snapshotProofChain: frame.snapshotProofChain,
      updates: frame.updates,
    };
  }

  async createSnapshot(params: {
    snapshot: SnapshotMessage;
    shareDeviceBoxes?: ShareDeviceBox[];
    authorization?: string;
  }): Promise<SnapshotMessage> {
    await this.request({
      type: "snapshot",
      message: params.snapshot,
      ...(params.shareDeviceBoxes ? { shareDeviceBoxes: params.shareDeviceBoxes } : {}),
    });
    return params.snapshot;
  }

  async createUpdate(params: { update: UpdateMessage; authorization?: string }): Promise<UpdateMessage> {
    await this.request({ type: "update", message: params.update });
    return params.update;
  }

  async sendEphemeral(params: {
    message: EphemeralMessage;
    authorization?: string;
  }): Promise<void> {
    await this.request({ type: "ephemeral", message: params.message });
  }

  subscribe(_documentId: string, listener: (event: RelayEvent) => void): () => void {
    this.subscribers.add(listener);
    void this.connect().catch(() => undefined);
    return () => this.subscribers.delete(listener);
  }

  onStatus(listener: (status: RelayConnectionStatus) => void): () => void {
    this.statusListeners.add(listener);
    listener(this.status);
    return () => this.statusListeners.delete(listener);
  }

  close(): void {
    this.closed = true;
    this.failPending(new E2EEError("E200", "relay port closed"));
    this.socket?.close();
    this.socket = undefined;
    this.setStatus("closed");
  }
}

/** Convenience factory. */
export function connectRelay(options: WsRelayOptions): WsRelayPort {
  return new WsRelayPort(options);
}
