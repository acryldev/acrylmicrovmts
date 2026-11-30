/**
 * WebSocket relay protocol.
 *
 * Deliberately boring: JSON frames, a request id for correlation, and the same
 * error codes the in-process server throws. The transport carries the derived
 * session credential on every request, so authorization stays a server concern.
 */

import type {
  EphemeralMessage,
  SnapshotMessage,
  UpdateMessage,
} from "./format.js";
import type { ShareDeviceBox } from "./port.js";

export type ClientFrame =
  | {
      type: "get-document";
      id: string;
      documentId: string;
      authorization?: string;
      knownSnapshotId?: string;
      mode?: "complete" | "delta";
    }
  | {
      type: "snapshot";
      id: string;
      authorization?: string;
      message: SnapshotMessage;
      shareDeviceBoxes?: ShareDeviceBox[];
    }
  | { type: "update"; id: string; authorization?: string; message: UpdateMessage }
  | { type: "ephemeral"; id: string; authorization?: string; message: EphemeralMessage }
  | { type: "ping"; id: string };

export type ServerFrame =
  | {
      type: "document";
      id: string;
      snapshot?: SnapshotMessage;
      snapshotProofChain: unknown[];
      updates: UpdateMessage[];
    }
  | { type: "acked"; id: string }
  | { type: "error"; id?: string; code: string; message: string }
  | { type: "snapshot"; snapshot: SnapshotMessage }
  | { type: "update"; update: UpdateMessage }
  | { type: "ephemeral"; message: EphemeralMessage };

export function isClientFrame(value: unknown): value is ClientFrame {
  if (typeof value !== "object" || value === null) return false;
  const type = (value as { type?: unknown }).type;
  return (
    type === "get-document" ||
    type === "snapshot" ||
    type === "update" ||
    type === "ephemeral" ||
    type === "ping"
  );
}
