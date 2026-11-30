/**
 * WebSocket server for the relay.
 *
 * Thin on purpose: it parses frames, calls the same `RelayPort` methods the
 * in-process server exposes, and forwards broadcasts. All the interesting
 * refusals (signature, clock, ancestry, key generation, share boxes) live in the
 * relay itself, so the two transports cannot drift apart.
 */

import { createServer, type Server } from "node:http";

import { E2EEError } from "../errors.js";
import { WebSocketServer, type WebSocket } from "ws";
import type { RelayPort } from "./port.js";
import { isClientFrame, type ClientFrame, type ServerFrame } from "./ws-protocol.js";

export type RelayServerHandle = {
  port: number;
  url: string;
  close: () => Promise<void>;
};

function send(socket: WebSocket, frame: ServerFrame): void {
  if (socket.readyState === socket.OPEN) socket.send(JSON.stringify(frame));
}

export function attachRelayWebSocketServer(params: {
  httpServer: Server;
  relay: RelayPort;
  path?: string;
}): () => void {
  const path = params.path ?? "/relay";
  const wss = new WebSocketServer({ noServer: true });

  params.httpServer.on("upgrade", (request, socket, head) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    if (url.pathname !== path) return;
    wss.handleUpgrade(request, socket, head, (ws) => wss.emit("connection", ws));
  });

  wss.on("connection", (socket) => {
    const unsubscribers = new Map<string, () => void>();

    socket.on("message", (raw) => {
      let frame: ClientFrame;
      try {
        const parsed: unknown = JSON.parse(raw.toString());
        if (!isClientFrame(parsed)) throw new Error("unknown frame");
        frame = parsed;
      } catch {
        send(socket, { type: "error", code: "E806", message: "malformed frame" });
        return;
      }

      void handle(frame, socket, unsubscribers).catch((error) => {
        const code = error instanceof E2EEError ? error.code : "E200";
        send(socket, {
          type: "error",
          id: frame.id,
          code,
          message: error instanceof Error ? error.message : String(error),
        });
      });
    });

    socket.on("close", () => {
      for (const unsubscribe of unsubscribers.values()) unsubscribe();
      unsubscribers.clear();
    });
  });

  async function handle(
    frame: ClientFrame,
    socket: WebSocket,
    unsubscribers: Map<string, () => void>,
  ): Promise<void> {
    switch (frame.type) {
      case "ping":
        send(socket, { type: "acked", id: frame.id });
        return;

      case "get-document": {
        const result = await params.relay.getDocument({
          documentId: frame.documentId,
          ...(frame.knownSnapshotId ? { knownSnapshotId: frame.knownSnapshotId } : {}),
          ...(frame.mode ? { mode: frame.mode } : {}),
          ...(frame.authorization ? { authorization: frame.authorization } : {}),
        });
        send(socket, {
          type: "document",
          id: frame.id,
          ...(result.snapshot ? { snapshot: result.snapshot } : {}),
          snapshotProofChain: result.snapshotProofChain,
          updates: result.updates,
        });
        if (!unsubscribers.has(frame.documentId)) {
          unsubscribers.set(
            frame.documentId,
            params.relay.subscribe(frame.documentId, (event) => {
              if (event.type === "snapshot") send(socket, { type: "snapshot", snapshot: event.snapshot });
              if (event.type === "update") send(socket, { type: "update", update: event.update });
              if (event.type === "ephemeral") {
                send(socket, { type: "ephemeral", message: event.message });
              }
            }),
          );
        }
        return;
      }

      case "snapshot": {
        await params.relay.createSnapshot({
          snapshot: frame.message,
          ...(frame.shareDeviceBoxes ? { shareDeviceBoxes: frame.shareDeviceBoxes } : {}),
          ...(frame.authorization ? { authorization: frame.authorization } : {}),
        });
        send(socket, { type: "acked", id: frame.id });
        return;
      }

      case "update": {
        await params.relay.createUpdate({
          update: frame.message,
          ...(frame.authorization ? { authorization: frame.authorization } : {}),
        });
        send(socket, { type: "acked", id: frame.id });
        return;
      }

      case "ephemeral": {
        await params.relay.sendEphemeral({
          message: frame.message,
          ...(frame.authorization ? { authorization: frame.authorization } : {}),
        });
        send(socket, { type: "acked", id: frame.id });
        return;
      }
    }
  }

  return () => {
    for (const client of wss.clients) client.terminate();
    wss.close();
  };
}

/** Convenience for demos and tests: start a standalone relay on `port` (0 = random). */
export async function startRelayServer(params: {
  relay: RelayPort;
  port?: number;
  path?: string;
}): Promise<RelayServerHandle> {
  const httpServer = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("acrylmicrovmts relay\n");
  });
  const detach = attachRelayWebSocketServer({
    httpServer,
    relay: params.relay,
    ...(params.path ? { path: params.path } : {}),
  });

  await new Promise<void>((resolve) => httpServer.listen(params.port ?? 0, resolve));
  const address = httpServer.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const path = params.path ?? "/relay";

  return {
    port,
    url: `ws://127.0.0.1:${port}${path}`,
    close: async () => {
      detach();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    },
  };
}
