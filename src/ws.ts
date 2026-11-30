/**
 * WebSocket transport entry point.
 *
 * Separate from the main entry because this one imports `ws` and `node:http`:
 * keeping it out of `@acrylmicrovmts/e2ee` lets the core bundle run unchanged in
 * a browser or a worker.
 */
export * from "./relay/ws-protocol.js";
export * from "./relay/ws-server.js";
export * from "./relay/ws-client.js";
