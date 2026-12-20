/**
 * acrylmicrovmts — public surface.
 *
 * Modules mirror `docs/operators/architecture.md`:
 *
 *   crypto   primitives, encoding, domain separation      (spec §6)
 *   opaque   OPAQUE adapter + session policy              (spec §7)
 *   keyring  devices, envelopes, key boxes, trace, vault  (spec §8)
 *   chain    generic signed log + three specialisations   (spec §9)
 *   proof    member-devices commitment                    (spec §9.6)
 *   relay    wire format, server gates, client            (spec §10–11)
 */

export * from "./errors.js";
export * from "./crypto.js";
export * from "./opaque.js";
export * from "./keyring.js";
export * from "./chain.js";
export * from "./audit.js";
export * from "./chains/user.js";
export * from "./chains/workspace.js";
export * from "./chains/document.js";
export * from "./proof.js";
export * from "./share.js";
export * from "./invitations.js";
export * from "./broker/index.js";
export * from "./relay/format.js";
export * from "./relay/port.js";
export * from "./relay/server.js";
export * from "./relay/client.js";
export * from "./server/auth-service.js";
export * from "./client/account.js";
