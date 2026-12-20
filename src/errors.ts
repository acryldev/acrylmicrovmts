/**
 * Structured errors with stable codes.
 *
 * Every failure in this library carries a code from the registry in
 * `docs/operators/protocol.md` (§13). Codes are part of the protocol surface: callers may
 * switch on them, and they never change meaning. Messages are for humans only.
 */

export type ErrorCode =
  // relay — snapshots (1xx)
  | "E100" // unhandled snapshot verification failure
  | "E101" // snapshot decryption failed
  | "E102" // parentSnapshotUpdateClocks mismatch for this client
  | "E103" // getSnapshotKey threw
  | "E104" // isValidClient threw
  | "E105" // applySnapshot threw
  | "E110" // snapshot message does not parse
  | "E111" // snapshot signature invalid
  | "E112" // parentSnapshotProof mismatch
  | "E113" // snapshot docId mismatch
  | "E114" // isValidClient returned false
  | "E115" // proof chain broken
  // relay — updates (2xx)
  | "E200"
  | "E201" // update decryption failed
  | "E202" // clock jumped
  | "E211" // update does not parse
  | "E212" // update signature invalid
  | "E213" // update refSnapshotId differs
  | "E214" // update clock <= current
  | "E215" // isValidClient false
  // relay — ephemeral (3xx)
  | "E300"
  | "E301"
  | "E302"
  | "E303" // replay: counter not increasing
  | "E305"
  | "E306"
  | "E307"
  | "E308"
  // chains (4xx)
  | "E401" // event does not parse
  | "E402" // unknown version
  | "E403" // version downgrade
  | "E404" // signature invalid
  | "E405" // prevEventHash mismatch
  | "E406" // main device removal
  | "E411" // workspace invariant: last member
  | "E412" // workspace invariant: last admin
  | "E413" // workspace invariant: no-op role change
  | "E414" // workspace invariant: not an admin decision
  | "E415" // invitation invalid / expired / already used
  | "E416" // member already exists / device conflict
  | "E417" // member or device does not exist
  | "E418" // role change rejected
  // proofs (42x)
  | "E421" // proof version too new
  | "E422" // proof version regressed
  | "E423" // proof clock did not advance
  | "E424" // proof hash or signature invalid
  // keyring (5xx)
  | "E501" // workspace key box: domain byte
  | "E502" // workspace key box: version byte
  | "E503" // workspace key box: workspaceId
  | "E504" // workspace key box: workspaceKeyId
  | "E505" // snapshot key box: field mismatch
  | "E506" // trace does not resolve
  // auth + vault (6xx/7xx)
  | "E601" // pinned server key mismatch
  | "E602" // login attempt expired or reused
  | "E603" // invalid session authorization
  | "E701" // vault unlock failed
  | "E702" // secret AAD mismatch
  | "E703" // secret version rollback
  // server (8xx)
  | "E801" // not authorized
  | "E802" // rotation required (new snapshot)
  | "E803" // snapshot based on outdated snapshot
  | "E804" // snapshot misses updates
  | "E805" // invalid update clock
  | "E806" // bad request / shape
  | "E807" // document not found
  // agent broker (9xx)
  | "E901" // request denied by policy
  | "E902" // host has no service rule
  | "E903" // method or path not allowed for the service
  | "E904" // agent token invalid, expired, or not scoped for the service
  | "E905" // upstream request failed
  | "E906"; // credential unavailable

/**
 * A failure with a stable code.
 *
 * `fatal` means: the document (or entity) cannot be trusted any further and the
 * client must stop, rather than ignore the offending message and continue.
 */
export class E2EEError extends Error {
  readonly code: ErrorCode;
  readonly fatal: boolean;

  constructor(code: ErrorCode, message?: string, fatal = false) {
    super(message ? `${code}: ${message}` : code);
    this.name = "E2EEError";
    this.code = code;
    this.fatal = fatal;
  }
}

export function fail(code: ErrorCode, message?: string, fatal = false): never {
  throw new E2EEError(code, message, fatal);
}

/** Narrow any thrown value to its code, or `undefined` when it is not ours. */
export function errorCode(error: unknown): ErrorCode | undefined {
  return error instanceof E2EEError ? error.code : undefined;
}
