/**
 * A signed, append-only log, parameterised once and specialised three times.
 *
 * Shape of every event:
 *
 *   {
 *     v: 1,
 *     authors: [{ publicKey, signature }],
 *     transaction: { prevEventHash: string | null, version: number, ...type specifics }
 *   }
 *
 * Two properties are load-bearing:
 *
 *   - The signature covers `{ prevEventHash, transaction }`, so a valid signature
 *     from one position cannot be replayed at another.
 *   - `hash(event)` covers the authors block as well, so editing a signature
 *     invalidates the link to the next event.
 *
 * Multi-signature events are assembled *before* they are appended: collect the
 * signatures, then emit. We deliberately do not support appending a signature to
 * an existing event (see docs/operators/decisions.md, ADR-005), because doing so requires
 * the chain head to be the transaction hash rather than the event hash, and that
 * split (present in the reference implementation) is exactly the kind of subtle
 * asymmetry that produces verification bugs.
 */

import { z } from "zod";

import {
  hashObject,
  signEnvelope,
  verifyEnvelope,
  type DomainContext,
  type Signer,
} from "./crypto.js";
import { fail } from "./errors.js";

export type { Signer } from "./crypto.js";

export type Author = { publicKey: string; signature: string };

export type ChainTransaction = {
  /** `null` only on the create event. */
  prevEventHash: string | null;
  version: number;
};

export type ChainEvent<TTx extends ChainTransaction> = {
  v: 1;
  authors: Author[];
  transaction: TTx;
};

export type ChainState = {
  /** Hash of the event that produced this state. */
  eventHash: string;
  eventVersion: number;
};

export const AuthorSchema = z.object({ publicKey: z.string(), signature: z.string() });

export const ChainEventShapeSchema = z.object({
  v: z.literal(1),
  authors: z.array(AuthorSchema).min(1),
  transaction: z.record(z.string(), z.unknown()),
});

/** Build an event and sign it with one or more devices. */
export function makeEvent<TTx extends ChainTransaction>(params: {
  ctx: DomainContext;
  transaction: TTx;
  signers: Signer[];
}): ChainEvent<TTx> {
  if (params.signers.length === 0) fail("E806", "an event needs at least one author");
  const payload = {
    prevEventHash: params.transaction.prevEventHash,
    transaction: params.transaction as unknown as Record<string, unknown>,
  };
  const authors: Author[] = params.signers.map((signer) => ({
    publicKey: signer.publicKey,
    signature: signEnvelope(params.ctx, payload, signer.privateKey),
  }));
  return { v: 1, authors, transaction: params.transaction };
}

export function hashEvent<TTx extends ChainTransaction>(event: ChainEvent<TTx>): string {
  return hashObject(event);
}

export function hashTransaction<TTx extends ChainTransaction>(transaction: TTx): string {
  return hashObject(transaction);
}

/** Verify every author signature over the position-bound payload. */
export function verifyAuthors<TTx extends ChainTransaction>(
  ctx: DomainContext,
  event: ChainEvent<TTx>,
): boolean {
  const payload = {
    prevEventHash: event.transaction.prevEventHash,
    transaction: event.transaction as unknown as Record<string, unknown>,
  };
  return event.authors.every((author) =>
    verifyEnvelope(ctx, payload, author.signature, author.publicKey),
  );
}

export type ChainEngineConfig<TTx extends ChainTransaction, TState extends ChainState> = {
  ctx: DomainContext;
  version: number;
  transaction: z.ZodType<TTx>;
  isCreate: (tx: TTx) => boolean;
  /** Type-specific invariants. Throw an E2EEError; never mutate. */
  assert?: (tx: TTx, state: TState | undefined, authors: string[]) => void;
  /** `authors` are the signing public keys, in event order. */
  apply: (tx: TTx, state: TState | undefined, authors: string[]) => Omit<TState, keyof ChainState>;
};

export type ChainEngine<TTx extends ChainTransaction, TState extends ChainState> = {
  ctx: DomainContext;
  version: number;
  makeEvent: (transaction: TTx, signers: Signer[]) => ChainEvent<TTx>;
  /** Validate and fold one event into the state. Throws E401..E415. */
  applyEvent: (params: {
    state: TState | undefined;
    rawEvent: unknown;
    knownVersion?: number;
  }) => TState;
  resolveState: (params: {
    rawEvents: unknown[];
    knownVersion?: number;
  }) => { currentState: TState; statePerEvent: Record<string, TState> };
};

export function createChainEngine<TTx extends ChainTransaction, TState extends ChainState>(
  config: ChainEngineConfig<TTx, TState>,
): ChainEngine<TTx, TState> {
  function parseTransaction(raw: unknown): TTx {
    const parsed = config.transaction.safeParse(raw);
    if (!parsed.success) fail("E401", `invalid transaction: ${parsed.error.message}`);
    return parsed.data as TTx;
  }

  function parseEvent(rawEvent: unknown): ChainEvent<TTx> {
    const shape = ChainEventShapeSchema.safeParse(rawEvent);
    if (!shape.success) fail("E401", `invalid chain event: ${shape.error.message}`);
    const parsed = shape.data as { authors: Author[] };
    const raw = rawEvent as { transaction: unknown };
    return {
      v: 1,
      authors: parsed.authors,
      transaction: parseTransaction(raw.transaction),
    };
  }

  function applyEvent(params: {
    state: TState | undefined;
    rawEvent: unknown;
    knownVersion?: number;
  }): TState {
    const knownVersion = params.knownVersion ?? config.version;
    const event = parseEvent(params.rawEvent);
    const tx = event.transaction;
    const authors = event.authors.map((author) => author.publicKey);

    if (!verifyAuthors(config.ctx, event)) {
      fail("E404", "chain event signature is invalid", true);
    }

    if (tx.version > knownVersion) {
      fail("E402", `event version ${tx.version} is newer than known version ${knownVersion}`, true);
    }

    if (config.isCreate(tx)) {
      if (params.state !== undefined) fail("E401", "create event received for an existing chain");
      if (tx.prevEventHash !== null) fail("E405", "create event must not reference a previous event");

      config.assert?.(tx, undefined, authors);
      const applied = config.apply(tx, undefined, authors);
      return { ...applied, eventHash: hashEvent(event), eventVersion: tx.version } as TState;
    }

    const state = params.state;
    if (state === undefined) fail("E401", "update event received before the create event");
    if (tx.version < state.eventVersion) {
      fail("E403", "chain event version is lower than the current one", true);
    }
    if (state.eventHash !== tx.prevEventHash) {
      fail("E405", "prevEventHash does not match the current chain head", true);
    }

    config.assert?.(tx, state, authors);
    const applied = config.apply(tx, state, authors);
    return { ...applied, eventHash: hashEvent(event), eventVersion: tx.version } as TState;
  }

  function resolveState(params: {
    rawEvents: unknown[];
    knownVersion?: number;
  }): { currentState: TState; statePerEvent: Record<string, TState> } {
    if (params.rawEvents.length === 0) fail("E401", "cannot resolve an empty chain");

    const statePerEvent: Record<string, TState> = {};
    let state: TState | undefined;

    for (const rawEvent of params.rawEvents) {
      state = applyEvent({
        state,
        rawEvent,
        ...(params.knownVersion !== undefined ? { knownVersion: params.knownVersion } : {}),
      });
      statePerEvent[state.eventHash] = state;
    }

    return { currentState: state as TState, statePerEvent };
  }

  return {
    ctx: config.ctx,
    version: config.version,
    makeEvent: (transaction, signers) =>
      makeEvent({ ctx: config.ctx, transaction, signers }),
    applyEvent,
    resolveState,
  };
}
