/**
 * User chain: the device registry for one account.
 *
 * A device is two keypairs — Ed25519 for identity, X25519 for receiving keys —
 * plus a signature binding them. Devices may expire; the main device cannot be
 * removed. Removed devices stay in the state, because verifying old key boxes
 * requires knowing who was a device at the time.
 */

import { z } from "zod";

import { signEnvelope, verifyEnvelope } from "../crypto.js";
import { fail } from "../errors.js";
import { createChainEngine, type ChainEvent, type ChainState, type Signer } from "../chain.js";
import { verifyDevice } from "../keyring.js";

export const USER_CHAIN_VERSION = 0;

const Version = z.number().int().nonnegative();

export const CreateUserTransaction = z.object({
  type: z.literal("create"),
  id: z.string(),
  email: z.string().email(),
  encryptionPublicKey: z.string(),
  encryptionPublicKeySignature: z.string(),
  prevEventHash: z.null(),
  version: Version,
});

export const AddDeviceTransaction = z.object({
  type: z.literal("add-device"),
  signingPublicKey: z.string(),
  deviceSigningKeyProof: z.string(),
  encryptionPublicKey: z.string(),
  encryptionPublicKeySignature: z.string(),
  expiresAt: z.string().datetime().optional(),
  prevEventHash: z.string(),
  version: Version,
});

export const RemoveDeviceTransaction = z.object({
  type: z.literal("remove-device"),
  signingPublicKey: z.string(),
  prevEventHash: z.string(),
  version: Version,
});

export const UserTransaction = z.discriminatedUnion("type", [
  CreateUserTransaction,
  AddDeviceTransaction,
  RemoveDeviceTransaction,
]);

export type UserTransaction = z.infer<typeof UserTransaction>;

export type DeviceInfo = { encryptionPublicKey: string; expiresAt?: string };

export type UserChainState = ChainState & {
  id: string;
  email: string;
  mainDeviceSigningPublicKey: string;
  mainDeviceEncryptionPublicKey: string;
  mainDeviceEncryptionPublicKeySignature: string;
  devices: Record<string, DeviceInfo>;
  removedDevices: Record<string, DeviceInfo>;
};

export const userChain = createChainEngine<UserTransaction, UserChainState>({
  ctx: "chain/user",
  version: USER_CHAIN_VERSION,
  transaction: UserTransaction,
  isCreate: (tx) => tx.type === "create",

  assert: (tx, state, authors) => {
    if (tx.type === "create") {
      if (authors.length !== 1) fail("E401", "create must be signed by exactly one device");
      verifyDevice({
        kind: "user",
        signingPublicKey: authors[0] as string,
        encryptionPublicKey: tx.encryptionPublicKey,
        encryptionPublicKeySignature: tx.encryptionPublicKeySignature,
      });
      return;
    }

    if (state === undefined) fail("E401", "update event without a create event");

    // Only a current device may author a change. Verifying the signature alone is
    // not enough: it proves *some* key signed, not that the key belongs to this
    // user. The reference implementation checks the former only, which lets any
    // keypair append a device to any user chain.
    for (const author of authors) {
      if (!(author in state.devices)) {
        fail("E404", `author ${author} is not a current device of this user`, true);
      }
    }

    if (tx.type === "add-device") {
      if (tx.signingPublicKey in state.devices) fail("E401", "device already exists");
      if (tx.signingPublicKey in state.removedDevices) {
        fail("E401", "a removed device cannot be re-added");
      }
      const proofOk = verifyEnvelope(
        "chain/user",
        { prevEventHash: state.eventHash },
        tx.deviceSigningKeyProof,
        tx.signingPublicKey,
      );
      if (!proofOk) fail("E404", "device signing key proof is invalid");
      verifyDevice({
        kind: "user",
        signingPublicKey: tx.signingPublicKey,
        encryptionPublicKey: tx.encryptionPublicKey,
        encryptionPublicKeySignature: tx.encryptionPublicKeySignature,
      });
      return;
    }

    if (!(tx.signingPublicKey in state.devices)) fail("E401", "device does not exist");
    if (tx.signingPublicKey === state.mainDeviceSigningPublicKey) {
      fail("E406", "the main device cannot be removed");
    }
  },

  apply: (tx, state, authors) => {
    if (tx.type === "create") {
      const mainDevice = authors[0] as string;
      return {
        id: tx.id,
        email: tx.email,
        mainDeviceSigningPublicKey: mainDevice,
        mainDeviceEncryptionPublicKey: tx.encryptionPublicKey,
        mainDeviceEncryptionPublicKeySignature: tx.encryptionPublicKeySignature,
        devices: { [mainDevice]: { encryptionPublicKey: tx.encryptionPublicKey } },
        removedDevices: {},
      };
    }

    if (state === undefined) fail("E401", "update event without a create event");
    const next: Omit<UserChainState, keyof ChainState> = {
      ...state,
      devices: { ...state.devices },
      removedDevices: { ...state.removedDevices },
    };

    if (tx.type === "add-device") {
      next.devices[tx.signingPublicKey] = {
        encryptionPublicKey: tx.encryptionPublicKey,
        ...(tx.expiresAt ? { expiresAt: tx.expiresAt } : {}),
      };
    } else {
      const info = next.devices[tx.signingPublicKey];
      if (!info) fail("E401", "device does not exist");
      next.removedDevices[tx.signingPublicKey] = info;
      delete next.devices[tx.signingPublicKey];
    }

    return next;
  },
});

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

/** New device proves it holds its own private key, bound to a chain position. */
export function createDeviceSigningKeyProof(params: {
  newSigningPrivateKey: string;
  prevEventHash: string;
}): string {
  return signEnvelope(
    "chain/user",
    { prevEventHash: params.prevEventHash },
    params.newSigningPrivateKey,
  );
}

export function createUserChain(params: {
  signer: Signer;
  id: string;
  email: string;
  encryptionPublicKey: string;
  encryptionPublicKeySignature: string;
}): ChainEvent<UserTransaction> {
  return userChain.makeEvent(
    {
      type: "create",
      id: params.id,
      email: params.email,
      encryptionPublicKey: params.encryptionPublicKey,
      encryptionPublicKeySignature: params.encryptionPublicKeySignature,
      prevEventHash: null,
      version: USER_CHAIN_VERSION,
    },
    [params.signer],
  );
}

export function addDevice(params: {
  signers: Signer[];
  prevEventHash: string;
  newDevice: {
    signingPublicKey: string;
    encryptionPublicKey: string;
    encryptionPublicKeySignature: string;
    deviceSigningKeyProof: string;
    expiresAt?: string;
  };
}): ChainEvent<UserTransaction> {
  return userChain.makeEvent(
    {
      type: "add-device",
      signingPublicKey: params.newDevice.signingPublicKey,
      deviceSigningKeyProof: params.newDevice.deviceSigningKeyProof,
      encryptionPublicKey: params.newDevice.encryptionPublicKey,
      encryptionPublicKeySignature: params.newDevice.encryptionPublicKeySignature,
      ...(params.newDevice.expiresAt ? { expiresAt: params.newDevice.expiresAt } : {}),
      prevEventHash: params.prevEventHash,
      version: USER_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function removeDevice(params: {
  signers: Signer[];
  prevEventHash: string;
  signingPublicKey: string;
}): ChainEvent<UserTransaction> {
  return userChain.makeEvent(
    {
      type: "remove-device",
      signingPublicKey: params.signingPublicKey,
      prevEventHash: params.prevEventHash,
      version: USER_CHAIN_VERSION,
    },
    params.signers,
  );
}

export function resolveUserChainState(params: {
  events: unknown[];
  knownVersion?: number;
}): { currentState: UserChainState; statePerEvent: Record<string, UserChainState> } {
  return userChain.resolveState({
    rawEvents: params.events,
    ...(params.knownVersion !== undefined ? { knownVersion: params.knownVersion } : {}),
  });
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

export type VerifiedUser = {
  userId: string;
  email: string;
  mainDeviceSigningPublicKey: string;
  activeDevices: Record<string, DeviceInfo>;
  expiredDevices: Record<string, DeviceInfo>;
  state: UserChainState;
};

/** Split the device list by expiry. The main device never expires. */
export function constructUser(params: {
  events: unknown[];
  now?: Date;
  knownVersion?: number;
}): VerifiedUser {
  const { currentState: state } = resolveUserChainState({
    events: params.events,
    ...(params.knownVersion !== undefined ? { knownVersion: params.knownVersion } : {}),
  });
  const now = (params.now ?? new Date()).getTime();
  const activeDevices: Record<string, DeviceInfo> = {};
  const expiredDevices: Record<string, DeviceInfo> = {};

  for (const [publicKey, info] of Object.entries(state.devices)) {
    const expired = info.expiresAt !== undefined && Date.parse(info.expiresAt) <= now;
    if (expired && publicKey !== state.mainDeviceSigningPublicKey) {
      expiredDevices[publicKey] = info;
    } else {
      activeDevices[publicKey] = info;
    }
  }

  return {
    userId: state.id,
    email: state.email,
    mainDeviceSigningPublicKey: state.mainDeviceSigningPublicKey,
    activeDevices,
    expiredDevices,
    state,
  };
}
