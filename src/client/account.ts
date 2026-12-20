/**
 * Client-side account lifecycle: OPAQUE + main-device envelope + user chain.
 *
 * This is the code an app would ship, and it is deliberately written against an
 * interface rather than a concrete server, so the same client runs against the
 * in-memory control plane, a REST API or a GraphQL endpoint.
 */

import {
  clientFinishLogin,
  clientFinishRegistration,
  clientStartLogin,
  clientStartRegistration,
  deriveSessionAuthorization,
} from "../opaque.js";
import type { Signer } from "../crypto.js";
import {
  createAndEncryptMainDevice,
  decryptMainDevice,
  type Device,
} from "../keyring.js";
import { createUserChain } from "../chains/user.js";
import type { MemberDevicesProof, MemberDevicesProofData } from "../proof.js";
import { generateId } from "../crypto.js";

/** The subset of the control plane a client needs. */
export type AuthServer = {
  startRegistration(params: {
    username: string;
    registrationRequest: string;
  }): Promise<{ registrationResponse: string }>;
  finishRegistration(params: {
    username: string;
    userId: string;
    registrationRecord: string;
    mainDevice: { ciphertext: string; nonce: string };
    userChainEvent: unknown;
  }): { userId: string };
  startLogin(params: {
    username: string;
    startLoginRequest: string;
  }): Promise<{ loginId: string; loginResponse: string }>;
  finishLogin(params: {
    loginId: string;
    finishLoginRequest: string;
    deviceSigningPublicKey?: string;
  }): Promise<{
    sessionToken: string;
    expiresAt: string;
    userChain: { userId: string; events: unknown[] };
    mainDevice: { ciphertext: string; nonce: string };
    proofs: { workspaceId: string; data: MemberDevicesProofData; proof: MemberDevicesProof }[];
  }>;
};

export type Account = {
  username: string;
  password: string;
  userId: string;
  exportKey: string;
  mainDevice: Device;
  signer: Signer;
  userChainCreate: unknown;
};

export type Session = {
  account: Account;
  sessionKey: string;
  exportKey: string;
  sessionToken: string;
  authorization: string;
  userChain: { userId: string; events: unknown[] };
  proofs: { workspaceId: string; data: MemberDevicesProofData; proof: MemberDevicesProof }[];
};

export async function createAccount(params: {
  server: AuthServer;
  username: string;
  password: string;
  /** Compiled into the client build; see docs/operators/threat-model.md. */
  pinnedServerKey: string;
  userId?: string;
  keyStretching?: "memory-constrained" | "rfc-recommended";
}): Promise<Account> {
  const start = await clientStartRegistration({ password: params.password });
  const { registrationResponse } = await params.server.startRegistration({
    username: params.username,
    registrationRequest: start.registrationRequest,
  });

  const finish = await clientFinishRegistration({
    password: params.password,
    clientRegistrationState: start.clientRegistrationState,
    registrationResponse,
    pinnedServerKey: params.pinnedServerKey,
    ...(params.keyStretching ? { keyStretching: params.keyStretching } : {}),
  });

  const main = createAndEncryptMainDevice(finish.exportKey);
  const userId = params.userId ?? generateId();
  const signer: Signer = {
    publicKey: main.device.signingPublicKey,
    privateKey: main.device.signingPrivateKey,
  };

  const userChainCreate = createUserChain({
    signer,
    id: userId,
    email: params.username,
    encryptionPublicKey: main.device.encryptionPublicKey,
    encryptionPublicKeySignature: main.device.encryptionPublicKeySignature,
  });

  params.server.finishRegistration({
    username: params.username,
    userId,
    registrationRecord: finish.registrationRecord,
    mainDevice: { ciphertext: main.ciphertext, nonce: main.nonce },
    userChainEvent: userChainCreate,
  });

  return {
    username: params.username,
    password: params.password,
    userId,
    exportKey: finish.exportKey,
    mainDevice: main.device,
    signer,
    userChainCreate,
  };
}

/**
 * Log in and unwrap the main device.
 *
 * The relay is the only place the server could have put a different main-device
 * ciphertext, so a password that opens a *different* main device is detectable
 * (the chain's `mainDeviceSigningPublicKey` must match the decrypted one).
 */
export async function loginAccount(params: {
  server: AuthServer;
  account: Account;
  pinnedServerKey: string;
  password?: string;
  keyStretching?: "memory-constrained" | "rfc-recommended";
  now?: Date;
}): Promise<Session> {
  const password = params.password ?? params.account.password;

  const start = await clientStartLogin({ password });
  const { loginId, loginResponse } = await params.server.startLogin({
    username: params.account.username,
    startLoginRequest: start.startLoginRequest,
  });

  const finish = await clientFinishLogin({
    password,
    clientLoginState: start.clientLoginState,
    loginResponse,
    pinnedServerKey: params.pinnedServerKey,
    ...(params.keyStretching ? { keyStretching: params.keyStretching } : {}),
  });
  if (!finish) throw new Error("login failed");

  const result = await params.server.finishLogin({
    loginId,
    finishLoginRequest: finish.finishLoginRequest,
    deviceSigningPublicKey: params.account.signer.publicKey,
  });

  const mainDevice = decryptMainDevice({
    ciphertext: result.mainDevice.ciphertext,
    nonce: result.mainDevice.nonce,
    exportKey: finish.exportKey,
  });
  if (mainDevice.signingPublicKey !== params.account.signer.publicKey) {
    throw new Error("the server returned another user's main device");
  }

  const { authorization } = deriveSessionAuthorization({
    sessionKey: finish.sessionKey,
    ...(params.now ? { now: params.now } : {}),
  });

  return {
    account: params.account,
    sessionKey: finish.sessionKey,
    exportKey: finish.exportKey,
    sessionToken: result.sessionToken,
    authorization,
    userChain: result.userChain,
    proofs: result.proofs,
  };
}
