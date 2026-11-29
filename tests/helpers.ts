/**
 * Test helpers: a full account lifecycle against the in-memory control plane.
 *
 * Everything here is what a real client would do; there is no back door into the
 * server's storage.
 */

import {
  InMemoryControlPlane,
  createAccount,
  loginAccount,
  serverCreateSetup,
  serverGetPublicKey,
  type Account,
  type Session,
} from "../src/index.js";

export type { Account, Session };

export async function newControlPlane(): Promise<{
  control: InMemoryControlPlane;
  pinnedServerKey: string;
}> {
  const serverSetup = await serverCreateSetup();
  const control = new InMemoryControlPlane({ serverSetup });
  return { control, pinnedServerKey: await serverGetPublicKey(serverSetup) };
}

export async function register(
  params: { control: InMemoryControlPlane; pinnedServerKey: string },
  username: string,
  password = "correct horse battery staple",
): Promise<Account> {
  return createAccount({
    server: params.control,
    username,
    password,
    pinnedServerKey: params.pinnedServerKey,
  });
}

export async function login(
  params: { control: InMemoryControlPlane; pinnedServerKey: string },
  account: Account,
  password = account.password,
): Promise<Session> {
  return loginAccount({
    server: params.control,
    account,
    pinnedServerKey: params.pinnedServerKey,
    password,
  });
}

/** Relay authorization callback bound to a session. */
export function authorizeWith(
  control: InMemoryControlPlane,
  session: Session,
  workspaceId: string,
) {
  return (params: {
    documentId: string;
    action: "read" | "write-snapshot" | "write-update" | "send-ephemeral-message";
    publicKey?: string;
    authorization?: string;
  }): boolean => {
    const who = control.authenticate({ authorization: params.authorization ?? session.authorization });
    if (!who) return false;
    return control.authorizeDocumentAction({
      workspaceId,
      action: params.action,
      username: who.username,
    });
  };
}
