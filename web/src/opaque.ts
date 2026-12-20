/** OPAQUE registration in the browser so our Node CLI client keeps working with web accounts. */

import * as opaqueClient from "@serenity-kit/opaque";

import { api } from "./api.js";
import { wrapUserKeyWithExportKeyBrowser } from "./crypto.js";

export async function opaqueRegistrationForUser(
  email: string,
  password: string,
  userKey: Uint8Array,
): Promise<{ registrationRecord: string; key: string }> {
  await opaqueClient.ready;
  const serverKey = String((await api.opaqueServerKey()).serverKey ?? "");
  const start = opaqueClient.client.startRegistration({ password });
  const started = await api.opaqueRegisterStart(email, start.registrationRequest);
  const finish = opaqueClient.client.finishRegistration({
    password,
    clientRegistrationState: start.clientRegistrationState,
    registrationResponse: String(started.registrationResponse),
  });
  if (finish.serverStaticPublicKey !== serverKey) throw new Error("The vault server key did not match.");
  return {
    registrationRecord: finish.registrationRecord,
    key: await wrapUserKeyWithExportKeyBrowser(userKey, finish.exportKey),
  };
}
