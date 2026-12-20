/**
 * Broker enrollment: the user key wrapped for the broker.
 *
 * The broker runs unattended and cannot know the owner's master password. At
 * enrollment our client wraps the account's user key with the broker's public
 * key and stores the result as `brokerKey` beside the two login wrappings. The
 * vault server stores it as an opaque string and can never open it; the broker
 * private key stays in the broker state directory.
 */

import { constants, createPrivateKey, createPublicKey, generateKeyPairSync, privateDecrypt, publicEncrypt } from "node:crypto";

export interface BrokerKeyPair {
  /** SPKI DER, base64. */
  readonly publicKey: string;
  /** PKCS8 DER, base64. */
  readonly privateKey: string;
}

export function generateBrokerKeyPair(): BrokerKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    publicKey: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
  };
}

export function wrapUserKeyForBroker(userKey: Buffer, brokerPublicKey: string): string {
  return publicEncrypt(
    {
      key: createPublicKey({ key: Buffer.from(brokerPublicKey, "base64"), format: "der", type: "spki" }),
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    userKey,
  ).toString("base64");
}

export function unwrapUserKeyFromBroker(brokerKey: string, brokerPrivateKey: string): Buffer {
  return privateDecrypt(
    {
      key: createPrivateKey({ key: Buffer.from(brokerPrivateKey, "base64"), format: "der", type: "pkcs8" }),
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(brokerKey, "base64"),
  );
}
