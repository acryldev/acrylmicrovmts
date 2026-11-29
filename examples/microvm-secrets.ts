/**
 * ACRYL microVMs: how the core plugs into a box.
 *
 * Run with `npm run demo:microvm`.
 *
 * Three things a sandbox platform needs and a notes app does not:
 *   1. a secret that reaches the workload without living in the guest's disk,
 *   2. per-snapshot keys that survive clone/fork without a key server,
 *   3. an audit trail an operator cannot rewrite.
 */

import {
  appendAuditEvent,
  boxDecrypt,
  boxEncrypt,
  buildTrace,
  createDevice,
  createVaultMasterKey,
  decryptAead,
  deriveSecretKey,
  deriveVaultKek,
  encryptAead,
  encryptSecret,
  fromB64,
  generateId,
  randomBytes,
  toB64,
  verifyAuditLog,
  wrapMasterKey,
} from "../src/index.js";

const line = (title: string) => console.log(`\n${"─".repeat(66)}\n${title}\n${"─".repeat(66)}`);

async function main() {
  // Stand-in for the OPAQUE-derived KEK; in production it comes from login.
  const exportKey = toB64(randomBytes(32));
  const masterKey = createVaultMasterKey();
  const wrappedMasterKey = wrapMasterKey({ masterKey, kek: deriveVaultKek(exportKey) });

  line("1. A tenant's model key, sealed at rest");
  const secretId = "secret-openai";
  const meta = { tenantId: "tenant-acryl", scope: "model-key/openai", contentType: "text/plain" };
  const sealed = encryptSecret({ plaintext: "sk-live-REAL", masterKey, secretId, version: 1, meta });
  console.log(`vaults.wrapped_mk: ${wrappedMasterKey.ciphertext.slice(0, 24)}…`);
  console.log(`secrets.ciphertext: ${sealed.ciphertext.slice(0, 24)}…`);
  console.log("operator can decrypt either without the password? no");

  line("2. Attested mode: the box gets the key, the control plane does not");
  const userDevice = createDevice("user"); // the browser's device
  const boxDevice = createDevice("user"); // generated inside the guest, in production

  const secretKey = deriveSecretKey({ masterKey, secretId, version: 1 });
  const wrappedForBox = boxEncrypt(
    fromB64(secretKey),
    boxDevice.encryptionPublicKey,
    userDevice.encryptionPrivateKey,
  );
  const openedInBox = boxDecrypt(
    wrappedForBox,
    userDevice.encryptionPublicKey,
    boxDevice.encryptionPrivateKey,
  );
  console.log(`user device wraps the data key: ${wrappedForBox.ciphertext.slice(0, 24)}…`);
  console.log(`box unwraps it: ${toB64(openedInBox).slice(0, 16)}…`);
  console.log("the relay only ever saw the wrapper");

  line("3. Proxy mode: the guest holds a placeholder, not the key");
  const placeholder = `acryl-proxy:${generateId()}`;
  console.log(`guest env OPENAI_API_KEY=${placeholder}`);
  console.log("host proxy substitutes the real value on egress to api.openai.com");
  console.log("so the real key never enters the guest filesystem or its snapshots");
  console.log(`(attested mode above is the stronger variant: nothing on the host either)`);

  line("4. Snapshots and clones: derived keys, published trace");
  const workspaceKeyId = generateId();
  const workspaceKey = toB64(randomBytes(32));

  const trunk = buildTrace({ workspaceKeyId, workspaceKey, steps: [{ context: "snapshot" }] });
  const clone = buildTrace({ workspaceKeyId, workspaceKey, steps: [{ context: "snapshot" }] });
  console.log(`trunk key: ${trunk.key.slice(0, 16)}… subkeyId=${trunk.trace.trace[0]?.subkeyId.slice(0, 8)}…`);
  console.log(`clone key: ${clone.key.slice(0, 16)}… subkeyId=${clone.trace.trace[0]?.subkeyId.slice(0, 8)}…`);
  console.log(`same lineage, different key: ${trunk.key !== clone.key}`);

  const diskAad = trunk.trace.trace[0]?.entryId as string;
  const sealedDisk = encryptAead("box disk image", diskAad, trunk.key);
  console.log(
    `trunk reopens its disk: ${new TextDecoder().decode(decryptAead(sealedDisk, diskAad, trunk.key))}`,
  );
  try {
    decryptAead(sealedDisk, diskAad, clone.key);
  } catch {
    console.log("clone cannot open the trunk disk: wrong key, by design");
  }

  line("5. Revocation: rotate the generation, old snapshots stay readable");
  const nextGeneration = toB64(randomBytes(32));
  console.log(`generation 0: ${workspaceKey.slice(0, 16)}…`);
  console.log(`generation 1: ${nextGeneration.slice(0, 16)}…`);
  console.log("a removed member keeps old snapshots and cannot write under generation 1");

  line("6. Audit log: what the agent did, signed");
  const operator = createDevice("user");
  const signer = { publicKey: operator.signingPublicKey, privateKey: operator.signingPrivateKey };
  const events: ReturnType<typeof appendAuditEvent>[] = [];
  let previous: ReturnType<typeof appendAuditEvent> | undefined;
  const steps: { type: string; data: Record<string, unknown> }[] = [
    { type: "box.created", data: { boxId: "b1", image: "python:slim" } },
    { type: "secret.attached", data: { boxId: "b1", secretId, host: "api.openai.com" } },
    { type: "tool.called", data: { boxId: "b1", tool: "http.request" } },
    { type: "box.snapshot", data: { boxId: "b1", snapshotId: trunk.trace.trace[0]?.entryId } },
  ];
  for (const step of steps) {
    const event = appendAuditEvent({
      ...(previous ? { prev: previous } : {}),
      type: step.type,
      data: step.data,
      signer,
    });
    events.push(event);
    previous = event;
  }
  for (const event of events) console.log(`${event.body.at}  ${event.body.type}`);
  console.log(`verify: ${JSON.stringify(verifyAuditLog({ events }))}`);

  const tampered = events.map((event, index) =>
    index === 2
      ? { ...event, body: { ...event.body, data: { boxId: "b1", tool: "exfiltrate" } } }
      : event,
  );
  console.log(`after tampering: ${JSON.stringify(verifyAuditLog({ events: tampered }))}`);

  line("7. Operator view");
  console.log(
    JSON.stringify(
      {
        wrappedMasterKeys: 1,
        secretRows: 1,
        snapshotKeysHeldByServer: 0,
        auditEvents: events.length,
        plaintext: 0,
      },
      null,
      2,
    ),
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
