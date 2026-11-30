# ACRYL microVMs — TypeScript end-to-end encryption core

A working, readable implementation of the cryptography that a sandbox platform needs when it
must handle secrets it is not allowed to read: **password login that gives the server no
verifier**, **derived keys instead of distributed keys**, **signed logs instead of trusted rows**,
and **an encrypted relay instead of a trusted store**.

It is small on purpose: about 4,500 lines of TypeScript (plus 1,900 of tests), no framework, four dependencies
(`libsodium-wrappers-sumo`, `@serenity-kit/opaque`, `canonicalize`, `zod`).

```
npm install
npm test            # 91 tests, ~4 s
npm run demo        # two users, one document, a rotation, a tampering server
npm run demo:vault  # bring-your-own model key the operator cannot read
npm run demo:microvm# secrets in a box, snapshot keys, agent audit log
```

## What it gives you

| Primitive | What the server learns | What it can still enforce |
|---|---|---|
| **OPAQUE login** (RFC 9807) | nothing: no password, no hash, no verifier | rate limits, attempt TTLs, account existence is hidden |
| **Key derivation trace** | entry ids and contexts, no keys | which key generation a write belongs to |
| **Signed chains** (user / workspace / document) | membership, roles, invitations | every write is re-validated against the same reducer |
| **Encrypted relay** | ciphertext, sizes, clocks | signatures, clock order, snapshot ancestry, key generation |
| **Vault** (master key + per-secret keys) | wrapped keys and ciphertexts | nothing about the plaintext, ever |
| **Audit log** | signed events | order and authorship are verifiable offline |

The honest limit: this protects you against a stolen database and a curious operator. It does
not protect against an operator that serves modified client code, and it does not protect
secrets inside a running VM's memory. [docs/threat-model.md](docs/threat-model.md) spells out all
four tiers and what each one costs.

## The three ideas worth stealing

1. **Wrap one key per device, derive the rest.** A workspace key is `crypto_box`-wrapped to each
   device. Folder, snapshot, title and comment keys are *derived* along a published trace
   (`{entryId, subkeyId, parentId, context}`). New snapshot ⇒ new subkey id ⇒ new key, at zero
   distribution cost, so per-snapshot forward secrecy is free.
2. **Sign the position, hash the envelope.** A chain event signs `{prevEventHash, transaction}`
   and is identified by the hash of the whole event. A valid signature cannot be replayed at
   another index, and editing a signature breaks the next link.
3. **Make the server verify what it cannot read.** The relay re-checks every signature, enforces
   `clock = previous + 1` per writer, refuses a snapshot that does not account for the updates it
   already holds, and refuses writes under a rotated key generation — all with ciphertext.

## Layout

```
src/
  crypto.ts        primitives, encoding, domain separation, canonicalization
  opaque.ts        OPAQUE adapter + pinning, dummy records, session credentials
  keyring.ts       devices, envelopes, key boxes, derivation trace, vault
  chain.ts         generic signed log (create / apply / resolveState with statePerEvent)
  chains/          user devices · workspace membership · document share devices
  proof.ts         member-devices commitment joining the logs
  relay/           wire format · server gates · sync client
  audit.ts         tamper-evident log for agent and box events
  client/account.ts register/login against any control plane
  server/          in-memory control plane
tests/             91 tests, including the adversarial ones
examples/          three runnable walkthroughs
docs/              architecture · protocol · keys · threat model · decisions · provenance
```

## Documentation

| Document | What it answers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | how the modules fit, what talks to what, why the boundaries are where they are |
| [docs/protocol.md](docs/protocol.md) | exact wire formats, byte layouts, AAD, signature domains, clocks, error registry |
| [docs/key-hierarchy.md](docs/key-hierarchy.md) | every key, who can derive it, and how rotation works |
| [docs/threat-model.md](docs/threat-model.md) | the four trust tiers and the claims we are allowed to make |
| [docs/decisions.md](docs/decisions.md) | the ADRs, including the places we deliberately differ from prior art |
| [docs/microvms.md](docs/microvms.md) | how this plugs into a box: secret proxy, snapshots, audit |
| [docs/testing.md](docs/testing.md) | what is covered, what is not, how to add a case |
| [docs/provenance.md](docs/provenance.md) | what is ours, what inspired it, what the licences require |

## Status

Prototype. No external audit. The protocol is stable enough to build on and small enough to
review in an afternoon; it is not yet something to put in front of a paying tenant without the
review gate described in [docs/testing.md](docs/testing.md).

MIT licensed. Copyright 2026 ACRYL.dev.
