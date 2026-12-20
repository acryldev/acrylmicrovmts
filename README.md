<div align="center">

# ACRYL microVMs · e2ee core

**A server that stores your secrets and cannot read them.**

TypeScript implementation of OPAQUE login, derivation-trace key management, signed logs,
an encrypted relay, capability links and a tamper-evident audit log — the cryptography
behind [ACRYL microVMs](https://acryl.dev/acrylmicrovm) and WebBoxes, as a library you can read
in an afternoon.

[![tests](https://img.shields.io/badge/tests-121%20passing-2ea043)](#build-and-test)
[![build](https://img.shields.io/badge/build-dist%20%2B%20d.ts-2ea043)](#build-and-test)
[![licence](https://img.shields.io/badge/licence-MIT-2496ed)](LICENSE)
[![status](https://img.shields.io/badge/status-prototype-f0b429)](#status)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Docs](#documentation) · [Explainer](#explainer) · [Live page](https://acryl.dev/acrylmicrovmts)

</div>

![The protocol control room: OPAQUE login, signed logs, four clients and a server that holds only ciphertext](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/01-hero.png)

<div align="center">

<a href="https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/video/how-it-works.mp4"><img src="https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/video/how-it-works.jpg" alt="The 36-second explainer: a password becomes a key the server never sees, one wrapped key is derived into every other key, the relay verifies what it cannot read, a link is a key in the fragment, zero plaintext bytes" width="820"></a>

**[▶ Watch the 36-second explainer](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/assets/video/how-it-works.mp4)** · silent, loops · also live at **[acryl.dev/acrylmicrovmts](https://acryl.dev/acrylmicrovmts)**

</div>

## What it is

Four primitives that compose. Each can say "no" on its own.

| Primitive | What the server learns | What it can still enforce |
|---|---|---|
| **OPAQUE login** (RFC 9807) | nothing: no password, no hash, no verifier | rate limits, attempt TTLs, hidden account existence |
| **Derivation traces** | entry ids and contexts, never a key | which key generation a write belongs to |
| **Signed chains** (user · workspace · document) | membership, roles, invitations | every write is re-checked by the same reducer |
| **Encrypted relay** | ciphertext, sizes, clocks | signatures, clock order, snapshot ancestry, key generation |
| **Vault** | wrapped keys and ciphertexts | nothing about the plaintext |
| **Capability links** | a virtual device and an encrypted bundle | role, revocation, per-snapshot access |
| **Agent broker** | which endpoint an agent called | host, method, path, scope, signed audit |
| **Audit log** | signed events | order and authorship, verifiable offline |

It is small on purpose: about 6,200 lines of TypeScript, no framework, five dependencies
(`libsodium-wrappers-sumo`, `@serenity-kit/opaque`, `@noble/hashes`, `canonicalize`, `zod`).

## Install

```sh
npm install acrylmicrovmts
```

The main entry is `acrylmicrovmts`; it has no Node-only imports and runs in a browser. The WebSocket relay lives in `acrylmicrovmts/ws`, which needs Node and `ws`.

## Quick start

```sh
git clone https://github.com/acryldev/acrylmicrovmts
cd acrylmicrovmts
npm install

npm test              # 121 tests, ~8 s
npm run build         # dist + .d.ts, browser-safe core
npm run demo          # two people, one document, a rotation, a tampering server
npm run demo:vault    # a model key the operator cannot read
npm run demo:microvm  # secrets in a box, snapshot lineage, audit log
npm run demo:broker   # a key an agent can use but cannot read
```

```ts
import { InMemoryControlPlane, createAccount, loginAccount, serverCreateSetup, serverGetPublicKey }
  from "acrylmicrovmts";

const serverSetup = await serverCreateSetup();                  // keep in a KMS
const pinnedServerKey = await serverGetPublicKey(serverSetup);  // compile into the client
const server = new InMemoryControlPlane({ serverSetup });

const alice = await createAccount({
  server, username: "alice@example.com",
  password: "correct horse battery staple", pinnedServerKey,
});
// alice.exportKey never left this process.

const session = await loginAccount({ server, account: alice, pinnedServerKey });
// A session, without the server ever seeing the password.
```

The full tour, including documents, capability links and the vault, is in
**[docs/how-to-use.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/how-to-use.md)**.

## How it works

```
password ──OPAQUE──► exportKey ──HKDF──► KEK ──► main device keys   (server: ciphertext)
                                  └────► vault KEK ──► master key ──► per-secret keys
workspace key ──wrapped per device──► folder__ ──► snapshot ──► doctitle
                                                          └───► comment_
relay: snapshot + clocked updates + proof chain + presence, all encrypted
```

| Screenshot | What it shows |
|---|---|
| ![OPAQUE login](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/02-opaque-login.png) | Two accounts after registration and login: `exportKey`, a 256-character record that is not a password hash, per-request session credentials. |
| ![Signed logs](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/03-signed-logs.png) | The workspace chain (create, invite, accept) and the member-devices proof that pins every log head at one clock. |
| ![Encrypted relay](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/04-encrypted-relay.png) | Two clients syncing through a relay that holds ciphertext, with presence on a separate channel. |
| ![Capability link](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/05-capability-link.png) | A link whose key lives in the URL fragment; the visitor reads, the server cannot open it. |
| ![What the server holds](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/06-server-view.png) | The operator's view: registration records, wrapped keys, snapshots, updates — and zero plaintext bytes. |

Those images are screenshots of the real demo (`npm run demo:web`), not mockups: the page runs the
whole protocol in the browser, including the server.

## Agent secrets broker

An agent can **use** a credential without being able to **read** it.

```ts
const response = await broker.handle({
  url: "https://api.anthropic.com/v1/messages",
  method: "POST",
  headers: { "x-api-key": "__anthropic_api_key__" },   // placeholder, not the key
  body: JSON.stringify({ model, messages }),
  agentToken,   // minted by the orchestrator: one agent, one service, five minutes
});
```

The guest environment holds a placeholder and a short-lived token. The broker checks the token,
resolves the host to a service rule, injects the real credential, forwards, redacts the response, and
appends a signed audit record. The credential exists in the broker process for one request and
nowhere else — not in the environment, not in a snapshot, not in the audit log.

**Guaranteed:** no credential in the agent's view; host, method and path enforced before the vault is
opened; every decision signed and verifiable offline; echoed credentials stripped from responses.
**Not guaranteed:** that an allowed endpoint cannot be abused, or that the broker's operator cannot
read the key at use time. See [docs/agent-broker.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/agent-broker.md) for the four grades of
"cannot read" and which one this is.

`npm run demo:broker` shows the whole loop, including a hostile upstream that echoes the key back.


## Your own vault server

The vault is one package, `acrylmicrovmts`, and it runs on your own machine or server with no webboxes.ai
account:

```sh
npx acrylmicrovmts up
```

The command installs and starts the vault and broker user services, picks loopback ports, sets
up TLS (Tailscale certificate/serve when available, otherwise a local HTTPS certificate), and
prints the URL and a one-time setup code. Open the URL, create your vault (or set a new master
password on a migrated account), and manage items, agents, activity and backups from the web
client. Standard Bitwarden clients use the same server URL and see the same encrypted items.
Agents get a scoped token and a stdio MCP server (`npx acrylmicrovmts mcp`), and never hold a
raw credential. Remove everything with `npx acrylmicrovmts uninstall`.

The [user guide](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/user-guide.md) walks
through every screen with screenshots. Install, certificates, data files, backups and what the
operator can see are in [docs/vault-server.md](docs/vault-server.md).

## Documentation

| Document | Answers |
|---|---|
| [how-to-use.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/how-to-use.md) | install, the API tour, recipes, and the gotchas that will bite you |
| [user-guide.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/user-guide.md) | one-command install, the web client screens, agents, Bitwarden steps and backups, with real screenshots |
| [vault-server.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/vault-server.md) | the Bitwarden-compatible vault server: run it yourself, endpoints, what it can see |
| [agent-broker.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/agent-broker.md) | credentials an agent may use but cannot read: policy, tokens, wiring, limits |
| [architecture.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/architecture.md) | module map, boundaries, request flows, what is deliberately absent |
| [protocol.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/protocol.md) | normative: byte layouts, AAD construction, signature domains, clocks, error registry |
| [key-hierarchy.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/key-hierarchy.md) | every key, who can derive it, how rotation works |
| [threat-model.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/threat-model.md) | four trust tiers and what each one may claim |
| [decisions.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/decisions.md) | 13 ADRs, including where this deliberately differs from prior art |
| [microvms.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/microvms.md) | wiring it into a box: proxy vs attested secrets, snapshots, audit |
| [testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/testing.md) | what is tested, what is not, the gate before production |
| [provenance.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/provenance.md) | what inspired the design and what was not copied |

## Explainer

The 36-second film above is a HyperFrames composition in
[`video/acrylmicrovmts-explainer`](video/acrylmicrovmts-explainer). It is silent and loops, designed
to sit in a page hero, and every label is a property of the code:

`One password. A key the server never sees.` → `Wrap one key. Derive the rest.` →
`The relay verifies what it cannot read.` → `A link is a key in the fragment.` →
`Zero plaintext bytes. Nothing to leak.`

Run `npx hyperframes check` in that directory; the project passes lint, runtime, layout, motion and
contrast checks.

## Build and test

```sh
npm run check   # typecheck + 121 tests + build
```

| Area | Tests | Highlights |
|---|---|---|
| `crypto` | 19 | HKDF pinned against Node's implementation, AEAD tamper, signature domains |
| `opaque` | 8 | stable `exportKey`, dummy records, single-use attempts, pinned server key, credential window |
| `keyring` | 20 | key boxes, the four field checks, trace replay, vault, recovery |
| `chain` + `proof` | 28 | reorder/tamper/downgrade, invitations, last-admin guard, proof monotonicity |
| `relay` + `share` + `transport` + `ephemeral` | 21 | clock gates, rotation, viewer vs editor links, revocation, WS round-trip and reconnect, presence replay |
| `audit` | 7 | hash chain, reorder, tampered payload, author allow-list |
| `broker` | 15 | token signature/expiry/scope, injection, redaction, host/method/path denial, audit without secrets |

The adversarial cases are the interesting ones: relay re-entrancy, aliased clock tables, clock
accounting, swapped ciphertexts, cross-document replay. [docs/testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/testing.md) explains
each and lists what is still missing (golden vectors, property tests, an external review).

## Status

Prototype. **No external audit.** The protocol is stable enough to build on and small enough to
review in an afternoon; it is not something to put in front of a paying tenant without the review
gate in [docs/testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/testing.md).

- Protects you against a stolen database and a curious operator (tiers A and B).
- Does **not** protect against an operator that serves modified client code, or against secrets in
  a running VM's memory. [docs/threat-model.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/threat-model.md) is explicit about this.
- The relay is in memory; a production deployment swaps the `Map` for Postgres and keeps the file
  shape.

MIT licensed. Copyright 2026 ACRYL.dev. Provenance and attributions in
[NOTICE.md](NOTICE.md) and [docs/provenance.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/provenance.md).
