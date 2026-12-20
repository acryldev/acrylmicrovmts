<div align="center">

# acrylmicrovmts · e2ee core

**Your passwords and keys, yours alone.** A Bitwarden-compatible vault, and an optional broker that lets AI agents use selected keys without seeing them.

The package also carries the end-to-end encryption core behind
[ACRYL microVMs](https://acryl.dev/acrylmicrovm) and WebBoxes: a TypeScript implementation of OPAQUE
login, derivation-trace key management, signed logs, an encrypted relay, capability links and a
tamper-evident audit log, as a library you can read in an afternoon.

[![tests](https://img.shields.io/badge/tests-189%20passing-2ea043)](#build-and-test)
[![build](https://img.shields.io/badge/build-dist%20%2B%20d.ts-2ea043)](#build-and-test)
[![licence](https://img.shields.io/badge/licence-MIT-2496ed)](LICENSE)
[![status](https://img.shields.io/badge/status-prototype-f0b429)](#status)

[acrylmicrovmts in 3 steps](#acrylmicrovmts-in-3-steps) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Docs](#documentation) · [Explainer](#explainer) · [Live page](https://acryl.dev/acrylmicrovmts)

</div>

## Download acrylmicrovmts

One installer, everything inside: your passwords and keys, yours alone. First start of the unsigned build: on macOS right-click the app and choose Open; on Windows click More info, then Run anyway.

| OS | CPU | Installer |
| --- | --- | --- |
| macOS | Apple Silicon | [acrylmicrovmts-mac-arm64.dmg](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-mac-arm64.dmg) |
| macOS | Intel | [acrylmicrovmts-mac-x64.dmg](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-mac-x64.dmg) |
| Windows | x64 | [acrylmicrovmts-win-x64.exe](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-win-x64.exe) |
| Linux (Debian, Ubuntu) | x64 | [acrylmicrovmts-linux-x64.deb](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-linux-x64.deb) |
| Linux (portable) | x64 | [acrylmicrovmts-linux-x64.tar.gz](https://github.com/acryldev/acrylmicrovmts/releases/latest/download/acrylmicrovmts-linux-x64.tar.gz) |

## Set up with an AI agent

Copy this prompt into Claude Code, DeepSeek or another agent. It installs acrylmicrovmts for you, opens the browser so you choose your master password, and connects itself after you turn on agent access in Settings.

<!-- agent-setup-prompt:start -->
```text
Set up acrylmicrovmts for me. Read https://acryl.dev/acrylmicrovmts/install.md and follow it for this computer: download the acrylmicrovmts installer for my operating system and CPU, install and start it, and open the browser at the "Create your vault" page so I can choose my master password. After I have created the vault, ask me to turn on "Let AI agents use selected keys" in Settings (it is off by default), then connect yourself as an agent named "desktop-agent" with the scope the guide lists for a fresh vault, verify the MCP connection, and tell me the one-line MCP command. Do not ask me to run terminal commands, install Node, or paste any key; never print or store my master password.
```
<!-- agent-setup-prompt:end -->

## acrylmicrovmts in 3 steps

acrylmicrovmts is a private vault you run yourself: a web client, a server that works with the standard
Bitwarden apps, and a local broker that lets agents use credentials without ever holding them. Items
are encrypted on your device before they reach the server.

### 1. Install

```sh
npx acrylmicrovmts up
```

This installs and starts two user services (vault and broker, on loopback only), sets up HTTPS
(Tailscale when available, otherwise a local certificate), keeps everything under
`~/.local/share/acrylmicrovmts`, and prints:

```text
acrylmicrovmts is ready.
Open: https://127.0.0.1:18443
Setup code: XXXX-XXXX-XXXX-XXXX-XXXX
Enter the one-time setup code on the page to create your vault. It works once and expires in 30 minutes.
```

### 2. Open the URL and choose a master password

Open the printed URL. On a new vault, enter the one-time setup code, your email and a master password
under **Create your vault**, then select **Create my vault**. If the vault already has an account, the
page says **Set your master password**: enter the code and a new master password, then select
**Save password and open vault**. Your master password never leaves your browser.

**New vault: Create your vault**

![Create your vault, desktop light](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/vault/create-form-light.png)

**Existing account: Set your master password**

![Set your master password, desktop light](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/vault/claim-form-light.png)

### 3. Add items, connect Bitwarden, connect an agent

- **Add items:** open **Items**, select **Add item**, fill in Name and Password, then select **Save item**.
- **Use with Bitwarden:** open **Settings**, select **Copy URL** under **Use with Bitwarden**, then in the
  Bitwarden sign-in screen choose **Self-hosted** under **Logging in on**, paste the URL into **Server URL**,
  select **Save**, and log in. For the CLI: `bw config server <URL>`, then `bw login you@example.com`.
- **Connect an agent:** open **Agents**, select **Connect an agent**, name it, tick its scopes, then select
  **Create agent token** and copy the one-line command ending in `npx acrylmicrovmts mcp`. Agents call only
  the scopes you allow and never see the raw credential. A fresh install needs a broker policy
  (`npx acrylmicrovmts up --policy policy.json`) to offer scopes; see the guide.

**Items**

![Items, desktop light](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/vault/items-desktop-light.png)

**Agents**

![Agents, desktop light](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/vault/agents-main-light.png)

**Use with Bitwarden**

![Settings with Use with Bitwarden, desktop light](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/vault/settings-bitwarden-light.png)

**Start here:** [acrylmicrovmts guide](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md) ·
[All docs](https://github.com/acryldev/acrylmicrovmts/tree/main/docs) ·
[Bitwarden setup, step by step](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md#use-with-bitwarden-apps) ·
[Connect an agent](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md#connect-an-agent) ·
[Troubleshooting](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md#troubleshooting) ·
[Security model](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md#security-model-in-plain-words) ·
[Vault server reference](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/vault-server.md)

The rest of this page is the e2ee library behind the vault and ACRYL microVMs.

---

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

npm test              # 189 tests, ~8 s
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
**[docs/operators/how-to-use.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/how-to-use.md)**.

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
| ![What the server holds](https://raw.githubusercontent.com/acryldev/acrylmicrovmts/main/docs/assets/screens/06-server-view.png) | The operator's view: registration records, wrapped keys, snapshots, updates - and zero plaintext bytes. |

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
nowhere else - not in the environment, not in a snapshot, not in the audit log.

**Guaranteed:** no credential in the agent's view; host, method and path enforced before the vault is
opened; every decision signed and verifiable offline; echoed credentials stripped from responses.
**Not guaranteed:** that an allowed endpoint cannot be abused, or that the broker's operator cannot
read the key at use time. See [docs/operators/agent-broker.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/agent-broker.md) for the four grades of
"cannot read" and which one this is.

`npm run demo:broker` shows the whole loop, including a hostile upstream that echoes the key back.


## Vault documentation

The [acrylmicrovmts guide](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md) is the
one to read first: quick start, Bitwarden apps step by step, agents, Activity, backup and restore,
changing the master password, uninstall, troubleshooting and the security model in plain words, with
real screenshots. The [docs index](https://github.com/acryldev/acrylmicrovmts/tree/main/docs) links
every page; older operator and library docs live under
[docs/operators/](https://github.com/acryldev/acrylmicrovmts/tree/main/docs/operators).

## Documentation

| Document | Answers |
|---|---|
| [docs/README.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/README.md) | start here: install in 3 steps, Bitwarden apps, agents, backup and restore, troubleshooting, security model |
| [operators/vault-server.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/vault-server.md) | the Bitwarden-compatible vault server: routes, files, certificates, what it can see |
| [operators/agent-broker.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/agent-broker.md) | credentials an agent may use but cannot read: policy, tokens, limits |
| [operators/agent-broker-how-to.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/agent-broker-how-to.md) | raw HTTP calls through the broker, with a readable refusal |
| [operators/how-to-use.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/how-to-use.md) | the e2ee core API tour, recipes, and the gotchas that will bite you |
| [operators/architecture.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/architecture.md) | module map, boundaries, request flows, what is deliberately absent |
| [operators/protocol.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/protocol.md) | normative: byte layouts, AAD construction, signature domains, clocks, error registry |
| [operators/key-hierarchy.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/key-hierarchy.md) | every key, who can derive it, how rotation works |
| [operators/threat-model.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/threat-model.md) | four trust tiers and what each one may claim |
| [operators/decisions.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/decisions.md) | 13 ADRs, including where this deliberately differs from prior art |
| [operators/microvms.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/microvms.md) | wiring it into a box: proxy vs attested secrets, snapshots, audit |
| [operators/testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/testing.md) | what is tested, what is not, the gate before production |
| [operators/provenance.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/provenance.md) | what inspired the design and what was not copied |
| [operators/user-guide.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/user-guide.md) | the full screenshot gallery: every screen at desktop and phone, light and dark |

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
npm run check   # typecheck + 189 tests + build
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
accounting, swapped ciphertexts, cross-document replay. [docs/operators/testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/testing.md) explains
each and lists what is still missing (golden vectors, property tests, an external review).

## Status

Prototype. **No external audit.** The protocol is stable enough to build on and small enough to
review in an afternoon; it is not something to put in front of a paying tenant without the review
gate in [docs/operators/testing.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/testing.md).

- Protects you against a stolen database and a curious operator (tiers A and B).
- Does **not** protect against an operator that serves modified client code, or against secrets in
  a running VM's memory. [docs/operators/threat-model.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/threat-model.md) is explicit about this.
- The relay is in memory; a production deployment swaps the `Map` for Postgres and keeps the file
  shape.

MIT licensed. Copyright 2026 ACRYL.dev. Provenance and attributions in
[NOTICE.md](NOTICE.md) and [docs/operators/provenance.md](https://github.com/acryldev/acrylmicrovmts/blob/main/docs/operators/provenance.md).
