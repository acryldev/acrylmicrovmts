# Vault server (spec 001, phases P1 and P2)

A password server that the Bitwarden apps work with ("self-hosted, server URL"). It stores
ciphertext only. It runs on your own machine with no account anywhere, or as a box on webboxes.ai:
the same package either way.

## Run it

```sh
npm run build
node dist/cli.js serve --port 8087 --data ./vault-data --tls-cert cert.pem --tls-key key.pem
# once the package is published: npx acrylmicrovmts serve --port 8087 --data ./vault-data ...

# create an account (the official CLI has no register command)
ACRYLMICROVMTS_PASSWORD='a long passphrase' node dist/cli.js register --server https://localhost:8087 --email you@example.com

bw config server https://localhost:8087
bw login you@example.com
```

- **TLS is required by the apps.** The Bitwarden CLI and apps refuse a plain `http://` server URL,
  even on localhost. Pass `--tls-cert` and `--tls-key`, or put any TLS reverse proxy in front. For a
  self-signed certificate, start `bw` with `NODE_EXTRA_CA_CERTS=cert.pem`.
- `--data` holds `vault.json` (users, items, folders, refresh-token hashes) and `secrets.json` (the
  password pepper and the token signing key), both mode 0600. Back up both: without `secrets.json`
  nobody can log in.
- `--no-registration` closes `register` once your accounts exist. `--verbose` logs one line per
  request (method, path, status; never bodies or headers).
- Embedding: `import { createVaultServer, MemoryVaultStore, FileVaultStore } from "@acrylmicrovmts/e2ee/vault"`.
  `VaultStore` (`src/vault/store.ts`) is the seam for another store.

## What it can see

Ciphertext, ids, sizes, times, and your KDF settings. Items arrive already encrypted by the app
(Bitwarden's `EncString`, AES-256-CBC plus HMAC-SHA256 under the user key) and are stored as the
client's own JSON. The server rejects a name or note that is not an `EncString`, so a plaintext item
cannot be stored by mistake. Of your password it keeps only
`scrypt(HMAC-SHA256(pepper, masterPasswordHash))`; the pepper lives in `secrets.json`, apart from
the database file. A stolen `vault.json` alone does not allow offline guessing. A stolen
`vault.json` plus `secrets.json` does, against a hash of a hash (spec 001, "The guarantee").

## Endpoints (P1)

| Route | Notes |
|---|---|
| `POST /identity/accounts/prelogin`, `/prelogin/password` | KDF settings (two response shapes: older and current apps); unknown emails get the defaults |
| `POST /identity/accounts/register`, `/api/accounts/register` | client sends hash, wrapped user key, key pair; PBKDF2 at least 600000 iterations, Argon2id at least t=2, m=15 MB |
| `POST /identity/connect/token` | `password` and `refresh_token` grants; access token is an HS256 JWT valid 1 h; refresh token valid 90 days sliding; 10 failures per 15 min per email, then 429 |
| `GET /api/accounts/profile`, `/api/accounts/revision-date`, `GET /api/sync` | account keys, folders, ciphers |
| `POST /api/ciphers`, `PUT/POST /api/ciphers/:id`, `PUT /:id/partial`, `PUT /:id/delete` (trash), `PUT /:id/restore`, `DELETE /:id` (permanent), `GET /:id` | out-of-date updates (`lastKnownRevisionDate`) are refused |
| `GET/POST /api/folders`, `GET/PUT/POST/DELETE /api/folders/:id` | deleting a folder moves its items out of it |
| `POST /api/accounts/key-management/user-key-id`, `/events/collect`, `/api/config`, `/alive` | acknowledged; the server keeps nothing from them |

## Two logins, one vault (P2)

One master password, one user key (the key that encrypts items), wrapped twice:

| Wrapping | Under | Opened by |
|---|---|---|
| `key` | the Bitwarden stretched master key (KDF -> HKDF-Expand "enc"/"mac") | the Bitwarden apps and CLI |
| `opaqueKey` | a key HKDF-derived from the OPAQUE export key, which never leaves the client | our client (`loginVault`) |

Both are EncStrings (AES-256-CBC + HMAC-SHA256). The server keeps both and decrypts neither.

```ts
import { createVaultAccount, loginVault } from "acrylmicrovmts/vault";
const { serverKey } = await createVaultAccount({ server, email, password });   // pin serverKey
const session = await loginVault({ server, email, password, pinnedServerKey: serverKey });
await session.items();                                  // decrypted, written by any client
await session.createLogin({ name: "GitHub", username: "me", password: "..." });
await session.changeMasterPassword({ currentPassword, newPassword });
```

| Route | Notes |
|---|---|
| `GET /identity/opaque/server-key` | the OPAQUE server public key, to pin |
| `POST /identity/opaque/register/start` | stateless OPAQUE registration response; the record is stored by `register` (below) |
| `POST /identity/accounts/register` | now also takes `opaque: { registrationRecord, key }`; optional, so P1 accounts and apps still register |
| `POST /identity/opaque/login/start`, `/login/finish` | OPAQUE login; finish returns the same body as `connect/token` plus `OpaqueKey`. Login states live 60 s in memory and are single use; unknown emails and accounts without OPAQUE get a dummy answer; failures share the password grant's 10-per-15-minutes limit |
| `POST /api/accounts/opaque/password` | change the master password: needs the current master password hash; replaces hash, `key`, `opaqueRecord`, `opaqueKey` (and KDF settings); the user key stays, so no item is re-encrypted; rotates the security stamp and revokes refresh tokens |
| `POST /api/accounts/password`, `/kdf`, `/key`, `/key-management/rotate-user-account-keys` | refused with 400 "Change the master password with the acrylmicrovmts client": changing from another app would leave the OPAQUE login on the old password |

Decision (spec 001, P2 item 4): the master password changes **from our client only**. Re-wrapping
both from a Bitwarden client would need the server to learn the new OPAQUE record from a client
that does not speak OPAQUE, which is impossible without the password.

`secrets.json` gains `opaqueSetup` (the OPAQUE server key pair and OPRF seed); a P1 file is upgraded
in place on first start. Back it up with the rest: without it no OPAQUE login works. Accounts made in
P1 have no OPAQUE half yet (open: add it from an authenticated client). Our client needs no
trust beyond the pinned server key; without `pinnedServerKey` it fetches the key on first use.

Proof: `npm run proof:two-logins` (`scripts/two-logins-proof.mjs`).

Not in P1/P2: organizations and sharing (P4), two-step login, Send, attachments, push, emergency
access, the web vault, changing the master password from a Bitwarden app, bulk cipher routes, import.

## How the API was learned (ADR-014)

From Bitwarden's public help pages and the requests the official CLI makes: the CLI was run against
a logging stub and then against this server, and each missing route or response field was added
when the client asked for it (for example the `prelogin/password` response shape, the
`MasterPasswordUnlock` and `AccountKeys` objects in the token response, and the user-key-id call).
The CLI's bundled client code was read only to see which response fields it requires; nothing was
copied from it, from Vaultwarden, or from the Bitwarden server repository.

## Proof

`npm run proof:bw` (script `scripts/bw-cli-proof.mjs`) installs `@bitwarden/cli` into a temp
folder, starts the built server over https, registers accounts (Argon2id and PBKDF2) and drives:
`config server`, `login`, `sync`, folder create / rename / delete, item create / edit / trash /
restore / permanent delete, `logout`, `login` again, and checks `vault.json` holds no plaintext.
The CLI is a test tool only and is never a dependency.
