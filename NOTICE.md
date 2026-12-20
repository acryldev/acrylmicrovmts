# Notices

ACRYL microVMs · e2ee core
Copyright 2026 ACRYL.dev

Licensed under the MIT License. See [LICENSE](LICENSE).

## Third-party software

This library depends on the following packages. They are consumed as published dependencies; no
source from them is vendored into this repository.

| Package | Licence | Used for |
|---|---|---|
| `libsodium-wrappers-sumo` | ISC | XChaCha20-Poly1305, BLAKE2b, Ed25519, X25519 (`crypto_box`), HMAC-SHA256 |
| `@serenity-kit/opaque` | MIT | OPAQUE (RFC 9807), which wraps the Rust `opaque-ke` crate (MIT/Apache-2.0) |
| `@noble/hashes` | MIT | HKDF-SHA256 and SHA-256 |
| `canonicalize` | MIT | RFC 8785 JSON canonicalization |
| `zod` | MIT | boundary validation |
| `ws` (optional entry `./ws`) | MIT | WebSocket transport |

Development-only: `typescript`, `vitest`, `tsx`, `vite`, `playwright` (all MIT/Apache-2.0).

## Standards

- RFC 9807 — The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol
- RFC 9106 — Argon2
- RFC 5869 — HKDF
- RFC 8785 — JSON Canonicalization Scheme

## Design provenance

The architecture is inspired by prior end-to-end-encrypted systems and by public specifications;
the implementation is independent. No source code from the AGPL-licensed application that inspired
parts of the design is included or copied. The details, and what was deliberately done differently,
are in [docs/operators/provenance.md](docs/operators/provenance.md).

## Fonts and media

The explainer in `video/acrylmicrovmts-explainer` uses Manrope and DM Mono, both licensed under the
SIL Open Font License 1.1, and is rendered with HyperFrames. Screenshots in `docs/assets/screens`
are captures of the demo in `demo/`.
