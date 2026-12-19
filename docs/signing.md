# OpenPGP signing and verification (SQL version 2.1)

This document defines the extension-only signing API introduced by SQL version
**2.1** for release **1.1.0**. The contract below is fixed; implementation
changes that affect it must update this file in the same change.

## Relationship to the official `pgcrypto` documentation

Upstream contrib `pgcrypto` has no signing or verification functions. The
authoritative documentation for its existing API is the PostgreSQL manual:

- Current version: <https://www.postgresql.org/docs/current/pgcrypto.html>
- Versioned pages for every supported major:
  [15](https://www.postgresql.org/docs/15/pgcrypto.html),
  [16](https://www.postgresql.org/docs/16/pgcrypto.html),
  [17](https://www.postgresql.org/docs/17/pgcrypto.html),
  [18](https://www.postgresql.org/docs/18/pgcrypto.html),
  [19](https://www.postgresql.org/docs/19/pgcrypto.html)

We do **not** duplicate the manual here. Duplicating it would fork upstream
text that changes per PostgreSQL release and could drift from the behaviour
this extension is required to match bug for bug. This file documents only the
extension-only 2.1 API and points to the official sections for the contrib
primitives that the new functions build on:

| Reused contrib primitive | Official documentation |
| --- | --- |
| `armor()` / `dearmor()` and `pgp_armor_headers()` | [PGP encryption functions](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS), [Armor](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-ARMOR) |
| ASCII-armor and packet [limitations](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-LIMITATIONS) | Same page, "Limitations of PGP functions" |
| OpenPGP key handling and key IDs (`pgp_key_id`) | [PGP key ID](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-PGP-KEY-ID) |
| NULL handling (`STRICT` functions return NULL) | [NULL handling](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-NOTES-NULL-HANDLING) |
| Security limits and key/password exposure | [Security limits](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-NOTES-SEC-LIMITS) |

For the existing 2.0 surface this repository's own [README](../README.md) and
`SECURITY.md` remain the compatibility notes; the official manual is the
reference for contrib's documented behaviour.

## Compatibility contract

- SQL version `2.0` is frozen: its 37 contrib functions, signatures and
  attributes do not change. The verification tests that compare the catalogue
  with contrib stay attached to `2.0`.
- `2.1` adds the eight signing/verification overloads listed below and
  nothing else, for 45 functions in total. A database upgraded from `1.3`,
  `1.4` or `2.0` keeps every existing object.
- `CREATE EXTENSION pgcrypto` installs `2.1`; a database may still request
  `VERSION '2.0'`, `'1.4'` or `'1.3'`.
- Upgrade paths to test: `1.3 -> 2.1`, `1.4 -> 2.1` and `2.0 -> 2.1`, in
  addition to the existing `1.3 -> 1.4 -> 2.0` chain.
- This API is a **superset**, not part of contrib. A database that creates or
  calls any 2.1 function cannot be restored or run against contrib `pgcrypto`
  until those functions and the extension version are removed. Portable SQL
  should restrict itself to the 2.0 surface.

## API

### Signed message (MVP, 2.1)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign(data text, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_bytea(data bytea, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify(message bytea, key bytea)` | `text` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_bytea(message bytea, key bytea)` | `bytea` | `IMMUTABLE STRICT PARALLEL SAFE` |

SQL argument lists are unnamed (`proargnames IS NULL`), matching contrib's
style, and overload resolution is positional: two arguments mean
`(data, key)`; three mean `(data, key, password)`; four mean
`(data, key, password, options)`. An empty password string means an
unprotected key; `NULL` password is rejected by `STRICT` and returns
`NULL` rather than silently treating the key as unprotected.

Semantics:

- `pgp_sign*` produces a binary OpenPGP signed message (one-pass signature,
  literal-data and signature packets; no compression). The caller wraps it
  with `armor()` when ASCII armor is wanted; armor is not a function option.
- `pgp_verify*` parses the signed message, verifies the signature against the
  supplied key block, and returns the original payload only on success. Any
  parse or verification failure raises an error; it never returns unverified
  data. Compressed signed messages (for example `gpg --sign` output) are
  decompressed before checking, up to a nesting depth of 16.
- The `text` variants preserve PostgreSQL text semantics (UTF-8 payload, no
  extra conversion). The `bytea` variants are binary-safe and do not apply
  CRLF canonicalisation. The signing functions always emit binary signature
  packets; a `text-mode=1` option is not supported in this slice.
- `pgp_verify` validates the verified payload as database text before
  returning it; `pgp_verify_bytea` returns the raw bytes. A binary payload
  that is not valid text raises the normal PostgreSQL text-conversion error
  only after signature verification has succeeded.

### Detached signatures (later step, not in the current 2.1 slice)

Planned for a subsequent SQL 2.1 step; these functions are **not** created by
the current 2.1 scripts:

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign_detached_bytea(data bytea, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_detached(data text, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify_detached_bytea(data bytea, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_detached(data text, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |

Detached verification will return `false` for a validly parsed signature
that does not match the data or key, and raise an error for malformed input.

### Options

Options use the same `key=value` comma-separated syntax as the contrib PGP
functions (see [PGP options](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-OPTS)).
The 2.1 parser accepts only:

- `digest-algo=sha256|sha384|sha512` — hash used for the signature.

Parsing rules:

- Input is lowercased as ASCII and truncated at the first NUL byte, matching
  the contrib option-parser conventions.
- A `NULL` or whitespace-only options string selects the defaults.
- Items are separated by commas and must have the form `key=value` with
  non-empty key and value; empty items, missing `=` or extra `=` are
  malformed options.
- Unknown options, including `text-mode`, are rejected with the option name
  rather than ignored. `armor` is deliberately **not** an option; use
  `armor()` / `dearmor()`.

Defaults and curve validation:

- Default digest: SHA-256 for RSA, Ed25519 and NIST P-256; SHA-384 for NIST
  P-384; SHA-512 for NIST P-521.
- The minimum digest is enforced before calling rPGP: P-384 rejects SHA-256,
  and P-521 rejects SHA-256 and SHA-384. Ed25519, RSA and P-256 accept all
  three supported digests.
- Malformed options, unknown options, unsupported digests and too-weak digests
  raise SQLSTATE `22023` (`invalid_parameter_value`).

### Algorithms

The signing implementation covers:

- RSA PKCS#1 v1.5 (key algorithms 1 and 3; SHA-256, SHA-384, SHA-512).
- ECDSA over NIST P-256, P-384 and P-521 (key algorithm 19).
- EdDSA / Ed25519 V4 keys (key algorithm 22, Ed25519 OID).

All three algorithms are implemented and covered by unit/`pg_test` and
two-way GnuPG interoperability tests, including protected keys, signing
subkeys, primary-key preference, multi-key keyrings, per-curve digest
minimums and the missing/ambiguous signing-key errors.

DSA (algorithm 17) is accepted on **verification only**: legacy DSA data
signatures verify when the supplied key block contains the matching key,
while `pgp_sign*` rejects DSA keys, secret or public, with
`Unsupported signing algorithm`. DSA key generation/signing is obsolete in
modern OpenPGP and is not implemented.

Out of scope for 2.1: RFC 9580 v6 keys (X25519/X448/Ed25519/Ed448 v6),
Brainpool curves, post-quantum algorithms, and any encryption changes. SHA-1
signatures are accepted **on verification only** for old messages; signing
with SHA-1 is rejected as an unsupported digest (`22023`).

### Key selection

- **Signing:** select the primary key when it is signing-capable, otherwise a
  signing subkey. Signing capability comes from `key_flags().sign()` on direct
  key signatures (`0x1F`) or user-certification signatures
  (`0x10..=0x13`) for the primary key, and from the `SubkeyBinding` signature
  (`0x18`) for subkeys. A key block with no signing-capable key, or a
  certify-only primary with more than one signing subkey, raises an error
  rather than guessing. The key must be a secret key block; a public key passed
  to `pgp_sign*` is rejected. Algorithm/curve support is checked before
  password validation, so an unsupported key reports
  `Unsupported signing algorithm` even when it is protected.
- **Verification:** accept a public or secret key block; for a secret key only
  the public part is parsed and the password is never needed. The signature's
  issuer key ID / fingerprint must match exactly one candidate key in the
  supplied block. A key block without a matching key, or with zero or more than
  one matching key, raises an error. A message must contain exactly one
  supported V4 data signature; zero signatures, multiple signatures,
  unsupported signature versions/algorithms and non-signed messages are
  rejected.
- Protected secret keys use the existing S2K unwrapping (modes 0/1/3, checksum
  and SHA-1 hide types) and the supplied password. A missing password, wrong
  password, unsupported cipher and corrupt key packet produce distinct errors.
- Key expiration, revocation and owner-trust packets are **not** evaluated by
  data-signature verification; they are out of scope for this SQL API.

### Errors

New error messages and SQLSTATEs are added in `src/error.rs` without changing
any existing contrib message. Malformed options and digest/curve validation
use SQLSTATE `22023`; key, password, parsing and verification failures use
`39000` (`external_routine_invocation_exception`).

| SQLSTATE | Message | Condition |
| --- | --- | --- |
| `22023` | `Malformed signing options` | empty item, missing/extra `=`, empty key/value |
| `22023` | `Unknown signing option "<name>"` | option other than `digest-algo` |
| `22023` | `Unsupported digest algorithm "<name>"` | digest outside `sha256`/`sha384`/`sha512` |
| `22023` | `Digest algorithm "<digest>" is too weak for <curve>` | curve minimum not met |
| `39000` | `Several key blocks given` | multiple key blocks (signing) or multiple matching keys (verification) |
| `39000` | `Cannot sign with public key` | public key passed to `pgp_sign*` |
| `39000` | `No signing key found` | no primary/subkey carries the signing flag |
| `39000` | `Several signing keys found` | multiple signing subkeys and no signing primary |
| `39000` | `Unsupported signing algorithm` | unsupported key algorithm or curve |
| `39000` | `Need password for secret key` | protected key with missing or empty password |
| `39000` | `Wrong password for secret key` | protected key with an incorrect password |
| `39000` | `Unsupported cipher algorithm` | protected key using an unsupported S2K cipher |
| `39000` | `Corrupt key packet` | malformed or truncated key block |
| `39000` | `Malformed signed message` | truncated/corrupt OpenPGP message or key block in verify |
| `39000` | `Message is not signed` | valid literal/encrypted message without a data signature |
| `39000` | `Unsupported signature` | unsupported signature version, type or hash, or encrypted message |
| `39000` | `Several signatures found` | more than one data signature |
| `39000` | `Wrong key` | no candidate key in the block matches the issuer |
| `39000` | `Signature verification failed` | payload or signature bytes do not verify |
| `39000` | `Signing failed` | rPGP failed to construct the signature/message |

### Security notes

- Private keys and passwords are SQL function arguments and can appear in
  `pg_stat_activity`, logs or query history. This is inherent to a server-side
  SQL API and matches contrib's warning for `pgp_pub_encrypt` /
  `pgp_sym_encrypt`; applications should pass keys from a controlled source
  and avoid logging queries.
- Secret material (private key packets, S2K-derived keys, decrypted key
  material, intermediate buffers) is intended to be zeroized on drop where
  practical; explicit `zeroize` support is scheduled for the Stage 5
  hardening pass.
- Signature verification does not release payload bytes until verification
  succeeds, and comparison of digests/signatures uses constant-time equality
  where the underlying primitive provides it.
- Signing uses the process RNG for randomized algorithms (ECDSA nonces) and
  rPGP's signing implementation; do not reuse keys or nonces outside the
  library's control.

## GnuPG interoperability and fixtures

The following committed fixtures are GnuPG-signed Ed25519 messages in
`tests/signed/` (compressed literal-data messages as produced by
`gpg --sign`):

| Fixture | Signing key | Verified by | Payload |
| --- | --- | --- | --- |
| `gpg-ed25519-primary.bin` | `cv25519.sec.gpg` primary Ed25519 (unprotected, SHA-256) | `cv25519.pub.gpg` | `GnuPG Ed25519 primary\n` |
| `gpg-ed25519-protected.bin` | `ed25519-prot.sec.gpg` protected primary (SHA-256) | `ed25519-prot.sec.pub.gpg` | `GnuPG Ed25519 protected: привет\n` |
| `gpg-ed25519-subkey.bin` | `ed25519-sub.sec.gpg` signing subkey (SHA-256) | `ed25519-sub.pub.gpg` | `GnuPG Ed25519 subkey\n` |
| `gpg-rsa2048.bin` | `rsa2048.sec.gpg` primary RSA 2048 (SHA-256) | `rsa2048.pub.gpg` | `GnuPG RSA2048\n` |
| `gpg-rsa2048-sha1.bin` | `rsa2048.sec.gpg` primary RSA 2048 (SHA-1, verify-only) | `rsa2048.pub.gpg` | `GnuPG RSA2048 SHA1\n` |
| `gpg-rsa2048-protected.bin` | `rsa2048-protected.sec.gpg` protected primary (SHA-256) | `rsa2048-protected.pub.gpg` | `GnuPG RSA2048 protected\n` |
| `gpg-rsa3072.bin` | `rsa3072.sec.gpg` primary RSA 3072 (SHA-256) | `rsa3072.pub.gpg` | `GnuPG RSA3072\n` |
| `gpg-rsa4096.bin` | `rsa4096.sec.gpg` primary RSA 4096 (SHA-512) | `rsa4096.pub.gpg` | `GnuPG RSA4096\n` |
| `gpg-ecdsa-p256.bin` | `ecdsa-p256.sec.gpg` P-256 (SHA-256) | `ecdsa-p256.sec.pub.gpg` | `GnuPG ECDSA P-256\n` |
| `gpg-ecdsa-p384.bin` | `ecdsa-p384.sec.gpg` P-384 (SHA-384) | `ecdsa-p384.sec.pub.gpg` | `GnuPG ECDSA P-384\n` |
| `gpg-ecdsa-p521.bin` | `ecdsa-p521.sec.gpg` P-521 (SHA-512) | `ecdsa-p521.sec.pub.gpg` | `GnuPG ECDSA P-521\n` |
| `gpg-dsa2048.bin` | `dsa2048-verify.sec.gpg` DSA 2048 (SHA-256, verify-only) | `dsa2048-verify.pub.gpg` | `GnuPG DSA verify\n` |

Both directions are exercised:

- Unit tests and `pg_test` verify the committed GnuPG fixtures with our
  verification path (including protected-key blocks, secret key blocks, the
  SHA-1 RSA fixture and DSA verification-only).
- `scripts/interop-pgp-sign.sh` imports the test keys into a temporary
  `GNUPGHOME`, has GnuPG sign fresh messages which must verify via
  `pgp_verify` / `pgp_verify_bytea` (Ed25519, RSA 2048/3072/4096 protected and
  unprotected, ECDSA P-256/P-384/P-521 including a protected P-256 key, SHA-1
  verify-only and DSA verify-only), and has `pgp_sign` / `pgp_sign_bytea`
  sign messages which `gpg --decrypt` must verify and return byte-for-byte for
  Ed25519, RSA and ECDSA (protected/unprotected keys, UTF-8 text, binary
  payloads, signing subkey and configured digests). The script runs in CI on
  PostgreSQL 15–19.

The keys and the commands used to regenerate the key corpus are documented in
`tests/keys/README.md`.

## rPGP 0.22.1 findings

A throwaway spike outside the repository exercised rPGP 0.22.1 against GnuPG
2.2.27. The key corpus now lives in `tests/keys/`.

Findings:

- rPGP parses the V4 secret/public key blocks and exposes primary keys and
  secret subkeys as `SigningKey`; signing with a protected secret key works
  with the correct password, and fails with an empty or wrong password.
- `MessageBuilder::sign(&key, Password, HashAlgorithm)` produces a binary
  signed message (one-pass signature, literal data, signature packet) that
  `gpg --verify` accepts for Ed25519, RSA, ECDSA P-256/384/521 and a signing
  subkey. Passing the subkey's `SecretSubkey` signs with the subkey; the
  resulting signature verifies with that subkey's public material.
- Reverse direction works too: `gpg --sign` (compressed by default) is parsed
  with `Message::from_bytes(...).decompress()` and verified after reading the
  payload with `as_data_vec()`; this succeeds for Ed25519 (unprotected and
  protected), ECDSA P-256/384/521, RSA and signing subkeys.
- rPGP enforces a minimum hash size per curve: P-256 accepted SHA-256, P-384
  rejected SHA-256 and accepted SHA-384, P-521 accepted SHA-512. We validate
  `digest-algo` against the key curve instead of surfacing rPGP's low-level
  error; defaults are SHA-256 (RSA, P-256, Ed25519), SHA-384 (P-384) and
  SHA-512 (P-521).
- Key flags (`KeyFlags::sign()`) are available from the self-certification
  (`details.users[].signatures`) and from subkey binding signatures
  (`subkey.signatures`), which is enough to select the primary key or a
  signing subkey and reject encryption-only/ambiguous keys.
- rPGP does not check key expiration, revocation or trust during data
  signature verification; these are out of scope for the SQL API and are
  documented above.
- Wrong-password and corrupt-secret-key errors from rPGP are generic (`IO
  error: invalid input`). The SQL layer validates secret-key protection
  itself (as the existing key parser already does for contrib parity) and maps
  failures to stable extension errors.

Conclusion: rPGP covers the MVP signing algorithms (Ed25519 legacy, RSA,
ECDSA P-256/384/521) for both directions, including protected keys and signing
subkeys. Packet framing, options, key selection, error mapping and versioning
remain ours, consistent with the existing PGP implementation.

## Implementation slices

1. Design review and rPGP spike on existing Ed25519 keys plus GnuPG
   interoperability.
2. SQL versioning `2.0 -> 2.1` and tests that freeze the 2.0 catalogue.
3. Ed25519 signed-message vertical slice (`pgp_sign*`, `pgp_verify*`) with
   protected/unprotected keys and GnuPG interop. **(complete)**
4. RSA, then ECDSA P-256/P-384/P-521; expanded subkey/keyring/error tests.
   **(complete)**
5. Detached signatures and `text-mode` / final options work. **(next)**
6. Test corpus, fuzzing, zeroize, `cargo-deny`, docs and the 1.1.0 release.

Each slice updates this document if it changes a decision, and updates the
checklist in `TODO.md`.
