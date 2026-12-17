# OpenPGP signing and verification (SQL version 2.1)

This document defines the extension-only signing API planned for release
**1.1.0** with extension SQL version **2.1**. It is a design document: the
contract below is fixed before implementation, and any deviation must update
this file in the same change.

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
- `2.1` adds the signing/verification functions listed below and nothing else.
  A database upgraded from `1.3`, `1.4` or `2.0` keeps every existing object.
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

Argument positions for the optional parameters are fixed to avoid ambiguity:
two arguments mean `(data, key)`; three mean `(data, key, password)`; four
mean `(data, key, password, options)`. An empty password string means an
unprotected key; `NULL` password is rejected (the function is `STRICT`, so
`NULL` in the password position returns `NULL` rather than silently treating
the key as unprotected).

Semantics:

- `pgp_sign*` produces a binary OpenPGP signed message (literal-data packet
  plus signature packet). The caller wraps it with `armor()` when ASCII armor
  is wanted; armor is not a function option.
- `pgp_verify*` parses the signed message, verifies the signature against the
  supplied key block, and returns the original payload only on success. Any
  parse or verification failure raises an error; it never returns unverified
  data.
- The `text` variants preserve PostgreSQL text semantics (UTF-8 payload, no
  extra conversion). The `bytea` variants are binary-safe and do not apply
  CRLF canonicalisation. Text-mode OpenPGP signatures are a separate,
  explicitly documented option (see below), not an implicit consequence of
  the SQL type.

### Detached signatures (second step, planned for 2.1)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign_detached_bytea(data bytea, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_detached(data text, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify_detached_bytea(data bytea, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_detached(data text, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |

Detached verification returns `false` for a validly parsed signature that does
not match the data or key, and raises an error for malformed input.

### Options

Options use the same `key=value` comma-separated syntax as the contrib PGP
functions (see [PGP options](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-OPTS)).

MVP options:

- `digest-algo=sha256|sha384|sha512` — hash used for the signature; default
  `sha256` for RSA/ECDSA and the key's native hash for Ed25519. Explicit
  combinations are validated against the curve where the OpenPGP spec requires
  it.
- `armor` is deliberately **not** an option; use `armor()`/`dearmor()`.
- `text-mode=1` (optional, if included in the first slice) selects a
  canonical-text signature with CRLF line endings; it applies to both text and
  bytea input and is documented separately.

Any unknown or unsupported option raises an invalid-parameter error with the
option name; options are never silently ignored except where contrib parity
explicitly requires it.

### Algorithms

MVP signing algorithms:

- RSA PKCS#1 v1.5 (key algorithms 1 and 3; signatures 1/3 with SHA-256,
  SHA-384, SHA-512). Keys of 2048, 3072 and 4096 bits are covered by tests.
- ECDSA over NIST P-256, P-384 and P-521 (key algorithm 19).
- EdDSA / Ed25519 V4 keys (key algorithm 22, Ed25519 OID).

Key parsing already accepts EdDSA and ECDSA packets for `pgp_key_id()`, so the
first vertical slice is Ed25519 end to end. DSA (algorithm 17) is decided
separately after the three MVP algorithms; if added, it is verify-first because
generating new DSA keys is obsolete in modern OpenPGP.

Out of scope for 2.1: RFC 9580 v6 keys (X25519/X448/Ed25519/Ed448 v6),
Brainpool curves, post-quantum algorithms, and any encryption changes. SHA-1
signatures may be accepted **on verification only** for old messages, behind a
documented compatibility note; signing with SHA-1 is rejected.

### Key selection

- Signing: select the primary key when it is signing-capable, otherwise a
  signing subkey. A key block with no signing-capable key, or with multiple
  signing keys and no selector, raises an error rather than guessing. The key
  must be a secret key block; a public key passed to `pgp_sign*` is rejected.
- Verification: accept a public or secret key block and match the signature's
  issuer key ID/fingerprint. A key block without a matching key, or a message
  with zero or more than one signature in the MVP, raises an error.
- Protected secret keys use the existing S2K unwrapping (modes 0/1/3, checksum
  and SHA-1 hide types) and the supplied password. Wrong password, unsupported
  cipher and corrupt key produce distinct errors (see below).

### Errors

New error messages and SQLSTATEs are added to `src/error.rs` without changing
any existing contrib message. The implementation must cover at least:

- no signing key / unsupported signing algorithm;
- wrong or missing key password, corrupt key packet;
- malformed signed message, unsupported signature version or hash;
- signature does not match data or key (verify fails, returns no payload);
- unknown or malformed signing option.

### Security notes

- Private keys and passwords are SQL function arguments and can appear in
  `pg_stat_activity`, logs or query history. This is inherent to a
  server-side SQL API and matches contrib's warning for `pgp_pub_encrypt` /
  `pgp_sym_encrypt`; applications should pass keys from a controlled source
  and avoid logging queries.
- All secret material (private key packets, S2K-derived keys, decrypted key
  material, session buffers) must be zeroized on drop where practical.
- Signature verification must not return payload bytes until verification
  succeeds, and comparison of digests/signatures uses constant-time equality
  where the primitive provides it.
- SIGNING requires strong randomness for ECDSA (or an RFC 6979 nonce if the
  implementation chooses deterministic ECDSA; this must be documented and
  tested before release).

## Implementation slices

1. Design review and rPGP spike on existing Ed25519 keys plus GnuPG
   interoperability.
2. SQL versioning `2.0 -> 2.1` and tests that freeze the 2.0 catalogue.
3. Ed25519 signed-message vertical slice (`pgp_sign*`, `pgp_verify*`) with
   protected/unprotected keys and GnuPG interop.
4. RSA, then ECDSA P-256/P-384/P-521; subkeys, keyrings and error paths.
5. Detached signatures and `digest-algo`/`text-mode` options.
6. Test corpus, fuzzing, zeroize, `cargo-deny`, docs and the 1.1.0 release.

Each slice updates this document if it changes a decision, and updates the
checklist in `TODO.md`.
