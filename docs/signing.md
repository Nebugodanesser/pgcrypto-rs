# OpenPGP signing and verification (SQL versions 2.1, 2.2, 2.3 and 2.4)

This document defines the extension-only signing API introduced by SQL version
**2.1** for release **1.1.0**, the cryptographic key-binding validation added
by **1.1.1** without changing that SQL contract, the lifecycle-aware,
explicit-time overloads added by SQL version **2.2** in release **1.2.0**,
the additive key-status introspection helper added by SQL version **2.3** in
release **1.3.0**, and the unified RFC 9580 v6 behavior added by SQL version
**2.4** in release **1.4.0**: read-only V6 key inspection, lifecycle-aware V4/V6 signature
verification, lifecycle-aware V4/V6 inline and detached signing (including
protected V6 secret-key handling for signing), and unified V4/V6
encryption/decryption (PKESK v6 + SEIPDv2, SKESK v6 and v4 Argon2 SKESK
decryption, while symmetric encryption stays byte-compatible V4). The 2.1 contract is frozen and
remains lifecycle-blind and V4-only; 2.2 adds expiration, revocation and
caller-supplied trust policy; 2.3 adds only `pgp_key_status` for inspecting the
same lifecycle state without changing any earlier object; 2.4 keeps the
62-function catalogue and rebinds 24 existing functions in place:
`pgp_key_id`/`pgp_key_status`, the four lifecycle-aware verification
overloads, the four lifecycle-aware signing overloads, the four
`pgp_sym_decrypt*` overloads, the four `pgp_pub_encrypt*` overloads and the
six `pgp_pub_decrypt*` overloads. Frozen SQL `2.0`–`2.3` keep strict V4
behaviour with 40-hex anchors and V4-only key inspection, verification,
signing and encryption/decryption. The contract below is fixed;
implementation changes that affect it must update this file in the same
change.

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
- `2.1` is frozen: it adds the sixteen signing/verification and
  detached-signature overloads listed below and nothing else, for 53 functions
  in total. Its verification functions stay `IMMUTABLE` and lifecycle-blind.
- `2.2` is frozen at 61 functions: it adds eight lifecycle-aware overloads
  (four signing and four verification) and does not alter the 2.0 or 2.1
  objects, attributes or behaviour.
- `2.3` is frozen at 62 functions: it adds one additive key-status
  introspection helper, `pgp_key_status(bytea, timestamptz, text[])`, without
  altering any 2.0, 2.1 or 2.2 signature, attribute or behaviour.
- `2.4` is the default extension version at 62 functions: it keeps the exact
  2.2/2.3 signatures, positional unnamed inputs and attributes, and rebinds
  24 existing functions via `CREATE OR REPLACE FUNCTION` statements in
  `sql/pgcrypto--2.3--2.4.sql`: `pgp_key_id` and `pgp_key_status` to unified
  V4/V6 key-inspection wrappers, the four lifecycle-aware `pgp_verify*`
  overloads to unified V4/V6 verification wrappers, the four lifecycle-aware
  `pgp_sign*`/`pgp_sign_detached*` overloads to unified V4/V6 signing
  wrappers, the four `pgp_sym_decrypt*` overloads to unified symmetric
  decryption wrappers, and the four `pgp_pub_encrypt*` plus six
  `pgp_pub_decrypt*` overloads to unified public-key encryption/decryption
  wrappers (`pgp_sym_encrypt*` stays on the frozen V4 wrappers). No SQL
  functions are added and no `_v6` SQL names exist. SQL `2.4` supports
  unprotected and protected Ed25519/Ed448 V6 keys, direct-key-only keys and V6
  signing subkeys, validates bindings/flags/expiry/revocation, writes/reads V6
  PKESK v6 + SEIPDv2 with AEAD/HKDF, decrypts V6 SKESK and v4 Argon2 SKESK
  messages, and rejects V5 keys and mixed V4/V6 keyrings explicitly. V6
  signatures are salted and non-deterministic. No frozen `2.4` base script is
  shipped; the default `2.4` base is generated by pgrx.
- Frozen SQL `2.0`–`2.3` keep strict V4 key inspection, verification, signing
  and encryption/decryption with 40-hex anchors and reject V6 keys/signatures/
  SKESK messages and 64-hex anchors even after the shared library is upgraded.
  The lifecycle-blind 2.1 signing and verification functions remain V4-only in
  every version; there is no lifecycle-blind V6 API.
- `CREATE EXTENSION pgcrypto` installs `2.4`; a database may still request
  `VERSION '2.3'`, `'2.2'`, `'2.1'`, `'2.0'`, `'1.4'` or `'1.3'`.
- Upgrade paths to test: `2.3 -> 2.4`, `2.2 -> 2.4`, `2.1 -> 2.4`,
  `2.0 -> 2.4`, `1.4 -> 2.4`, `1.3 -> 2.4`, and each intermediate step
  (`1.3 -> 1.4 -> 2.0`, `2.0 -> 2.1 -> 2.2 -> 2.3 -> 2.4`). A database
  upgraded in place keeps every existing object.
- This API is a **superset**, not part of contrib. A database that creates or
  calls any 2.1, 2.2, 2.3 or 2.4 function cannot be restored or run against
  contrib `pgcrypto` until those functions and the extension version are
  removed. Portable SQL should restrict itself to the 2.0 surface.

## API

### Signed message (2.1)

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
  packets (signature type `0x00`); a `text-mode=1` option is not supported.
  Verification accepts both binary and OpenPGP text signatures (`0x01`), so
  `gpg --sign --textmode` output verifies; OpenPGP text signatures follow the
  standard canonical line-ending rule (LF and CRLF forms match).
- `pgp_verify` validates the verified payload as database text before
  returning it; `pgp_verify_bytea` returns the raw bytes. A binary payload
  that is not valid text raises the normal PostgreSQL text-conversion error
  only after signature verification has succeeded.

### Detached signatures (2.1)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign_detached_bytea(data bytea, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_detached(data text, key bytea [, password text [, options text]])` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify_detached_bytea(data bytea, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_detached(data text, signature bytea, key bytea)` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |

Detached signing uses the same positional argument rules as the signed-message
functions: two/three/four arguments mean `(data, key)`, `(data, key, password)`
and `(data, key, password, options)`, an empty password selects an unprotected
key, and `NULL` arguments return `NULL` via `STRICT`. Detached verification
always takes three arguments, `(data, signature, key)` in the matching
`text`/`bytea` variant, and returns `NULL` if any of them is `NULL`.

Semantics:

- `pgp_sign_detached*` produces one binary OpenPGP detached signature packet
  (signature type `0x00`) and does not embed the data. The caller composes
  ASCII armor with the existing `armor()` / `dearmor()` functions; armor is
  not a signing option. The key-selection, password, digest, options and curve
  minimum rules are identical to `pgp_sign*`.
- `pgp_verify_detached*` parses exactly one detached signature packet, verifies
  it against `data` and the supplied public or secret key block, and returns
  `true` only when the signature verifies. A validly parsed, supported
  signature that does not match the data, whose signature bytes do not verify,
  or whose issuer key ID/fingerprint matches no key in the supplied block
  returns `false`.
- Malformed or truncated signature bytes, non-signature packets, multiple
  signature packets, unsupported signature versions/types/hashes, ambiguous
  multiple matching keys and malformed key blocks raise errors rather than
  returning `false`. The malformed-signature error reuses the
  `Malformed signed message` message with SQLSTATE `39000`.
- The `text` variant signs/verifies the database text's UTF-8 bytes exactly and
  never converts line endings. The `bytea` variant is binary-safe. Both verify
  OpenPGP text signatures (for example from `gpg --detach-sign --textmode`),
  whose signature type triggers the standard LF/CRLF canonicalisation; a
  binary signature from `pgp_sign_detached*` never canonicalises.

### Lifecycle-aware signed message (2.2)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign(data text, key bytea, password text, options text, at_time timestamptz)` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_bytea(data bytea, key bytea, password text, options text, at_time timestamptz)` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify(message bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `text` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_bytea(message bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `bytea` | `IMMUTABLE STRICT PARALLEL SAFE` |

### Lifecycle-aware detached signatures (2.2)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_sign_detached(data text, key bytea, password text, options text, at_time timestamptz)` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_sign_detached_bytea(data bytea, key bytea, password text, options text, at_time timestamptz)` | `bytea` | `VOLATILE STRICT PARALLEL SAFE` |
| `pgp_verify_detached(data text, signature bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_verify_detached_bytea(data bytea, signature bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `boolean` | `IMMUTABLE STRICT PARALLEL SAFE` |

The 2.2 functions are additive overloads with unnamed SQL arguments. The
signing overloads require all five arguments: pass an empty password `''` for
an unprotected key and an empty options string `''` for the defaults (two-,
three- and four-argument calls resolve to the 2.1 overloads). Verification
requires both `at_time` and `trust_anchors`; `NULL` in any argument returns
`NULL` through `STRICT`.

### Lifecycle and trust semantics (2.2)

The 2.2 overloads apply the same parsing, options, algorithms, key selection
and key-binding validation as 2.1, plus the following explicit policy. The
frozen 2.1 functions never evaluate any of it.

- **Explicit time.** `at_time` is converted from PostgreSQL `timestamptz` to
  whole Unix seconds (any subsecond remainder is discarded). `infinity`,
  `-infinity` and values that cannot be represented raise `Invalid lifecycle
  time` (SQLSTATE `22023`). All 2.2 verification functions remain `IMMUTABLE`
  because time and trust policy are arguments rather than hidden state.
- **Caller-supplied trust anchors.** `trust_anchors` is a non-`NULL` array of
  full 40-hex-character V4 primary-key fingerprints. Letter case is ignored
  and ASCII whitespace around each entry is trimmed. A `NULL` array element,
  an empty/whitespace-only string, a non-hex character or the wrong length
  raises `Malformed trust anchor "<value>"` (SQLSTATE `22023`; a `NULL`
  element reports `""`). An empty array is valid input but trusts nothing.
  A signature is accepted only when the primary-key fingerprint of the key
  block that contains the matching signing key appears in `trust_anchors`;
  otherwise verification raises `Key is not trusted` (SQLSTATE `39000`).
  Supplying a subkey fingerprint does not establish trust. Trust is never
  inferred from self-signatures, third-party certifications, key packets or
  PGPPR trust packets; owner trust is entirely the caller's policy.
- **Signature validity.** A data signature must carry a creation time
  (`Signature has no creation time` otherwise). It is not yet valid when its
  creation time is greater than `at_time` (`Signature is not yet valid`), and
  if it has a signature-expiration duration `D`, it is expired when
  `at_time >= creation + D` (`Signature has expired`). A signature is valid
  only in the half-open interval `[creation, creation + D)`; with no
  expiration duration only the lower bound applies.
- **Key and subkey validity.** A primary key or subkey is not yet valid when
  `at_time < component_creation` (`Key is not yet valid`). Key expiration
  durations are measured from the component's creation time; the component is
  expired when `at_time >= component_creation + expiry`
  (`Key has expired`). Both primary-key expiration and signing-subkey binding
  expiration are enforced, and the primary lifecycle is checked before any
  subkey.
- **Verified self-signatures only.** Building on the 1.1.1 binding
  validation, only cryptographically verified self-signatures can establish
  key flags, signing capability, key or subkey expiration, or revocation.
  Future self-signatures (creation time greater than `at_time`) are ignored
  and expired self-signatures are excluded. If no active self-signature
  remains, the key fails with `Key has no valid self-signature` (or
  `Key has expired`/`Key has been revoked` when that is the reason). The
  newest active self-signature (greatest creation time) determines the
  component's flags and expiration; if several share that newest creation
  time, their flags are combined and the earliest expiration applies.
  Third-party signatures are ignored.
- **Revocation.** Verified revocation signatures take effect at their creation
  time: a revocation is not yet effective when `at_time < revocation_creation`
  and is effective when `at_time >= revocation_creation`. Primary-key
  revocations, subkey revocations and user-ID certification revocations are
  evaluated. A revoked component raises `Key has been revoked`. Revoking a
  non-primary user ID removes that user ID's certifications but leaves the key
  usable if another active self-signature (a direct-key signature or a
  non-revoked user-ID certification) remains; a key block whose only user ID
  is revoked fails with `Key has been revoked` at and after the revocation
  time.
- **Unsupported revocation mechanisms fail closed.** A key block containing a
  designated-revoker subpacket, or a revocation signature that cannot be
  verified as a self-revocation (for example one issued by another key), is
  rejected with `Unsupported revocation mechanism` (SQLSTATE `39000`)
  whenever lifecycle is evaluated, regardless of `at_time`. The frozen 2.1
  functions still do not evaluate revocation.
- **Signing capability.** A verification signature must be made by a key
  that is valid at `at_time` and has the signing capability: a valid primary
  key without the signing flag raises `Key is not valid for signing`, and a
  verification using a subkey requires that subkey's active binding to grant
  signing capability as well. Signing with a public key, missing/multiple
  signing keys and algorithm errors keep the 2.1 messages.
- **Updated key blocks required.** Revocation and expiration are evaluated
  only from packets present in the supplied key block. An old public-key block
  exported before a revocation does not contain the revocation packet and
  therefore cannot reveal the later revocation; it still verifies at 2.2 under
  the old snapshot if `at_time` is after the revocation occurred elsewhere.
  Callers must supply an up-to-date key block (including revocation
  certificates) to enforce revocation.
- **Detached verification errors.** For 2.2 detached verification, a
  supported signature whose issuer matches no key in the supplied block still
  returns `false` (as in 2.1), and a signature that matches a trusted,
  lifecycle-valid key but fails cryptographic verification returns `false`.
  Malformed input and unsupported signatures still raise their 2.1 errors, and
  every lifecycle or trust-policy failure (untrusted anchor, not-yet-valid or
  expired key/signature, revoked key, unsupported revocation, non-signing key)
  raises an error instead of returning `false`. The signed-message functions
  never return unverified payload bytes.
- **Lifecycle-aware signing does not backdate.** The 2.2 signing overloads
  validate and select the signing key (including its lifecycle) at `at_time`,
  then produce the same signature format as 2.1. rPGP creates the signature
  packet using the current system wall-clock time, not `at_time`; there is no
  backdating option. In particular, a key valid at a historical `at_time` but
  already expired at the current clock cannot produce a signature that passes
  2.2 verification, and a signature produced at a historical `at_time` carries
  the current creation time so it is not yet valid at that historical time.
  `at_time` also does not add signature-expiration options.
- **No key-status helper in 2.2.** The 1.2.0 contract consists only of the
  eight overloads above; a structured introspection helper was deliberately
  omitted from that release. SQL 2.3 adds `pgp_key_status` additively without
  changing the frozen 2.2 functions or behaviour (see below).

### Key-status introspection (2.3)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_key_status(key bytea, at_time timestamptz, trust_anchors text[])` | `TABLE (fingerprint text, key_id text, primary_fingerprint text, is_subkey boolean, can_certify boolean, can_sign boolean, can_encrypt boolean, can_authenticate boolean, created_at timestamptz, expires_at timestamptz, revoked_at timestamptz, trusted boolean, valid boolean, status text, reason text)` | `IMMUTABLE STRICT PARALLEL SAFE` |

`pgp_key_status` is the only SQL 2.3 addition. Its three input arguments are
positional and unnamed, matching the earlier APIs; the fifteen `OUT` columns
are named as listed. `STRICT` means a `NULL` `key`, `at_time` or
`trust_anchors` returns zero rows.

Semantics:

- **Key blocks and keyrings.** `key` is parsed and cryptographically validated
  exactly like a 2.2 verification key block, including key-binding validation
  (primary self-signatures, user IDs, subkey bindings, back-signatures and
  third-party-signature exclusion). Malformed, truncated or invalid blocks
  still raise `Corrupt key packet` (SQLSTATE `39000`). Public and secret key
  blocks are both accepted; no password is needed or used, and secret material
  never appears in the output. A keyring produces rows for every block in
  input order, and within each block the primary key row comes first followed
  by its subkey rows in packet order.
- **Input validation.** `at_time` and `trust_anchors` use the same parsing as
  2.2: `infinity`, `-infinity` and unrepresentable times raise `Invalid
  lifecycle time` (`22023`), malformed anchors and `NULL` anchor elements
  raise `Malformed trust anchor "<value>"` (`22023`), and anchor matching is
  full 40-hex V4 primary-fingerprint matching with ASCII whitespace trimmed
  and letter case ignored. Duplicate anchors are harmless; an empty array is
  valid and trusts nothing; a subkey fingerprint never establishes trust.
  Unlike 2.2 verification, lifecycle, revocation or trust failures are
  reported in the returned rows instead of raising an error.
- **Time conversion.** As in 2.2, `at_time` is converted to whole Unix seconds
  by flooring (`micros.div_euclid(1_000_000)`). Fractional timestamps floor
  to the containing whole second, including pre-1970 values (for example
  `1969-12-31 23:59:59.999999+00` becomes `-1`).
- **Columns.** `fingerprint` and `key_id` are upper-case hex; subkey rows carry
  the primary's `primary_fingerprint` and `is_subkey = true`. `created_at` is
  the component creation time and `expires_at` is the active self-signature
  key-expiration boundary (for a subkey row, the earliest of its own and its
  primary's expiry), or `NULL` when no active signature supplies one.
  `revoked_at` is the earliest verified direct key or subkey revocation
  timestamp, including a future revocation whose time has not yet been reached;
  on a primary row it is populated from a user-ID revocation only when no
  active self-signature remains and an effective revoked UID with
  certifications was seen. For subkey rows it is the earliest of the subkey's
  and primary's revocation timestamp. Neither timestamp changes `valid` on its
  own; `valid` and `status` are evaluated at `at_time`.
- **Capabilities.** `can_certify`, `can_sign`, `can_encrypt` and
  `can_authenticate` come from the newest active verified self-signature(s),
  combined across signatures that share the newest creation time. `can_encrypt`
  is true when the communications or storage encryption key flag is present.
  Capabilities are derived from the component's own newest active
  self-signature even when the component's lifecycle is invalid (for example a
  revoked subkey still reports its bound capabilities, and a subkey of an
  invalid primary still reports its binding's capabilities); all four are
  `false` for `unsupported_revocation` rows.
- **Trust.** `trusted` is true only when the block's primary fingerprint is in
  `trust_anchors`; it is evaluated per primary block and copied to that
  block's subkey rows. It never changes `valid` or `status`. A caller that
  uses the helper for authorization must therefore check `trusted`, `valid`,
  the required capability and its own signature verification, or use the 2.2
  verification functions which enforce all of them.
- **Status precedence.** `status` is one of the codes below and `reason` is
  the exact 2.2 error message (or `NULL` for `valid`), with the same
  precedence as the frozen 2.2 lifecycle evaluator: `not_yet_valid` first;
  then an effective revocation; then, if no active self-signature remains,
  `revoked` (an effective revoked UID with certifications was seen), else
  `expired` (an expired self-signature was seen), else
  `no_valid_self_signature`; then expiration at `at_time >= expires_at`;
  otherwise `valid`. `unsupported_revocation` is reported whenever the block
  carries a designated revoker or an unverifiable revocation mechanism,
  regardless of `at_time`, and fails closed with all capabilities false and
  `expires_at`/`revoked_at` `NULL` for the primary and every subkey row.
- **Subkey fail-closed rows.** A subkey is valid only while its primary is
  valid. When the primary is invalid, every subkey row has `valid = false` and
  copies the primary's `status` and `reason`, while still reporting the
  subkey's own fingerprint/capabilities and the earliest primary/subkey
  expiration and revocation boundaries.

| `status` | `reason` | Meaning |
| --- | --- | --- |
| `valid` | `NULL` | Valid at `at_time` (lifecycle only; check `trusted` and capabilities separately) |
| `not_yet_valid` | `Key is not yet valid` | `at_time` is before the primary or subkey creation time |
| `revoked` | `Key has been revoked` | Effective direct primary/subkey revocation, or no active self-signature remains after an effective UID revocation with certifications |
| `expired` | `Key has expired` | `at_time` is at/after the active key expiration, or no active self-signature remains because the self-signature expired |
| `no_valid_self_signature` | `Key has no valid self-signature` | No verified self-signature is active at `at_time` |
| `unsupported_revocation` | `Unsupported revocation mechanism` | The block contains a designated revoker or unverifiable revocation |

### RFC 9580 v6 key inspection (2.4)

| Function | Returns | Attributes |
| --- | --- | --- |
| `pgp_key_id(key bytea)` | `text` | `IMMUTABLE STRICT PARALLEL SAFE` |
| `pgp_key_status(key bytea, at_time timestamptz, trust_anchors text[])` | same fifteen-column `TABLE` as 2.3 | `IMMUTABLE STRICT PARALLEL SAFE` |

SQL 2.4 adds no functions and keeps the exact 2.3 signatures, positional
unnamed inputs and attributes; the two functions are rebound in place to
unified V4/V6 wrappers as part of the 24-rebind `2.3--2.4` script. SQL 2.4
also provides the unified V6 verification, signing and encryption/decryption
functions described in the following sections. Key-inspection behavior is
selected from the key packet version:

- **V4 and unknown input** keep the frozen V4 path. For `pgp_key_id`, this
  includes PKESK/SKESK message inspection, symmetric-message key IDs and
  existing V3/malformed errors. For `pgp_key_status`, fingerprints are
  upper-case 40-hex and trust anchors must be strict 40-hex V4 primary
  fingerprints.
- **V6 key blocks/keyrings** use the V6 parser. For `pgp_key_id`, the result is
  the upper-case 16-hex V6 key ID (high 64 bits of the 32-byte fingerprint) of
  the single encryption subkey; keyrings, missing encryption subkeys and
  malformed input keep the existing `pgp_key_id` error semantics; v6
  PKESK/SKESK message inspection remains outside SQL 2.4 (message inspection
  keeps the frozen V4 path).
- **Rejected versions.** V5 key blocks fail with `Only V4 and V6 key packets
  are supported` and mixed V4/V6 keyrings with `Cannot mix V4 and V6 keys in
  one keyring` (both SQLSTATE `39000`).
- **Trust-anchor width and error precedence.** `pgp_key_status` accepts only
  strict 64-hex V6 primary fingerprints as trust anchors for V6 input and only
  strict 40-hex V4 primary fingerprints for V4/unknown input, with the same
  trimming, ASCII case-insensitivity, `NULL`-element/empty-array and
  subkey-anchor rules as 2.2/2.3. A mismatched width raises
  `Malformed trust anchor "<value>"` (`22023`). Invalid lifecycle time errors
  (`22023`) take precedence over anchor errors, and anchor errors take
  precedence over key parsing and V5/mixed version rejection; V5/mixed inputs
  validate anchor syntax (40 or 64 hex) before the version error. Framing
  errors that leave the version unknown use the V4 anchor policy, then the key
  parser reports `Corrupt key packet`.
- **Status rows.** `pgp_key_status` returns the exact 2.3 columns, status
  codes, reason strings and precedence. For V6 fingerprints are upper-case
  64-hex, key IDs are upper-case 16-hex, and rows are in input order with the
  primary first then its subkeys. A v6 direct-key self-signature is a
  first-class lifecycle source, so a valid v6 key without User IDs is valid;
  optional User-ID certifications and subkey bindings are validated when
  present. Unsupported v6 revocation mechanisms (including designated revokers
  and unverifiable revocation targets) fail closed as `unsupported_revocation`
  with all capabilities `false` and `expires_at`/`revoked_at` `NULL`. Supported
  key algorithms are Ed25519 (27) + X25519 (25) (mandatory minimum) and Ed448
  (28) + X448 (26); SHA-256, SHA-384 and SHA-512 signatures are supported, with
  SHA3-256/SHA3-512 accepted when rPGP validates them.
- **Trust.** `trusted` reflects membership of the block's primary fingerprint
  in the version-matched `trust_anchors` list and never changes
  `valid`/`status`. Malformed blocks raise `Corrupt key packet` (`39000`);
  malformed anchors and invalid lifecycle times use the same `22023` errors as
  2.3.

Frozen SQL `2.3` and earlier keep their V4-only wrappers and strict 40-hex
anchors even after a shared-library upgrade. SQL 2.4 itself also provides
unified V4/V6 verification, signing and encryption/decryption as described
below. The full v6 plan, fixtures and status (all stages complete in release
1.4.0, including optional OpenPGP.js 6.3.3 interop) are in
[rfc9580-v6.md](rfc9580-v6.md) and
[tests/v6/README.md](../tests/v6/README.md).

### Unified RFC 9580 v6 signature verification (2.4)

SQL 2.4 adds no functions and keeps the exact 2.2/2.3 signatures, positional
unnamed inputs, `IMMUTABLE STRICT PARALLEL SAFE` attributes and 62-function
catalogue. The four lifecycle-aware verification overloads are rebound in
place to unified V4/V6 wrappers as part of the 24-rebind `2.3--2.4` script:

| Function | Returns |
| --- | --- |
| `pgp_verify(message bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `text` |
| `pgp_verify_bytea(message bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `bytea` |
| `pgp_verify_detached(data text, signature bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `boolean` |
| `pgp_verify_detached_bytea(data bytea, signature bytea, key bytea, at_time timestamptz, trust_anchors text[])` | `boolean` |

Behavior:

- **Version dispatch and anchors.** The key block's packet version selects the
  parser and anchor width. V4 and unknown/framing-error input use the frozen
  V4 parser and strict 40-hex V4 primary-fingerprint anchors; V6 key blocks and
  keyrings use the V6 parser and strict 64-hex V6 primary-fingerprint anchors.
  Anchor rules (trimming, ASCII case-insensitivity, `NULL` elements, empty
  array trusting nothing, subkey anchors never trusting, lifecycle-time
  precedence) are the same as 2.2/2.3. V5 keys fail with `Only V4 and V6 key
  packets are supported` and mixed V4/V6 keyrings with `Cannot mix V4 and V6
  keys in one keyring` (`39000`), after anchor syntax validation.
- **Signatures and hashes.** The signed message or detached signature must
  contain exactly one supported signature whose version matches the key
  version (V4 key with V4 signature, V6 key with V6 signature); a mismatch or
  unsupported type/hash raises `Unsupported signature` (`39000`). V4 keeps
  SHA-1/SHA-256/SHA-384/SHA-512 verification; V6 accepts SHA-256, SHA-384,
  SHA-512, SHA3-256 and SHA3-512 (including salted V6 signatures, whose bytes
  are non-deterministic by design). Issuer matching accepts V6 64-hex
  fingerprints and 16-hex key IDs in addition to V4 issuer subpackets.
- **Lifecycle and trust policy.** The 2.2 rules apply unchanged to both
  versions: explicit `at_time`, signature creation/expiration boundaries,
  key/subkey creation/expiration, verified primary/subkey/UID revocation,
  key-signing capability, `Key is not trusted` for a primary fingerprint not
  in the version-matched anchor list, fail-closed `Unsupported revocation
  mechanism` for designated revokers and unverifiable/foreign revocations, and
  `false` for detached signatures over wrong data or with no matching issuer
  after policy passes. Signed messages never return unverified payload bytes.
- **Frozen scripts.** SQL `2.1` lifecycle-blind verification remains V4-only;
  frozen SQL `2.2` and `2.3` keep binding the V4-only `*_at_wrapper`
  verification functions and reject V6 signatures/keys and 64-hex anchors even
  after the shared library is upgraded. SQL 2.4 itself includes unified V6
  signing and encryption/decryption plus Stage 5 protected-key
  hardening/zeroization; Stage 6 release hardening is complete in release
  1.4.0. V6 signature bytes are non-deterministic, so tests verify signatures
  and fixed RFC/fixture vectors rather than comparing fresh raw signature
  bytes.

The committed deterministic V6 verification fixtures and RFC 9580 Appendix A.7
vector are documented in [tests/v6/README.md](../tests/v6/README.md);
optional third-party OpenPGP.js 6.3.3 interop cross-checks are run by
`scripts/interop-v6-openpgp.sh` after `npm ci --prefix tests/v6/interop` (and
in CI on PostgreSQL 19).

### Unified RFC 9580 v6 signing (2.4)

SQL 2.4 adds no functions and keeps the exact 2.2/2.3 signatures, positional
unnamed inputs, `VOLATILE STRICT PARALLEL SAFE` attributes and 62-function
catalogue. The four lifecycle-aware signing overloads are rebound in place to
unified V4/V6 wrappers as part of the 24-rebind `2.3--2.4` script:

| Function | Returns |
| --- | --- |
| `pgp_sign(data text, key bytea, password text, options text, at_time timestamptz)` | `bytea` |
| `pgp_sign_bytea(data bytea, key bytea, password text, options text, at_time timestamptz)` | `bytea` |
| `pgp_sign_detached(data text, key bytea, password text, options text, at_time timestamptz)` | `bytea` |
| `pgp_sign_detached_bytea(data bytea, key bytea, password text, options text, at_time timestamptz)` | `bytea` |

Behavior:

- **Version dispatch and lifecycle.** The key block's packet version selects
  the parser and rules. V4 and unknown/framing-error input use the frozen V4
  signing path; V6 key blocks use the V6 parser and lifecycle/binding rules at
  `at_time`. V5 keys fail with `Only V4 and V6 key packets are supported` and
  mixed V4/V6 keyrings with `Cannot mix V4 and V6 keys in one keyring`
  (`39000`). Key bindings, verified self-signatures, signing flags, creation
  and expiration times, revocations and fail-closed unsupported revocations are
  evaluated exactly as in 2.2, including V6 direct-key-only keys and V6
  signing subkeys with verified bindings/back-signatures. `at_time` is a
  lifecycle selection/check time only, not a signature creation timestamp:
  generated signatures carry the current wall-clock creation time and there is
  no backdating, as in 2.2.
- **V6 algorithms and digests.** V6 signing supports Ed25519 (key algorithm
  27) and Ed448 (28) secret keys. Ed25519 defaults to SHA-256; Ed448 defaults
  to SHA-512 and rejects SHA-256/SHA-384 with
  `Digest algorithm "<digest>" is too weak for Ed448` (`22023`). The options
  grammar remains `digest-algo=sha256|sha384|sha512`; SHA-384/SHA-512 are also
  accepted for Ed25519. RSA, ECDSA and V4 EdDSA keep their existing V4 rules.
  V6 signatures are RFC 9580 salted signatures and therefore
  **non-deterministic**: signing the same data twice produces different bytes;
  tests verify signatures via `pgp_verify*`/fixed vectors rather than comparing
  fresh raw signature bytes.
- **Protected v6 secret keys.** Unified SQL 2.4 signing supports password-protected
  V6 secret keys using the RFC 9580 secret-key protection layout: S2K usage
  `0` (unprotected), `253` (AEAD with AES-128/192/256 and EAX/OCB/GCM nonces,
  using Argon2 or IteratedAndSalted S2K; Argon2 is allowed only with AEAD), and
  `254` (CFB ciphers 1–4/7–13 with Salted or IteratedAndSalted S2K; Simple S2K
  and Argon2 without AEAD are rejected). S2K hashes are limited to SHA-2/SHA-3
  (`8/9/10/11/12/14`), the outer cumulative protection-parameter length must
  match the encoded fields, and Argon2 parameters use shared rPGP bounds
  (`t,p 1..=32`, memory exponent `3+ceil(log2(p))..=21`, up to 2 GiB). The
  header is validated before unlocking so error precedence stays distinct:
  missing or empty password for a protected key raises `Need password for
  secret key`, an incorrect password raises `Wrong password for secret key`,
  an unsupported cipher/AEAD code raises `Unsupported cipher algorithm`, and a
  malformed S2K/length/nonce/usage raises `Corrupt key packet`. Protected
  signing then unlocks the owned packet once via rPGP `remove_password`, drops
  the password object immediately and signs with `Password::empty()`, avoiding
  a second Argon2 pass; SQL wrappers copy password arguments into
  `Zeroizing<Vec<u8>>` for the call (PostgreSQL owns the original SQL argument
  memory). The protected V6 fixtures use Argon2 + AES-256-OCB and passphrase
  `secret`.
- **Frozen scripts.** SQL `2.1` signing remains V4-only; frozen SQL `2.2` and
  `2.3` keep binding the V4-only `*_at_wrapper` signing functions and reject V6
  keys as `Corrupt key packet` even after the shared library is upgraded. SQL
  2.4 key inspection and verification are unified V4/V6. V6 signatures made
  with unified SQL 2.4 signing verify with the SQL 2.4 unified `pgp_verify*`
  functions using the V6 64-hex fingerprint as a trust anchor and `at_time` at
  or after signature creation.

The deterministic V6 signing fixtures (`ed448-x448-v6-protected` and
`ed25519-x25519-v6-signsub-protected`, plus the existing protected,
direct-key-only and signing-subkey keys) are documented in
[tests/v6/README.md](../tests/v6/README.md); optional third-party OpenPGP.js
6.3.3 interop cross-checks are run by `scripts/interop-v6-openpgp.sh` after
`npm ci --prefix tests/v6/interop` (and in CI on PostgreSQL 19).

### Unified RFC 9580 v6 encryption and decryption (2.4)

SQL 2.4 adds no functions and keeps the 62-function catalogue. It rebinds the
14 encryption/decryption overloads in place to unified V4/V6 wrappers as part
of the 24-rebind `2.3--2.4` script; `pgp_sym_encrypt*` stays on the frozen V4
wrappers so symmetric encryption bytes remain contrib-compatible.

| Function | V4/unknown input | V6 input |
| --- | --- | --- |
| `pgp_pub_encrypt*(data, key[, options])` | frozen V4 PKESK v3/SEIPDv1 | PKESK v6 + SEIPDv2 (AES-128/192/256, OCB) |
| `pgp_pub_decrypt*(data, key[, password[, options]])` | frozen V4 path | PKESK v6 + SEIPDv2 (AES EAX/OCB/GCM) |
| `pgp_sym_decrypt*(data, passphrase[, options])` | frozen V4 path | SKESK v6 + SEIPDv2, plus v4 SKESK Argon2 |
| `pgp_sym_encrypt*(data, passphrase[, options])` | frozen V4 SKESK/SEIPDv1 | frozen V4 SKESK/SEIPDv1 |

Behavior:

- **Dispatch and errors.** V4 and unknown/framing-error input keep the frozen
  V4 paths and bytes. V5 keys/SKESK raise `Only V4 and V6 key packets are
  supported` and mixed V4/V6 keyrings `Cannot mix V4 and V6 keys in one
  keyring` (`39000`). Options are parsed before key/packet validation to
  preserve V4 error precedence. Duplicate PKESK/SKESK/data packets and mixed
  V4/V6 framing are rejected on V6 paths.
- **V6 public-key encryption.** The recipient key block must be a single valid
  V6 public key block with one lifecycle-eligible encryption key (RSA, ECDH,
  X25519 or X448); the generated message carries one PKESK v6 and an SEIPDv2
  encrypted with the selected AES-128/192/256 cipher and OCB (default 4 KiB
  chunks, AEAD/HKDF). Text/unicode/CRLF and compression options match the V4
  option behavior. Secret-key input raises `Refusing to encrypt with secret
  key`; missing, multiple or non-encryption keys fail deterministically.
- **V6 public-key decryption.** Decryption selects the matching V6 encryption
  subkey (by recipient fingerprint or anonymous PKESK), checks key/session-key
  algorithm compatibility and session-key length, and accepts AES-128/192/256
  with EAX/OCB/GCM. It rejects PKESK v3, SEIPDv1, SKESK v5 and malformed or
  duplicated packet layouts. Protected V6 keys distinguish missing/empty
  passwords (`Need password for secret key`) from wrong passwords (`Wrong
  password for secret key`); an unmatched key raises `Wrong key` (`39000`).
- **V6 SKESK and Argon2 symmetric decryption.** V6 SKESK decoding validates the
  count/S2K/nonce/encrypted-key lengths, accepts SHA-2/SHA-3 S2K hashes and
  Simple/Salted/IteratedAndSalted/Argon2 S2K (Argon2 `t,p 1..=32`, RFC memory
  bounds up to 2 GiB), derives the session key via RFC 9580 HKDF and decrypts
  SEIPDv2 with AES-128/192/256 and EAX/OCB/GCM. It also additively decodes the
  RFC 9580 Appendix A.12 shape: v4 SKESK with Argon2 S2K (type 4), optional
  ESK and v1 SEIPD or legacy SED, without changing the frozen V4
  `parse_skesk`/S2K implementation. RFC 9580 padding packets and `expect-*`
  metadata options are handled; unsupported cipher/S2K/count/framing raises
  `Wrong key or corrupt data`, `Unsupported cipher algorithm` or the
  version errors above.
- **RFC vectors and fixtures.** RFC 9580 Appendix A.8 (A.4 X25519 recipient,
  OCB `Hello, world!`), A.9–A.11 (SKESK + SEIPDv2 EAX/OCB/GCM, passphrase
  `password`) and A.12.1–A.12.3 (v4 Argon2 SKESK) are covered by unit and SQL
  tests with binary literal handling (`text_mode=false` for the binary
  vectors; text mode raises `Not text data`). Six deterministic encrypted V6
  fixtures (`encrypted-*.msg` under `tests/v6/generated/`) cover AES-128/192/
  256 OCB, protected keys, Ed448/X448 and text literals; see
  [tests/v6/README.md](../tests/v6/README.md).

### Options

Options use the same `key=value` comma-separated syntax as the contrib PGP
functions (see [PGP options](https://www.postgresql.org/docs/current/pgcrypto.html#PGCRYPTO-PGP-ENC-FUNCS-OPTS)).
The options parser used by 2.1 and 2.2 accepts only:

- `digest-algo=sha256|sha384|sha512` — hash used for the signature.

Parsing rules:

- Input is truncated at the first NUL byte and ASCII-lowercased, matching the
  contrib option-parser conventions.
- A `NULL` or whitespace-only options string selects the defaults.
- Items are separated by commas and ASCII whitespace around items, keys and
  values is trimmed. Each item must have the form `key=value` with non-empty
  key and value; empty items, missing `=` or extra `=` are malformed options.
- Unknown options, including `text-mode`, are rejected with the option name
  rather than ignored on both signed-message and detached signing. `armor` is
  deliberately **not** an option; use `armor()` / `dearmor()`. OpenPGP text
  signatures from other tools (for example `gpg --textmode`) are accepted by
  verification, but this API does not yet offer `text-mode=1` signing.

Defaults and curve validation:

- Default digest: SHA-256 for RSA, Ed25519 (V4 and V6) and NIST P-256;
  SHA-384 for NIST P-384; SHA-512 for NIST P-521 and V6 Ed448.
- The minimum digest is enforced before calling rPGP: P-384 rejects SHA-256,
  P-521 rejects SHA-256 and SHA-384, and V6 Ed448 accepts only SHA-512.
  Ed25519 (V4 and V6), RSA and P-256 accept all three supported digests.
- Malformed options, unknown options, unsupported digests and too-weak digests
  raise SQLSTATE `22023` (`invalid_parameter_value`).

### Algorithms

The signing implementation covers:

- RSA PKCS#1 v1.5 (key algorithms 1 and 3; SHA-256, SHA-384, SHA-512).
- ECDSA over NIST P-256, P-384 and P-521 (key algorithm 19).
- EdDSA / Ed25519 V4 keys (key algorithm 22, Ed25519 OID).
- RFC 9580 V6 Ed25519 (27) and Ed448 (28) secret keys (protected or
  unprotected), including direct-key-only keys and signing subkeys; Ed448
  requires SHA-512.

All algorithms are implemented and covered by unit/`pg_test` and two-way
GnuPG interoperability tests for V4, plus deterministic rPGP fixtures and
round-trip tests for V6, including protected keys, signing subkeys,
direct-key-only keys, primary-key preference, multi-key keyrings, per-curve
digest minimums and missing/ambiguous signing-key errors.

DSA (algorithm 17) is accepted on **verification only**: legacy DSA data and
detached signatures verify when the supplied key block contains the matching
key, while `pgp_sign*` / `pgp_sign_detached*` reject DSA keys, secret or
public, with `Unsupported signing algorithm`. DSA key generation/signing is
obsolete in modern OpenPGP and is not implemented.

Out of scope for the 2.1–2.4 signing API: Brainpool curves and post-quantum
algorithms; symmetric encryption remains byte-compatible V4 (V6 encryption is
available for public-key recipients and V6 SKESK/Argon2 messages are accepted
for decryption). SQL 2.4 provides **unified V6 key inspection**, **unified
V4/V6 lifecycle-aware signature verification**, **unified V4/V6 lifecycle-aware
signing** (including protected V6 secret-key handling for signing) and
**unified V4/V6 encryption/decryption** as Stages 1–4 of the extension-only v6
plan, with Stage 5 protected-key hardening/zeroization and Stage 6 release
hardening complete in release 1.4.0, consolidated into one release surface;
see [rfc9580-v6.md](rfc9580-v6.md) for the plan and
[tests/v6/README.md](../tests/v6/README.md) for the committed fixtures and RFC
9580 Appendix A vectors. Optional third-party OpenPGP.js 6.3.3 interop is run
by `scripts/interop-v6-openpgp.sh`. V6 uses unified SQL names with no `_v6`
suffix. Only post-quantum algorithms and PostgreSQL 20 remain on the roadmap.
SHA-1 signatures are accepted **on verification only**
for old V4 messages; signing with SHA-1 is rejected as an unsupported digest
(`22023`).

### Key selection

- **Signing:** select the primary key when it is signing-capable, otherwise a
  signing subkey. Signing capability comes only from verified self-signatures:
  `key_flags().sign()` on direct key signatures (`0x1F`) or user-certification
  signatures (`0x10..=0x13`) for the primary key, and on the `SubkeyBinding`
  signature (`0x18`) for subkeys. V6 direct-key self-signatures are
  first-class sources, so direct-key-only keys can sign, and V6 signing
  subkeys require verified bindings and embedded back-signatures. A key block
  with no signing-capable key, or a certify-only primary with more than one
  signing subkey, raises an error rather than guessing. The key must be a
  secret key block; a public key passed to `pgp_sign*` is rejected.
  Algorithm/curve support is checked before password validation, so an
  unsupported key reports `Unsupported signing algorithm` even when it is
  protected.
- **Verification:** accept a public or secret key block; for a secret key only
  the public part is parsed and the password is never needed. A signature with
  issuer key ID or fingerprint subpackets is matched against the primary keys
  and subkeys in the supplied block; a signature with neither considers every
  candidate key. Exactly one candidate must match. For signed messages a
  missing matching key raises `Wrong key`; for detached signatures it returns
  `false`. More than one matching key raises `Several key blocks given`. A
  signed message must contain exactly one supported data signature and a
  detached signature exactly one supported signature packet; zero signatures,
  multiple signatures, unsupported signature versions/types/hashes and
  non-signed messages are rejected. Frozen SQL 2.1–2.3 accept V4 signatures
  against V4 keys only; SQL 2.4 accepts V4/V6 in matching pairs and rejects a
  key/signature version mismatch as `Unsupported signature`.
- V4 protected secret keys use the existing S2K unwrapping (modes 0/1/3,
  checksum and SHA-1 hide types) and the supplied password. V6 protected
  secret keys use RFC 9580 Argon2/AEAD (usage 253) or CFB S2K (usage 254)
  protection with explicit header validation before rPGP unlock. A missing
  password, wrong password, unsupported cipher and corrupt key packet produce
  distinct errors in both versions.
- **Key-binding validation:** before key selection or signature verification,
  the supplied key block is validated cryptographically. Every primary key
  needs a verified positive self-signature (a direct-key signature or a
  positive user-ID/user-attribute certification); every user ID and user
  attribute needs a verified positive certification; every subkey needs a
  verified binding signature; and a signing-capable subkey binding needs a
  verified embedded back-signature from the subkey. Unsigned components,
  invalid self-issued signatures (including tampered bytes), forged bindings
  and missing signing-subkey back-signatures make the whole block fail with
  `Corrupt key packet`. Third-party signatures are ignored and can never grant
  key flags. Secret key blocks are validated the same way from their public
  key material before any signing operation.
- The frozen 2.1 functions do **not** evaluate key expiration, revocation
  state or owner-trust policy; key-binding validation only proves that the
  supplied key block itself is internally signed. Callers using 2.1 must
  enforce key lifecycle and trust policy themselves, or use the SQL 2.2
  overloads with `at_time` and `trust_anchors`.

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
| `39000` | `Cannot sign with public key` | public key passed to `pgp_sign*` or `pgp_sign_detached*` |
| `39000` | `No signing key found` | no primary/subkey carries the signing flag |
| `39000` | `Several signing keys found` | multiple signing subkeys and no signing primary |
| `39000` | `Unsupported signing algorithm` | unsupported key algorithm or curve |
| `39000` | `Need password for secret key` | protected key with missing or empty password |
| `39000` | `Wrong password for secret key` | protected key with an incorrect password |
| `39000` | `Unsupported cipher algorithm` | protected key using an unsupported S2K cipher |
| `39000` | `Corrupt key packet` | malformed/truncated key block (frozen 2.1–2.3 inspection/verification/signing V4; SQL 2.4 unified V4/V6), malformed V6 secret-key protection header, or failed key-binding validation (unsigned component, invalid self-signature, invalid subkey binding or missing back-signature) |
| `39000` | `Only V4 and V6 key packets are supported` | V5 key block passed to unified SQL 2.4 `pgp_key_id`/`pgp_key_status`, verification or signing |
| `39000` | `Cannot mix V4 and V6 keys in one keyring` | mixed V4/V6 keyring passed to unified SQL 2.4 `pgp_key_id`/`pgp_key_status`, verification or signing |
| `39000` | `No encryption key found` | key block has no encryption subkey for `pgp_key_id` (V4 path, 2.0+) |
| `39000` | `Several keys given - pgcrypto does not handle keyring` | keyring passed to `pgp_key_id` (V4 path, 2.0+) |
| `39000` | `Malformed signed message` | truncated/corrupt OpenPGP signed message (`pgp_verify*`) or malformed detached signature packet/non-signature packet (`pgp_verify_detached*`) |
| `39000` | `Message is not signed` | valid literal message without a data signature (`pgp_verify*`) |
| `39000` | `Unsupported signature` | unsupported signature version/type/hash, key/signature version mismatch (SQL 2.4), or encrypted signed message |
| `39000` | `Several signatures found` | more than one data signature in a signed message or detached signature packet |
| `39000` | `Wrong key` | no candidate key in the block matches the issuer (signed-message verify only; detached verify returns `false`) |
| `39000` | `Signature verification failed` | payload or signature bytes do not verify (signed-message verify only; detached verify returns `false`) |
| `39000` | `Signing failed` | rPGP failed to construct the signature/message, including detached signatures |
| `22023` | `Invalid lifecycle time` | 2.2+ `at_time` is `infinity`, `-infinity` or unrepresentable |
| `22023` | `Malformed trust anchor "<value>"` | 2.2+ `trust_anchors` entry must be 40 hex for V4/unknown input or 64 hex for V6 input (frozen 2.2/2.3 strict V4; SQL 2.4 key inspection and verification V4/V6; V5/mixed still validate 40/64 syntax before the version error); `NULL` element reports `""` |
| `39000` | `Key is not trusted` | 2.2+ key block's primary fingerprint is not in the version-matched `trust_anchors` list |
| `39000` | `Key is not yet valid` | 2.2+ primary key or subkey creation time is after `at_time` |
| `39000` | `Key has no valid self-signature` | 2.2+ key has no active verified self-signature at `at_time` |
| `39000` | `Key is not valid for signing` | 2.2+ signing key/selected component lacks active signing capability |
| `39000` | `Key has expired` | 2.2+ primary key or subkey is at/after its expiration time |
| `39000` | `Key has been revoked` | 2.2+ primary key, subkey or sole user ID is revoked at/after its revocation time |
| `39000` | `Unsupported revocation mechanism` | 2.2+ key block contains a designated revoker or unverifiable revocation |
| `39000` | `Signature has no creation time` | 2.2+ data signature has no signature creation subpacket |
| `39000` | `Signature is not yet valid` | 2.2+ data signature creation time is after `at_time` |
| `39000` | `Signature has expired` | 2.2+ data signature is at/after its signature expiration time |

### Security notes

- Private keys and passwords are SQL function arguments and can appear in
  `pg_stat_activity`, logs or query history. This is inherent to a server-side
  SQL API and matches contrib's warning for `pgp_pub_encrypt` /
  `pgp_sym_encrypt`; applications should pass keys from a controlled source
  and avoid logging queries.
- Secret material is cleared on drop with `zeroize`/`Zeroizing` where
  practical: parsed key/secret packet bodies, decrypted secret key material and
  secret MPIs, S2K-derived keys and intermediate S2K chunks, session keys,
  PKESK payloads, CFB/CBC/ECB block and keystream buffers, and intermediate
  plaintext/compression/MDC buffers. SQL entry points copy password/passphrase
  slices into `Zeroizing<Vec<u8>>` for each call, and protected V6
  signing/decryption drops its rPGP `Password` immediately after a single
  unlock. rPGP's `Password` and secret-key/session types zeroize internally,
  though rPGP 0.22.1's AEAD unlock failure path has an upstream zeroization
  caveat documented in `SECURITY.md`. This is best-effort defence in depth:
  PostgreSQL owns SQL argument buffers and returned payloads,
  compiler/allocator copies may remain, and block-cipher key schedules/hash
  states do not expose a zeroize hook through `Box<dyn BlockCipher>`. See
  `SECURITY.md`.
- Key blocks are cryptographically validated before use: primary
  self-signatures, user-ID/user-attribute certifications, subkey bindings and
  signing-subkey back-signatures are verified, and key flags come only from
  those verified self-signatures. This prevents forged or unsigned subkeys /
  identities from being attached to another key. The frozen 2.1 functions do
  not evaluate key expiry, revocation or owner trust; use the SQL 2.2
  overloads with `at_time` and caller-supplied `trust_anchors` for that
  policy. 2.2 evaluates expiration and revocation only from verified
  self-signatures and revocation packets present in the supplied key block,
  fails closed on designated revokers/unsupported revocation mechanisms, and
  cannot detect a revocation absent from an old exported key block.
- Signature verification does not release payload bytes until verification
  succeeds. Verification is delegated to rPGP/RustCrypto primitives; local
  packet parsing, key selection, checksum/MDC comparisons and legacy bigint
  arithmetic are not constant-time, and the upstream advisories tracked in
  `SECURITY.md` remain residual risks.
- `pgp_key_status` (SQL 2.3 strict V4; SQL 2.4 unified V4/V6) is read-only
  introspection over the same validated self-signatures and revocation
  packets. It does not verify a data signature and its `valid` flag is
  lifecycle-only: callers must still check `trusted`, the required capability
  and signature validity (or use the 2.2/SQL 2.4 unified verification
  functions). Lifecycle failures are returned as status/reason rows instead of
  errors, while malformed blocks, invalid times and malformed anchors still
  raise the documented SQLSTATEs. SQL 2.4 verification applies the same policy
  to V4 and V6 signatures with explicit `at_time` and version-matched anchors;
  SQL 2.4 signing applies the same lifecycle policy to V4/V6 keys and supports
  protected V6 secret keys. Frozen 2.1–2.3 signing remains V4-only and SQL 2.1
  stays lifecycle-blind.
- SHA-1 signatures and DSA keys are accepted for verification only. Signing
  accepts only `sha256`, `sha384` and `sha512`; do not treat legacy SHA-1/DSA
  support as a recommendation for new signatures.
- ECDSA signing through rPGP uses RustCrypto's deterministic RFC 6979 nonce
  path (`sign_prehash`); RSA PKCS#1 v1.5 and V4 Ed25519 are deterministic too.
  V6 signatures include RFC 9580 random salts and are intentionally
  non-deterministic. Session keys and ElGamal ephemeral values/padding use
  PostgreSQL `pg_strong_random()`, and rPGP receives the process RNG for
  packet-level randomness. Never reuse keys outside the library's control.
- `SECURITY.md` documents the full threat model. The `fuzz/` crate contains
  libFuzzer targets for the signed-message verifier/parser, detached-signature
  parser/verifier (both exercising V4 and unified SQL 2.4 V6 verification),
  symmetric/public-key decryption, ASCII armor, key-block parser and
  key-status evaluator; the nightly workflow restores and saves the evolved
  corpus, seeds from the committed fixtures and uploads crash artifacts, while
  deterministic soak tests cover large keyrings, malformed prefixes/mutations
  and timestamp boundaries. `deny.toml` plus
  `cargo deny check` enforce the dependency policy.

## Practical examples

The examples below run against a database with `CREATE EXTENSION pgcrypto;`
(SQL 2.4 is the default). They use the committed test keys in `tests/keys/`,
so the keys, signed messages and timestamps are real OpenPGP data that can be
reproduced offline. Replace `/path/to/pgcrypto-rs` with the absolute path of
the repository checkout on the **server** (or load the same bytes into your
own `bytea` columns from the application; `pg_read_binary_file` reads on the
server, not the client). The `*.sec.gpg` files in the repository are test
keys: never use them for production data.

Outputs assume `SET TIME ZONE 'UTC';`; `timestamptz` display depends on the
session time zone.

For a focused, runnable walkthrough of SQL 2.2 expiration/revocation boundaries,
trust anchors, explicit-time signing, SQL 2.3 `pgp_key_status()` interpretation
and safe authorization checks, see the
[lifecycle and trust cookbook](lifecycle-cookbook.md).

### Load demonstration keys

```sql
SET TIME ZONE 'UTC';

CREATE TEMP TABLE demo_keys (
    name text PRIMARY KEY,
    pub bytea NOT NULL,
    sec bytea
);

INSERT INTO demo_keys (name, pub, sec) VALUES
  ('rsa2048',
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048.pub.gpg'),
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048.sec.gpg')),
  ('rsa2048-protected',
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048-protected.pub.gpg'),
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/rsa2048-protected.sec.gpg')),
  ('lifecycle-control',
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.pub.gpg'),
   pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.sec.gpg'));
```

In an application, keep secret keys in a restricted table, environment secret
or KMS and pass the `bytea` value to the function; remember that SQL arguments
can appear in query logs and `pg_stat_activity` (see Security notes).

### Sign and verify stored text (2.1)

`pgp_sign` returns a binary `PGP MESSAGE` packet; `pgp_sign_detached` returns a
standalone signature packet. Use `armor()` for ASCII armor, and store either
form as `bytea`.

```sql
CREATE TEMP TABLE demo_documents (
    id integer PRIMARY KEY,
    body text NOT NULL,
    signed_message bytea,
    detached_signature bytea
);

INSERT INTO demo_documents (id, body)
VALUES (1, 'contract signed at 2026-12-20');

UPDATE demo_documents
SET signed_message = pgp_sign(body,
        (SELECT sec FROM demo_keys WHERE name = 'rsa2048')),
    detached_signature = pgp_sign_detached(body,
        (SELECT sec FROM demo_keys WHERE name = 'rsa2048'))
WHERE id = 1;

SELECT id,
       pgp_verify(signed_message,
                  (SELECT pub FROM demo_keys WHERE name = 'rsa2048')) = body AS message_ok,
       pgp_verify_detached(body, detached_signature,
                           (SELECT pub FROM demo_keys WHERE name = 'rsa2048')) AS detached_ok,
       pgp_verify_detached(body || ' (edited)', detached_signature,
                           (SELECT pub FROM demo_keys WHERE name = 'rsa2048')) AS edited_ok,
       armor(signed_message) LIKE '-----BEGIN PGP MESSAGE-----%' AS armor_ok
FROM demo_documents;
```

```text
 id | message_ok | detached_ok | edited_ok | armor_ok
----+------------+-------------+-----------+----------
  1 | t          | t           | f         | t
(1 row)
```

`pgp_verify` returns the verified original text (or raises an error and never
returns unverified data); `pgp_verify_detached` returns `true`/`false`.

### Binary payloads and protected keys (2.1)

Use the `_bytea` variants for arbitrary binary data. `digest-algo=sha512` can
be passed as the fourth argument; a protected key takes its passphrase as the
third argument (`secret` for the repository's protected fixtures):

```sql
SELECT pgp_verify_bytea(
           pgp_sign_bytea(decode('000102ff', 'hex'),
                          (SELECT sec FROM demo_keys WHERE name = 'rsa2048'),
                          '', 'digest-algo=sha512'),
           (SELECT pub FROM demo_keys WHERE name = 'rsa2048')
       ) = decode('000102ff', 'hex') AS binary_ok;

SELECT pgp_verify(
           pgp_sign('protected payload',
                    (SELECT sec FROM demo_keys WHERE name = 'rsa2048-protected'),
                    'secret', 'digest-algo=sha512'),
           (SELECT pub FROM demo_keys WHERE name = 'rsa2048-protected')
       ) AS verified_payload;
```

```text
 binary_ok
-----------
 t
(1 row)

 verified_payload
-------------------
 protected payload
(1 row)
```

### Lifecycle-aware verification and signing (2.2)

Verify a committed GnuPG signature at an explicit time with a caller-supplied
trust anchor:

```sql
SELECT pgp_verify_bytea(
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.bin'),
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.pub.gpg'),
           timestamptz '2025-01-01 01:00:00+00',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = convert_to(E'lifecycle payload lifecycle-control\n', 'UTF8') AS verified;
```

```text
 verified
----------
 t
(1 row)
```

The same call with `ARRAY[]::text[]` fails closed with
`ERROR: Key is not trusted` (SQLSTATE `39000`); using a fingerprint that is
not the primary key also fails. A call with an `at_time` before the key's
creation time or after its expiry raises `Key is not yet valid` or
`Key has expired` (`39000`).

For signing, 2.2 validates and selects the key at `at_time`, but the produced
signature is stamped with the current wall-clock time. Verify it at a time at
or after signing (here `now() + interval '1 minute'` for the non-expiring
lifecycle control key):

```sql
WITH signed AS (
    SELECT pgp_sign_bytea('signed now'::bytea,
                          (SELECT sec FROM demo_keys WHERE name = 'lifecycle-control'),
                          '', '', now()) AS message
)
SELECT pgp_verify_bytea(
           message,
           (SELECT pub FROM demo_keys WHERE name = 'lifecycle-control'),
           now() + interval '1 minute',
           ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
       ) = 'signed now'::bytea AS verified_now
FROM signed;
```

```text
 verified_now
--------------
 t
(1 row)
```

### Key status (2.3)

Inspect the primary key shown above:

```sql
SELECT fingerprint, key_id, is_subkey,
       can_certify, can_sign, can_encrypt, can_authenticate,
       created_at, expires_at, revoked_at,
       trusted, valid, status, reason
FROM pgp_key_status(
    (SELECT pub FROM demo_keys WHERE name = 'lifecycle-control'),
    timestamptz '2025-01-01 01:00:00+00',
    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']);
```

```text
               fingerprint                |      key_id      | is_subkey | can_certify | can_sign | can_encrypt | can_authenticate |       created_at       | expires_at | revoked_at | trusted | valid | status | reason
------------------------------------------+------------------+-----------+-------------+----------+-------------+------------------+------------------------+------------+------------+---------+-------+--------+--------
 295F44C997A36054D83CEF79F0834C7C7C189CF7 | F0834C7C7C189CF7 | f         | t           | t        | f           | f                | 2025-01-01 00:00:00+00 |            |            | t       | t     | valid  |
(1 row)
```

A primary revocation propagates to its subkey row. Both rows report the same
primary revocation boundary and retain their own capabilities; trust anchors
apply to the whole block:

```sql
SELECT is_subkey, fingerprint, can_certify, can_sign,
       trusted, valid, status, reason
FROM pgp_key_status(
    pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-revoked-primary-subkey.pub.gpg'),
    timestamptz '2025-01-01 03:00:00+00',
    ARRAY['0B74A29F0F462574FA3E99A321AAEB6748300DFF']);
```

```text
 is_subkey |               fingerprint                | can_certify | can_sign | trusted | valid | status  |        reason
-----------+------------------------------------------+-------------+----------+---------+-------+---------+----------------------
 f         | 0B74A29F0F462574FA3E99A321AAEB6748300DFF | t           | f        | t       | f     | revoked | Key has been revoked
 t         | 14DF3365FAE61BFEC9C9C585CDAF288CE2D0D1D6 | f           | t        | t       | f     | revoked | Key has been revoked
(2 rows)
```

Finally, a keyring-style report across several blocks, using
`CROSS JOIN LATERAL` to call the helper for each fixture. Only the control
fingerprint is trusted, so trust is false for the other blocks:

```sql
WITH keys(name, blob) AS (
    VALUES
      ('control',
       pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-control.pub.gpg')),
      ('expired',
       pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-expired-key.pub.gpg')),
      ('revoked-primary-subkey',
       pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-revoked-primary-subkey.pub.gpg')),
      ('designated-revoker',
       pg_read_binary_file('/path/to/pgcrypto-rs/tests/keys/lifecycle-designated-revoker.pub.gpg'))
)
SELECT k.name, s.is_subkey, s.status, s.valid, s.trusted, s.reason
FROM keys k
CROSS JOIN LATERAL pgp_key_status(
    k.blob,
    timestamptz '2025-01-02 00:00:00+00',
    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']
) AS s
ORDER BY k.name, s.is_subkey DESC;
```

```text
          name          | is_subkey |         status         | valid | trusted |              reason
------------------------+-----------+------------------------+-------+---------+----------------------------------
 control                | f         | valid                  | t     | t       |
 designated-revoker     | f         | unsupported_revocation | f     | f       | Unsupported revocation mechanism
 expired                | f         | expired                | f     | f       | Key has expired
 revoked-primary-subkey | t         | revoked                | f     | f       | Key has been revoked
 revoked-primary-subkey | f         | revoked                | f     | f       | Key has been revoked
(5 rows)
```

For SQL 2.4 over RFC 9580 v6 keys use the same `pgp_key_id`,
`pgp_key_status`, lifecycle-aware `pgp_verify*` and lifecycle-aware `pgp_sign*`
/ `pgp_sign_detached*` names, with the 64-hex V6 primary fingerprint as the
trust anchor and fixtures from `tests/v6/generated/` or `tests/v6/rfc9580/`;
the returned columns, status codes, signing and verification errors are
identical, with 64-hex fingerprints and 16-hex key IDs. SQL 2.4 provides V6
inspection, verification and signing for unprotected/protected Ed25519/Ed448
keys, direct-key-only keys and signing subkeys. Frozen SQL `2.3` and earlier
key inspection/verification/signing remain V4-only and reject V6 keys and
64-hex anchors. See [tests/v6/README.md](../tests/v6/README.md) for fixture
fingerprints and signed-message/detached-signature examples. A SQL 2.4 V6
signing round-trip:

```sql
WITH signed AS (
    SELECT pgp_sign_bytea('v6 signed now'::bytea,
                          pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.sec.gpg'),
                          '', '', now()) AS message
)
SELECT pgp_verify_bytea(
           message,
           pg_read_binary_file('/path/to/pgcrypto-rs/tests/v6/generated/ed25519-x25519-v6.pub.gpg'),
           now() + interval '1 minute',
           ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']
       ) = 'v6 signed now'::bytea AS verified_v6_now
FROM signed;
```

For an authorization check, remember that `valid` is lifecycle-only: require
`trusted`, `valid` and the needed capability, and verify the data signature
(for example with `pgp_verify*`, which enforces the same policy):

```sql
SELECT fingerprint
FROM pgp_key_status(
    (SELECT pub FROM demo_keys WHERE name = 'lifecycle-control'),
    now(),
    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7'])
WHERE NOT is_subkey AND trusted AND valid AND can_sign;
```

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

`tests/detached/` contains detached binary signature packets produced by
`gpg --detach-sign` for the same key set, including one `--textmode` OpenPGP
text signature:

| Fixture | Signing key | GnuPG digest | Payload |
| --- | --- | --- | --- |
| `gpg-ed25519-primary.sig` | `cv25519.sec.gpg` primary Ed25519 | SHA-256 | `GnuPG Ed25519 primary\n` |
| `gpg-ed25519-protected.sig` | `ed25519-prot.sec.gpg` protected primary | SHA-256 | `GnuPG Ed25519 protected: привет\n` |
| `gpg-ed25519-subkey.sig` | `ed25519-sub.sec.gpg` signing subkey | SHA-256 | `GnuPG Ed25519 subkey\n` |
| `gpg-ed25519-textmode.sig` | `cv25519.sec.gpg` primary Ed25519, `--textmode` | SHA-256 | `GnuPG Ed25519 text\n` (LF or CRLF) |
| `gpg-rsa2048.sig` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-256 | `GnuPG RSA2048\n` |
| `gpg-rsa2048-sha1.sig` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-1 (verify-only) | `GnuPG RSA2048 SHA1\n` |
| `gpg-rsa2048-protected.sig` | `rsa2048-protected.sec.gpg` protected primary | SHA-256 | `GnuPG RSA2048 protected\n` |
| `gpg-rsa3072.sig` | `rsa3072.sec.gpg` primary RSA 3072 | SHA-256 | `GnuPG RSA3072\n` |
| `gpg-rsa4096.sig` | `rsa4096.sec.gpg` primary RSA 4096 | SHA-512 | `GnuPG RSA4096\n` |
| `gpg-ecdsa-p256.sig` | `ecdsa-p256.sec.gpg` P-256 | SHA-256 | `GnuPG ECDSA P-256\n` |
| `gpg-ecdsa-p384.sig` | `ecdsa-p384.sec.gpg` P-384 | SHA-384 | `GnuPG ECDSA P-384\n` |
| `gpg-ecdsa-p521.sig` | `ecdsa-p521.sec.gpg` P-521 | SHA-512 | `GnuPG ECDSA P-521\n` |
| `gpg-dsa2048.sig` | `dsa2048-verify.sec.gpg` DSA 2048 | SHA-256 (verify-only) | `GnuPG DSA verify\n` |

`tests/keys/lifecycle-*` adds deterministic lifecycle fixtures generated by
GnuPG under `--faked-system-time` at fixed timestamps: a valid control key, an
expired primary key, an expired signing subkey, an expired signature, a
revoked primary key, a revoked signing subkey, a revoked user ID (including a
derived block whose only user ID is revoked and old blocks without revocation
packets), a designated-revoker fixture, a multi-UID key with a future
self-certification, a primary-revoked key with a signing subkey (cascade), and
a key carrying two verified primary revocations at `TREV` and `TREV + 1h`.
The table, fixed timestamps, fingerprints and regeneration commands are in
`tests/keys/README.md`. They cover 2.2 boundary checks plus the old-key-block
caveat and fail-closed designated-revoker behaviour, and provide 2.3
introspection rows for capabilities, trust, future revocations, cascade and
earliest-revocation reporting. The deterministic rPGP v6 fixtures and RFC 9580
Appendix A vectors in `tests/v6/` provide the SQL 2.4 unified V4/V6 suite:
key-status lifecycle/revocation cases, detached and inline-signed verification
fixtures covering SHA-256/SHA-384/SHA3-256/SHA3-512, Ed25519, Ed448, signing
subkeys, direct-key-only keys, issuer key-ID matching, future and expiring
signatures, no-active-self-signature, expired/revoked keys, revoked subkeys,
designated revokers and foreign revocations, plus protected V6 key fixtures
(including protected Ed448 and protected signing subkeys) for unified SQL 2.4
signing; see [tests/v6/README.md](../tests/v6/README.md).

Both directions are exercised:

- Unit tests and `pg_test` verify the committed GnuPG fixtures with our
  verification path (including protected-key blocks, secret key blocks, the
  SHA-1 RSA fixture, DSA verification-only and `--textmode` canonicalisation
  of both the signed-message and detached fixtures).
- `scripts/interop-pgp-sign.sh` imports the test keys into a temporary
  `GNUPGHOME`, has GnuPG sign fresh messages and detached signatures which
  must verify via `pgp_verify` / `pgp_verify_bytea` and `pgp_verify_detached` /
  `pgp_verify_detached_bytea` (Ed25519, RSA 2048/3072/4096 protected and
  unprotected, ECDSA P-256/P-384/P-521 including a protected P-256 key, SHA-1
  verify-only, DSA verify-only and a `--textmode` detached signature), and has
  `pgp_sign` / `pgp_sign_bytea` and `pgp_sign_detached` /
  `pgp_sign_detached_bytea` sign fresh messages/signatures which
  `gpg --decrypt` or `gpg --verify sig data` must verify (protected and
  unprotected keys, UTF-8 text, binary payloads, signing subkey and configured
  digests). It also exercises the SQL 2.2 lifecycle API: GnuPG signatures made
  under `--faked-system-time` verify with explicit times and trust anchors,
  signature/signature-expiration boundaries, untrusted and malformed anchors,
  revoked-key and designated-revoker failures, the old-key-block caveat and
  2.1 lifecycle-blind compatibility, explicit-time 2.2 signatures verified by
  GnuPG, and `pgp_key_status` rows for the lifecycle fixtures. The script runs
  in CI on PostgreSQL 15–19.

For RFC 9580 v6 interoperability, `scripts/interop-v6-openpgp.sh` drives the
pinned OpenPGP.js 6.3.3 package from `tests/v6/interop/` in both directions
(commit and RFC vectors, SQL 2.4 verification/signing/encryption/decryption
and OpenPGP.js-generated protected/unprotected V6 keys on both curves); CI
runs it on PostgreSQL 19 after `npm ci --prefix tests/v6/interop`.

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
  signature verification; the SQL 2.2 lifecycle evaluation is implemented in
  `src/pgp/sign.rs` from verified self-signatures, and the frozen 2.1 SQL API
  remains lifecycle-blind as documented above.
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
5. Detached signatures, GnuPG `--detach-sign` / `--verify` interop, options
   review and documentation that armor composes with `armor()` / `dearmor()`.
   `text-mode=1` stays rejected for signing; OpenPGP Text signatures from
   GnuPG `--textmode` are verified with standard CRLF canonicalisation.
   **(complete)**
6. Test corpus, fuzzing, zeroize, `cargo-deny`, docs and the 1.1.0 release.
   **(complete: released as v1.1.0 on 2026-12-20)**
7. Cryptographic key-binding validation and negative regression fixtures
   (primary self-signature, user certifications, subkey bindings,
   back-signatures). **(released as v1.1.1 on 2026-12-20)**
8. Lifecycle-aware SQL 2.2 overloads: explicit time, caller trust anchors,
   signature/key/subkey expiration, primary/subkey/user-ID revocation,
   fail-closed designated revokers, deterministic GnuPG fixtures and tests.
   Key-status introspection helper deliberately omitted from 1.2.0.
   **(released as v1.2.0 on 2026-12-20)**
9. Additive SQL 2.3 key-status introspection (`pgp_key_status`), lifecycle
   hardening fixtures/tests and `key_status` fuzz target without changing
   frozen 2.0/2.1/2.2. **(released as v1.3.0 on 2026-12-20)**
10. RFC 9580 v6 Stages 1–6 consolidated into unified SQL 2.4 (62 functions;
    24 in-place rebinds in `pgcrypto--2.3--2.4.sql`; no `_v6` SQL family; no
    lifecycle-blind V6 API): unified V4/V6 `pgp_key_id`/`pgp_key_status` key
    inspection with V6 lifecycle/revocation handling; unified lifecycle-aware
    V4/V6 signature verification for signed messages and detached signatures
    with salted V6 signatures, version matching and 64-hex fingerprint/16-hex
    key-ID issuer matching; unified lifecycle-aware V4/V6 signing for inline
    messages and detached signatures, including Ed25519/Ed448 V6 signing with
    protected Argon2/AEAD and CFB S2K keys, direct-key-only keys and signing
    subkeys; unified V4/V6 public-key encryption/decryption (PKESK v6 +
    SEIPDv2) and symmetric decryption (SKESK v6 and v4 Argon2 SKESK) while
    symmetric encryption stays byte-compatible V4; Stage 5 single V6 unlock,
    dropped password objects, zeroizing SQL password copies, shared
    Argon2/AEAD/S2K bounds validation and expanded Ed25519/Ed448
    tampered-header/password-precedence tests; Stage 6 full V4 differentials
    on PostgreSQL 15–19, pinned optional OpenPGP.js 6.3.3 third-party interop
    (`tests/v6/interop/`, `scripts/interop-v6-openpgp.sh`), and package
    takeover/upgrade/removal verification; non-deterministic salted signature
    tests, deterministic key/verification/signing/encrypted fixtures, RFC 9580
    Appendix A vectors, soak tests and unified fuzz coverage without changing
    frozen SQL 2.0/2.1/2.2/2.3. **(complete; released as v1.4.0)**

Each slice updates this document if it changes a decision, and updates the
checklist in `TODO.md`.
