# Changelog

## [Unreleased]

### RFC 9580 v6 unified signing (SQL 2.6)

- Default extension SQL version is now `2.6` with **62 functions**, the same
  catalogue size as `2.4`/`2.5`. SQL `2.6` keeps the exact SQL 2.2/2.3/2.4/2.5
  signatures, positional unnamed inputs and attributes, and rebinds the four
  lifecycle-aware signing overloads (`pgp_sign`, `pgp_sign_bytea`,
  `pgp_sign_detached`, `pgp_sign_detached_bytea`) in place to unified V4/V6
  wrappers. `sql/pgcrypto--2.5--2.6.sql` contains only four
  `CREATE OR REPLACE FUNCTION` rebinds, adding no functions and no `_v6` SQL
  names. No `2.5` base script is shipped; `2.5` is reached by upgrading from
  `2.4`.
- Unified lifecycle-aware signing dispatches on the key packet version: V4
  and unknown/framing-error input keep the frozen V4 path, while V6 key
  blocks/keyrings use the V6 parser, signing-key selection and lifecycle/
  binding rules at `at_time` (direct-key-only keys and V6 signing subkeys with
  verified bindings/embedded back-signatures are supported). V5 keys fail
  with `Only V4 and V6 key packets are supported` and mixed V4/V6 keyrings
  with `Cannot mix V4 and V6 keys in one keyring` (`39000`). Frozen SQL
  `2.0`–`2.5` signing bindings stay V4-only even after a shared-library
  upgrade (frozen SQL 2.2–2.5 signing rejects V6 keys as `Corrupt key packet`
  and SQL 2.5 keeps unified verification but V4-only signing); the
  lifecycle-blind SQL 2.1 signing functions stay V4-only and there is no
  lifecycle-blind V6 API.
- V6 signing supports unprotected and password-protected Ed25519 (27) and
  Ed448 (28) secret keys. Ed25519 defaults to SHA-256; Ed448 defaults to
  SHA-512 and rejects SHA-256/SHA-384 with
  `Digest algorithm "<digest>" is too weak for Ed448` (`22023`). The options
  grammar remains `digest-algo=sha256|sha384|sha512`. `at_time` remains a
  lifecycle selection/check time only, not a signature creation timestamp.
  V6 signatures carry RFC 9580 random salts and are non-deterministic; tests
  sign the same payload twice and verify both rather than comparing fresh raw
  signature bytes.
- Protected V6 secret packets are validated before rPGP unlock: usage
  `0`/`253`/`254`, AEAD+Argon2/IteratedAndSalted or CFB+Salted/
  IteratedAndSalted protection, SHA-2/SHA-3 S2K hashes, exact cumulative
  parameter length and rPGP Argon2 bounds. Missing passwords raise `Need
  password for secret key`, wrong passwords raise `Wrong password for secret
  key`, unsupported cipher/AEAD codes raise `Unsupported cipher algorithm`,
  and malformed headers raise `Corrupt key packet`. Protected V6 fixtures use
  Argon2 + AES-256-OCB with passphrase `secret`.
- Added deterministic rPGP Stage 3 fixtures under `tests/v6/generated/`:
  protected Ed448 (`ed448-x448-v6-protected`, seed `0x5636000e`) and
  protected signing-subkey (`ed25519-x25519-v6-signsub-protected`, seed
  `0x5636000f`) key bundles.
- Added unit and `pg_test` coverage for the SQL 2.6 catalog/bindings, unified
  V6 inline/detached round trips across all four overloads and text/bytea
  variants, unprotected/protected/direct-key-only/signing-subkey/Ed448
  fixtures, signature non-determinism, digest and Ed448 minimum errors,
  lifecycle and V5/mixed version errors, protected password/header/cipher
  error precedence, RFC 9580 Appendix A.5 locked-key signing, and frozen SQL
  2.1–2.5 V4-only signing rejection.
- Updated install/upgrade/package/release checks, documentation and source
  maps for SQL `2.6` (including frozen `2.4`/`2.5` intermediate steps and
  rejection of V6 verification/signing before the respective versions).
- Stages 4–6 of the v6 plan (encryption, remaining protected-secret-key
  hardening/zeroization and release hardening) remain deferred; see
  `docs/rfc9580-v6.md`. Sequoia `sq` cross-checks remain an optional follow-up
  because `sq` is unavailable locally.

### RFC 9580 v6 unified signature verification (SQL 2.5, frozen)

- SQL `2.5` was the default SQL version before SQL `2.6` superseded it and is
  now frozen; it has **62 functions**, the same catalogue size as `2.4`. SQL
  `2.5` keeps the exact SQL 2.2/2.3/2.4 signatures,
  positional unnamed inputs and `IMMUTABLE STRICT PARALLEL SAFE` attributes and
  rebinds the four lifecycle-aware verification overloads (`pgp_verify`,
  `pgp_verify_bytea`, `pgp_verify_detached`, `pgp_verify_detached_bytea`) in
  place to unified V4/V6 wrappers. `sql/pgcrypto--2.4.sql` is the frozen 2.4
  base script and `sql/pgcrypto--2.4--2.5.sql` contains only four
  `CREATE OR REPLACE FUNCTION` rebinds, adding no functions and no `_v6` SQL
  names.
- Unified lifecycle-aware verification dispatches on the key packet version:
  V4 and unknown/framing-error input keep the frozen V4 path with strict
  40-hex anchors, while V6 key blocks/keyrings use the V6 parser with strict
  64-hex V6 primary-fingerprint anchors. Invalid lifecycle times still take
  precedence over everything, anchors are validated before key/message/
  signature parsing, V5 keys and mixed V4/V6 keyrings validate 40-or-64-hex
  anchor syntax before failing with `Only V4 and V6 key packets are supported`
  / `Cannot mix V4 and V6 keys in one keyring` (`39000`), and malformed or
  width-mismatched anchors raise `Malformed trust anchor "<value>"` (`22023`).
- V6 signed-message and detached-signature verification accepts RFC 9580 V6
  signatures including salted signatures; V4 keeps SHA-1/SHA-256/SHA-384/
  SHA-512, V6 accepts SHA-256/SHA-384/SHA-512 and SHA3-256/SHA3-512. Key and
  signature versions must match (a cross-version pair raises `Unsupported
  signature`, `39000`), issuer matching handles 64-hex V6 fingerprints and
  16-hex key IDs, and the 2.2 lifecycle, expiration, revocation, trust-anchor
  and fail-closed unsupported-revocation rules apply identically to both
  versions (including V6 designated revokers and foreign/unverifiable
  revocations).
- Frozen SQL `2.0`–`2.4` keep strict V4 verification and strict 40-hex anchors
  even after shared-library upgrades; the lifecycle-blind SQL `2.1` verification
  functions remain V4-only and there is no lifecycle-blind V6 API. SQL `2.4`
  retains unified V4/V6 `pgp_key_id`/`pgp_key_status` inspection but V4-only
  verification.
- Added deterministic rPGP 0.22.1 Stage 2 fixtures under
  `tests/v6/generated/`: 14 detached V6 signatures (SHA-384, SHA3-256,
  SHA3-512, direct-key-only, no-capability primary, Key-ID issuer, future and
  expiring signatures, no active self-signature, expired/revoked keys, revoked
  subkey, designated revoker and foreign revocation) and 7 inline-signed
  messages (Ed25519 primary/signing subkey, Ed448, SHA-384, SHA3-256, future and
  expiring signatures), generated from fixed seeds with explicit subpacket
  timestamps. V6 signatures are non-deterministic by design (random salts);
  tests verify fixed vectors and signatures rather than comparing fresh raw
  signature bytes.
- Added unit and `pg_test` coverage for the SQL 2.5 catalog/bindings, V6
  detached and message/text/bytea verification, RFC 9580 Appendix A.7,
  SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, Ed25519/Ed448/signing-subkey
  fixtures, 64-hex issuer and 16-hex key-ID matching, lifecycle boundaries,
  expiry/revocation/unsupported-revocation fail-closed behavior, version
  mismatches, anchor widths/error precedence, keyrings/duplicates, tampered and
  wrong-data/wrong-key cases, `STRICT` NULLs and frozen SQL 2.1–2.4 V4-only
  behavior.
- Extended the `verify_message` and `detached_signature` fuzz targets and seed
  script to exercise unified SQL 2.5+ V4/V6 verification alongside the V4 APIs;
  updated install/upgrade/package/release checks for SQL 2.5 and frozen 2.4
  (including frozen 2.4 rejecting V6 verification before 2.5 succeeds).
- Stage 3 of the v6 plan added unified V4/V6 signing (including protected V6
  secret-key handling for signing) in SQL 2.6; Stages 4–6 (encryption,
  remaining protected-secret-key hardening/zeroization and release hardening)
  remain deferred; see `docs/rfc9580-v6.md`. Sequoia `sq` cross-checks remain
  an optional follow-up because `sq` is unavailable locally.

### RFC 9580 v6 read-only key inspection (SQL 2.4)

- SQL `2.4` ships **62 functions**, the same catalogue size as `2.3`, and was
  the default installation script before SQL `2.5`/`2.6` superseded it. SQL `2.4`
  upgrades `pgp_key_id` and `pgp_key_status` in place to unified V4/V6
  wrappers; frozen SQL `2.3` stays at 62 functions and remains installable
  with strict V4 behavior, and `2.0`/`2.1`/`2.2` stay frozen at 37/53/61
  functions. `sql/pgcrypto--2.3.sql` is the frozen 2.3 base
  script and `sql/pgcrypto--2.3--2.4.sql` contains only two
  `CREATE OR REPLACE FUNCTION` rebinds, adding no functions.
- `pgp_key_id(bytea) -> text` automatically detects V4/V6 key packets. For V6
  key blocks it returns the upper-case 16-hex V6 key ID (high 64 bits of the
  32-byte fingerprint) of the single encryption subkey; V4 and non-key input
  keep the frozen V4 path, including PKESK/SKESK message inspection. V5 keys
  fail with `Only V4 and V6 key packets are supported` (`39000`), mixed V4/V6
  keyrings fail with `Cannot mix V4 and V6 keys in one keyring` (`39000`), and
  V6 PKESK/SKESK message inspection is not included.
- `pgp_key_status(bytea, timestamptz, text[])` has the exact 2.3 fifteen-column
  `TABLE` and `IMMUTABLE STRICT PARALLEL SAFE` attributes and detects V4/V6
  key packets internally. For V6 keys it parses and binding-validates key
  blocks/keyrings, emits upper-case 64-hex fingerprints and 16-hex key IDs in
  input order (primary first then subkeys), preserves the six 2.3
  status/reason codes and precedence, treats v6 direct-key self-signatures as
  first-class lifecycle sources (valid keys without User IDs), validates
  optional UID certifications/subkey bindings, and fails closed as
  `unsupported_revocation` (all capabilities false, `expires_at`/`revoked_at`
  `NULL`) for designated revokers and unverifiable or foreign revocations.
  V4 input keeps 40-hex fingerprints; `trusted` is primary-fingerprint
  membership in the version-matched anchor list and never changes
  `valid`/`status`.
- Added V6 key parsing/key-ID support and V6 lifecycle evaluation alongside the
  untouched V4 paths: Ed25519 (27) + X25519 (25) minimum, Ed448 (28) + X448
  (26), SHA-256/SHA-384/SHA-512 and SHA3-256/SHA3-512 where rPGP validates
  them. Frozen SQL `2.0`–`2.3` functions stay strict V4 with strict 40-hex
  anchors and reject V6 keys and 64-hex anchors. Unified SQL 2.4
  `pgp_key_status` selects strict 40-hex anchors for V4/unknown input and
  strict 64-hex V6 primary-fingerprint anchors for V6 input; mismatched or
  malformed anchors raise `Malformed trust anchor "<value>"` (`22023`), after
  lifecycle-time validation and before V5/mixed key-version errors and key
  parsing. There is no parallel `_v6` SQL function family; future v6 stages use
  unified SQL names too.
- Added deterministic rPGP fixtures for SHA-384, a future direct self-signature
  (no active self-signature), primary/subkey expiry, primary/subkey revocation,
  designated revoker and foreign revocation, with unit and `pg_test` coverage
  for catalog parity and wrapper bindings, capabilities/trust, boundary times,
  lifecycle rows, fail-closed revocations, keyring ordering, V4/V6 dispatch,
  V5/mixed rejection, anchor-width dispatch, error precedence, malformed inputs
  and `STRICT` NULLs.
- Added `fuzz/fuzz_targets/key_status_v6.rs` (internal V6 parser target; 8 fuzz
  targets total) with seeds around V6 lifecycle/boundary timestamps, and
  extended install/upgrade/package/release checks and documentation for SQL
  2.4/62 functions while preserving frozen 2.0–2.3 checks, including rejection
  of V6 keys and 64-hex anchors.
- Stage 2 of the v6 plan added unified V4/V6 signature verification in SQL
  `2.5` and Stage 3 added unified V4/V6 signing (including protected V6
  secret-key handling for signing) in SQL `2.6`; Stages 4–6 (encryption,
  remaining protected-secret-key hardening/zeroization and release hardening)
  remain deferred; see `docs/rfc9580-v6.md`.

### Testing, packages and documentation

- Exported contrib's legacy C entry-point names (`pg_digest`, `pg_hmac`,
  `pgp_sym_encrypt_bytea`, `pgp_sym_decrypt_bytea`, the public-key PGP
  functions, `pg_armor`, `pg_crypt`, `pg_gen_salt*`, `pg_random_*` and their
  `pg_finfo_*` records) as aliases to the pgrx-generated wrappers in
  `src/compat.rs`. Existing `pg_proc` rows created by distro contrib's SQL
  `1.3`/`1.4` scripts bind those bare names, so databases keep working after a
  package takeover and before `ALTER EXTENSION pgcrypto UPDATE` (and for frozen
  rows left untouched by an upgrade). The frozen SQL contracts are unchanged.
- Added `scripts/test-package-upgrade.sh`, which installs a real `.deb` or
  `.rpm` over distro contrib `pgcrypto`, verifies package ownership, exercises
  the legacy contrib C symbols on SQL `1.3` before upgrading to `2.6` while
  preserving old ciphertext/digests, exercises fresh `2.6`, frozen `2.4`/`2.5`
  and direct `1.4`/`2.0`/`2.1`/`2.2`/`2.3`/`2.4/2.5 -> 2.6` upgrades through
  the packaged scripts and APIs (including v6 key-inspection, verification and
  protected signing smoke checks while frozen 2.4 rejects V6 verification and
  frozen 2.5 rejects V6 signing), and verifies clean removal with `--remove`.
- Release workflow now stages distro contrib files and runs the package
  takeover/upgrade/removal test for both `.deb` and `.rpm` on PostgreSQL 15–19
  (on tags and manual dispatch), alongside package-content checks for
  `2.4`/`2.5`/`2.6` scripts and a `.deb` throwaway-cluster smoke test covering
  fresh `2.6`, direct `2.2 -> 2.3 -> 2.4 -> 2.5 -> 2.6` and `2.0 -> 2.1 ->
  2.2 -> 2.3 -> 2.4 -> 2.5 -> 2.6` paths plus v6 key inspection, verification
  and protected signing (with frozen 2.4 rejecting V6 verification and frozen
  2.5 rejecting V6 signing before their respective upgrades).
- Extended `scripts/benchmark.sh` and `BENCHMARKS.md` with `pgp_key_status()`
  keyring scaling over 1, 16, 64, 256 and 1,024 concatenated
  `lifecycle-control` blocks.
- Added `docs/lifecycle-cookbook.md` with runnable SQL 2.2/2.3/2.4/2.5/2.6
  examples for expiration, revocation, trust anchors, explicit-time signing,
  `pgp_key_status()` interpretation, unified v6 key ID inspection,
  verification and signing and safe authorization checks; linked it from
  `README.md`, `docs/signing.md` and `CONTRIBUTING.md`.

## [1.3.0] - 2026-12-20

Key-status introspection and lifecycle hardening release for the extension-only
OpenPGP signing API. The project and package version is `1.3.0`; the extension
SQL version is **2.3** with 62 functions. SQL `2.2` stays frozen at 61
functions, SQL `2.1` stays frozen at 53 lifecycle-blind functions and SQL
`2.0` stays frozen at the 37-function contrib 1.4 catalogue. The 2.3 helper is
additive and does not change any 2.0, 2.1 or 2.2 signature, attribute or
behaviour.

### Versioning and compatibility

- Default install is now extension SQL version `2.3` (62 functions). The
  frozen `2.2` base script (61 functions), `2.1` (53), `2.0` (37) and the
  `1.4`/`1.3` scripts stay installable; `2.2 -> 2.3`, `2.1 -> 2.3`,
  `2.0 -> 2.3`, `1.4 -> 2.3` and `1.3 -> 2.3` upgrades (including every
  intermediate step) are verified.
- Added `sql/pgcrypto--2.2.sql` as the frozen 2.2 base script and
  `sql/pgcrypto--2.2--2.3.sql` as the generated 2.3 upgrade path (the 2.3 base
  script is emitted by pgrx at install/package time). `.deb` and `.rpm`
  packages now ship the frozen 2.2 script alongside 2.3 and `2.2 -> 2.3`, in
  addition to the earlier base and upgrade scripts. The release workflow
  smoke-tests a fresh 2.3 install, a direct 2.2 install upgraded to 2.3, and a
  `2.0 -> 2.1 -> 2.2 -> 2.3` chain.
- The contrib-compatible 2.0 catalogue, runtime behaviour, regression suite
  and differential checks are unchanged. The signing and key-status APIs
  remain extension-only and incompatible with contrib.

### Key-status introspection (SQL 2.3)

- Added the single function
  `pgp_key_status(key bytea, at_time timestamptz, trust_anchors text[])`
  returning `TABLE (fingerprint text, key_id text, primary_fingerprint text,
  is_subkey boolean, can_certify boolean, can_sign boolean, can_encrypt
  boolean, can_authenticate boolean, created_at timestamptz, expires_at
  timestamptz, revoked_at timestamptz, trusted boolean, valid boolean, status
  text, reason text)` as `IMMUTABLE STRICT PARALLEL SAFE`, with positional
  unnamed inputs and named `OUT` columns.
- The helper parses and cryptographically validates key blocks through the
  same binding checks as 2.2 verification, accepts public and secret blocks
  without using a password, and returns rows in block/keyring order (primary
  then subkeys per block, with upper-case hex fingerprints/key IDs).
- Lifecycle failures map to `status`/`reason` rows instead of raising:
  `valid` (`reason NULL`), `not_yet_valid` (`Key is not yet valid`), `expired`
  (`Key has expired`), `revoked` (`Key has been revoked`),
  `no_valid_self_signature` (`Key has no valid self-signature`) and
  fail-closed `unsupported_revocation` (`Unsupported revocation mechanism`,
  capabilities false and timestamps NULL). Precedence matches the frozen 2.2
  evaluator. Malformed key blocks still raise `Corrupt key packet` (`39000`);
  invalid times and malformed/NULL anchors raise the 2.2 `22023` errors; NULL
  arguments return zero rows through `STRICT`.
- Capabilities are combined from the newest active verified
  self-signature(s), with `can_encrypt` true for either communications or
  storage encryption flags. `expires_at` and `revoked_at` report earliest
  component boundaries, including future verified revocations; subkeys fail
  closed with the primary's status/reason when the primary is invalid while
  retaining their own reported capabilities. Trust is per primary block
  (case-insensitive, whitespace-trimmed 40-hex V4 primary fingerprints,
  duplicate-safe; subkey anchors never establish trust) and never changes
  `valid`/`status`. `at_time` floors fractional and pre-1970 microseconds to
  whole Unix seconds exactly as in 2.2.

### Hardening, fuzzing and tests

- Added deterministic GnuPG fixtures for a multi-UID key with a future
  self-certification valid from `TSIGN`, a primary-revoked key with a signing
  subkey (revocation cascade), and a key with two verified primary revocations
  at `TREV` and `TREV + 1h` (earliest-revocation selection), with regeneration
  and packet details in `tests/keys/README.md`.
- Added Rust unit tests and a SQL `pg_test` suite for the 2.3 catalog
  signature/attributes, row order, capabilities/trust, floor-to-seconds
  boundaries, expiration/revocation/component rows, future UID
  self-signatures, revoked-UID-only blocks, primary-revocation cascade,
  multiple revocations, fail-closed designated revokers, keyrings and
  malformed/STRICT inputs.
- Added the `fuzz/fuzz_targets/key_status.rs` libFuzzer target (wired into
  `fuzz/Cargo.toml` and documented in `fuzz/README.md`); it sweeps all
  lifecycle fixtures around their timestamp boundaries and fuzzes arbitrary
  key bytes plus `at_time`. `cargo check --locked` for the fuzz crate passes.
- Extended `scripts/interop-pgp-sign.sh` with SQL 2.3 `pgp_key_status` checks
  against GnuPG lifecycle fixtures, and updated `scripts/test-upgrade.sh`,
  release workflows, package metadata and drift tests to keep frozen 2.2
  untouched and 2.3 at exactly one added function.
- Updated `README.md`, `docs/signing.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `TODO.md`, `fuzz/README.md` and `tests/keys/README.md` for `1.3.0`/SQL 2.3.
- Brainpool curves, RFC 9580 v6 keys, post-quantum algorithms and PostgreSQL
  20 remain out of scope for 1.x.

## [1.2.0] - 2026-12-20

Lifecycle release for the extension-only OpenPGP signing API. The project and
package version is `1.2.0`; the extension SQL version is **2.2** with 61
functions. SQL `2.0` stays frozen at the 37-function contrib 1.4 catalogue
and SQL `2.1` stays frozen at 53 lifecycle-blind functions; the 2.2
overloads are additive and do not change any 2.0 or 2.1 signature, attribute
or behaviour.

### Versioning and compatibility

- Default install is now extension SQL version `2.2` (61 functions). The
  frozen `2.1` base script (53 functions) and `2.0`, `1.4` and `1.3` scripts
  stay installable, and `2.1 -> 2.2`, `2.0 -> 2.1 -> 2.2`, `1.4 -> 2.2` and
  `1.3 -> 2.2` upgrades are verified.
- `.deb` and `.rpm` packages now ship the frozen 2.1 base script alongside
  2.2 and `2.1 -> 2.2`, in addition to 1.3, 1.4, 2.0 and the earlier upgrade
  scripts. The release workflow smoke-tests a fresh 2.2 install and a
  `2.0 -> 2.1 -> 2.2` upgrade.
- The contrib-compatible 2.0 catalogue, runtime behaviour, regression suite
  and differential checks are unchanged. The signing API remains
  extension-only and incompatible with contrib.

### Lifecycle-aware signing and verification (SQL 2.2)

- Added eight overloads: `pgp_sign` / `pgp_sign_bytea` and
  `pgp_sign_detached` / `pgp_sign_detached_bytea` with a final
  `at_time timestamptz` argument (password and options required, `''` for
  defaults), and `pgp_verify` / `pgp_verify_bytea` / `pgp_verify_detached` /
  `pgp_verify_detached_bytea` with final `at_time timestamptz` and
  `trust_anchors text[]` arguments. Signing overloads are `VOLATILE STRICT
  PARALLEL SAFE`; verification overloads are `IMMUTABLE STRICT PARALLEL
  SAFE`.
- Caller-supplied trust policy: `trust_anchors` accepts full 40-hex V4
  primary-key fingerprints, case-insensitive with ASCII whitespace trimmed.
  Malformed entries and `NULL` elements raise `Malformed trust anchor
  "<value>"` (`22023`); an empty list or no primary-fingerprint match raises
  `Key is not trusted` (`39000`). Trust is never inferred from key packets or
  self-signatures. `infinity`, `-infinity` and unrepresentable times raise
  `Invalid lifecycle time` (`22023`).
- Lifecycle evaluation requires signature creation time, rejects future
  signatures and enforces signature expiration; enforces primary-key and
  signing-subkey creation/expiration boundaries (primary checked before
  subkey); and applies verified revocations (primary key, subkey and user-ID
  certification) from their creation time. Only verified self-signatures can
  establish flags, expiration and revocation, keeping the 1.1.1 binding
  validation as a prerequisite. Revoking a non-primary UID leaves the key
  usable; a block whose only UID is revoked fails as `Key has been revoked`.
  Designated revokers and unverifiable revocation mechanisms fail closed with
  `Unsupported revocation mechanism` (`39000`).
- Detached 2.2 verification raises errors for lifecycle/trust failures rather
  than returning `false`; signed-message verification never returns payload
  bytes for an expired, revoked or untrusted key.
- Revocation and expiration are evaluated only from packets in the supplied
  key block: an old export without a revocation packet cannot reveal a later
  revocation and callers must supply updated blocks.
- Lifecycle-aware signing validates/selects the key at `at_time` but does not
  backdate: rPGP signs with the current wall-clock time. `at_time` also does
  not add signature-expiration options.
- A structured key-status/introspection helper was considered and omitted
  from 1.2.0; the release exposes only the eight overloads above.

### Errors

- New lifecycle errors use the existing conventions: `Invalid lifecycle time`
  and `Malformed trust anchor "<value>"` use SQLSTATE `22023`; `Key is not
  trusted`, `Key is not yet valid`, `Key has no valid self-signature`, `Key is
  not valid for signing`, `Key has expired`, `Key has been revoked`,
  `Unsupported revocation mechanism`, `Signature has no creation time`,
  `Signature is not yet valid` and `Signature has expired` use SQLSTATE
  `39000`.

### Tests and documentation

- Added deterministic GnuPG `--faked-system-time` lifecycle fixtures under
  `tests/keys/lifecycle-*` (valid control, expired primary key, expired
  signing subkey, expired signature, revoked primary key, revoked signing
  subkey, revoked user ID plus derived only/old UID blocks, and a
  designated-revoker fixture) with regeneration and packet-slicing commands in
  `tests/keys/README.md`.
- Added unit and `pg_test` coverage for trust-anchor parsing, invalid
  times/anchors and SQLSTATEs, control verification, lifecycle errors and
  boundaries for keys/subkeys/signatures, revocations, revoked-UID semantics,
  the old-key-block caveat, designated revokers, detached error behavior,
  explicit-time signing round-trips/no-backdating and 2.1 lifecycle-blind
  compatibility.
- Extended `scripts/interop-pgp-sign.sh` with GnuPG lifecycle fixtures,
  explicit-time/trust-anchor verification and explicit-time 2.2 signing
  verified by GnuPG.
- Updated `docs/signing.md`, `SECURITY.md`, `README.md`, `TODO.md`,
  `CONTRIBUTING.md`, `fuzz/README.md` and package metadata for `1.2.0`.
- Brainpool curves, RFC 9580 v6 keys, post-quantum algorithms and PostgreSQL
  20 remain out of scope for 1.x.

## [1.1.1] - 2026-12-20

Security fix for the extension-only SQL 2.1 signing API. The project/package
version is `1.1.1`; the extension SQL version stays **2.1** with the same 53
functions and attributes. SQL `2.0` remains frozen at the 37-function contrib
1.4 catalogue.

### Security

- Cryptographically validate OpenPGP key blocks before key selection or
  signature verification: primary self-signatures, user-ID/user-attribute
  certifications, subkey binding signatures and signing-subkey back-signatures
  are now verified. Unsigned components, invalid self-issued signatures,
  invalid subkey bindings and signing-capable subkey bindings without a valid
  embedded back-signature make the key block fail with `Corrupt key packet`
  (SQLSTATE `39000`).
- Derive signing capability (`key_flags().sign()`) only from verified
  self-signatures. Third-party certifications are ignored and can no longer
  grant signing flags to a key.
- This fixes a key-substitution vulnerability where a forged key block could
  combine a victim primary key and user ID with an attacker-controlled signing
  subkey (or a forged issuer claim) and still verify attacker-signed data.
  GnuPG already rejected such blocks; the extension now does too.
- Secret key blocks are validated the same way from their public key material
  before signing.

### Tests and documentation

- Added unit and `pg_test` regressions for rogue/forged subkeys, forged issuer
  claims, unsigned subkeys, unsigned user IDs, tampered user-ID
  self-signatures, signing-subkey bindings missing the back-signature, and
  third-party certifications carrying signing flags.
- Added derived regression fixtures under `tests/keys/` with regeneration
  instructions, and updated `docs/signing.md`, `SECURITY.md` and `README.md`.
- Key expiration, revocation state and owner trust remain out of scope for
  this release; callers must still enforce key lifecycle and trust policy.

## [1.1.0] - 2026-12-20

OpenPGP signing and verification release. The project/package version is
`1.1.0`; the extension SQL version is **2.1**. SQL `2.0` remains frozen at
the 37-function contrib 1.4 catalogue.

### Versioning and compatibility

- Default install is now extension SQL version `2.1` (53 functions). The
  frozen `2.0` base script (37 contrib functions) and the `1.3`, `1.4`
  scripts stay installable, and `1.3 -> 2.1`, `1.4 -> 2.1` and
  `2.0 -> 2.1` upgrades are verified in CI.
- The signing API is **extension-only and not compatible with contrib**. A
  database that uses `pgp_sign*` / `pgp_verify*` cannot be run or restored
  against contrib `pgcrypto`; portable schemas should stay on the `2.0`
  surface. README and `docs/signing.md` carry an explicit warning.
- The contrib-compatible 2.0 catalogue, runtime behaviour, contrib regression
  suite and differential checks are unchanged.

### OpenPGP signing and verification (SQL 2.1)

- Signed messages: `pgp_sign(text, bytea [, text [, text]])`,
  `pgp_sign_bytea(bytea, bytea [, text [, text]])`, `pgp_verify(bytea, bytea)`
  and `pgp_verify_bytea(bytea, bytea)`.
- Detached signatures: `pgp_sign_detached` / `pgp_sign_detached_bytea` with
  optional password and options, and `pgp_verify_detached` /
  `pgp_verify_detached_bytea` returning `boolean`.
- Signatures cover RSA PKCS#1 v1.5 (2048/3072/4096), Ed25519 and ECDSA over
  NIST P-256/P-384/P-521, both unprotected and S2K-protected V4 keys.
  DSA keys and SHA-1 signatures are accepted on verification only.
- Signing selects a signing-capable primary key or the single signing subkey;
  public-only keys, missing/multiple signing keys, multiple key blocks and
  unsupported algorithms/curves are rejected with specific errors. Verification
  accepts public or secret key blocks, checks exactly one signature and one
  matching key, returns signed-message payloads only after verification, and
  returns `false` from detached verification for valid signatures over other
  data or with another key while raising errors for malformed, unsupported or
  ambiguous input.
- Options accept only `digest-algo=sha256|sha384|sha512` with curve-aware
  defaults and minimums (P-384 requires SHA-384+, P-521 requires SHA-512).
  Malformed, unknown and too-weak options raise SQLSTATE `22023`; key,
  password, parsing and verification failures raise `39000`.
- `text-mode=1` is deliberately rejected as a signing option. Signing emits
  binary OpenPGP packets so callers compose ASCII armor with `armor()` /
  `dearmor()`. Verification accepts binary and OpenPGP text signatures,
  including GnuPG `--textmode` signatures with standard CRLF canonicalisation.
- Brainpool curves, RFC 9580 v6 keys and post-quantum algorithms remain out of
  scope for 2.1. Key expiration, revocation and owner trust are not evaluated.
- GnuPG interoperability is verified in both directions, including
  `gpg --detach-sign` and `gpg --verify sig data`, with committed GnuPG
  signed-message and detached fixtures.

### Security and hardening

- Secret material is zeroized on drop where practical across PGP key, packet,
  S2K, session-key, bulk-cipher and intermediate plaintext buffers; residual
  limitations (PostgreSQL-owned buffers, compiler/allocator copies and block
  cipher key schedules behind `Box<dyn BlockCipher>`) are documented.
- Added `fuzz/` with libFuzzer targets for the signed-message parser/verifier,
  detached-signature parser/verifier and key-block parser; CI compiles them on
  PostgreSQL 19.
- Added `deny.toml` and a `cargo deny check` CI job forbidding OpenSSL, C
  crypto stacks and native compression crates. Three transitive advisories
  pinned by rPGP 0.22.1 are explicitly ignored with reasons and tracked in
  `SECURITY.md`.
- Updated `SECURITY.md` and `docs/signing.md` with the signing key/password
  exposure model, SHA-1/DSA verification-only policy, nonce generation,
  constant-time caveats and dependency policy.

### Testing, CI and packaging

- The existing `pg_test` suite, contrib regression suite (25/25) and all
  three differential scripts against contrib pass unchanged on PostgreSQL
  15–19.
- Added signing unit/`pg_test` coverage and `scripts/interop-pgp-sign.sh`
  (two-way GnuPG interop) to the CI matrix on PostgreSQL 15–19.
- Release packages for PostgreSQL 15–19 now ship SQL version `2.1` together
  with the 1.3, 1.4 and frozen 2.0 base scripts and the `2.0 -> 2.1` upgrade
  script. The release workflow verifies both `.deb` and `.rpm` contents,
  smoke-tests a fresh 2.1 install (including signing/verification) and a
  `2.0 -> 2.1` upgrade, and publishes ten packages plus `SHA256SUMS`.
- Added a README section documenting the extension-only signing/verification
  API and its incompatibility with contrib, with the full contract in
  `docs/signing.md`.

## [1.0.1] - 2026-12-16

Packaging, testing and CI release: the extension SQL version stays `2.0` and
runtime behaviour is unchanged.

### Packaging and release

- Publish the `v1.0.1` `.deb` and `.rpm` packages for PostgreSQL 15–19 from
  `.github/workflows/release.yml` instead of building them by hand, with the
  ten packages and `SHA256SUMS` attached to the GitHub release.
- The workflow now creates the GitHub release when a freshly pushed tag has
  none, refuses to publish when the tag does not match `Cargo.toml`, and
  serialises duplicate release runs.
- Verify the release workflow end-to-end with a manual dispatch: all five
  package jobs, the deb smoke test, the rpm file listing, the checksum file
  and the artifact download passed.

### Testing and CI

- Run all three differential scripts (`differential.sh`,
  `differential-pgp.sh`, `differential-pgp-pubkey.sh`) on PostgreSQL 15–19
  in CI. The workflow saves the distro contrib files before installing the
  Rust extension, builds the `pgcrypto_contrib` alias, and starts the
  throwaway cluster with the OpenSSL legacy provider so the legacy-cipher
  cases compare against a working contrib.
- Add `.github/workflows/release.yml`: on a `v*` tag it builds `.deb` and
  `.rpm` packages for PostgreSQL 15–19, smoke-tests the `.deb` through
  `CREATE EXTENSION` and a representative function set, verifies the `.rpm`
  file list, writes `SHA256SUMS` and attaches everything to the release
  (creating it with generated notes when the tag has no release yet). The
  manual-dispatch path was verified end-to-end: ten packages plus checksums.
- `scripts/contrib-alias.sh` now also accepts distro packages that ship only
  the base `1.3` script plus a `1.3--1.4` upgrade (Debian PostgreSQL 18/19)
  instead of a direct `1.4` install script.
- Add CVE-2026-14663 regression samples to the pg_test suite and the
  symmetric-PGP differential, with and without `ignore-cipher-failure=1`.
- Add a differential check for Base64 data after padding; contrib 15–19
  accepts it because PostgreSQL commit `7f81519ec3` was not backpatched.

### Documentation

- Document the CVE-2026-14663 analysis: no OpenSSL means no silent cleartext
  fallback, and `ignore-cipher-failure` is accepted but inert.
- Record that the strict-Base64 change is intentionally not adopted while
  PostgreSQL 15–19 remain supported.
- List the packages for all supported majors (PostgreSQL 15–19), now with
  `SHA256SUMS` from the release workflow, and the build-platform caveat for
  `.rpm` files.

## [1.0.0] - 2026-12-15

First public release. The PostgreSQL extension SQL version is `2.0`; the Cargo
package version / project release is `1.0.0`.

### Compatibility

- Drop-in `pgcrypto` replacement for PostgreSQL 15–19, with the same extension
  name, control file, shared library, SQL scripts and 37-function catalogue as
  contrib 1.4 (identical signatures, volatility, strictness, parallel safety,
  cost and unnamed arguments).
- Install and upgrade scripts for extension versions `1.3`, `1.4` and `2.0`
  (`1.3 -> 1.4 -> 2.0`, including the direct `1.4 -> 2.0` path).
- Contrib's own regression suite passes in full (25/25 tests) on PostgreSQL
  15–19 in CI through `scripts/regress.sh`.
- `pgcrypto.builtin_crypto_enabled` GUC (`on`/`off`/`fips`, `SUSET`) and the
  `debug=1` decrypt-path `NOTICE`s match contrib. Without OpenSSL, `fips`
  behaves like `on` and `fips_mode()` returns `false`.
- Error messages and SQLSTATEs match contrib, including `Session key too big`
  for crafted RSA session keys, `Corrupt key packet`, `Wrong key`, `No
  encryption key found` and the PGP option errors.

### Cryptographic surface

- Digests and HMAC: MD5, SHA-1, SHA-2 (224/256/384/512, 512/224, 512/256),
  SHA-3 (224/256/384/512), SHAKE128/256, BLAKE2b-512, BLAKE2s-256, SM3,
  RIPEMD-160 and MD5-SHA1, with OpenSSL alias lookup.
- Password hashing: traditional DES, extended DES, md5-crypt, bcrypt (`$2a$`
  and the `$2x$` sign-extension quirk), sha-256-crypt and sha-512-crypt.
- Raw symmetric ciphers: AES-128/192/256, Blowfish, DES, 3DES and CAST5 in
  CBC, ECB and CFB modes with PKCS or no padding.
- PGP ASCII armor and symmetric OpenPGP: SEIPD with MDC and pre-MDC CFB, S2K
  modes 0/1/3, ZIP/ZLIB compression, every cipher/digest combination and
  contrib's options.
- Public-key OpenPGP: RSA and ElGamal (ElGamal implemented locally on
  `num-bigint` because rPGP does not implement it), cleartext and
  S2K-protected secret keys, plus ECDH on Curve25519Legacy, NIST P-256,
  P-384 and P-521 as a superset.
- Pure Rust: no C or OpenSSL code is linked; dependencies are MIT/Apache-2.0.

### Testing and tooling

- `cargo pgrx test` suite (143 tests) on PostgreSQL 17 and 19; CI matrix for
  PostgreSQL 15–19 runs formatting, clippy and the full suite.
- Differential harness against contrib: digest/HMAC/crypt/ciphers/armor,
  symmetric PGP and public-key PGP, including two-way cross-encryption and
  error parity; verified on PostgreSQL 17 (contrib 1.3) and PostgreSQL 19
  (contrib 1.4).
- Benchmarks of digest/HMAC throughput against contrib (`scripts/benchmark.sh`,
  results in [BENCHMARKS.md](BENCHMARKS.md)).
- Distribution packages: `scripts/package.sh` builds `.deb` and `.rpm` via
  `cargo pgrx package` for the selected PostgreSQL major version.

### Known limitations

- Brainpool P256r1/P384r1/P512r1 PGP ECDH curves remain unsupported while
  rPGP reports them as unsupported (`elliptic-curves#1914` also tracks `bp512`).
- RFC 9580 v6 keys, signing and verification are outside the 1.0 scope.
- No OpenSSL means no FIPS mode; `fips_mode()` always returns `false`.
- PostgreSQL 20 support waits for pgrx to support that major version.

[1.3.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.3.0
[1.2.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.2.0
[1.1.1]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.1.1
[1.1.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.1.0
[1.0.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.0.0
