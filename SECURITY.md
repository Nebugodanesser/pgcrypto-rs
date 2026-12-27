# Security policy

## Supported versions

The extension follows the PostgreSQL server: it is supported on PostgreSQL 15,
16, 17, 18 and 19, where each release line of `pgcrypto` is maintained as long
as its server major is.

| Extension | PostgreSQL | Supported |
| --------- | ---------- | --------- |
| 2.4       | 15 – 19    | yes (current tree, unified V4/V6 key inspection, verification, signing and encryption/decryption) |
| 2.3       | 15 – 19    | yes (release 1.3.x, frozen) |
| 2.2       | 15 – 19    | yes (release 1.2.x, frozen) |
| 2.1       | 15 – 19    | yes (release 1.1.x, frozen, lifecycle-blind) |
| 2.0       | 15 – 19    | yes (release 1.0.x, frozen) |
| 1.3, 1.4  | 15 – 19    | upgrade path only, same code |

The `1.3` and `1.4` scripts install the same SQL catalogue as `2.0` and exist so
that databases created by contrib, or by an older release of this extension,
can be upgraded in place. They do not select a different implementation.
`2.0` is frozen at the 37 contrib functions; `2.1` is frozen at 53 functions
and adds the extension-only signing API while keeping the `2.0` objects
intact; `2.2` is frozen at 61 functions, adding eight lifecycle-aware,
explicit-time and explicit-trust overloads without changing the 2.0 or 2.1
objects or attributes; `2.3` is frozen at 62 functions with the single
`pgp_key_status` introspection helper; `2.4` keeps the 62-function catalogue
and rebinds 24 functions to unified V4/V6 wrappers: `pgp_key_id`/
`pgp_key_status`, the four lifecycle-aware `pgp_verify*` overloads, the four
lifecycle-aware `pgp_sign*`/`pgp_sign_detached*` overloads, the four
`pgp_sym_decrypt*` overloads, the four `pgp_pub_encrypt*` overloads and the
six `pgp_pub_decrypt*` overloads, covering key inspection, signature
verification, signing (including protected V6 secret-key handling) and
encryption/decryption (`pgp_sym_encrypt*` stays on the frozen V4 wrappers). No
frozen `2.4` base script is shipped; `2.4` is the pgrx-generated default with
a 24-rebind `2.3--2.4` upgrade script. Frozen SQL `2.0`–`2.3` functions stay
strict V4 with 40-hex anchors and reject V6 keys/signatures, V6 symmetric
messages and 64-hex anchors; unified SQL `2.4` key inspection and verification
select strict 40-hex V4 anchors or strict 64-hex V6 anchors based on the
detected key version, and all unified entry points reject V5 keys and mixed
V4/V6 keyrings explicitly.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security
Advisories on <https://github.com/Nebugodanesser/pgcrypto-rs/security/advisories/new>
("Report a vulnerability"). Do not open a public issue for an unfixed problem.

Include the extension version, the PostgreSQL major, the exact SQL and data
that reproduce the problem, and whether contrib `pgcrypto` behaves the same
way. A finding that only reproduces the documented behaviour of contrib is a
compatibility bug, not a vulnerability; see below.

Expect an acknowledgement within a few days. Please give us a reasonable
window to ship a fix before publishing details.

## Threat model and known trade-offs

`pgcrypto` is a set of SQL-callable cryptographic functions; it protects data
inside the database, not the database itself. An attacker who can execute SQL as
a superuser, read the server memory or the WAL can read keys and plaintext.

- **No OpenSSL, no FIPS.** All primitives come from RustCrypto crates and rPGP.
  `fips_mode()` therefore always returns `false`, deliberately: claiming FIPS
  compliance would be wrong.
- **Compatibility quirks are intentional.** The extension reproduces contrib's
  observable behaviour, including its error messages and SQLSTATE (`39000`),
  the `$2x$` bcrypt sign-extension bug and the legacy key formats. Fixing those
  in isolation would break byte-for-byte compatibility and dump/restore.
- **Weakened PGP modes are available on request.** `disable-mdc=1` and
  `ignore-mdc-error=1` exist because contrib accepts them and weaken or
  disable integrity protection; do not use them for new data.
  `ignore-cipher-failure=1` is also accepted for SQL compatibility, but it is
  inert: every supported cipher is always available and a failure is reported
  instead of falling back to cleartext (see CVE-2026-14663 below).
- **Passwords and keys are passed as SQL arguments**, so they appear in
  `pg_stat_activity`, statement logs and `pg_stat_statements` if those are
  enabled. Prefer parameterised queries and review your logging configuration.
  This applies to encryption passphrases, private key blocks and the password
  argument of `pgp_sign*` / `pgp_sign_detached*`; signing arguments can also
  appear in query history and error reports.
- **Signing expands the trusted code and key-handling surface.** The extension
  SQL 2.1–2.4 signing/verification APIs sign and verify OpenPGP messages and
  detached signatures with the supplied keys (frozen SQL 2.1–2.3 signing is
  V4-only; SQL 2.4 adds unified V4/V6 key inspection, verification and signing
  with protected V6 secret-key handling). Before key selection or verification it validates
  the supplied key block cryptographically: primary self-signatures, user-ID
  and user-attribute certifications, subkey binding signatures and
  signing-subkey back-signatures must verify, unsigned or invalid components
  are rejected as `Corrupt key packet`, and key flags are taken only from
  verified self-signatures (third-party certifications are ignored).
  The frozen 2.1 verification functions are `IMMUTABLE` and lifecycle-blind:
  they do not evaluate key expiration, revocation state or owner trust, so
  callers using 2.1 must still enforce that policy themselves. Owner trust is
  not derivable from a portable OpenPGP key block and must be supplied as
  caller policy. Verification accepts public or secret key blocks, does not
  need a password and never returns unverified payload bytes. Signing requires
  an unlocked secret key; missing, wrong and unsupported-cipher passwords/keys
  fail with distinct errors as documented in [docs/signing.md](docs/signing.md).
- **Lifecycle and trust are explicit policy in SQL 2.2.** The eight additive
  2.2 overloads take an explicit `at_time timestamptz` and, for verification,
  a non-`NULL` `trust_anchors text[]` of full 40-hex V4 primary fingerprints
  (SQL 2.4 unified verification uses strict 64-hex V6 anchors for V6 input
  and version-matched 40/64-hex anchors for V5/mixed validation).
  Malformed anchors and invalid times raise `22023`; an empty or non-matching
  anchor set raises `Key is not trusted` (`39000`). Trust is never inferred
  from key packets, self-signatures or third-party certifications. Only
  verified self-signatures establish capabilities, key/subkey/signature
  expiration and revocation: future self-signatures are ignored, expired ones
  excluded, the newest active self-signature determines flags and expiration,
  and lifetimes are enforced as half-open intervals (`at_time <
  creation + expiry`) with revocation effective from its verified creation
  time. Revoking a non-primary user ID removes only that UID; a block whose
  only UID is revoked fails at/after revocation. Designated revokers and
  unverifiable revocation mechanisms fail closed with `Unsupported revocation
  mechanism` (`39000`). Revocation/expiration are evaluated only from packets
  present in the supplied key block, so an old export without a later
  revocation packet cannot reveal that revocation; callers must supply an
  updated key block. Detached 2.2 verification still returns `false` for a
  valid signature with no matching issuer or wrong data after policy passes,
  but lifecycle and trust failures always raise errors. The 2.2 signing
  overloads validate/select the key at `at_time` but do not backdate
  signatures: rPGP stamps them with the current wall-clock time, so a key
  valid historically but expired now cannot produce a 2.2-verifiable
  signature. No structured key-status helper was exposed in 1.2.0.
- **Key-status introspection is explicit policy and lifecycle-only in SQL 2.3.**
  `pgp_key_status(key, at_time, trust_anchors)` parses and cryptographically
  validates each supplied key block exactly like 2.2 verification, then
  returns one row per primary key and subkey (primary first, then subkeys, in
  block/keyring order). Malformed blocks still raise `Corrupt key packet`
  (`39000`); invalid times or malformed/NULL anchor elements raise `22023` with
  the same messages as 2.2; `STRICT` NULL arguments return zero rows. Lifecycle,
  revocation and trust failures are reported as row `status`/`reason` values
  instead of errors, using the frozen 2.2 error text and precedence including
  fail-closed `unsupported_revocation` rows (all capabilities false,
  `expires_at`/`revoked_at` NULL). Capabilities come only from verified active
  self-signatures; `expires_at`/`revoked_at` report the earliest active or
  verified boundary (including a future verified revocation), and a subkey
  whose primary is invalid fails closed with the primary's status while
  retaining its own reported capabilities. `trusted` reflects membership of
  the block's primary fingerprint in `trust_anchors` and is copied to its
  subkey rows; it never changes `valid`/`status`. The helper does not verify
  data signatures, and `valid` is lifecycle-only, so authorization callers
  must check `trusted`, `valid`, the required capability and their own
  signature verification (or use the 2.2 verification functions). Secret key
  blocks are accepted without a password and secret material is never
  returned.
- **V6 key inspection is read-only in SQL 2.4 and never weakens frozen
  versions.** SQL 2.4 `pgp_key_id(key)` and
  `pgp_key_status(key, at_time, trust_anchors)` detect V4/V6 key packets
  internally, while frozen `2.0`–`2.3` functions remain strict V4 and reject
  V6 keys and 64-hex anchors. V5 key blocks fail with
  `Only V4 and V6 key packets are supported` and mixed V4/V6 keyrings with
  `Cannot mix V4 and V6 keys in one keyring`; V4/unknown inputs keep the frozen
  V4 path, so V6 PKESK/SKESK inspection is not exposed. V6 trust anchors are
  strict 64-hex V6 primary fingerprints, with the same
  trimming/case/NULL/empty-array/subkey-anchor rules as V4, and `trusted` never
  changes lifecycle status. Unified `pgp_key_status` validates direct-key
  self-signatures, optional User-ID certifications and subkey bindings; keys
  without User IDs are valid when their direct-key self-signature is active.
  Designated revokers, foreign revocations and unverifiable revocation targets
  fail closed as `unsupported_revocation` with all capabilities false and
  `expires_at`/`revoked_at` NULL. Invalid lifecycle times and malformed trust
  anchors take precedence over key parsing and V5/mixed version errors. SQL
  2.4 also provides unified V6 verification, signing and encryption/decryption
  as described below.
- **V6 signature verification is lifecycle-aware and version-matched in SQL
  2.4.** SQL 2.4 rebinds the four lifecycle-aware verification overloads to
  unified V4/V6 wrappers; there is no lifecycle-blind V6 API and frozen SQL
  `2.0`–`2.3` verification stays V4-only with strict 40-hex anchors. The key
  packet version selects the parser and anchor width (strict 40-hex V4
  primary fingerprints or strict 64-hex V6 primary fingerprints); invalid
  lifecycle times take precedence, anchors are validated before key, message
  and signature errors, and V5 keys or mixed V4/V6 keyrings validate 40-or-
  64-hex anchor syntax before failing with the version errors. V6 signatures
  may be salted (RFC 9580) and are non-deterministic; verification accepts
  V6 SHA-256/SHA-384/SHA-512 and SHA3-256/SHA3-512, requires the signature
  version to match the key version (`Unsupported signature` on a mismatch),
  matches 64-hex V6 issuer fingerprints and 16-hex key IDs, and applies the
  same explicit-time lifecycle, trust-anchor and fail-closed
  revoked/designated-revoker/foreign-revocation policy as V4. V6 signing is
  part of the same SQL 2.4 surface; Stage 5 protected-key hardening/zeroization
  and Stage 6 release hardening are complete in release 1.4.0 using unified
  SQL names with no `_v6` suffix.
- **V6 signing is unified and lifecycle-aware, including protected keys, in SQL
  2.4.** SQL 2.4 rebinds the four lifecycle-aware signing overloads to unified
  V4/V6 wrappers; there is no lifecycle-blind V6 signing API and frozen SQL
  `2.0`–`2.3` signing stays V4-only (frozen SQL 2.3 rejects V6 keys as
  `Corrupt key packet` even after the shared library is upgraded). Unified V6
  signing supports unprotected and password-protected Ed25519/Ed448 secret
  keys, direct-key-only keys and signing subkeys; validates version-matched
  bindings, flags, creation/expiration, revocation and fail-closed unsupported
  revocations at `at_time`; rejects V5 keys and mixed V4/V6 keyrings
  explicitly; and uses RFC 9580 salted, non-deterministic signatures. `at_time`
  remains a lifecycle check time only, not a signature creation timestamp.
  V6 Ed448 requires SHA-512; SHA-256/SHA-384 are rejected with
  `Digest algorithm "<digest>" is too weak for Ed448`. Protected V6 secret
  packets are validated before rPGP unlock: S2K usage `0`/`253`/`254`,
  AEAD+Argon2/IteratedAndSalted or CFB+Salted/IteratedAndSalted protection,
  SHA-2/SHA-3 S2K hashes, exact cumulative parameter length and shared rPGP
  Argon2 bounds (`t,p 1..=32`, memory exponent `3+ceil(log2(p))..=21`);
  malformed headers fail closed as `Corrupt key packet`, unsupported
  cipher/AEAD codes as `Unsupported cipher algorithm`, missing passwords as
  `Need password for secret key`, and wrong passwords as `Wrong password for
  secret key`. Protected signing unlocks the owned packet once via rPGP
  `remove_password`, drops the password object immediately and signs with
  `Password::empty()` so Argon2 is not run twice; SQL wrappers zeroize their
  copies of password arguments for the call. The Argon2/AEAD protected v6
  fixtures use passphrase `secret`.
- **V6 encryption/decryption is strict-framing and bounded in SQL 2.4.** SQL
  2.4 rebinds the 14 symmetric-decryption and public-key
  encryption/decryption overloads to unified V4/V6 wrappers; frozen SQL
  `2.0`–`2.3` bindings and `pgp_sym_encrypt*` stay V4-only, preserving
  contrib-compatible V4 bytes and error behavior. V6 public-key encryption
  writes PKESK v6 + SEIPDv2 (AES-128/192/256 with OCB, default 4 KiB chunks)
  after validating a single recipient block, bindings/lifecycle flags and
  public-key-only input; V6 public-key decryption accepts AES-128/192/256
  with EAX, OCB or GCM, selects the matching (or anonymous-key) encryption
  subkey, validates recipient fingerprint and key/session-key algorithm
  compatibility and lengths, and rejects PKESK v3, SEIPDv1, SKESK v5,
  duplicate/misordered packets and mixed framing. Unified symmetric
  decryption accepts v6 SKESK + SEIPDv2 and additively decodes v4 SKESK with
  Argon2 S2K plus optional ESK (RFC 9580 Appendix A.12) without changing the
  frozen V4 parser/S2K path; SKESK v6 validates count/S2K/nonce/encrypted-key
  lengths, requires SHA-2/SHA-3 S2K hashes and accepts Simple/Salted/
  IteratedAndSalted/Argon2 with bounded Argon2 parameters (`t,p 1..=32`,
  memory exponent `3+ceil(log2(p))..=21`, up to 2 GiB, roughly 13 seconds at
  the RFC maximum). Protected V6 secret-key headers and SKESK v6/v4 Argon2
  parsing share the same AEAD/S2K bounds helpers and reject malformed headers
  or out-of-range parameters before KDF work and password checks. Protected
  V6 public-key decryption unlocks the owned secret packet once, drops the
  `Password` object immediately and decrypts the session key with
  `Password::empty()`; SQL wrappers zeroize copies of passphrase/password
  arguments for the call. Missing/empty passwords for protected V6 keys raise
  `Need password for secret key`, wrong passwords raise `Wrong password for
  secret key`, wrong keys raise `Wrong key`, and malformed or unsupported
  packets fail closed (`39000`). The `fuzzing` feature additionally caps
  Argon2 memory in the fuzz-only entry point while normal builds keep the full
  RFC bound.
- **SHA-1 is verification-only.** `pgp_sign*` and `pgp_sign_detached*` accept
  only `sha256`, `sha384` and `sha512`. Verification still accepts legacy
  SHA-1 signatures (and DSA keys in verify-only mode) for old OpenPGP data,
  because refusing them would break interoperability with existing messages.
  SHA-1 collision resistance is broken and DSA is obsolete; treat SHA-1/DSA
  verification as compatibility support only and never as a reason to create
  new signatures with them. Curve minimums (P-384 rejects SHA-256, P-521
  rejects SHA-256/SHA-384 and V6 Ed448 accepts only SHA-512) are enforced
  before signing.
- **Nonces and randomness.** ECDSA signing through rPGP uses the RustCrypto
  deterministic RFC 6979 nonce path (`sign_prehash`); RSA PKCS#1 v1.5 and V4
  Ed25519 signing are deterministic, while V6 signatures include RFC 9580
  random salts and are non-deterministic by design. Randomness for symmetric
  session keys, ElGamal ephemeral values and PKCS#1 padding comes from
  PostgreSQL's `pg_strong_random()`, the same source contrib uses; rPGP also
  receives a process RNG (`rand::thread_rng()`) for any packet-level
  randomness and V6 signature salts.
  `pg_strong_random()` failure is reported as an error, not replaced with
  weaker randomness. A compromised OS/PostgreSQL RNG compromises those values.
- **Constant-time guarantees are limited.** Signature verification is delegated
  to rPGP/RustCrypto primitives (RSA, ECDSA, Ed25519 and DSA verification), and
  those libraries use constant-time verification paths where their
  implementations provide them. The local packet framing/options/key-selection
  code, legacy checksum and MDC comparisons, S2K/password handling, and legacy
  RSA/ElGamal modular exponentiation via `num-bigint-dig` are **not**
  constant-time. Timing side channels and the upstream advisories listed under
  "Dependency policy" are therefore residual risks; do not expose signing or
  decryption timing to untrusted remote clients where that matters.
- **Zeroization is best-effort.** Secret material is cleared on drop with
  `zeroize`/`Zeroizing` where practical: parsed packet bodies and partial
  packet accumulators, secret-key unwrapping buffers and S2K derived keys
  (including intermediate S2K chunks/digests), decrypted secret MPIs and
  RSA/ElGamal secret exponents, session keys and PKESK payloads, CFB state and
  block/keystream buffers, and intermediate plaintext/compression/MDC
  buffers. SQL entry points copy password/passphrase argument slices into
  `Zeroizing<Vec<u8>>` for each call (PostgreSQL still owns the original SQL
  argument memory), and protected V6 signing/decryption drops its rPGP
  `Password` immediately after a single unlock. rPGP's `Password`, secret
  key/subkey structs and session-key types zeroize internally. Residual copies
  remain unavoidable or unaddressed: PostgreSQL owns the SQL argument buffers
  and returned plaintext; the compiler, allocator and OS may keep copies; hash
  digest state and block-cipher key schedules behind `Box<dyn BlockCipher>` do
  not expose a zeroize hook through the trait; and `zeroize` cannot protect
  against an attacker who can read process memory before drop. In addition,
  rPGP 0.22.1's AEAD secret-key unlock zeroizes its temporary `BytesMut`
  plaintext manually only on the success path; on authentication failure it
  returns before that call, and OCB decrypts in place before verifying its
  tag, so an unauthenticated temporary buffer may be dropped without
  zeroization. That upstream failure-path caveat is outside the extension's
  ownership; header/parameter errors are rejected before rPGP unlock. Treat
  zeroization as defence in depth, not a memory disclosure guarantee. Error
  messages never include password material.
- **Legacy public-key operations are not constant-time.** RSA and ElGamal
  PKESK decryption uses `num-bigint-dig` modular exponentiation
  (`BigUint::modpow`), which makes no constant-time guarantee; contrib's raw
  `BN_mod_exp` calls have the same caveat. ElGamal is an old OpenPGP algorithm
  (key algorithm 16) kept for contrib compatibility — prefer RSA or ECDH for
  new keys. rPGP's ECDH decryption and RSA/ECDSA/EdDSA signing inherit the
  upstream timing and implementation notes in its RustCrypto dependencies.
- **Randomness** for the existing API comes from PostgreSQL's
  `pg_strong_random()`, the same source contrib uses; see the signing bullet
  for how it is used by the 2.1–2.4 API. SQL 2.4 v6 key inspection and
  verification are read-only and use no randomness (verification consumes the
  salt carried in a V6 signature packet); SQL 2.4 V6 signing draws fresh
  per-signature random salts through rPGP's RNG.

## CVE-2026-14663

The OpenSSL-backed contrib implementation could silently encrypt or decrypt
custom data as cleartext when the configured OpenSSL provider did not offer the
requested cipher. PostgreSQL fixed this by turning cipher-initialisation
failures into errors and added `ignore-cipher-failure=1` as an explicit
recovery path.

This extension does not link OpenSSL and has every supported cipher compiled
in. `Cipher::load()` returns `Unsupported cipher algorithm` for the only
accepted-but-unavailable algorithm (Twofish), and the CFB layer never XORs
against an uninitialised keystream. The option is parsed for compatibility but
has no effect; contrib likewise rejects the CVE sample when the cipher is
available. The sample is covered with and without the option in the pg_test
suite and in `scripts/differential-pgp.sh`.

## Dependency policy and hardening checks

- Dependencies come from crates.io and are allow-listed by `deny.toml`
  (permissive licenses: MIT, Apache-2.0 with LLVM exception, BSD-2/3-Clause,
  ISC, Unicode-3.0 and Zlib). `cargo deny check` runs in CI.
- `deny.toml` forbids OpenSSL and C crypto stacks (`openssl`, `openssl-sys`,
  `boring`, `aws-lc-*`, `mbedtls*`, `wolfssl*`, `libressl-sys`,
  `libsodium-sys`, `libgcrypt-sys`, `nettle-sys`, `gnutls-sys`) and native
  compression libraries (`libz-sys`, `bzip2-sys`, `zstd-sys`, `lzma-sys`).
  The build does not link C or OpenSSL crypto code; `flate2` uses the pure-Rust
  `zlib-rs`/`miniz_oxide` backends. `ring` appears only as a build-time
  dependency of pgrx's proc-macro/bindgen tooling and is not linked into
  `pgcrypto.so`.
- Three transitive advisories are explicitly ignored in `deny.toml` because
  rPGP 0.22.1 pins the affected versions; they will be removed as soon as a
  compatible rPGP release permits an update:
  - `RUSTSEC-2023-0071` — `rsa` 0.9.10 Marvin timing side channel (fixed in
    `rsa` 0.10, which rPGP does not yet allow);
  - `RUSTSEC-2026-0387` — `crypto-bigint` 0.5.5 constant-time operation
    issues (fixed in 0.7.x, pinned by `elliptic-curve`/`cx448`);
  - `RUSTSEC-2026-0620` — `curve25519-dalek` 4.1.3 AVX-512 backend arithmetic
    bug. The AVX-512 backend requires nightly and is not enabled by the stable
    build used here, but the advisory is ignored only until rPGP can update.
  These residuals are part of the threat model above; do not assume upstream
  constant-time guarantees cover them.
- Optional third-party RFC 9580 v6 interoperability tests live in
  `tests/v6/interop/` and use pinned **OpenPGP.js 6.3.3** with its lockfile.
  They are installed only via `npm ci --prefix tests/v6/interop` when
  `scripts/interop-v6-openpgp.sh` or CI runs them, are not part of the Cargo
  dependency graph, are not linked into `pgcrypto.so`, and are not included in
  the extension or shipped packages. They only exercise both directions
  against committed/RFC vectors and freshly generated protected/unprotected
  V6 keys; GnuPG implements LibrePGP v5 rather than RFC 9580 v6.
- `fuzz/` contains `cargo-fuzz`/libFuzzer targets for the signed-message
  verification parser (`verify_message`), detached-signature parsing and
  verification (`detached_signature`) — both also exercising unified SQL 2.4
  V4/V6 verification with fixed lifecycle times and version-matched anchors —
  key-block parsing (`parse_key_block`), SQL 2.3 key-status evaluation
  (`key_status`, which sweeps all lifecycle fixtures around their timestamp
  boundaries and fuzzes arbitrary key bytes plus `at_time`), the internal SQL
  2.4 V6 key-status path (`key_status_v6` over generated v6 fixtures, backing
  the unified SQL 2.4 wrapper), symmetric and public-key
  decryption (`sym_decrypt` and `pub_decrypt`, covering S2K, compression, MDC,
  RSA, ElGamal, ECDH and the option parser), unified SQL 2.4 symmetric/public
  key V6 encryption/decryption (`sym_decrypt_v6`, `pub_decrypt_v6` and
  `pub_encrypt_v6`, covering SKESK v6/SEIPDv2 EAX/OCB/GCM, v4 Argon2 SKESK,
  PKESK v6/SEIPDv2 and option parsing; 11 targets total), and ASCII armor
  (`armor`), backed by feature-gated entry points in `pgcrypto::fuzz`. Stable
  CI compiles the targets on PostgreSQL 19; `.github/workflows/fuzz.yml`
  restores the previous per-target corpus from the Actions cache, seeds it
  additively from the committed fixtures with `scripts/fuzz-seeds.sh`, runs
  each target nightly (or on manual dispatch) for 600 seconds by default,
  saves the evolved corpus and uploads crash artifacts. The deterministic
  soak tests additionally cover large repeated keyrings, malformed prefixes
  and byte mutations, integer/timestamp boundaries around the lifecycle
  fixtures, and repeated V6 encryption/decryption round trips plus every
  truncation and single-byte mutation of V6 public-key and symmetric
  messages. Fuzzing is a defect-finding aid, not a proof of safety.
- Brainpool curves stay unsupported until rPGP accepts them, rather than
  pulling in a second cryptography stack. RFC 9580 v6 key inspection,
  verification, signing (including protected V6 secret-key handling for
  signing), V6 encryption/decryption and protected-key hardening/zeroization
  are covered by Stages 1–5 of the plan in
  [docs/rfc9580-v6.md](docs/rfc9580-v6.md), consolidated into the unified SQL
  2.4 API; Stage 6 release hardening (full V4 differentials on PostgreSQL
  15–19, pinned optional OpenPGP.js 6.3.3 interop and package
  takeover/upgrade/removal tests) is complete in release 1.4.0. Only
  post-quantum algorithms and PostgreSQL 20 remain on the roadmap.
