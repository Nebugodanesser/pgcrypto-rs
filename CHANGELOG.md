# Changelog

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

[1.1.1]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.1.1
[1.1.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.1.0
[1.0.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.0.0
