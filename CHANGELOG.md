# Changelog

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

[1.0.0]: https://github.com/Nebugodanesser/pgcrypto-rs/releases/tag/v1.0.0
