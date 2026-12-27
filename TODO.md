# pgcrypto (Rust) — project checklist

Target: drop-in `pgcrypto` replacement, MIT, pure Rust where possible, pgrx 0.20.1,
PostgreSQL 15–19, install/upgrade scripts `1.3`, `1.4`, `2.0`, `2.1`, `2.2`,
`2.3`, `2.4` (frozen scripts through `2.3`; `2.4` is the pgrx-generated
default and no separate frozen `2.4` base script is shipped).
Current release: `1.4.1` is a patch refactoring release on the `1.4.0`
feature surface, which uses SQL version `2.4` (62 functions), consolidating
Stages 1–6 of the RFC 9580 v6 plan with release hardening complete:
`2.3--2.4` rebinds `pgp_key_id` and `pgp_key_status` in place to
unified V4/V6 wrappers for key inspection, rebinds the four lifecycle-aware
`pgp_verify*` overloads to unified V4/V6 verification wrappers (salted V6
signatures, version matching, 64-hex/16-hex issuers and 2.2 lifecycle rules),
rebinds the four lifecycle-aware `pgp_sign*` / `pgp_sign_detached*` overloads
to unified V4/V6 signing wrappers (unprotected and protected Ed25519/Ed448
keys, direct-key-only keys, signing subkeys, non-deterministic salted
signatures), and rebinds the 14 `pgp_sym_decrypt*`/`pgp_pub_encrypt*`/
`pgp_pub_decrypt*` overloads for unified V4/V6 encryption/decryption (PKESK v6
+ SEIPDv2 with AEAD/HKDF, SKESK v6 and v4 Argon2 SKESK decryption, frozen V4
`pgp_sym_encrypt*`), plus deterministic v6 verification, protected signing and
encrypted fixtures, tests, soak/fuzz coverage, optional OpenPGP.js 6.3.3
third-party interop and upgrade/package checks. Stage 5 hardens protected V6
secret-key signing/decryption with a single unlock per call, zeroizing SQL
password/passphrase copies, shared Argon2/AEAD/S2K bounds validation, and
expanded tampered-header/wrong-password/error-precedence tests across Ed25519
and Ed448 fixtures. SQL `2.3` stays frozen at 62 functions with strict V4
behavior, SQL `2.2` frozen at 61 functions, SQL `2.1` frozen at 53
lifecycle-blind functions and SQL `2.0` frozen at the 37-function
contrib-compatible catalogue. Released `1.3.0` used SQL version `2.3` (62
functions), adding the additive `pgp_key_status` key-status/introspection
helper plus lifecycle hardening fixtures, tests and a `key_status` fuzz target.
Released `1.1.0` uses SQL version `2.1` and adds the extension-only OpenPGP
signing API. Released `1.1.1` is a security fix on SQL `2.1` that adds
cryptographic key-binding validation; SQL `2.1` keeps the same 53 functions
and attributes. Released `1.2.0` uses SQL version `2.2` (61 functions), adding
eight lifecycle-aware overloads for expiration, revocation and
caller-supplied trust policy. Previous releases (`1.0.0`, `1.0.1`) use SQL
version `2.0`; see "Signing and verification — 1.1.0", "1.1.1 — key-binding
verification", "1.2.0 — expiration, revocation and trust policy" and
"1.3.0 — key-status introspection" below.

## Resume after a reboot / power loss (updated 2026-12-27)

`v1.4.1` is the current patch release on the `v1.4.0` line (SQL `2.4`, 62
functions); `v1.3.0` (SQL
`2.3`, 62 functions), `v1.2.0` (SQL `2.2`, 61 functions), `v1.1.1` (SQL `2.1`,
53 functions) and the `v1.0.x` releases (SQL `2.0`, 37 functions) remain
available and frozen. Release `1.4.0` completes Stages 1–6 of the RFC 9580 v6
plan in the unified SQL `2.4` API (key inspection, V4/V6 verification and
signing, V4/V6 encryption/decryption, protected V6 secret-key
hardening/zeroization, differential/interop/package release hardening); only
post-quantum algorithms and PostgreSQL 20 remain on the roadmap. The
1.4.0 checklist is "Future plan — RFC 9580 v6" below; the environment and
historical `v1.0.1` release record are kept here for local work after a
reboot:

- [x] Analyse CVE-2026-14663 and contrib commits `7f81519ec3` (strict
      base64) and `49e7954148` (`ignore-cipher-failure`); recorded in
      `SECURITY.md`, `README.md`, `CHANGELOG.md` and here.
      Finding: this implementation never links OpenSSL, always has every
      supported cipher compiled in, and never falls back to cleartext, so
      CVE-2026-14663 does not apply.  `ignore-cipher-failure` is accepted for
      compatibility but is intentionally inert.  Strict base64 was **not
      backpatched**; contrib 15–19 still accept data after padding, so the
      permissive behaviour is kept for bug-for-bug parity and will be
      revisited for PostgreSQL 20.
- [x] Regression tests: CVE-2026-14663 symmetric sample with and without
      `ignore-cipher-failure=1` (pg_test and `differential-pgp.sh`);
      data-after-padding armor case (pg_test and `differential.sh`).
- [x] Sync `TODO.md`/`README.md` with the release: packages exist for
      PostgreSQL 15, 16, 17, 18 and 19, built on Ubuntu 22.04 x86_64.
- [x] All three differential scripts run in CI on PostgreSQL 15–19: the
      workflow saves contrib files to a staging root before
      `scripts/install.sh`, installs the `pgcrypto_contrib` alias, starts a
      throwaway cluster with the OpenSSL legacy provider, then runs
      `differential.sh`, `differential-pgp.sh` and
      `differential-pgp-pubkey.sh`.
- [x] `.github/workflows/release.yml`: builds `.deb`/`.rpm` for PostgreSQL
      15–19, smoke-tests the `.deb` on a throwaway cluster, verifies the
      `.rpm` file list, writes `SHA256SUMS`, and attaches everything to the
      GitHub release on a `v*` tag.
- [x] Local checks: `cargo fmt --check`, clippy `-D warnings`,
      `cargo test --lib` (146), `cargo pgrx test` on PG 17 and PG 19 (146),
      and all three differentials on PG 15, 16, 17, 18 and 19.
- [x] Commit, push, wait for green CI (all five majors green on `fef9bea`).

Environment after a reboot (all `/tmp` artifacts may be gone):

- Legacy cluster with contrib + the Rust extension and the OpenSSL legacy
  provider for every installed major:
  `15` → `/home/user/pglegacy15`, port 5496;
  `16` → `/home/user/pglegacy16`, port 5495;
  `17` → `/home/user/pglegacy17`, port 5497;
  `18` → `/home/user/pglegacy18`, port 5494;
  `19` → `/home/user/pglegacy`, port 5498.
  Each has `sock/`, `log/server.log`, `openssl-legacy.cnf`, and starts with
  `OPENSSL_CONF=<dir>/openssl-legacy.cnf /usr/lib/postgresql/<major>/bin/pg_ctl -D <dir>/data -o "-k <dir>/sock -p <port> -c listen_addresses=''" -l <dir>/log/server.log start`.
- Contrib file staging roots used to build the `pgcrypto_contrib` alias:
  `/home/user/contribroot{15,16,18}` (17 and 19 aliases were installed from
  the system files before they were overwritten).
- Original contrib sources for the regression suite:
  `/home/user/pgsrc/postgresql-19.0/contrib/pgcrypto` (the tarball is
  corrupt/truncated, but the extracted tree is intact).
- `postgresql-15`, `postgresql-16` and `postgresql-18` are installed with
  the PGDG binaries, so local differentials can run for all five majors.
- `dist/` is git-ignored and may be empty after a reboot; rebuild with
  `scripts/package.sh --pg-config /usr/lib/postgresql/<major>/bin/pg_config`.

Legend: `[x]` done, `[~]` in progress, `[ ]` pending, `[!]` blocked upstream.

## Sprint 0 — build environment

- [x] Audit host: Rust 1.100.1, passwordless sudo, 4 cores
- [x] Add PGDG apt repository (Ubuntu 22.04 / jammy)
- [x] Install `postgresql-19` (19.0), `postgresql-server-dev-19`, `postgresql-contrib-19`
- [x] Install `clang`, `libclang-dev`, `pkg-config`, `build-essential`
- [x] Install `cargo-pgrx --version 0.20.1 --locked`
- [x] `cargo pgrx init --pg19 /usr/lib/postgresql/19/bin/pg_config`
- [x] Smoke-test `cargo pgrx test` on a hello-world extension
- [x] Back up contrib extension files to `/tmp/opencode/contrib-pgcrypto/`
      (`pgcrypto.control`, all `pgcrypto--*.sql`, `pgcrypto.so`)
- [x] Make `/usr/share/postgresql/19/extension` and `/usr/lib/postgresql/19/lib`
      writable for local development (dev VM only)
- [x] Keep a second PG major for cross-version tests: PostgreSQL 17.12 installed
      from PGDG (no cluster; pgrx test creates a throwaway one)

## Sprint A — repository skeleton

- [x] `Cargo.toml`: edition 2024, `crate-type = ["cdylib"]`, `pgrx = "=0.20.1"`,
      features `pg15`…`pg19`, default `pg19`
- [x] `pgcrypto.control`: `default_version = '2.0'`, `module_pathname = '$libdir/pgcrypto'`,
      `superuser = true`, `trusted = true`, `relocatable = true`
- [x] `LICENSE` (MIT), `README.md`, `TODO.md`, `.gitignore`, `rustfmt.toml`
- [x] SQL scripts: `pgcrypto--1.3.sql`, `pgcrypto--1.4.sql` (full contrib API surface), frozen `pgcrypto--2.0.sql`
- [x] Upgrade paths: `pgcrypto--1.3--1.4.sql`, `pgcrypto--1.4--2.0.sql`, `pgcrypto--2.0--2.1.sql`
- [x] `pgcrypto--2.1.sql` is generated by pgrx from `#[pg_extern]` metadata
- [x] Catalog parity block: recreate M1 functions with contrib's unnamed argument
      lists and correct `STRICT` markers (`src/lib.rs`, `contrib_catalog_parity`)
- [x] CI: GitHub Actions build + test matrix PG 15–19 (`.github/workflows/ci.yml`)
      — fmt, clippy `-D warnings`, `cargo pgrx test` per major; first remote run
      pending for 15/16/18
- [x] Packaging: library is installed as `pgcrypto.so`; `.deb` and `.rpm`
      built by `scripts/package.sh` (`cargo pgrx package`, metadata in `Cargo.toml`)
- [x] Document `dpkg-divert` coexistence story in README

## M1 — core API (complete)

### digest

- [x] `digest(data text, type text) returns bytea`
- [x] `digest(data bytea, type text) returns bytea`
- [x] Algorithm registry, superset of contrib/OpenSSL:
  - [x] `md5`
  - [x] `sha1`
  - [x] `sha224`, `sha256`, `sha384`, `sha512`
  - [x] `sha512-224`, `sha512-256`
  - [x] `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`
  - [x] `shake128` (16-byte output, matches `EVP_DigestFinal_ex`)
  - [x] `shake256` (32-byte output)
  - [x] `blake2b512`, `blake2s256`
  - [x] `sm3`
  - [x] `ripemd160` (works here; stock OpenSSL 3 needs the legacy provider)
  - [x] `md5-sha1` (36 bytes: MD5 ‖ SHA1)
- [x] OpenSSL aliases: `sha-256`, `sha2-256`, `sha-512/224`, `blake2b-512`,
      `shake-128`, `ssl3-md5`, `ssl3-sha1`, `rsa-*`, `*withRSAEncryption`, `rmd160`
- [x] Name lookup is case-insensitive, `downcase_truncate_identifier` parity
      (ASCII folding, 63-byte truncation on a char boundary)
- [x] Decision: `md4`, `whirlpool`, `mdc2`, `ripemd128`, `ripemd256` excluded
      (legacy provider / not in contrib's working set); documented in README
- [x] Unknown algorithm → `Cannot use "<name>": No such hash algorithm` (22023)
- [x] NULL semantics via `STRICT`; empty input tested

### hmac

- [x] `hmac(data text, key text, type text) returns bytea`
- [x] `hmac(data bytea, key bytea, type text) returns bytea`
- [x] Same algorithm registry as `digest`
- [x] Keys shorter, equal to and longer than the block size; empty key
      (covered by differential key lengths 0–1000)

### random / misc

- [x] `gen_random_bytes(integer) returns bytea` (strong RNG, 1…1024, `Length not in range`)
- [x] `gen_random_uuid() returns uuid` (v4; uses `pg_strong_random`)
- [x] `fips_mode() returns boolean` → always `false`

### catalog parity

- [x] `provolatile`, `proisstrict`, `proparallel` match contrib for M1 functions
- [x] `procost` match contrib (`1`)
- [x] Argument names: `proargnames IS NULL`, matching contrib
      (pgrx emits names by default; the finalize block recreates the functions)
- [x] `gen_random_uuid()` is `VOLATILE PARALLEL SAFE` *without* `STRICT`
- [x] `GRANT EXECUTE` behavior for `trusted = true`: contrib's scripts issue
      no grants, the 37 functions rely on the default PUBLIC EXECUTE
      (`proacl IS NULL`) and the control file keeps `trusted = true` for
      every shipped version; covered by
      `trusted_extension_keeps_contrib_privileges` and `catalog_diff`
- [x] Verified automatically by `scripts/differential.sh` (`catalog_diff`)

## Test coverage matrix

Every supported algorithm and every supported curve gets, at minimum:
a known-answer test (RFC/NIST or generated from the reference implementation),
a round-trip test, negative/edge cases, and a differential check against contrib
where contrib supports the same feature.

### Hashes and MACs (M1) — done

- [x] `digest`: md5, sha1, sha224, sha256, sha384, sha512 (KAT, `abc`)
- [x] `digest`: sha512-224, sha512-256 (KAT, `abc`)
- [x] `digest`: sha3-224, sha3-256, sha3-384, sha3-512 (KAT, `abc`)
- [x] `digest`: shake128, shake256 (KAT, `abc`)
- [x] `digest`: blake2b512, blake2s256, sm3, ripemd160, md5-sha1 (KAT, `abc`)
- [x] `hmac`: all 19 algorithms above (KAT, `Jefe` / `what do ya want for nothing?`)
- [x] Empty input, 1-byte input, block-boundary lengths, multi-MiB input
      (differential corpus 0…1 MiB)
- [x] Binary/text inputs, Unicode text, empty/oversized HMAC keys
- [x] Unknown algorithm, uppercase names, aliases, NULL arguments
- [x] `cargo pgrx test pg19`: 16/16 green (M1 scope)

### Password hashes (M2) — done

- [x] `crypt`/`gen_salt`: des, xdes, md5, bf, sha256crypt, sha512crypt
- [x] xdes round ranges and 725 default; bf cost 4…31; sha-crypt rounds bounds
- [x] Salt length/format for every scheme; invalid salt errors
- [x] KAT vectors (contrib-generated) + differential against contrib
- [x] `$2x$` sign-extension bug reproduced (8-bit password test vector)
- [x] DES eight-byte password truncation, lenient salt decoding (`@@`, `a!`, `$2`)
- [x] contrib quirks: `$5$$CCCC` raw-salt digest-B quirk, `rounds=` printed only
      when supplied, `strtoint()` saturation with NOTICE on clamped rounds
- [x] `crypt`/`gen_salt` rely on `pg_strong_random` via `gen_random_bytes`
- [x] `cargo pgrx test pg19`: 41/41 green (M2 scope)
- [x] `cargo pgrx test pg17`: 41/41 green (PostgreSQL 17.12)

### Raw ciphers (M3) — done

- [x] AES-128/192/256: CBC, ECB, CFB
- [x] Blowfish: CBC, ECB, CFB; key lengths 1…56 bytes
- [x] DES: CBC, ECB; 3DES: CBC, ECB
- [x] CAST5: CBC, ECB
- [x] Padding `pkcs` and `none`; non-block-aligned data; IV truncation/padding
- [x] Key truncation/padding parity with contrib
- [x] KAT vectors (contrib-generated) + byte-for-byte differential against
      OpenSSL-backed contrib: 22 464 cases on a legacy-provider server,
      9 360 on stock OpenSSL (legacy ciphers skipped with a notice), 0 mismatches
- [x] Error parity: SQLSTATE `39000`, `encrypt_iv`/`decrypt_iv` message prefixes
- [x] `cargo pgrx test pg19`: 55/55 green
- [x] `cargo pgrx test pg17`: 55/55 green

### ASCII armor (M4) — done

- [x] `armor(bytea)`, `armor(bytea, text[], text[])`, `dearmor(text)`,
      `pgp_armor_headers(text)`
- [x] Base64 with contrib's exact 76-column wrapping and CRC-24 line
- [x] Header arrays: NULL/non-ASCII/newline/`: ` validation, dimension checks
- [x] Permissive decode: CRLF, surrounding text, whitespace, error parity
      (SQLSTATE `39000` `Corrupt ascii-armor`)
- [x] KAT vectors and round-trips for payload lengths 0–200
- [x] Differential: 657 cases, 0 mismatches
- [x] `cargo pgrx test pg19`: 71/71 green
- [x] `cargo pgrx test pg17`: 71/71 green

### PGP symmetric (M5)

- [x] Ciphers: aes128, aes192, aes256, 3des, cast5, blowfish (where enabled)
- [x] S2K modes 0, 1, 3; digest choices; s2k-count boundaries
- [x] Compression: none, zip, zlib
- [x] Options: `disable-mdc`, `convert-crlf`, `ignore-cipher-failure`, `ignore-mdc-error`
- [x] SEIPD (tag 18) with MDC and resynchronising CFB for tag 9
- [x] Differential against contrib for all supported combinations
      (`scripts/differential-pgp.sh`, 434 checks)
- [x] pg_test coverage: KAT packets, every cipher/digest/mode, compression,
      session keys, text mode, `expect-*`, error paths

### PGP public-key and curves (M6)

- [x] Key parsing: V4 public/secret packets, key ID and fingerprint material
- [x] Secret-key S2K unwrapping (hide types 0, 254, 255), checksum and SHA-1
- [x] RSA 2048/3072/4096: encrypt and decrypt (the key size is transparent)
- [x] ElGamal encrypt and decrypt on `num-bigint` (rPGP has no ElGamal)
- [x] ECDH: Curve25519Legacy, NIST P-256, P-384, P-521
- [x] `pgp_key_id()` incl. `SYMKEY`, `ANYKEY`, keyrings, V3 and unknown algorithms
- [x] PKESK v3 framing, session-key checksum, contrib's option and error parity
- [x] Two-way differential against contrib (`scripts/differential-pgp-pubkey.sh`)
- [x] pg_test coverage: RSA/ElGamal/ECDH round-trips, protected keys, error paths
- [x] ECDSA / EdDSA key parsing is done
- [x] ECDSA / EdDSA / RSA signing and verification are added as the
      extension-only SQL 2.1 API in 1.1.0; DSA is verification-only (contrib
      has no signature functions); see the signing section below
- [!] Brainpool P256r1/P384r1/P512r1: rPGP reports them as unsupported, so
      they stay rejected until upstream support lands
- [ ] RFC 9580 v6 keys (X25519, X448, Ed25519, Ed448): rPGP supports the
      primitives, but contrib has no v6 keys to be compatible with; planned
      as additive extension-only work in `docs/rfc9580-v6.md` (not part of
      frozen SQL 2.0–2.3)

### SQL versions (M7) — done

- [x] `sql/pgcrypto--1.3.sql` and `sql/pgcrypto--1.4.sql`: full catalogue with
      the contrib signatures, generated from the `contrib_catalog_parity` block
- [x] `sql/pgcrypto--1.3--1.4.sql` adds `fips_mode()` like contrib;
      `sql/pgcrypto--1.4--2.0.sql` only records the version bump (2.0 adds no
      SQL functions)
- [x] `scripts/gen-legacy-sql.py` regenerates the legacy scripts and
      `sql_scripts_match_the_catalog_parity_block` fails on drift
- [x] `scripts/install.sh`: `cargo pgrx install` plus the 1.3/1.4 base scripts,
      which pgrx does not copy
- [x] `scripts/test-upgrade.sh`: chained 1.3 -> 1.4 -> 2.0, direct 1.4 -> 2.0,
      catalogue identical to a fresh 2.0 install (37 functions)

### Contrib regression parity (M8) — done

- [x] `pgcrypto.builtin_crypto_enabled` GUC: enum `on`/`off`/`fips`, `PGC_SUSET`,
      default `on`, `pgcrypto.` prefix reserved; `crypt()`/`gen_salt()` raise
      `use of built-in crypto functions is disabled` before parsing the salt
- [x] `debug=1` NOTICEs: `prefix_init: corrupt prefix`, `parse_literal_data:
      data type=…`, `parse_compressed_data: bzip2 unsupported`,
      `mdcbuf_finish: bad MDC pkt hdr`; inner packets are parsed before the MDC
      header is checked and a corrupt prefix is reported last, as in contrib
- [x] RSA PKESK decryption moved in-tree: a crafted session key now reports
      `Session key too big` instead of rPGP's `Wrong key`
- [x] `scripts/regress.sh`; 25/25 contrib tests pass on PG 19
- [x] CI runs the contrib regression suite on PG 15–19
- [x] `cargo pgrx test` on PG 19 and PG 17: 143/143

### Differential harness and CI

Design: install contrib `pgcrypto` a second time under an alias so both
implementations coexist on one server and one PG version:

- copy `pgcrypto.so` → `pgcrypto_contrib.so`
- copy contrib's `pgcrypto.control` → `pgcrypto_contrib.control` with
  `module_pathname = '$libdir/pgcrypto_contrib'`; its `default_version` is
  preserved (`1.3` on PostgreSQL 15–17, `1.4` on 18–19)
- copy every contrib `pgcrypto--*.sql` script to `pgcrypto_contrib--*.sql`
  (from the installed files, or from an extracted distro package via
  `PGCRYPTO_CONTRIB_ROOT` once the Rust extension has overwritten them)
- `CREATE EXTENSION pgcrypto_contrib SCHEMA ref` (no hard-coded version)
- compare `public.digest(...)` with `ref.digest(...)` byte-for-byte

- [x] `scripts/contrib-alias.sh` prepares/removes the `pgcrypto_contrib` alias
- [x] `scripts/differential.sh` byte-for-byte comparison against contrib
- [x] `scripts/differential-pgp.sh` two-way symmetric PGP comparison including
      SQLSTATE/message parity for malformed packets and invalid options
- [x] `scripts/differential-pgp-pubkey.sh` two-way public-key comparison for
      RSA/ElGamal, catalogue parity and curve round-trips
- [x] Reference version follows contrib's control file; PostgreSQL 15–17
      (contrib 1.3) lacks `fips_mode()`, sha-crypt and raw CFB, so the harness
      skips those comparisons while the Rust extension keeps them as a superset
- [x] Deterministic corpus: 0…1 MiB binary data, Unicode text, HMAC key sizes 0…1000
- [x] `gen_random_bytes`: length checks (not byte equality)
- [x] Catalog diff (`pg_proc` volatility/strict/parallel/cost/arg names/return type)
- [x] Negative tests: unknown algorithm, invalid length, SQLSTATE + message parity
- [x] Guard: refuse to run against a leftover `cargo pgrx test` SQL script
- [x] `pg_regress` expected outputs in CI (`scripts/regress.sh`, 25 tests)
- [x] The differential scripts `LOAD` the contrib alias first, because both
      `_PG_init()`s define `pgcrypto.builtin_crypto_enabled`
- [x] CI runs the differential harness itself against distro contrib builds
      on PostgreSQL 15–19 (the cipher part needs the OpenSSL legacy provider
      for BF/DES/CAST5, which the workflow enables on the throwaway cluster)

## Docs and releases

- [x] README: install, compatibility levels, M1 verification summary, security notes
- [x] `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`
- [x] Benchmarks vs contrib (`scripts/benchmark.sh`, `BENCHMARKS.md`)
- [x] Distribution packages for PostgreSQL 15, 16, 17, 18 and 19: `.deb` and
      `.rpm` built with `scripts/package.sh`; the PG17/PG19 `.deb` files were
      installed and verified locally, the PG15/16/18 `.deb` contents were
      checked, and every `.rpm` was verified with an rpm root
- [x] Release `1.0.0` (Cargo/package version; extension SQL version remains
      `2.0`), repository URL and package metadata
- [x] `.github/workflows/release.yml`: build `.deb`/`.rpm` for PostgreSQL
      15–19, smoke-test the `.deb` (`CREATE EXTENSION` + digest/PGP/crypt/
      armor calls), verify the `.rpm` file list, publish `SHA256SUMS`, and
      attach the packages to the GitHub release on a `v*` tag (creating the
      release when needed); the manual-dispatch run was verified end-to-end
- [x] Release `1.0.1` through the release workflow: bumped `Cargo.toml`,
      `Cargo.lock`, README and CHANGELOG, pushed the `v1.0.1` tag, and
      verified the workflow-created release: ten packages plus `SHA256SUMS`,
      all checksums match and the deb/rpm metadata reports `1.0.1`

## Signing and verification — 1.1.0 / SQL 2.1 (complete)

Design doc: `docs/signing.md`. New API is extension-only and not compatible
with contrib; SQL `2.0` stays frozen. Target: release `1.1.0`, extension SQL
version `2.1`.

Legend as above: `[x]` done, `[~]` in progress, `[ ]` pending, `[!]` blocked.

### Stage 0 — documentation and design

- [x] Write `docs/signing.md`: API, options, algorithms, key selection,
      errors, security, versioning contract, implementation slices
- [x] Link the official PostgreSQL `pgcrypto` documentation (current and
      versioned 15–19 pages) instead of duplicating the manual; table of
      reused contrib primitives and anchors
- [x] Add a prominent README warning that the new signing API is incompatible
      with contrib and that SQL 2.0 stays unchanged
- [x] Update `TODO.md` with the 1.1.0 / 2.1 plan (this section)
- [x] rPGP 0.22.1 spike outside the main tree: V4 Ed25519 sign/verify on
      `tests/keys/cv25519.sec.gpg`, protected-key handling, signing subkey
      selection, two-way GnuPG interop; record what rPGP provides and what must
      be local (as was done for RSA PKESK / ElGamal).  Also verified RSA,
      protected Ed25519, signing subkey and ECDSA P-256/384/521 with GnuPG
      in both directions; found the per-curve minimum hash rule (P-384 needs
      SHA-384, P-521 needs SHA-512)
- [x] Update `docs/signing.md` with spike results and final algorithm split
      (rPGP covers Ed25519/RSA/ECDSA signing and verification; framing, key
      selection, options, errors and versioning stay ours)

### Stage 1 — SQL versioning 2.0 -> 2.1

- [x] Freeze `sql/pgcrypto--2.0.sql` as the base 2.0 script (37 contrib
      functions)
- [x] Add `sql/pgcrypto--2.0--2.1.sql` (new functions and attributes only;
      note-only until signing functions land)
- [x] Set `pgcrypto.control` `default_version = '2.1'`
- [x] Keep `1.3`, `1.4`, `1.3--1.4`, `1.4--2.0` untouched
- [x] Update `scripts/install.sh`, `[package.metadata.deb]` and
      `[package.metadata.rpm]` file lists for `2.0.sql` and the 2.1 scripts
- [x] Update `scripts/gen-legacy-sql.py` and drift tests; keep
      `contrib_catalog_parity` scoped to the 37 contrib functions
- [x] Catalog tests: 2.0 is exactly 37 contrib functions; 2.1 currently has
      the same 37 until the signing functions are added in Stage 2
- [x] Upgrade tests: fresh install -> 2.1, `VERSION '2.0'` install, and
      `1.3 -> 2.1`, `1.4 -> 2.1`, `2.0 -> 2.1`
- [x] Commit versioning separately before adding signing code

### Stage 2 — Ed25519 vertical slice (complete)

- [x] `src/pgp/key.rs`: signing-key selection (primary / signing subkey),
      ECDSA/EdDSA secret packet parsing, S2K/checksum/SHA-1 protection
- [x] `src/pgp/sign.rs`: one-pass signature + literal-data + signature packet
      construction, EdDSA signing and verification, payload return only after
      verification, exact signature counting and issuer matching
- [x] SQL wrappers `pgp_sign`, `pgp_sign_bytea`, `pgp_verify`,
      `pgp_verify_bytea` with `STRICT` and volatility/parallel attributes;
      `scripts/gen-legacy-sql.py` emits the signing overloads into the 2.0--2.1
      upgrade script and the frozen 2.0 catalogue stays at 37 functions
- [x] `src/error.rs`: new signing errors and SQLSTATEs (22023 options/digest,
      39000 key/signature failures), existing contrib messages unchanged
- [x] pg_test: Ed25519 text/bytea, protected key right/wrong/missing password,
      tampered data/signature, wrong key, missing signing key, GPG fixtures,
      non-UTF8 text handling, option errors and SQLSTATE checks
- [x] GnuPG interop: committed `tests/signed/gpg-ed25519-*.bin` fixtures
      verified by `pgp_verify*`; `scripts/interop-pgp-sign.sh` verifies both
      directions live and runs in CI on PG 15–19

### Stage 3 — RSA and ECDSA (complete)

- [x] RSA PKCS#1 v1.5 signing/verification with SHA-256/384/512
- [x] RSA 2048/3072/4096 keys, unprotected and protected
      (`rsa2048*.sec.gpg`, `rsa3072*.sec.gpg`, `rsa4096*.sec.gpg`)
- [x] ECDSA NIST P-256/P-384/P-521 signing/verification, including protected
      key handling and per-curve digest minimums
- [x] ECDSA NIST and Ed25519 signing test keys are committed and the
      regeneration commands are documented in `tests/keys/README.md`
- [x] Signing subkeys, multi-key keyrings, encryption-only and signing-only
      keys; clear errors for ambiguous/missing signing keys (cert-only primary,
      multiple signing subkeys, signing primary preferred over subkey)
- [x] Extend unit/pg_test and `scripts/interop-pgp-sign.sh` to RSA and ECDSA
      in both directions with GnuPG
- [x] Decide DSA support separately: accepted on verification only (legacy
      DSA signatures verify); signing rejects DSA keys with
      `Unsupported signing algorithm`

### Stage 4 — detached signatures and options (complete)

- [x] `pgp_sign_detached_bytea` / `pgp_sign_detached`
- [x] `pgp_verify_detached_bytea` / `pgp_verify_detached` returning `boolean`,
      with `false` for mismatched data/keys and errors for malformed input
- [x] GnuPG `--detach-sign` and `--verify sig data` interop in both directions
      (`scripts/interop-pgp-sign.sh`), plus committed `tests/detached/`
      fixtures including `--textmode`
- [x] `digest-algo=sha256|sha384|sha512`; reject unsupported options clearly
- [x] Keep `text-mode=1` rejected for signing (fixed contract) and verify
      OpenPGP Text signatures from `gpg --textmode` with CRLF canonicalisation
- [x] Document that armor is composed with `armor()`/`dearmor()`

### Stage 5 — tests, security and robustness

- [x] `scripts/interop-pgp-sign.sh`: Ed25519, RSA 2048/3072/4096 and ECDSA
      P-256/P-384/P-521 two-way GnuPG interop, plus SHA-1 and DSA verify-only;
      runs in CI on PG 15–19
- [x] All existing pg_test and contrib differentials still pass unchanged
- [x] Fuzz target for `pgp_verify` / signature and signed-message parsers
      (`fuzz/` crate: `verify_message`, `detached_signature`, `parse_key_block`;
      compile-checked in CI on PostgreSQL 19)
- [x] `zeroize` for private keys, passwords, S2K-derived keys and intermediate
      buffers (parsed packet/key bodies, secret-key unwrapping and MPIs,
      session keys/PKESK payloads, CFB/CBC/ECB buffers and plaintext
      intermediates; residual caveats documented)
- [x] `cargo-deny` + `deny.toml` (forbid OpenSSL and C crypto stacks; CI job)
- [x] Update `SECURITY.md` threat model: signing key/password exposure, SHA-1
      verification policy, nonce generation, constant-time checks (plus
      zeroization limits, ignored upstream advisories and fuzzing coverage)

### Stage 6 — documentation and 1.1.0 release (complete)

- [x] README section for signing/verification (2.1, extension-only)
- [x] CHANGELOG `[1.1.0]` with explicit SQL version `2.1`
- [x] `docs/signing.md` synced with final behaviour
- [x] release workflow smoke tests fresh `CREATE EXTENSION` -> 2.1 and
      `2.0 -> 2.1` upgrade; packages include 2.1 scripts
- [x] Bump Cargo to `1.1.0`, wait for green CI, tag `v1.1.0`, verify ten
      packages + `SHA256SUMS` (CI green on `0f49d10`; release workflow run
      `50605790047` succeeded; all ten packages report version `1.1.0` and
      include `pgcrypto--2.1.sql` + `pgcrypto--2.0--2.1.sql`; all checksums
      match)

### 1.1.1 — key-binding verification (complete)

Security fix for SQL 2.1; no SQL catalogue, volatility or compatibility change.

- [x] Group parsed packets into primary/user-ID/user-attribute/subkey
      components instead of reading unverified key flags
- [x] Verify primary self-signatures (direct-key and positive user
      certifications), user-ID/user-attribute certifications, subkey bindings
      and signing-subkey back-signatures
- [x] Derive `can_sign` only from verified self-signatures; ignore third-party
      certifications; reject unsigned, invalid, forged and missing-back-signature
      components as `Corrupt key packet`
- [x] Validate secret key blocks from their public material before signing
- [x] Add derived negative fixtures and unit/`pg_test` regressions: rogue
      subkey, forged issuer claim, unsigned subkey, missing back-signature,
      unsigned user ID, tampered user-ID self-signature and third-party
      certification with signing flags; document regeneration in
      `tests/keys/README.md`
- [x] Update `docs/signing.md`, `SECURITY.md`, `README.md`, `CHANGELOG.md`,
      `Cargo.toml`/lockfiles to `1.1.1`
- [x] Run fmt/clippy/unit/`pgrx` tests (PG 17 and PG 19), SQL upgrade script
      checks and two-way GnuPG interop locally
- [x] Release `v1.1.1`: CI green on PostgreSQL 15–19 (run `50616862712`),
      tag `v1.1.1` at `c815936`, release workflow run `50616878734` succeeded,
      ten packages plus `SHA256SUMS` attached and verified (all checksums match;
      deb/rpm metadata reports `1.1.1`; scripts include SQL `2.1` and the frozen
      2.0/1.4/1.3 set)

## Expiration, revocation and trust policy — 1.2.0 (complete)

Released `1.2.0` on the SQL 2.2 contract after the 1.1.1 key-binding security
fix. The 1.1.1 validation proves that a supplied key block is internally
signed; 2.2 adds explicit-time lifecycle evaluation and explicit
caller-supplied trust anchors. Owner trust is not derivable from a portable
OpenPGP key block and is never inferred.

### Design

- [x] Decide the SQL contract and versioning before coding: chose additive SQL
      `2.2` overloads with a final `at_time timestamptz` (signing and
      verification) and final `trust_anchors text[]` (verification) while
      keeping the 2.1 functions `IMMUTABLE` and lifecycle-blind. SQL 2.0 stays
      at 37 functions, 2.1 at 53, and 2.2 has 61 functions.
- [x] Define how supplied key blocks and revocation certificates are trusted;
      require an updated key block carrying the revocation packet and document
      that an old key block cannot reveal later revocations (`KeyRevoked` /
      old-snapshot verification tests).
- [x] Define caller-supplied trust policy as full 40-hex V4 primary
      fingerprints in `trust_anchors` (case-insensitive, ASCII whitespace
      trimmed); malformed entries raise `22023`, an empty or non-matching list
      raises `Key is not trusted` (`39000`). Trust is never inferred from key
      packets or trust packets.
- [x] Decide whether to expose a key-status/introspection helper: deliberately
      omitted from 1.2.0; the release exposes only the eight overloads above
      and documents that a future SQL version can add introspection without
      changing 2.2.

### Key lifecycle evaluation

- [x] Evaluate verified self-signature expiration
      (`signature_expiration_time`), key expiration (`key_expiration_time`)
      and subkey binding expiration; enforce signature creation validity,
      signature expiration and component creation/expiration boundaries.
- [x] Evaluate primary key revocation, subkey revocation and certification
      revocation signatures; answer hard vs soft revocation by rejecting
      revoked components, and fail closed with `Unsupported revocation
      mechanism` for designated revokers and unverifiable revocation
      mechanisms. Revoking a non-primary user ID leaves the key usable through
      another active self-signature; a block whose only UID is revoked fails
      as `Key has been revoked` from the revocation time.
- [x] Keep binding verification from 1.1.1 as the prerequisite: only verified
      self-signatures can establish flags, capabilities, expiration or
      revocation (future self-signatures ignored, expired excluded, newest
      active self-signature selected).
- [x] Ensure verification fails closed with stable error/status semantics and
      never returns payload bytes for an expired/revoked/untrusted key;
      detached 2.2 policy failures raise errors rather than returning `false`.
- [x] Lifecycle-aware signing validates/selects the key at `at_time` without
      backdating: rPGP signs with current wall-clock time and this caveat is
      documented.

### Tests, fixtures and documentation

- [x] Generate deterministic fixtures with GnuPG `--faked-system-time`:
      expired key, expired signing subkey, expired signature, revoked primary
      key, revoked signing subkey, revoked user ID (plus derived revoked-UID
      only/old blocks) and non-revoked control, plus designated-revoker
      fail-closed fixture; document regeneration and packet-slicing in
      `tests/keys/README.md`.
- [x] Add unit/`pg_test` boundary tests around creation/expiration times,
      caller trust-anchor success/failure and old-key-block revocation caveats;
      extend GnuPG interop with lifecycle fixtures and explicit-time/trust
      policy checks.
- [x] Update `docs/signing.md`, `SECURITY.md`, `README.md`, `CHANGELOG.md`,
      `CONTRIBUTING.md`, `fuzz/README.md` and `TODO.md`; keep SQL `2.0` frozen
      at 37 functions, SQL `2.1` frozen at 53 functions and document SQL 2.2
      with 61 functions.
- [x] Run fmt/clippy/unit/`pgrx` tests (PG 17 and PG 19), upgrade scripts,
      GnuPG interop, release smoke SQL, package contents and fixture
      regeneration locally (Brainpool, RFC 9580 v6 keys, post-quantum
      algorithms and PostgreSQL 20 remain out of scope for 1.x)
- [x] Commit, push, tag and verify the `1.2.0` release assets/CI (release
      `v1.2.0` at `dc21838`; CI and release workflow green; ten `.deb`/`.rpm`
      assets plus `SHA256SUMS` published and checksums verified)

## Key-status introspection and lifecycle hardening — 1.3.0

Target: additive SQL version **2.3** (one function, 62 total) without changing
frozen SQL `2.0` (37), `2.1` (53) or `2.2` (61). Brainpool, RFC 9580 v6 keys,
post-quantum algorithms and PostgreSQL 20 remain out of scope for 1.x.

### Design and implementation

- [x] Choose additive SQL 2.3 contract: `pgp_key_status(key bytea, at_time
      timestamptz, trust_anchors text[]) RETURNS TABLE (...)` as `IMMUTABLE
      STRICT PARALLEL SAFE`, 15 named `OUT` columns, positional unnamed inputs.
- [x] Reuse 2.2 key-block parsing/binding validation and add lifecycle
      evaluators with statuses `valid`, `not_yet_valid`, `expired`, `revoked`,
      `no_valid_self_signature` and `unsupported_revocation`, using exact 2.2
      error text in `reason` (`NULL` for `valid`) and frozen 2.2 precedence.
- [x] Derive capabilities only from newest active verified self-signatures
      (combined across ties; `can_encrypt` = comms OR storage); record
      `can_certify`, `can_sign`, `can_encrypt`, `can_authenticate` in verified
      key packets; emit earliest expiration/revocation boundaries including
      future verified revocations; cascade primary failure to subkeys while
      keeping subkey capabilities; fail closed for unsupported revocations.
- [x] Implement trust anchors per primary block (case-insensitive,
      whitespace-trimmed, duplicate-safe 40-hex V4 fingerprints; subkey
      anchors ignored) without altering validity; floor `at_time` to whole
      Unix seconds including pre-1970 values.
- [x] Add SQL wrapper, catalog/API block, `scripts/gen-legacy-sql.py`
      generation of `sql/pgcrypto--2.2--2.3.sql`, frozen
      `sql/pgcrypto--2.2.sql` base, control/Cargo/package metadata and drift
      tests (2.2 untouched, 2.3 adds exactly one function).
- [x] Re-export `key_status`/`fuzz_key_status` and add the
      `fuzz/fuzz_targets/key_status.rs` target sweeping all lifecycle fixtures
      around timestamp boundaries plus arbitrary key bytes/`at_time`; wired in
      `fuzz/Cargo.toml` and `fuzz/README.md`.

### Fixtures, tests and interop

- [x] Add deterministic GnuPG fixtures:
      `lifecycle-multi-uid` (future second UID valid from `TSIGN`),
      `lifecycle-revoked-primary-subkey` (primary revocation cascades to
      signing subkey) and `lifecycle-double-revoked-key` (two verified primary
      revocations at `TREV` and `TREV + 1h`), with regeneration details in
      `tests/keys/README.md`.
- [x] Add Rust unit tests and SQL `pg_test` coverage for catalog attributes,
      row order/keyrings, capabilities and trust, expiry/revocation/component
      rows, future UID self-signatures, revoked-UID-only blocks, cascade,
      multiple revocations/earliest timestamp, designated revokers,
      floor-to-seconds timestamps, malformed input errors and STRICT NULLs.
- [x] Extend `scripts/interop-pgp-sign.sh` with SQL 2.3 `pgp_key_status`
      checks over GnuPG lifecycle fixtures and trust anchors.
- [x] Update `scripts/test-upgrade.sh`, `.github/workflows/release.yml`,
      `scripts/install.sh`, `Cargo.toml` package metadata and
      benchmark/differential test-build guards for 2.3/62 and frozen 2.2.
- [x] Update `docs/signing.md`, `README.md`, `SECURITY.md`, `CHANGELOG.md`,
      `CONTRIBUTING.md`, `TODO.md`, `tests/keys/README.md` and `fuzz/README.md`.

### Validation and release

- [x] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
      `cargo test --lib`, `cargo check --locked --manifest-path fuzz/Cargo.toml --bins`
- [x] `cargo pgrx test pg17` and `cargo pgrx test pg19`
- [x] Clean reinstall with `scripts/install.sh`, then `scripts/test-upgrade.sh`,
      SQL 2.3 smoke checks, `scripts/interop-pgp-sign.sh`, package contents and
      smoke checks where feasible
- [x] Commit, push, wait for green CI across PostgreSQL 15–19, tag `v1.3.0`,
      push the tag and verify the release workflow publishes ten packages plus
      `SHA256SUMS` (CI green on `af320e7`, run `50629427556`; release workflow
      run `50630377812` succeeded; ten `.deb`/`.rpm` assets plus `SHA256SUMS`
      published and checksums verified; expanded release notes published)

## Post-1.3 hardening — nightly fuzzing and soak

- [x] Add `.github/workflows/fuzz.yml`: nightly schedule plus
      `workflow_dispatch` with a bounded `seconds` input, a matrix over
      `verify_message`, `detached_signature`, `parse_key_block` and
      `key_status`, pgrx initialization for PostgreSQL 19, seeded corpus,
      per-target `-max_total_time`/`-rss_limit_mb`/`-timeout` limits and
      crash-artifact upload.
- [x] Add `scripts/fuzz-seeds.sh` to build the ignored `fuzz/corpus` from
      `tests/signed/`, `tests/detached/`, all `tests/keys/` blocks and
      lifecycle fixtures prefixed with the `key_status` timestamp encoding.
- [x] Add deterministic Rust unit soak tests for repeated multi-block
      keyrings, all truncated prefixes and sampled byte mutations of the
      lifecycle fixtures, and lifecycle timestamp boundaries including
      `i64::MIN`/`i64::MAX`.
- [x] Add the SQL `pg_test` keyring/boundary soak test and document the local
      and nightly fuzzing workflow in `fuzz/README.md`, `SECURITY.md`,
      `README.md`, `docs/signing.md` and `CONTRIBUTING.md`.
- [x] Validate `cargo fmt --check`, `cargo clippy --features pg19
      --no-default-features -- -D warnings`, `cargo test --lib` (including the
      new unit/`pg_test` soak tests), `cargo check --locked --manifest-path
      fuzz/Cargo.toml --bins`, and a local 10-second `cargo +nightly fuzz run`
      smoke run of all four targets.
- [x] Observe the first manual GitHub workflow run (`workflow_dispatch` with
      `seconds=30`, run `50635838139`): all four matrix targets passed with no
      uploaded crash artifacts; the CI run for the same commit (`50635830898`)
      also passed across PostgreSQL 15–19. The nightly schedule starts after
      the push; triage any later uploaded artifacts.

## Post-1.3 hardening — persistent fuzz corpus and broader targets

- [x] Make `scripts/fuzz-seeds.sh` additive: refresh committed fixture seeds
      while preserving libFuzzer-evolved inputs, and seed the new targets from
      `tests/encrypted/` and `tests/keys/*.asc`.
- [x] Persist per-target `fuzz/corpus/<target>` between nightly runs with
      `actions/cache/restore` / `actions/cache/save`; keep crash-artifact
      uploads and save the corpus when it exists even after a fuzz failure.
- [x] Add `sym_decrypt`, `pub_decrypt` and `armor` fuzz targets and
      feature-gated `pgcrypto::fuzz` entry points for symmetric/public-key
      decryption, option parsing and armor encoding/decoding/headers.
- [x] Add committed encrypted fixtures in `tests/encrypted/` covering
      symmetric options/S2K/compression/MDC/text, RSA (default/options/text/
      protected), ElGamal, Curve25519 and NIST P-256, documented in
      `tests/encrypted/README.md`.
- [x] Update `fuzz/README.md`, `SECURITY.md`, `README.md`, `docs/signing.md`
      and `CONTRIBUTING.md`; validate `cargo fmt --check`, clippy with and
      without `fuzzing`, `cargo test --lib` (248 passed), the stable fuzz
      compile check, additive-seed preservation, and 5-second local smoke runs
      of all seven nightly targets with no crash artifacts.
- [x] Trigger and observe manual GitHub fuzz workflow runs
      `50638405907` (`seconds=30`) and `50639351591` (`seconds=5`): all seven
      targets passed with no crash artifacts; the first run saved all seven
      per-target `fuzz-corpus-*` caches, and the second restored every cache
      (`Cache restored from key: fuzz-corpus-<target>-50638405907-1`) before
      seeding and saved the newly evolved corpora.

## Post-1.3 hardening — package upgrade CI, key-status benchmarks and cookbook

- [x] Add `scripts/test-package-upgrade.sh` for real `.deb`/`.rpm` package tests:
      stage/verify contrib takeover and package file ownership, create a SQL
      `1.3` cluster with stored ciphertext/digest before installation, upgrade
      to `2.3` and preserve old data, exercise fresh `2.3` plus direct
      `1.4`/`2.0`/`2.1`/`2.2 -> 2.3` upgrades with packaged signing,
      lifecycle/trust and `pgp_key_status` APIs and SQLSTATE errors, and verify
      clean removal with `--remove`. Bridge `/usr/pgsql-<major>` RPM paths to
      `pg_config` directories temporarily when needed and restore originals.
- [x] Wire `.github/workflows/release.yml` to stage distro contrib files and
      run the package test with `--remove` for both `.rpm` and `.deb` on every
      supported PostgreSQL major (tag or manual dispatch), preserving the
      package-content checks and throwaway-cluster `.deb` smoke test.
- [x] Add `src/compat.rs` legacy contrib C entry-point aliases (`pg_digest`,
      `pgp_sym_encrypt_bytea`, `pgp_key_id_w`, `pg_armor`, `pg_crypt`,
      `pg_random_*`, `pg_finfo_*`, ...) dispatching to pgrx wrappers, so
      databases created by distro contrib SQL `1.3`/`1.4` work after package
      takeover and before `ALTER EXTENSION UPDATE`; validate all 24 symbols in
      the package takeover test and reject a non-contrib
      `PGCRYPTO_CONTRIB_ROOT`. Confirmed local `.deb` and `.rpm` tests with
      `--remove` against fresh distro contrib PG19 scripts.
- [x] Extend `scripts/benchmark.sh` with `pgp_key_status()` scaling over
      keyrings of 1, 16, 64, 256 and 1,024 concatenated lifecycle-control key
      blocks (up to 245,760 bytes), validating row counts and accumulating
      results; record three-run medians and methodology in `BENCHMARKS.md`
      (≈86 µs/row for 1 block and ≈65 µs/row for 16–1,024 blocks, linear
      scaling with no super-linear blow-up).
- [x] Add `docs/lifecycle-cookbook.md` with runnable SQL 2.2/2.3 examples using
      `tests/keys/` fixtures: fixture/timestamp setup, explicit-time and
      trust-anchor verification, expiration/signature-expiration boundaries,
      primary/subkey/UID revocation, updated-key-block requirement, designated
      revoker fail-closed behavior, explicit-time signing/no-backdating,
      `pgp_key_status()` columns/status codes/keyrings/trust/future revocations,
      error quick reference and safe authorization guidance; link from
      `README.md` and `docs/signing.md` and update `CONTRIBUTING.md`.
- [x] Run local validation (`cargo fmt --check`, clippy, tests, package test for
      `.deb`/`.rpm` with `--remove`, benchmark, cookbook SQL) and verify the
      release workflow package tests on GitHub with a manual dispatch.
      Local PG19 `.deb` and `.rpm` tests passed against fresh distro contrib
      scripts, including all legacy C entry points before `ALTER EXTENSION
      UPDATE`. Release workflow run `50754666163` succeeded for PostgreSQL
      15–19 `.rpm` and `.deb` takeover/upgrade/removal and package-content
      checks; CI run `50754647397` succeeded for dependency policy and
      PostgreSQL 15–19. This leaves RFC 9580 v6 keys and PostgreSQL 20 support
      as the remaining roadmap items.

## Future plan — RFC 9580 v6 (Stages 0–6 complete)

Detailed staged plan: `docs/rfc9580-v6.md`. Frozen SQL `2.0`–`2.3` contracts
stay strict V4 with 40-hex anchors and V4-only signing/encryption; SQL `2.4`
is the unified V4/V6 API for inspection, verification, signing and
encryption/decryption (62 functions).
All six stages are complete in release `1.4.0`; the SQL `2.4` surface stays
unified with no `_v6` suffix, and no new SQL versions were added. rPGP 0.22.1
provides v6 keys/signatures, PKESK/SKESK v6, SEIPDv2/AEAD, Argon2 and SHA-3,
while the local V4 parser, trust anchors (`[u8; 20]` / 40-hex), lifecycle
logic and PKESK v3/CFB encryption were extended alongside it. GnuPG follows
LibrePGP v5 rather than RFC 9580 v6, so v6 interop is covered with rPGP and
the pinned OpenPGP.js `6.3.3` optional third-party harness.

- [x] Stage 0: decided the versioned SQL contract (frozen SQL `2.0`–`2.3`
      functions stay strict V4 with 40-hex anchors and reject V6 keys and
      64-hex anchors; SQL `2.4` uses unified no-suffix `pgp_key_id`,
      `pgp_key_status`, `pgp_verify*` and `pgp_sign*` names that detect
      V4/V6 key packets, select 40/64-hex anchors to match, reject V5 keys
      and mixed V4/V6 keyrings, and keep the same six status/reason codes;
      future v6 stages stay within SQL `2.4` and use unified names with no
      `_v6` suffix), fixed the Ed25519/X25519 minimum plus Ed448/X448 and the
      stage ordering; committed deterministic rPGP 0.22.1 fixtures in
      `tests/v6/generated/` (protected, direct-key-only, signing subkey,
      detached signatures) and RFC 9580 Appendix A vectors in
      `tests/v6/rfc9580/`; documented regeneration and attribution in
      `tests/v6/README.md` (linked from `tests/keys/README.md`). RFC vectors
      provide the independent corpus alongside deterministic rPGP fixtures;
      optional third-party OpenPGP.js interop cross-checks are covered by
      Stage 6. Frozen SQL scripts untouched.
- [x] Stage 1: read-only v6 parsing and lifecycle evaluation in
      `src/pgp/key.rs`/`src/pgp/sign.rs` alongside untouched V4 paths; 32-byte
      fingerprints, high-64-bit key IDs, Ed25519/X25519 + Ed448/X448,
      SHA-256/SHA-384/SHA-512 (and SHA3-256/SHA3-512 where rPGP validates),
      direct-key self-signatures, optional UID/subkey bindings, fail-closed
      designated-revoker/foreign-revocation handling and strict 64-hex v6
      anchors. Unified SQL 2.4 `pgp_key_id`/`pgp_key_status` dispatch between
      V4 and V6, reject V5 and mixed V4/V6 keyrings, and validate anchors
      before version rejects. Frozen `sql/pgcrypto--2.3.sql` has 62 functions
      and generated `sql/pgcrypto--2.3--2.4.sql` rebinds the unified
      functions in place (24 `CREATE OR REPLACE FUNCTION` statements after
      Stages 1–4; Stage 5 adds no SQL rebinds and no added functions);
      `pgcrypto.control` defaults to `2.4`. Added deterministic v6 lifecycle,
      revocation, SHA-384 and foreign-revocation fixtures, unit and `pg_test`
      coverage, `fuzz/fuzz_targets/key_status_v6.rs` plus seeds, and upgraded
      install/upgrade/package/release checks and docs. Frozen `2.0`–`2.3`
      contracts remain unchanged, V4-only, and reject V6 keys/64-hex anchors.
- [x] Stage 2: unified lifecycle-aware v6 signature verification in SQL 2.4
      through the same `pgp_verify*` names (no `_v6` suffix, no lifecycle-blind
      v6 API): V4/V6 dispatch from the key packet version, strict 40/64-hex
      version-matched trust anchors with existing error precedence, salted V6
      signatures, SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, explicit
      key/signature version matching, 64-hex fingerprint/16-hex key-ID issuer
      matching, and 2.2 lifecycle/revocation/trust rules including fail-closed
      unsupported V6 revocations. Added deterministic rPGP fixtures (14
      detached V6 signatures and 7 inline-signed messages), RFC 9580 Appendix
      A.7 coverage, unit and `pg_test` suites, unified fuzz coverage, and SQL
      2.4 upgrade/package/release checks. Frozen `2.0`–`2.3` verification
      remains strict V4 with 40-hex anchors. Optional third-party OpenPGP.js
      interop cross-checks are covered by Stage 6.
- [x] Stage 3: unified V4/V6 signing in SQL 2.4 through the same
      lifecycle-aware `pgp_sign*` / `pgp_sign_detached*` names (no `_v6`
      suffix, no lifecycle-blind v6 API): V4/V6 dispatch from the key packet
      version, V6 binding/flag/expiry/revocation validation and fail-closed
      unsupported revocations, unprotected and protected Ed25519/Ed448 keys
      (Argon2/AEAD and CFB S2K header validation before rPGP unlock), direct-
      key-only keys and V6 signing subkeys with verified bindings/embedded
      back-signatures, SHA-256/SHA-384/SHA-512 digest rules (Ed448 requires
      SHA-512), V5/mixed-key rejection and salted non-deterministic signatures.
      Frozen `2.0`–`2.3` signing stays V4-only and rejects V6 keys as
      `Corrupt key packet`; the in-place rebinds in
      `pgcrypto--2.3--2.4.sql` (24 after Stage 4) keep the catalogue at 62
      functions, and
      `pgcrypto.control` defaults to `2.4`. Added protected Ed448 and
      protected signing-subkey fixtures, unit and `pg_test` coverage, and
      updated upgrade/package/release checks and docs. Optional third-party
      OpenPGP.js interop cross-checks are covered by Stage 6.
- [x] Stage 4: PKESK v6 + SEIPDv2 encryption/decryption with AEAD/HKDF,
      V6 SKESK and v4 Argon2 SKESK symmetric decryption, preserving V4 and
      contrib-compatible encryption byte-for-byte (`pgp_sym_encrypt*` stays
      frozen V4); RFC 9580 Appendix A.8–A.12 vectors, six deterministic
      encrypted fixtures, malformed-packet rejection, deterministic soak tests
      and three V6 fuzz targets (11 total); unified SQL names with no `_v6`
      suffix within SQL 2.4; frozen `2.0`–`2.3` remain V4-only.
- [x] Stage 5: protected V6 secret-key hardening and zeroization. Protected
      V6 signing and PKESK decryption unlock the owned key packet exactly once
      with the supplied password, drop the password object immediately and use
      an empty rPGP password for the operation so Argon2 is not run twice;
      frozen V4 paths are unchanged. SQL entry points copy password/passphrase
      slices into `Zeroizing<Vec<u8>>` for the duration of the call
      (PostgreSQL still owns the original SQL argument memory), and key
      error strings never include password material. Shared
      `v6_aead_nonce_size`, `v6_s2k_hash_supported` and
      `v6_argon2_params_valid` helpers keep protected-key and SKESK v6/v4
      Argon2 bounds (`t,p 1..=32`, `m_enc` from `3+ceil(log2(p))` to `21`,
      SHA-2/SHA-3 only) and error precedence consistent before KDF work.
      Expanded Ed25519/Ed448 tampered-header (usage, cipher, AEAD, outer/S2K
      length, S2K type, Argon2 t/p/m), nonce/ciphertext tampering,
      missing/empty/wrong/correct-password precedence and SKESK v6/v4 Argon2
      boundary tests in unit and SQL suites.
- [x] Stage 6: release hardening. Full V4 differential regression suites
      (`differential.sh`, `differential-pgp.sh`, `differential-pgp-pubkey.sh`)
      are green on PostgreSQL 15–19. Added the optional third-party RFC 9580
      v6 OpenPGP.js `6.3.3` interop harness (`tests/v6/interop/package.json`,
      committed `package-lock.json`, `openpgp-interop.mjs`,
      `scripts/interop-v6-openpgp.sh`; dependencies installed only via `npm
      ci`, not committed/vendored) covering bidirectional key status,
      signatures, protected/unprotected Ed25519+Ed448 keys, PKESK
      v6/SEIPDv2 EAX/OCB/GCM, SKESK v6/v4 and RFC 9580 Appendix
      A.3/A.4/A.7/A.8–A.11 vectors; CI runs it on PostgreSQL 19 after the
      GnuPG interop job. Real `.deb`/`.rpm` package takeover, direct upgrades
      from `1.3`, `1.4` and `2.0`–`2.3`, packaged API smoke checks and clean
      removal pass; release/package version bumped to `1.4.0` while the
      extension SQL remains `2.4` (62 functions, 24 in-place rebinds, no
      frozen `2.4` base script). Updated docs/changelog/roadmap; the fuzz
      failure `52093383148` (`pub_decrypt_v6`) was fixed by dearmoring
      CRC-less RFC A.4 vectors via rPGP in `pgcrypto::fuzz::armor_decode` and
      smoke-run locally.
- Only post-quantum algorithms (RFC 9980 and related drafts) and PostgreSQL 20
      support remain on the roadmap; they are separate efforts outside this
      plan.

## Cross-version verification

- [x] Local `cargo pgrx test` on PG 17 and PG 19
- [x] CI workflow for PG 15, 16, 17, 18, 19
- [x] Clippy clean with `-D warnings`
- [x] First green CI run on GitHub for all five majors
- [x] Differential run against contrib on PG 17: `differential.sh`
      (20,592 cipher cases + all other checks), `differential-pgp.sh`
      (434 cross-checks) and `differential-pgp-pubkey.sh` (166 cross-checks +
      28 error checks) all pass
- [x] Differential runs against contrib on PG 15, 16, 18 and 19 as well
      (20,592 cipher cases on contrib 1.3, 22,464 on contrib 1.4; 436
      symmetric-PGP cross-checks, 166 public-key cross-checks and 28 error
      checks everywhere); the new CVE and data-after-padding cases are
      included

## Next milestones

- [x] M2: `crypt()` / `gen_salt()` — des, xdes, md5, bf, sha256crypt, sha512crypt
- [x] M3: raw `encrypt` / `decrypt` — aes/bf/des/3des/cast5, cbc/ecb/cfb, pad pkcs/none
- [x] M4: `armor` / `dearmor` / `pgp_armor_headers`
- [x] M5: symmetric PGP (SEIPD/MDC, S2K, compression, options)
- [x] M6: public-key PGP — RSA, ElGamal, ECDH; key parsing and `pgp_key_id`
- [x] M7: SQL install/upgrade scripts (`pgcrypto--1.3`, `--1.4`, `--1.4--2.0`), docs
- [x] M8: contrib regression parity — GUC, `debug=1` notices, RSA session-key error
- [x] RFC 9580 v6 support: staged plan in `docs/rfc9580-v6.md`; Stages 0–6
      complete in release `1.4.0` / SQL 2.4 (unified V4/V6 key inspection,
      verification, signing and encryption/decryption including protected V6
      secret-key hardening/zeroization, differential/interop/package release
      hardening and optional OpenPGP.js 6.3.3 interop)
- [ ] Post-quantum algorithms (RFC 9980 and related drafts)
- [ ] PG20 support after pgrx adds it (expected 2027)

## Upstream / blockers

- [!] `bp512` crate (`elliptic-curves#1914`) — not blocking M1
- [!] rPGP brainpool support — not blocking M1
- [x] `49e7954148` (`ignore-cipher-failure`) and CVE-2026-14663: analysed.
      No OpenSSL means no silent cleartext fallback; the option is accepted
      but inert, matching contrib when the cipher is available. Covered by
      pg_test and the symmetric-PGP differential.
- [ ] `7f81519ec3` (strict base64): not backpatched; contrib 15–19 still
      accepts data after padding, so keep the permissive behaviour for
      drop-in parity and revisit for PostgreSQL 20.
