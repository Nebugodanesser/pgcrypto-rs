# pgcrypto (Rust)

[![CI](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Nebugodanesser/pgcrypto-rs/actions/workflows/ci.yml)

A pure-Rust, drop-in replacement for PostgreSQL's contrib `pgcrypto` extension.

The extension is deliberately named **`pgcrypto`**: `CREATE EXTENSION pgcrypto`,
`pgcrypto.control`, `pgcrypto.so` and `pgcrypto--*.sql` are the same names the
contrib module uses. The long-term goal is a superset of the contrib API,
including modern hash names and elliptic curves.

## Status

Milestone M1 is complete:

- `digest(text, text)` and `digest(bytea, text)`
- `hmac(text, text, text)` and `hmac(bytea, bytea, text)`
- `gen_random_bytes(int4)`
- `gen_random_uuid()`
- `fips_mode()` (always `false`)

Milestone M2 is complete — the password-hashing family:

- `crypt(password, salt)` for traditional DES, extended DES (`_`), md5-crypt
  (`$1$`), bcrypt (`$2a$` and `$2x$`) and sha-crypt (`$5$`, `$6$`)
- `gen_salt(type)` and `gen_salt(type, rounds)` for `des`, `xdes`, `md5`, `bf`,
  `sha256crypt` and `sha512crypt`

The implementation reproduces the observable quirks of contrib rather than an
idealised spec: `strtoint()` saturation on `rounds=` (a `NOTICE`, not an error),
the raw salt prefix fed to sha-crypt's digest B, DES lenient salt decoding and
eight-byte password truncation, and the bcrypt `$2x$` sign-extension bug.

Supported digest and HMAC algorithms:

`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`,
`sha512-224`, `sha512-256`,
`sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`,
`shake128` (16-byte output), `shake256` (32-byte output),
`blake2b512`, `blake2s256`, `sm3`, `ripemd160`, `md5-sha1`.

Algorithm names follow OpenSSL's lookup rules: matching is case-insensitive and
the usual aliases are accepted (`sha-256`, `sha2-256`, `sha-512/224`,
`blake2b-512`, `shake-128`, `ssl3-md5`, `rsa-sha256`, `…withRSAEncryption`).

The following names are rejected on purpose: `md4`, `whirlpool`, `mdc2`,
`ripemd128`, `ripemd256`. Stock OpenSSL 3 builds do not offer `md4` and
`whirlpool` without the legacy provider either, so contrib cannot use them
there; the remaining ones are not part of contrib's working set.

Raw ciphers (`encrypt`/`decrypt`), password hashes (`crypt`/`gen_salt`),
armor, the OpenPGP stack and elliptic-curve keys are the next milestones.

### Compatibility with contrib

The M1 surface has been verified against contrib `pgcrypto` 1.4 running on the
same server (installed under an alias, see `scripts/contrib-alias.sh`):

- identical output for every algorithm over a byte corpus (0 bytes to 1 MiB)
  and text inputs including Unicode;
- identical HMAC output for key lengths 0–1000 bytes, including keys longer
  than the block size;
- identical `pg_proc` catalog shape: volatility, strictness, parallel safety,
  cost (`1`), return type, and *no argument names* (`proargnames IS NULL`),
  exactly as contrib declares them;
- identical errors: unknown algorithm → SQLSTATE `22023`
  `Cannot use "<name>": No such hash algorithm`; out-of-range
  `gen_random_bytes` length → SQLSTATE `39001` `Length not in range`.

`ripemd160` is supported here although stock OpenSSL 3 refuses it without the
legacy provider, so this extension is a strict superset in that case.

Note that `cargo pgrx test` installs a build with the test functions in the SQL
script. Run `cargo pgrx install` afterwards before using the extension or the
differential script.

## Compatibility

- PostgreSQL 15, 16, 17, 18 and 19.
- Extension version `2.0` by default, with upgrade scripts for the contrib
  versions `1.3` and `1.4`.
- Function catalog attributes (volatility, strictness, parallel safety) follow
  contrib unless a difference is documented.
- The implementation does not link OpenSSL. `fips_mode()` therefore always
  returns `false`; this is intentional and documented.

Because the extension occupies the same files as contrib `pgcrypto`, the two
cannot be installed side by side. On Debian/Ubuntu, use `dpkg-divert` for
`pgcrypto.so`, `pgcrypto.control` and the SQL scripts, or build PostgreSQL
without contrib `pgcrypto`.

## Requirements

- Rust 1.99.1 or newer (edition 2024)
- `cargo-pgrx` 0.20.1
- PostgreSQL server development headers for the target major version
- `clang` and `libclang` for bindgen

## Build and test

```sh
cargo pgrx init --pg19 "$(command -v pg_config)"
cargo pgrx test pg19
# `test` leaves a test-only SQL script installed; reinstall cleanly afterwards.
cargo pgrx install --pg-config "$(command -v pg_config)"
```

For another supported major version, replace `pg19` with `pg15` … `pg18` and
select the matching feature, for example:

```sh
cargo pgrx init --pg17 /usr/lib/postgresql/17/bin/pg_config
cargo pgrx test pg17
```

CI runs the same suite for every major version from 15 to 19
(`.github/workflows/ci.yml`); `pgcrypto` is built and tested against each
server's headers rather than only the newest one.

### Differential testing against contrib

```sh
scripts/contrib-alias.sh          # install contrib pgcrypto under an alias
cargo pgrx install                # clean build without test functions
scripts/differential.sh           # compare output, catalog and errors
```

This needs a superuser connection (`sudo -u postgres psql` by default) and
leaves both implementations installed side by side on one server.

## Testing policy

Every supported algorithm and every supported curve is covered by:

- a known-answer test (RFC/NIST or a reference implementation),
- a round-trip test,
- edge-case and negative tests,
- a byte-for-byte differential test against contrib `pgcrypto` where contrib
  supports the same feature.

For M1 this means known-answer vectors for all 19 digest algorithms and their
HMACs (the RFC 4231 "Jefe" case plus published SHA-2/SHA-3/SHAKE vectors), the
`bytea` overloads, empty and Unicode input, case-insensitive names, alias
resolution, `NULL` propagation through `STRICT`, invalid algorithm names,
`gen_random_bytes` bounds, UUID version/variant, and catalog checks. The
differential script adds a deterministic byte corpus up to 1 MiB, HMAC key
lengths up to 1000 bytes, `pg_proc` comparison and error-code comparison.

For M2 the pg_test suite covers every `crypt` scheme (DES, xdes, md5-crypt,
bcrypt `$2a$`/`$2x$`, sha-256-crypt, sha-512-crypt) with contrib-generated
known-answer vectors, password/salt truncation limits, 8-bit passwords,
invalid-format and invalid-character salts, and round-count clamping.
`scripts/differential.sh` additionally compares `crypt`/`gen_salt` against
contrib in both directions: identical hashes, identical SQLSTATE and message
for every rejected salt, and cross-checks that each side hashes the other
side's generated salts identically.

The full matrix will include all raw cipher and mode combinations, all OpenPGP
symmetric ciphers, RSA/ElGamal, and every supported elliptic curve. Brainpool
curves are tracked as an upstream dependency and their tests are marked ignored
until support lands.

See `TODO.md` for the detailed checklist.

## License

MIT. See [LICENSE](LICENSE).
