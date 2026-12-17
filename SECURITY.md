# Security policy

## Supported versions

The extension follows the PostgreSQL server: it is supported on PostgreSQL 15,
16, 17, 18 and 19, where each release line of `pgcrypto` is maintained as long
as its server major is.

| Extension | PostgreSQL | Supported |
| --------- | ---------- | --------- |
| 2.0       | 15 – 19    | yes (release 1.0.x, frozen) |
| 2.1       | 15 – 19    | development branch (release 1.1.0) |
| 1.3, 1.4  | 15 – 19    | upgrade path only, same code |

The `1.3` and `1.4` scripts install the same SQL catalogue as `2.0` and exist so
that databases created by contrib, or by an older release of this extension,
can be upgraded in place. They do not select a different implementation.
`2.0` is frozen at the 37 contrib functions; `2.1` is the development line for
the extension-only signing API and keeps the `2.0` objects intact.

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
- **Signing is out of scope.** contrib `pgcrypto` has no signature functions and
  neither does this extension; it is an encryption and hashing extension.
- **Legacy public-key operations are not constant-time.** RSA and ElGamal
  PKESK decryption use `num-bigint` modular exponentiation (`BigUint::modpow`),
  which makes no constant-time guarantee; contrib's raw `BN_mod_exp` calls
  have the same caveat. ElGamal is an old OpenPGP algorithm (key algorithm 16)
  kept for contrib compatibility — prefer RSA or ECDH for new keys.
- **Randomness** comes from PostgreSQL's `pg_strong_random()`, the same source
  contrib uses.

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

## Dependency policy

Only permissively licensed crates (MIT or Apache-2.0) are used. The build does
not link C or OpenSSL code; `cargo tree` should show no `openssl`, `bzip2`,
`libz-sys` or `zstd-sys`. Brainpool curves stay unsupported until rPGP accepts
them, rather than pulling in a second cryptography stack.
