# Contributing

Thanks for helping. This extension reimplements PostgreSQL's contrib `pgcrypto`
in Rust, so the two goals are non-negotiable: **behaviour must match contrib
byte for byte**, and **all cryptography must stay in pure Rust**.

## Building and testing

The project uses Rust edition 2024 and `cargo-pgrx` 0.20.1.

```sh
cargo pgrx init --pg19 "$(command -v pg_config)"
cargo pgrx test pg19
scripts/install.sh --pg-config "$(command -v pg_config)"
```

`cargo pgrx test` leaves a test build (`tests` schema functions) in the
extension directory; reinstall with `scripts/install.sh` before running the
differential harness. Test against at least PG 17 and PG 19, and run:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

## Test policy

Every algorithm and every supported curve needs a test. A change is expected to
add, in the same pull request:

- a `#[pg_test]` for the SQL-visible behaviour, including the error paths and
  their messages, and
- a differential case when contrib can produce the same output: `scripts/
  differential.sh` (hashes, ciphers, armour), `scripts/differential-pgp.sh`
  (symmetric PGP) or `scripts/differential-pgp-pubkey.sh` (public-key PGP).

The differential harness needs a server with contrib `pgcrypto` installed under
an alias (`scripts/contrib-alias.sh`) and, for the legacy ciphers, an OpenSSL
legacy provider. See the README for the throwaway-cluster commands.

Pure Rust unit tests live in `#[test]` functions; keep them free of PostgreSQL
calls so that the test binary still links against the server symbols.

## Adding test keys

The public-key tests use the corpus in `tests/keys/`. Each key has a `README.md`
entry with the `gpg --quick-generate-key` command that produced it; add the
command when you add a key. Protected keys use the password `secret`. Key IDs
checked by the differential are kept in `scripts/differential-pgp-pubkey.sql`;
update them from `gpg --list-keys --with-colons` if a key is regenerated.

## Code layout

- `src/lib.rs` — SQL wrappers, contrib's `contrib_catalog_parity` block, tests
- `src/pgp/` — OpenPGP: packets, S2K, CFB, compression, armour, keys and
  public-key encryption; no `pgrx` in this module, errors are mapped in
  `src/error.rs`
- `sql/` — install and upgrade scripts for versions 1.3, 1.4 and 2.0;
  `scripts/gen-legacy-sql.py` regenerates the legacy ones from the catalogue
  block, and a test fails when they drift

## Commits and pull requests

- Keep commits focused; milestones are committed as `M<N>: <summary>`.
- Explain behaviour changes relative to contrib, with the contrib source
  function and the observed output.
- Do not upgrade dependencies in the same commit as a behavioural change.
- `Cargo.lock` is committed.

If you are unsure whether a difference from contrib is acceptable, open an issue
first: bug-for-bug parity is usually the answer, but it is documented explicitly
when it is not.
