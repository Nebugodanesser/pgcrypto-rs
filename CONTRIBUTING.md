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

Package and upgrade changes also need package-level coverage. Build packages
with `scripts/package.sh` and run `scripts/test-package-upgrade.sh --remove`
(root or passwordless sudo required) against each format; `.github/workflows/
release.yml` runs it for both `.deb` and `.rpm` across PostgreSQL 15–19. It
tests contrib takeover/ownership, legacy contrib C symbols before
`ALTER EXTENSION UPDATE`, SQL `1.3 -> 2.4`, direct `1.4`/`2.0`/`2.1`/`2.2`/
`2.3 -> 2.4`, fresh `2.4`, the frozen `2.3` intermediate step, packaged
signing/key-status/v6 inspection, verification and signing behavior, and clean
removal. `src/compat.rs` holds the legacy contrib C symbol
aliases required by pre-existing `pg_proc` rows; keep them in sync with any
new SQL bindings when touching frozen scripts. When changing lifecycle/trust
behavior or fixtures, keep `docs/signing.md`, `tests/keys/README.md` and the
runnable examples in `docs/lifecycle-cookbook.md` aligned; for RFC 9580 v6
fixtures also update `tests/v6/README.md` and `docs/rfc9580-v6.md`.

Optional third-party RFC 9580 v6 interoperability uses Node.js (>= 18) and the
pinned OpenPGP.js `6.3.3` package from `tests/v6/interop/`. Do not commit
`node_modules/`; install it with `npm ci --prefix tests/v6/interop` and run
`scripts/interop-v6-openpgp.sh` against a server with the SQL 2.4 extension
installed (CI runs it on PostgreSQL 19). `package-lock.json` must be updated
deliberately when changing the pinned OpenPGP.js version; the check is
test-only and never part of extension builds or packages.

Pure Rust unit tests live in `#[test]` functions; keep them free of PostgreSQL
calls so that the test binary still links against the server symbols.

The `fuzz/` crate contains libFuzzer targets for signing/verification
(`verify_message` and `detached_signature` exercise both V4 APIs and unified
SQL 2.4 V4/V6 verification), V4 symmetric/public-key decryption (including
V6 encryption/decryption through `sym_decrypt_v6`, `pub_decrypt_v6` and
`pub_encrypt_v6`), ASCII armor, `key_status` and the internal `key_status_v6`
V6 key-status parser target. SQL 2.4 exposes unified `pgp_key_id`/
`pgp_key_status` key inspection, lifecycle-aware V4/V6 verification and
signing (including protected V6 secret-key handling) and unified V4/V6
encryption/decryption (`pgp_pub_encrypt*`/`pgp_pub_decrypt*` and
`pgp_sym_decrypt*`; `pgp_sym_encrypt*` stays frozen V4); v6 uses unified
names within SQL 2.4 rather than a `_v6` SQL family. Check
that they still compile with
`cargo check --locked --manifest-path fuzz/Cargo.toml --bins`; for a local run,
seed the ignored corpus with `scripts/fuzz-seeds.sh` and use nightly and
`cargo fuzz` as described in `fuzz/README.md`. The nightly workflow runs all
eleven targets, restores/saves each evolved corpus and uploads crash artifacts.
Keep new fixtures in the relevant `tests/` directory so the seed script picks
them up.

## Adding test keys

The public-key tests use the corpus in `tests/keys/`. Each key has a `README.md`
entry with the `gpg --quick-generate-key` command that produced it; add the
command when you add a key. Protected keys use the password `secret`. Key IDs
checked by the differential are kept in `scripts/differential-pgp-pubkey.sql`;
update them from `gpg --list-keys --with-colons` if a key is regenerated. If a
lifecycle fixture's fingerprint, timestamp or payload changes, also update
`tests/keys/README.md`, `docs/signing.md` and `docs/lifecycle-cookbook.md`.

## Code layout

- `src/lib.rs` — SQL wrappers, contrib's `contrib_catalog_parity` block, tests
- `src/pgp/` — OpenPGP: packets, S2K, CFB, compression, armour, keys and
  public-key encryption; no `pgrx` in this module, errors are mapped in
  `src/error.rs`
- `sql/` — install and upgrade scripts for versions 1.3, 1.4 and frozen
  2.0/2.1/2.2/2.3, plus the 2.0--2.1, 2.1--2.2, 2.2--2.3 and 2.3--2.4
  upgrade paths; the default 2.4 base script is generated by pgrx (no frozen
  2.4 base script is shipped). `scripts/gen-legacy-sql.py` regenerates the legacy, version-bump and
  extension-API upgrade scripts from the catalogue and API blocks, and a test
  fails when they drift
- `docs/signing.md` — full SQL 2.1/2.2/2.3/2.4 contract and error table;
  `docs/lifecycle-cookbook.md` — runnable lifecycle/trust examples and safe
  authorization guidance using `tests/keys/` and `tests/v6/`;
  `docs/rfc9580-v6.md` — staged RFC 9580 v6 plan and unified SQL 2.4 v6
  contract
- `scripts/test-package-upgrade.sh` — real `.deb`/`.rpm` takeover, direct
  upgrade, packaged API and clean-removal test used by the release workflow
- `tests/v6/interop/` and `scripts/interop-v6-openpgp.sh` — optional
  third-party RFC 9580 v6 interoperability checks using pinned OpenPGP.js
  `6.3.3` (test-only dependency, installed with `npm ci`, not vendored or
  packaged), run in CI on PostgreSQL 19

## Commits and pull requests

- Keep commits focused; milestones are committed as `M<N>: <summary>`.
- Explain behaviour changes relative to contrib, with the contrib source
  function and the observed output.
- Do not upgrade dependencies in the same commit as a behavioural change.
- `Cargo.lock` is committed.

If you are unsure whether a difference from contrib is acceptable, open an issue
first: bug-for-bug parity is usually the answer, but it is documented explicitly
when it is not.
