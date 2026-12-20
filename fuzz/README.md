# Fuzzing the signing/verification parsers

These libFuzzer targets exercise the parsing entry points behind the SQL
2.1/2.2 verification API and the additive 2.3 key-status helper without
needing a PostgreSQL server:

| Target | Entry point | What it exercises |
| --- | --- | --- |
| `verify_message` | `pgcrypto::fuzz::verify_message` | `pgp_verify` signed-message parser/verifier with a fixed Ed25519 key |
| `detached_signature` | `pgcrypto::fuzz::parse_detached_signature`, `verify_detached` | detached-signature packet parser and verifier |
| `parse_key_block` | `pgcrypto::fuzz::parse_key_block` | key-block packet/flag parser |
| `key_status` | `pgcrypto::fuzz::key_status` | SQL 2.3 key-status introspection (lifecycle fixtures, arbitrary `at_time` and key bytes) |

Build-check all targets with stable Rust (run in CI on PostgreSQL 19 after
`cargo pgrx init`):

```sh
cargo check --locked --manifest-path fuzz/Cargo.toml --bins
```

Seed the local corpus from the committed fixtures before running a target.
The script encodes the `key_status` timestamp prefix and replaces `fuzz/corpus`
(the directory is git-ignored):

```sh
./scripts/fuzz-seeds.sh
```

Run a target locally with nightly Rust and `cargo-fuzz`. Reuse the seeded
corpus and keep crash inputs outside the source tree or under the ignored
`fuzz/artifacts` directory:

```sh
cargo install cargo-fuzz --locked
cd fuzz
mkdir -p artifacts/{verify_message,detached_signature,parse_key_block,key_status}
cargo +nightly fuzz run verify_message corpus/verify_message -- \
  -max_total_time=300 -artifact_prefix=artifacts/verify_message/
cargo +nightly fuzz run detached_signature corpus/detached_signature -- \
  -max_total_time=300 -artifact_prefix=artifacts/detached_signature/
cargo +nightly fuzz run parse_key_block corpus/parse_key_block -- \
  -max_total_time=300 -artifact_prefix=artifacts/parse_key_block/
cargo +nightly fuzz run key_status corpus/key_status -- \
  -max_total_time=300 -artifact_prefix=artifacts/key_status/
```

`.github/workflows/fuzz.yml` runs all four targets nightly in a matrix (and on
manual dispatch with an optional `seconds` input). It initializes pgrx for
PostgreSQL 19, seeds the corpus with `scripts/fuzz-seeds.sh`, runs each target
for 600 seconds by default, and uploads any crash artifacts with
`actions/upload-artifact`. For a longer local soak, increase
`-max_total_time`; the deterministic Rust/SQL soak tests around large
keyrings, malformed prefixes and timestamp boundaries run with the regular
test suite.

The `fuzzing` Cargo feature exposes the hidden `pgcrypto::fuzz` entry points
and is not enabled in normal extension builds. Findings that could affect SQL
users should be reported privately as described in `SECURITY.md`.
