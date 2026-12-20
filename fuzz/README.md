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

Run a target locally with nightly Rust and `cargo-fuzz`:

```sh
cargo install cargo-fuzz --locked
cargo +nightly fuzz run verify_message
cargo +nightly fuzz run detached_signature
cargo +nightly fuzz run parse_key_block
cargo +nightly fuzz run key_status
```

The `fuzzing` Cargo feature exposes the hidden `pgcrypto::fuzz` entry points
and is not enabled in normal extension builds. Findings that could affect SQL
users should be reported privately as described in `SECURITY.md`.
