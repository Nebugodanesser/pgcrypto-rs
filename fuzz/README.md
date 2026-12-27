# Fuzzing the signing, decryption and key-status parsers

These libFuzzer targets exercise the parsing entry points behind the SQL
2.1–2.4 signing/verification API, V4/V6 symmetric and public-key
encryption/decryption, ASCII armor, the 2.3 key-status helper and the internal
SQL 2.4+ v6 key-status parser backing the unified `pgp_key_status` wrapper
without needing a PostgreSQL server:

| Target | Entry point | What it exercises |
| --- | --- | --- |
| `verify_message` | `pgcrypto::fuzz::verify_message`, `verify_message_unified_at` | V4 signed-message parser/verifier (`pgp_verify`) with a fixed Ed25519 key, plus SQL 2.4 unified V4/V6 verification with fixed lifecycle times and version-matched 40/64-hex anchors |
| `detached_signature` | `pgcrypto::fuzz::parse_detached_signature`, `verify_detached`, `verify_detached_unified_at` | detached-signature packet parser and V4 verifier, plus SQL 2.4 unified V4/V6 verification with fixed lifecycle times and version-matched anchors |
| `parse_key_block` | `pgcrypto::fuzz::parse_key_block` | key-block packet/flag parser |
| `key_status` | `pgcrypto::fuzz::key_status` | SQL 2.3 key-status introspection (lifecycle fixtures, arbitrary `at_time` and key bytes) |
| `key_status_v6` | `pgcrypto::fuzz::key_status_v6` | internal V6 parser for unified SQL 2.4 `pgp_key_status` (generated v6 fixtures, arbitrary `at_time` and key bytes; internal target name only) |
| `sym_decrypt` | `pgcrypto::fuzz::sym_decrypt` | symmetric PGP packet/S2K/compression/MDC parser, text/debug path and option parser |
| `pub_decrypt` | `pgcrypto::fuzz::pub_decrypt` | public-key PKESK parser and RSA/ElGamal/ECDH decryption, including a protected secret key and text/debug path (first input byte selects the key/path) |
| `sym_decrypt_v6` | `pgcrypto::fuzz::sym_decrypt_unified` | unified SQL 2.4 symmetric decryption: v6 SKESK/SEIPDv2 with EAX/OCB/GCM, v4 SKESK with Argon2, frozen V4 fallback, text/debug and `expect-*` option paths |
| `pub_decrypt_v6` | `pgcrypto::fuzz::pub_decrypt_unified` | unified SQL 2.4 public-key decryption for V6 PKESK/SEIPDv2 with generated unprotected Ed25519/X25519, Ed448/X448 and RFC 9580 A.4 keys (first byte selects key and text/debug bits) |
| `pub_encrypt_v6` | `pgcrypto::fuzz::pub_encrypt_unified` | unified SQL 2.4 public-key encryption: V6 recipient key parsing/selection, option parser and binary/text payload paths (first byte selects the branch) |
| `armor` | `pgcrypto::fuzz::armor` | ASCII armor encoder, decoder and header extractor |

Build-check all targets with stable Rust (run in CI on PostgreSQL 19 after
`cargo pgrx init`):

```sh
cargo check --locked --manifest-path fuzz/Cargo.toml --bins
```

Seed the local corpus from the committed fixtures before running a target.
The script is additive: it adds or refreshes fixture seeds and encodes the
`key_status`/`key_status_v6` timestamp prefix without deleting inputs that
libFuzzer has already evolved in `fuzz/corpus` (the directory is git-ignored):

```sh
./scripts/fuzz-seeds.sh
```

It uses `tests/signed/`, `tests/detached/`, `tests/keys/`, `tests/encrypted/`,
the lifecycle fixtures and the generated v6 fixtures, including the inline-signed messages
(`tests/v6/generated/signed-*.msg`), encrypted V6 messages
(`tests/v6/generated/encrypted-*.msg`), protected v6 key blocks
(`tests/v6/generated/*-protected.*`), detached V6 signatures
(`tests/v6/generated/detached-*.sig`), V6 key blocks and the RFC 9580 armor
vectors. The SQL 2.4 targets seed RFC 9580 Appendix A.9–A.11 ciphertexts
(passphrase `password`) and A.8, generated V6 recipient keys and option/data
samples; Appendix A.12 is deliberately excluded because its Argon2 headers
request 2 GiB per decryption. The `fuzzing` feature caps Argon2 memory
exponents in the fuzz-only entry point so mutated headers stay bounded while
normal builds keep the full RFC bound; protected V6 secret keys are omitted
from `pub_decrypt_v6` for the same reason.

Run a target locally with nightly Rust and `cargo-fuzz`. Reuse the seeded
corpus and keep crash inputs outside the source tree or under the ignored
`fuzz/artifacts` directory:

```sh
cargo install cargo-fuzz --locked
cd fuzz
mkdir -p artifacts/{verify_message,detached_signature,parse_key_block,key_status,key_status_v6,sym_decrypt,pub_decrypt,sym_decrypt_v6,pub_decrypt_v6,pub_encrypt_v6,armor}
cargo +nightly fuzz run verify_message corpus/verify_message -- \
  -max_total_time=300 -artifact_prefix=artifacts/verify_message/
cargo +nightly fuzz run detached_signature corpus/detached_signature -- \
  -max_total_time=300 -artifact_prefix=artifacts/detached_signature/
cargo +nightly fuzz run parse_key_block corpus/parse_key_block -- \
  -max_total_time=300 -artifact_prefix=artifacts/parse_key_block/
cargo +nightly fuzz run key_status corpus/key_status -- \
  -max_total_time=300 -artifact_prefix=artifacts/key_status/
cargo +nightly fuzz run key_status_v6 corpus/key_status_v6 -- \
  -max_total_time=300 -artifact_prefix=artifacts/key_status_v6/
cargo +nightly fuzz run sym_decrypt corpus/sym_decrypt -- \
  -max_total_time=300 -artifact_prefix=artifacts/sym_decrypt/
cargo +nightly fuzz run pub_decrypt corpus/pub_decrypt -- \
  -max_total_time=300 -artifact_prefix=artifacts/pub_decrypt/
cargo +nightly fuzz run sym_decrypt_v6 corpus/sym_decrypt_v6 -- \
  -max_total_time=300 -artifact_prefix=artifacts/sym_decrypt_v6/
cargo +nightly fuzz run pub_decrypt_v6 corpus/pub_decrypt_v6 -- \
  -max_total_time=300 -artifact_prefix=artifacts/pub_decrypt_v6/
cargo +nightly fuzz run pub_encrypt_v6 corpus/pub_encrypt_v6 -- \
  -max_total_time=300 -artifact_prefix=artifacts/pub_encrypt_v6/
cargo +nightly fuzz run armor corpus/armor -- \
  -max_total_time=300 -artifact_prefix=artifacts/armor/
```

`.github/workflows/fuzz.yml` runs all eleven targets nightly in a matrix (and on
manual dispatch with an optional `seconds` input). It initializes pgrx for
PostgreSQL 19, restores the previous nightly corpus for each target with
`actions/cache/restore`, seeds it additively with `scripts/fuzz-seeds.sh`,
runs the target for 600 seconds by default, then saves the evolved corpus with
`actions/cache/save` (also after a failure, when the corpus exists). Crash
artifacts are uploaded with `actions/upload-artifact`. For a longer local
soak, increase `-max_total_time`; the deterministic Rust soak tests around
large keyrings, malformed prefixes and timestamp boundaries, plus repeated V6
encryption/decryption round trips across keys/options/text modes and
malformed/truncated/mutated V6 packet mutations, run with the regular test
suite.

The `fuzzing` Cargo feature exposes the hidden `pgcrypto::fuzz` entry points
and is not enabled in normal extension builds. Findings that could affect SQL
users should be reported privately as described in `SECURITY.md`.
