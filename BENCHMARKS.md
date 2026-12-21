# Benchmarks

`scripts/benchmark.sh` measures `digest()` and `hmac()` on the Rust
implementation (`public.*`) and on contrib (`ref.*`) in the same server
process, so both sides pay the same SQL and PL/pgSQL loop overhead. It also
measures `pgp_key_status()` (SQL 2.3, extension-only, so no contrib column)
on keyrings made of 1, 16, 64, 256 and 1024 concatenated copies of the
committed `lifecycle-control` public key block.

Methodology:

- payload: 1 MiB (`repeat('0123456789abcdef', 65536)`) for throughput, and
  32 bytes to show per-call overhead; HMAC key is 32 bytes;
- 100 iterations for the 1 MiB cases and 100,000 for the 32-byte cases, with
  the digest result read through `get_byte()` to keep it evaluated;
- three runs per server, median reported; numbers are from one host and are
  illustrative rather than a guarantee;
- both implementations are loaded in the same session (`LOAD
  'pgcrypto_contrib'; LOAD 'pgcrypto';`), as in the differential harness;
- for `pgp_key_status()`, each keyring block is 240 bytes (actual keyring up
  to 245,760 bytes), `at_time` is `2025-01-01 01:00:00+00`, the trust anchor
  is the control primary fingerprint `295F44C9...7C7C189CF7`, and all rows
  are counted and accumulated to keep the work live. Iterations are
  `1000 / blocks` (minimum 10) after one untimed validation call, so every
  keyring size runs for a comparable wall time; the same three-run median is
  reported in microseconds per returned row.

Environment: Ubuntu 22.04 (jammy), Linux 6.8, Intel Core i5-4590 (4th
generation Core, 4 vCPU VM, 3.30 GHz, no SHA-NI), 7.8 GiB RAM, Rust 1.100.1,
release profile with fat LTO (the `.deb` package built by `scripts/package.sh`),
PostgreSQL 19.0 and 17.12 from PGDG, OpenSSL 3.0.2 for contrib.

## PostgreSQL 19.0, contrib 1.4

| operation | algorithm  | payload | iterations | Rust ops/s  | contrib ops/s | speedup | Rust MB/s | contrib MB/s |
| --------- | ---------- | ------: | ---------: | ----------: | ------------: | ------: | --------: | ------------: |
| digest    | blake2b512 | 1 MiB   |        100 |       704.1 |         730.8 |    0.96 |     704.1 |         730.8 |
| digest    | md5        | 1 MiB   |        100 |       510.4 |         660.7 |    0.77 |     510.4 |         660.7 |
| digest    | sha1       | 1 MiB   |        100 |       517.9 |         920.1 |    0.57 |     517.9 |         920.1 |
| digest    | sha256     | 1 MiB   |        100 |       196.8 |         410.0 |    0.48 |     196.8 |         410.0 |
| digest    | sha3-256   | 1 MiB   |        100 |       325.1 |         332.8 |    0.97 |     325.1 |         332.8 |
| digest    | sha512     | 1 MiB   |        100 |       476.3 |         605.3 |    0.79 |     476.3 |         605.3 |
| digest    | sha256     | 32 B    |    100,000 | 1,817,355.7 |   1,011,551.9 |    1.80 |      55.5 |          30.9 |
| hmac      | sha1       | 1 MiB   |        100 |       521.3 |         901.8 |    0.58 |     521.3 |         901.8 |
| hmac      | sha256     | 1 MiB   |        100 |       198.2 |         414.9 |    0.48 |     198.2 |         414.9 |
| hmac      | sha512     | 1 MiB   |        100 |       478.2 |         606.1 |    0.79 |     478.2 |         606.1 |
| hmac      | sha256     | 32 B    |    100,000 |     642,442.3 |     461,693.3 |    1.40 |      19.6 |          14.1 |

## PostgreSQL 17.12, contrib 1.3

| operation | algorithm  | payload | iterations | Rust ops/s  | contrib ops/s | speedup | Rust MB/s | contrib MB/s |
| --------- | ---------- | ------: | ---------: | ----------: | ------------: | ------: | --------: | ------------: |
| digest    | blake2b512 | 1 MiB   |        100 |       700.7 |         727.2 |    0.97 |     700.7 |         727.2 |
| digest    | md5        | 1 MiB   |        100 |       526.2 |         636.7 |    0.81 |     526.2 |         636.7 |
| digest    | sha1       | 1 MiB   |        100 |       499.6 |         903.7 |    0.56 |     499.6 |         903.7 |
| digest    | sha256     | 1 MiB   |        100 |       197.5 |         416.8 |    0.47 |     197.5 |         416.8 |
| digest    | sha3-256   | 1 MiB   |        100 |       321.9 |         335.5 |    0.97 |     321.9 |         335.5 |
| digest    | sha512     | 1 MiB   |        100 |       472.3 |         608.1 |    0.78 |     472.3 |         608.1 |
| digest    | sha256     | 32 B    |    100,000 | 1,776,356.7 |   1,042,252.9 |    1.70 |      54.2 |          31.8 |
| hmac      | sha1       | 1 MiB   |        100 |       511.2 |         915.0 |    0.56 |     511.2 |         915.0 |
| hmac      | sha256     | 1 MiB   |        100 |       197.1 |         413.9 |    0.48 |     197.1 |         413.9 |
| hmac      | sha512     | 1 MiB   |        100 |       474.3 |         590.8 |    0.80 |     474.3 |         590.8 |
| hmac      | sha256     | 32 B    |    100,000 |     645,648.7 |     468,307.3 |    1.38 |      19.7 |          14.3 |

### `pgp_key_status()` keyring scaling (PostgreSQL 19.0, SQL 2.3)

| keyring blocks | rows per call | iterations | median seconds | median µs/row |
| -------------: | ------------: | ---------: | -------------: | ------------: |
|              1 |             1 |      1,000 |          0.086 |          86.1 |
|             16 |            16 |         62 |          0.066 |          66.2 |
|             64 |            64 |         15 |          0.063 |          65.1 |
|            256 |           256 |         10 |          0.166 |          64.9 |
|          1,024 |         1,024 |         10 |          0.667 |          65.1 |

The single-block row includes the fixed per-call parsing and SQL overhead;
by 16 blocks the cost is dominated by per-block validation and converges at
about 65 µs/row, scaling linearly from 16 to 1,024 blocks with no
super-linear blow-up.

## Summary

- For small inputs (32 bytes) the Rust extension is 1.4–1.8× faster: the
  per-call boundary cost is lower, which is what matters for row-by-row calls
  such as token HMACs or short key IDs.
- For 1 MiB inputs the RustCrypto implementations trail OpenSSL on MD5,
  SHA-1, SHA-2 and HMAC (0.47–0.81×) because OpenSSL uses hand-written
  assembly on this CPU; BLAKE2b and SHA-3 are at parity (0.96–0.97×). The
  pure-Rust build has no C or OpenSSL dependency, which is the trade-off.
- `pgp_key_status()` costs roughly 65 µs per keyring block/row at large
  keyring sizes (≈15k rows/s on this host), with a ~20 µs fixed per-call
  overhead visible only for single-block keyrings.
- These are single-threaded measurements; PostgreSQL parallel query and
  multiple backends scale both implementations equally.
