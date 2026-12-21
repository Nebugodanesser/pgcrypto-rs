#!/usr/bin/env bash
# Benchmark digest()/hmac() throughput (Rust pgcrypto vs contrib pgcrypto) and
# pgp_key_status() lifecycle introspection scaling over large keyrings.
#
# Prerequisites:
#   * a running PostgreSQL with the Rust extension installed as `pgcrypto`
#     (use a release build: scripts/install.sh --release)
#   * the contrib alias installed by scripts/contrib-alias.sh
#   * superuser access (defaults to `sudo -u postgres psql`)
#
# Usage:
#   scripts/benchmark.sh [database]
#
# Honour PGHOST/PGPORT/PGUSER to target a scratch cluster.  The script drops
# and recreates the named database.  A 1 MiB payload measures hash throughput;
# a 32-byte payload includes per-call overhead.  The key-status section
# concatenates the committed lifecycle-control public key block 1, 16, 64,
# 256 and 1024 times and reports microseconds per returned row (contrib has no
# pgp_key_status equivalent, so there is no contrib column).
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
db=${1:-pgcrypto_benchmark}
if [[ -n ${PGHOST:-} ]]; then
    psql=(psql -X -v ON_ERROR_STOP=1)
else
    psql=(sudo -u postgres psql -X -v ON_ERROR_STOP=1)
fi
[[ -n ${PGPORT:-} ]] && psql+=(-p "$PGPORT")
[[ -n ${PGUSER:-} ]] && psql+=(-U "$PGUSER")

sharedir=$("${PG_CONFIG:-pg_config}" --sharedir)
if grep -q 'FUNCTION tests\.' "$sharedir/extension/pgcrypto--2.3.sql" 2>/dev/null; then
    echo "error: $sharedir/extension/pgcrypto--2.3.sql is a test build" >&2
    echo "       run 'scripts/install.sh --release' before this script" >&2
    exit 1
fi

"${psql[@]}" -d postgres -c "DROP DATABASE IF EXISTS \"$db\"" >/dev/null
"${psql[@]}" -d postgres -c "CREATE DATABASE \"$db\"" >/dev/null

"${psql[@]}" -d "$db" -v fixture_root="$root/tests/keys" <<'SQL'
-- Both libraries define pgcrypto.builtin_crypto_enabled in _PG_init(), so
-- load the contrib alias first: the Rust library then keeps contrib's
-- definition instead of failing with "attempt to redefine parameter".
LOAD 'pgcrypto_contrib';
LOAD 'pgcrypto';
CREATE SCHEMA ref;
CREATE EXTENSION pgcrypto_contrib SCHEMA ref;
CREATE EXTENSION pgcrypto;

CREATE TEMP TABLE bench_fixture AS
SELECT pg_read_binary_file(:'fixture_root' || '/lifecycle-control.pub.gpg') AS pub;

DO $bench$
DECLARE
    big bytea := convert_to(repeat('0123456789abcdef', 65536), 'UTF8'); -- 1 MiB
    small bytea := convert_to(repeat('a', 32), 'UTF8');
    key bytea := convert_to('0123456789abcdef0123456789abcdef', 'UTF8');
    large_iters constant int := 100;
    small_iters constant int := 100000;
    alg text;
    start timestamptz;
    elapsed double precision;
    acc bigint := 0;
    i int;
    control_pub bytea;
    anchor text[] := ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7'];
    blocks int;
    keyring bytea;
    row_count bigint;
    status_iters int;
BEGIN
    CREATE TEMP TABLE bench (
        impl text, operation text, algorithm text,
        payload_bytes int, iterations int, seconds double precision
    );

    -- digest(), 1 MiB
    FOREACH alg IN ARRAY ARRAY['md5','sha1','sha256','sha512','sha3-256','blake2b512'] LOOP
        acc := acc # get_byte(public.digest(big, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..large_iters LOOP
            acc := acc # get_byte(public.digest(big, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('rust','digest',alg,octet_length(big),large_iters,elapsed);

        acc := acc # get_byte(ref.digest(big, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..large_iters LOOP
            acc := acc # get_byte(ref.digest(big, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('contrib','digest',alg,octet_length(big),large_iters,elapsed);
    END LOOP;

    -- hmac(), 1 MiB with a 32-byte key
    FOREACH alg IN ARRAY ARRAY['sha1','sha256','sha512'] LOOP
        acc := acc # get_byte(public.hmac(big, key, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..large_iters LOOP
            acc := acc # get_byte(public.hmac(big, key, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('rust','hmac',alg,octet_length(big),large_iters,elapsed);

        acc := acc # get_byte(ref.hmac(big, key, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..large_iters LOOP
            acc := acc # get_byte(ref.hmac(big, key, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('contrib','hmac',alg,octet_length(big),large_iters,elapsed);
    END LOOP;

    -- digest(), 32 bytes: per-call overhead dominates
    FOREACH alg IN ARRAY ARRAY['sha256'] LOOP
        acc := acc # get_byte(public.digest(small, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..small_iters LOOP
            acc := acc # get_byte(public.digest(small, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('rust','digest',alg,octet_length(small),small_iters,elapsed);

        acc := acc # get_byte(ref.digest(small, alg), 0);
        start := clock_timestamp();
        FOR i IN 1..small_iters LOOP
            acc := acc # get_byte(ref.digest(small, alg), 0);
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO bench VALUES ('contrib','digest',alg,octet_length(small),small_iters,elapsed);
    END LOOP;

    -- hmac(), 32 bytes with a 32-byte key
    acc := acc # get_byte(public.hmac(small, key, 'sha256'), 0);
    start := clock_timestamp();
    FOR i IN 1..small_iters LOOP
        acc := acc # get_byte(public.hmac(small, key, 'sha256'), 0);
    END LOOP;
    elapsed := extract(epoch FROM clock_timestamp() - start);
    INSERT INTO bench VALUES ('rust','hmac','sha256',octet_length(small),small_iters,elapsed);

    acc := acc # get_byte(ref.hmac(small, key, 'sha256'), 0);
    start := clock_timestamp();
    FOR i IN 1..small_iters LOOP
        acc := acc # get_byte(ref.hmac(small, key, 'sha256'), 0);
    END LOOP;
    elapsed := extract(epoch FROM clock_timestamp() - start);
    INSERT INTO bench VALUES ('contrib','hmac','sha256',octet_length(small),small_iters,elapsed);

    -- pgp_key_status() scaling: repeated identical lifecycle-control blocks
    -- (one primary row per block). Keep the work live via the row count and
    -- scale iterations so every size runs for roughly the same wall time.
    CREATE TEMP TABLE status_bench (
        blocks int, rows int, iterations int, seconds double precision
    );
    SELECT pub INTO control_pub FROM bench_fixture;
    FOREACH blocks IN ARRAY ARRAY[1, 16, 64, 256, 1024] LOOP
        keyring := decode(repeat(encode(control_pub, 'hex'), blocks), 'hex');
        status_iters := greatest(10, 1000 / blocks);

        SELECT count(*) INTO row_count
          FROM pgp_key_status(keyring,
                              timestamptz '2025-01-01 01:00:00+00',
                              anchor);
        IF row_count <> blocks THEN
            RAISE EXCEPTION 'pgp_key_status returned % rows for % blocks',
                row_count, blocks;
        END IF;
        acc := acc + row_count;

        start := clock_timestamp();
        FOR i IN 1..status_iters LOOP
            SELECT count(*) INTO row_count
              FROM pgp_key_status(keyring,
                                  timestamptz '2025-01-01 01:00:00+00',
                                  anchor);
            acc := acc + row_count;
        END LOOP;
        elapsed := extract(epoch FROM clock_timestamp() - start);
        INSERT INTO status_bench VALUES (blocks, blocks, status_iters, elapsed);
    END LOOP;

    -- Keep acc live across the benchmark loop and fail loudly if something
    -- odd happened to the sink.
    IF acc IS NULL THEN
        RAISE EXCEPTION 'benchmark accumulator became NULL';
    END IF;
END
$bench$;

\pset border 2
SELECT o.operation, o.algorithm, o.payload_bytes,
       o.iterations,
       round(o.iterations::numeric / o.seconds::numeric, 1) AS rust_ops_s,
       round(r.iterations::numeric / r.seconds::numeric, 1) AS contrib_ops_s,
       round(r.seconds::numeric / o.seconds::numeric, 2) AS speedup,
       round(o.payload_bytes::numeric * o.iterations / o.seconds::numeric / 1048576, 1) AS rust_mb_s,
       round(r.payload_bytes::numeric * r.iterations / r.seconds::numeric / 1048576, 1) AS contrib_mb_s
FROM bench o
JOIN bench r USING (operation, algorithm, payload_bytes, iterations)
WHERE o.impl = 'rust' AND r.impl = 'contrib'
ORDER BY o.operation, o.payload_bytes DESC, o.algorithm;

\pset border 2
SELECT blocks AS keyring_blocks, rows AS rows_per_call, iterations,
       round(seconds::numeric, 3) AS seconds,
       round(seconds::numeric * 1000000 / (iterations * rows), 1) AS us_per_row
FROM status_bench
ORDER BY blocks;
SQL
