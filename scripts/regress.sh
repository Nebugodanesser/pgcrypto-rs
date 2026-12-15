#!/usr/bin/env bash
# Run contrib's pgcrypto regression suite against the installed extension.
#
# The test inputs (`sql/` and `expected/`) are not shipped in the PostgreSQL
# binary packages; point the script at the `contrib/pgcrypto` directory of a
# PostgreSQL source tree of the same major version:
#
#   scripts/regress.sh /path/to/postgresql-19.0/contrib/pgcrypto
#   PGCRYPTO_CONTRIB_DIR=/path/to/contrib/pgcrypto scripts/regress.sh
#
# The extension must already be installed with scripts/install.sh.  The
# database named PGCRYPTO_REGRESS_DB (default: pgcrypto_regress) is dropped and
# recreated, so aim PGHOST/PGPORT/PGUSER at a scratch server.
set -euo pipefail

inputdir=${1:-${PGCRYPTO_CONTRIB_DIR:-}}
if [[ -z $inputdir || ! -d $inputdir/sql || ! -d $inputdir/expected ]]; then
    echo "usage: $0 <postgres source>/contrib/pgcrypto" >&2
    echo "   or: PGCRYPTO_CONTRIB_DIR=<...> $0" >&2
    exit 1
fi

db=${PGCRYPTO_REGRESS_DB:-pgcrypto_regress}
outputdir=${PGCRYPTO_REGRESS_OUT:-${TMPDIR:-/tmp}/pgcrypto-regress}
pg_config=${PG_CONFIG:-pg_config}

# pg_regress lives next to the PGXS makefiles in the libpq/server-dev tree.
pgxs_src=$(dirname "$(dirname "$("$pg_config" --pgxs)")")
pg_regress=${PG_REGRESS:-$pgxs_src/test/regress/pg_regress}
if [[ ! -x $pg_regress ]]; then
    echo "error: $pg_regress is not executable" >&2
    exit 1
fi

# The schedule from contrib/pgcrypto/Makefile; `init` installs the extension.
tests=(
    init md5 sha1 hmac-md5 hmac-sha1 blowfish rijndael sha2 des 3des cast5
    crypt-des crypt-md5 crypt-blowfish crypt-xdes pgp-armor pgp-decrypt
    pgp-encrypt pgp-encrypt-md5 pgp-compression pgp-pubkey-decrypt
    pgp-pubkey-encrypt pgp-pubkey-session pgp-info crypt-shacrypt
)
for test in "${tests[@]}"; do
    if [[ ! -f $inputdir/sql/$test.sql ]]; then
        echo "error: $inputdir/sql/$test.sql is missing" >&2
        exit 1
    fi
done

mkdir -p "$outputdir"
rm -rf \
    "$outputdir/results" \
    "$outputdir/log" \
    "$outputdir/regression.diffs" \
    "$outputdir/regression.out"

dropdb --if-exists "$db"
createdb "$db"

cd "$outputdir"
"$pg_regress" \
    --use-existing \
    --inputdir="$inputdir" \
    --bindir="$("$pg_config" --bindir)" \
    --outputdir="$outputdir" \
    --dbname="$db" \
    "${tests[@]}"
