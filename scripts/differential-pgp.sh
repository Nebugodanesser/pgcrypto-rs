#!/usr/bin/env bash
# Differential test for the symmetric PGP functions: Rust pgcrypto vs contrib.
#
# Prerequisites:
#   * a running PostgreSQL with the Rust extension installed as `pgcrypto`
#     (run `cargo pgrx install`, not a leftover `cargo pgrx test` build)
#   * the contrib alias installed by scripts/contrib-alias.sh
#   * the server must load OpenSSL's legacy provider if the corpus includes
#     Blowfish, DES or CAST5 (otherwise contrib cannot initialise them)
#
# Usage:
#   scripts/differential-pgp.sh [database]
#
# Honour PGHOST/PGPORT/PGUSER to target a throwaway cluster.  Exits non-zero
# on any behavioural difference between the two implementations.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
db=${1:-pgcrypto_pgp_differential}

if [[ -n ${PGHOST:-} ]]; then
    psql=(psql -X -v ON_ERROR_STOP=1)
else
    psql=(sudo -u postgres psql -X -v ON_ERROR_STOP=1)
fi
[[ -n ${PGPORT:-} ]] && psql+=(-p "$PGPORT")
[[ -n ${PGUSER:-} ]] && psql+=(-U "$PGUSER")

sharedir=$("${PG_CONFIG:-pg_config}" --sharedir)
if grep -q 'FUNCTION tests\.' "$sharedir/extension/pgcrypto--2.0.sql" 2>/dev/null; then
    echo "error: $sharedir/extension/pgcrypto--2.0.sql is a test build" >&2
    echo "       run 'cargo pgrx install' before this script" >&2
    exit 1
fi

"${psql[@]}" -d postgres -c "DROP DATABASE IF EXISTS \"$db\"" >/dev/null
"${psql[@]}" -d postgres -c "CREATE DATABASE \"$db\"" >/dev/null

"${psql[@]}" -d "$db" -q <<'SQL'
-- Both libraries define pgcrypto.builtin_crypto_enabled in _PG_init(), so
-- load the contrib alias first: the Rust library then keeps contrib's
-- definition instead of failing with "attempt to redefine parameter".
LOAD 'pgcrypto_contrib';
LOAD 'pgcrypto';
CREATE SCHEMA ref;
CREATE EXTENSION pgcrypto_contrib SCHEMA ref VERSION '1.4';
CREATE EXTENSION pgcrypto;
SQL

"${psql[@]}" -d "$db" -q -f "$here/differential-pgp.sql"
