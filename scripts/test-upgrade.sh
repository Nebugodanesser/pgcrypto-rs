#!/usr/bin/env bash
# Test the extension's install and upgrade path for the older versions.
#
#   * CREATE EXTENSION pgcrypto VERSION '1.3' -> ALTER EXTENSION ... UPDATE TO
#     '2.1' (through 1.3--1.4--2.0--2.1), like a database restored from an old
#     contrib installation
#   * CREATE EXTENSION pgcrypto VERSION '1.4' -> update to 2.1
#   * CREATE EXTENSION pgcrypto VERSION '2.0' -> update to 2.1
#   * the catalogue after each path is identical to a fresh 2.1 install
#
# Prerequisites:
#   * a running PostgreSQL with the extension installed; use
#     scripts/install.sh, which also installs the 1.3, 1.4 and 2.0 base
#     scripts (cargo pgrx install only writes 2.1 and the upgrade scripts)
#   * superuser access (defaults to `sudo -u postgres psql`)
#
# Honour PGHOST/PGPORT/PGUSER to target a throwaway cluster.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [[ -n ${PGHOST:-} ]]; then
    psql=(psql -X -q -v ON_ERROR_STOP=1)
else
    psql=(sudo -u postgres psql -X -q -v ON_ERROR_STOP=1)
fi
[[ -n ${PGPORT:-} ]] && psql+=(-p "$PGPORT")
[[ -n ${PGUSER:-} ]] && psql+=(-U "$PGUSER")

sharedir=$("${PG_CONFIG:-pg_config}" --sharedir)
for version in 1.3 1.4 2.0; do
    if [[ ! -f $sharedir/extension/pgcrypto--$version.sql ]]; then
        echo "error: $sharedir/extension/pgcrypto--$version.sql is missing" >&2
        echo "       run 'scripts/install.sh' instead of plain 'cargo pgrx install'" >&2
        exit 1
    fi
done

run() { "${psql[@]}" -d "$1" -c "$2"; }
scalar() { "${psql[@]}" -At -d "$1" -c "$2"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

check_version() { # db expected
    local got
    got=$(scalar "$1" "SELECT extversion FROM pg_extension WHERE extname = 'pgcrypto'")
    [[ $got == "$2" ]] || fail "$1: version is $got, expected $2"
}

catalogue() { # db
    "${psql[@]}" -At -F' | ' -d "$1" -c "
        SELECT p.proname, pg_get_function_identity_arguments(p.oid),
               pg_get_function_result(p.oid), p.provolatile, p.proisstrict,
               p.proparallel, coalesce(array_to_string(p.proargnames, ','), '')
        FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
        ORDER BY 1, 2"
}

for db in pgcrypto_upgrade_13 pgcrypto_upgrade_14 pgcrypto_upgrade_20 pgcrypto_upgrade_fresh; do
    run postgres "DROP DATABASE IF EXISTS $db" 2>/dev/null
    run postgres "CREATE DATABASE $db"
done

# 1.3 as installed by contrib before 1.4: no fips_mode(), digest still works.
run pgcrypto_upgrade_13 "CREATE EXTENSION pgcrypto VERSION '1.3'"
check_version pgcrypto_upgrade_13 1.3
[[ $(scalar pgcrypto_upgrade_13 "
    SELECT count(*) FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass AND p.proname = 'fips_mode'") == 0 ]] \
    || fail "1.3 should not have fips_mode()"
[[ $(scalar pgcrypto_upgrade_13 "SELECT encode(digest('abc', 'sha256'), 'hex')") == \
    ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] \
    || fail "digest() does not work at version 1.3"

# Chained upgrade 1.3 -> 1.4 -> 2.0 -> 2.1.
run pgcrypto_upgrade_13 "ALTER EXTENSION pgcrypto UPDATE TO '2.1'"
check_version pgcrypto_upgrade_13 2.1
[[ $(scalar pgcrypto_upgrade_13 "SELECT fips_mode()") == f ]] \
    || fail "fips_mode() is missing after the 1.3 -> 2.1 upgrade"

# 1.4 already has fips_mode(); update through 2.0 to 2.1.
run pgcrypto_upgrade_14 "CREATE EXTENSION pgcrypto VERSION '1.4'"
check_version pgcrypto_upgrade_14 1.4
[[ $(scalar pgcrypto_upgrade_14 "SELECT fips_mode()") == f ]] \
    || fail "fips_mode() is missing at version 1.4"
run pgcrypto_upgrade_14 "ALTER EXTENSION pgcrypto UPDATE TO '2.1'"
check_version pgcrypto_upgrade_14 2.1

# 2.0 is frozen and can be installed directly; 2.0--2.1 adds the signing API.
run pgcrypto_upgrade_20 "CREATE EXTENSION pgcrypto VERSION '2.0'"
check_version pgcrypto_upgrade_20 2.0
[[ $(scalar pgcrypto_upgrade_20 "
    SELECT count(*) FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')") == 37 ]] \
    || fail "2.0 should have exactly 37 functions"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.1'"
check_version pgcrypto_upgrade_20 2.1
[[ $(scalar pgcrypto_upgrade_20 "
    SELECT count(*) FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname LIKE 'pgp_sign%'") == 12 ]] \
    || fail "2.1 signing functions are missing after the 2.0 -> 2.1 upgrade"

run pgcrypto_upgrade_fresh "CREATE EXTENSION pgcrypto"
check_version pgcrypto_upgrade_fresh 2.1

catalogue pgcrypto_upgrade_fresh >"$tmp/fresh"
catalogue pgcrypto_upgrade_13 >"$tmp/from13"
catalogue pgcrypto_upgrade_14 >"$tmp/from14"
catalogue pgcrypto_upgrade_20 >"$tmp/from20"
diff -u "$tmp/fresh" "$tmp/from13" || fail "catalogue differs after the 1.3 upgrade"
diff -u "$tmp/fresh" "$tmp/from14" || fail "catalogue differs after the 1.4 upgrade"
diff -u "$tmp/fresh" "$tmp/from20" || fail "catalogue differs after the 2.0 upgrade"
[[ $(wc -l <"$tmp/fresh") == 53 ]] \
    || fail "fresh 2.1 install has $(wc -l <"$tmp/fresh") functions, expected 53"

echo "NOTICE:  upgrade path verified: 1.3 -> 2.1, 1.4 -> 2.1, 2.0 -> 2.1, catalogue identical ($(wc -l <"$tmp/fresh") functions)"
