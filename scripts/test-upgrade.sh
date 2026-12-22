#!/usr/bin/env bash
# Test the extension's install and upgrade path for the older versions.
#
#   * CREATE EXTENSION pgcrypto VERSION '1.3' -> ALTER EXTENSION ... UPDATE TO
#     '2.4' (through 1.3--1.4--2.0--2.1--2.2--2.3--2.4), like a database
#     restored from an old contrib installation
#   * CREATE EXTENSION pgcrypto VERSION '1.4' -> update to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.0' -> update through 2.1/2.2/2.3 to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.1' -> update to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.2' -> update to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.3' -> update to 2.4
#   * the catalogue after each path is identical to a fresh 2.4 install
#
# Prerequisites:
#   * a running PostgreSQL with the extension installed; use
#     scripts/install.sh, which also installs the 1.3, 1.4, 2.0, 2.1, 2.2 and
#     2.3 base scripts (cargo pgrx install only writes the current default
#     version and the upgrade scripts)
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
for version in 1.3 1.4 2.0 2.1 2.2 2.3; do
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

count_functions() { # db [where]
    local extra=${2:-}
    scalar "$1" "
        SELECT count(*) FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
          $extra"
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
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
        ORDER BY 1, 2"
}

v6_pub_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed25519-x25519-v6.pub.gpg" | tr -d ' \n')
control_pub_hex=$(od -An -tx1 -v "$root/tests/keys/lifecycle-control.pub.gpg" | tr -d ' \n')
v6_fpr=D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D
control_fpr=295F44C997A36054D83CEF79F0834C7C7C189CF7

assert_legacy_v4_only() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text;
BEGIN
    BEGIN
        PERFORM pgp_key_id(decode('$v6_pub_hex', 'hex'));
        RAISE EXCEPTION 'legacy pgp_key_id accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
            RAISE EXCEPTION 'unexpected legacy V6 key-ID error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
}

assert_legacy_status_v4_only() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text;
BEGIN
    BEGIN
        PERFORM count(*) FROM pgp_key_status(
            decode('$v6_pub_hex', 'hex'),
            timestamptz '2026-01-01 00:00:00+00',
            ARRAY['$control_fpr']);
        RAISE EXCEPTION 'legacy pgp_key_status accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected legacy V6 key-status error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM count(*) FROM pgp_key_status(
            decode('$control_pub_hex', 'hex'),
            timestamptz '2025-01-01 01:00:00+00',
            ARRAY['$v6_fpr']);
        RAISE EXCEPTION 'legacy pgp_key_status accepted a 64-hex anchor';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '22023' OR msg <> 'Malformed trust anchor "$v6_fpr"' THEN
            RAISE EXCEPTION 'unexpected legacy 64-hex anchor error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
}

assert_key_bindings() { # db version
    local db=$1 version=$2 expected_id expected_status
    if [[ $version == 2.4 ]]; then
        expected_id=pgp_key_id_unified_wrapper
        expected_status=pgp_key_status_unified_wrapper
    else
        expected_id=pgp_key_id_wrapper
        expected_status=pgp_key_status_wrapper
    fi
    [[ $(scalar "$db" "
        SELECT p.prosrc FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
          AND p.proname = 'pgp_key_id' AND p.pronargs = 1") == "$expected_id" ]] \
        || fail "$db: pgp_key_id is not bound to $expected_id at SQL $version"
    if [[ $version == 2.3 || $version == 2.4 ]]; then
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_key_status' AND p.pronargs = 3") == "$expected_status" ]] \
            || fail "$db: pgp_key_status is not bound to $expected_status at SQL $version"
    fi
    [[ $(count_functions "$db" "AND p.proname IN ('pgp_key_id_v6', 'pgp_key_status_v6')") == 0 ]] \
        || fail "$db: unexpected _v6 SQL functions at SQL $version"
}

for db in pgcrypto_upgrade_13 pgcrypto_upgrade_14 pgcrypto_upgrade_20 pgcrypto_upgrade_21 pgcrypto_upgrade_22 pgcrypto_upgrade_23 pgcrypto_upgrade_fresh; do
    run postgres "DROP DATABASE IF EXISTS $db" 2>/dev/null
    run postgres "CREATE DATABASE $db"
done

# 1.3 as installed by contrib before 1.4: no fips_mode(), digest still works.
run pgcrypto_upgrade_13 "CREATE EXTENSION pgcrypto VERSION '1.3'"
check_version pgcrypto_upgrade_13 1.3
assert_key_bindings pgcrypto_upgrade_13 1.3
assert_legacy_v4_only pgcrypto_upgrade_13
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'fips_mode'") == 0 ]] \
    || fail "1.3 should not have fips_mode()"
[[ $(scalar pgcrypto_upgrade_13 "SELECT encode(digest('abc', 'sha256'), 'hex')") == \
    ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] \
    || fail "digest() does not work at version 1.3"

# Chained upgrade 1.3 -> 1.4 -> 2.0 -> 2.1 -> 2.2 -> 2.3 -> 2.4.
run pgcrypto_upgrade_13 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_13 2.4
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'fips_mode'") == 1 ]] \
    || fail "fips_mode() is missing after the 1.3 -> 2.4 upgrade"
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 1.3 -> 2.4 upgrade"
assert_key_bindings pgcrypto_upgrade_13 2.4

# 1.4 already has fips_mode(); update through 2.0, 2.1, 2.2, 2.3 to 2.4.
run pgcrypto_upgrade_14 "CREATE EXTENSION pgcrypto VERSION '1.4'"
check_version pgcrypto_upgrade_14 1.4
assert_key_bindings pgcrypto_upgrade_14 1.4
assert_legacy_v4_only pgcrypto_upgrade_14
[[ $(scalar pgcrypto_upgrade_14 "SELECT fips_mode()") == f ]] \
    || fail "fips_mode() is missing at version 1.4"
run pgcrypto_upgrade_14 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_14 2.4
assert_key_bindings pgcrypto_upgrade_14 2.4

# 2.0 is frozen and can be installed directly; 2.0--2.1 adds the signing API,
# 2.1--2.2 adds the lifecycle-aware overloads, 2.2--2.3 adds key status and
# 2.3--2.4 rebinds pgp_key_id/pgp_key_status to the unified V4/V6 wrappers.
run pgcrypto_upgrade_20 "CREATE EXTENSION pgcrypto VERSION '2.0'"
check_version pgcrypto_upgrade_20 2.0
assert_key_bindings pgcrypto_upgrade_20 2.0
assert_legacy_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 37 ]] \
    || fail "2.0 should have exactly 37 functions"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.1'"
check_version pgcrypto_upgrade_20 2.1
assert_key_bindings pgcrypto_upgrade_20 2.1
[[ $(count_functions pgcrypto_upgrade_20) == 53 ]] \
    || fail "2.1 should have exactly 53 functions"
[[ $(count_functions pgcrypto_upgrade_20 "AND p.proname LIKE 'pgp_sign%'") == 12 ]] \
    || fail "2.1 signing functions are missing after the 2.0 -> 2.1 upgrade"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.2'"
check_version pgcrypto_upgrade_20 2.2
assert_key_bindings pgcrypto_upgrade_20 2.2
[[ $(count_functions pgcrypto_upgrade_20) == 61 ]] \
    || fail "2.2 should have exactly 61 functions"
[[ $(count_functions pgcrypto_upgrade_20 "AND p.proname = 'pgp_key_status'") == 0 ]] \
    || fail "2.2 should not have pgp_key_status()"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_20 2.3
assert_key_bindings pgcrypto_upgrade_20 2.3
assert_legacy_v4_only pgcrypto_upgrade_20
assert_legacy_status_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 62 ]] \
    || fail "2.3 should have exactly 62 functions"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_20 2.4
assert_key_bindings pgcrypto_upgrade_20 2.4
[[ $(count_functions pgcrypto_upgrade_20) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"

# 2.1 can be installed directly and upgraded through 2.2/2.3 to 2.4.
run pgcrypto_upgrade_21 "CREATE EXTENSION pgcrypto VERSION '2.1'"
check_version pgcrypto_upgrade_21 2.1
assert_key_bindings pgcrypto_upgrade_21 2.1
assert_legacy_v4_only pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 53 ]] \
    || fail "2.1 should have exactly 53 functions"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.2'"
check_version pgcrypto_upgrade_21 2.2
assert_key_bindings pgcrypto_upgrade_21 2.2
[[ $(count_functions pgcrypto_upgrade_21) == 61 ]] \
    || fail "2.2 should have exactly 61 functions after the 2.1 -> 2.2 upgrade"
[[ $(count_functions pgcrypto_upgrade_21 "AND p.proname LIKE 'pgp_verify%'") == 8 ]] \
    || fail "2.2 verify functions are missing after the 2.1 -> 2.2 upgrade"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_21 2.3
assert_key_bindings pgcrypto_upgrade_21 2.3
assert_legacy_status_v4_only pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 62 ]] \
    || fail "2.3 should have exactly 62 functions after the 2.2 -> 2.3 upgrade"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_21 2.4
assert_key_bindings pgcrypto_upgrade_21 2.4
[[ $(count_functions pgcrypto_upgrade_21) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"

# 2.2 can be installed directly and upgraded via 2.3 to 2.4.
run pgcrypto_upgrade_22 "CREATE EXTENSION pgcrypto VERSION '2.2'"
check_version pgcrypto_upgrade_22 2.2
assert_key_bindings pgcrypto_upgrade_22 2.2
assert_legacy_v4_only pgcrypto_upgrade_22
[[ $(count_functions pgcrypto_upgrade_22) == 61 ]] \
    || fail "2.2 should have exactly 61 functions"
run pgcrypto_upgrade_22 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_22 2.3
assert_key_bindings pgcrypto_upgrade_22 2.3
assert_legacy_status_v4_only pgcrypto_upgrade_22
[[ $(count_functions pgcrypto_upgrade_22) == 62 ]] \
    || fail "2.3 should have exactly 62 functions after the 2.2 -> 2.3 upgrade"
[[ $(count_functions pgcrypto_upgrade_22 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 2.2 -> 2.3 upgrade"
run pgcrypto_upgrade_22 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_22 2.4
assert_key_bindings pgcrypto_upgrade_22 2.4
[[ $(count_functions pgcrypto_upgrade_22) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.2 -> 2.4 upgrade"

# 2.3 is the frozen previous default and upgrades directly to 2.4.
run pgcrypto_upgrade_23 "CREATE EXTENSION pgcrypto VERSION '2.3'"
check_version pgcrypto_upgrade_23 2.3
assert_key_bindings pgcrypto_upgrade_23 2.3
assert_legacy_v4_only pgcrypto_upgrade_23
assert_legacy_status_v4_only pgcrypto_upgrade_23
[[ $(count_functions pgcrypto_upgrade_23) == 62 ]] \
    || fail "2.3 should have exactly 62 functions"
[[ $(count_functions pgcrypto_upgrade_23 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing at version 2.3"
run pgcrypto_upgrade_23 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_23 2.4
assert_key_bindings pgcrypto_upgrade_23 2.4
[[ $(count_functions pgcrypto_upgrade_23) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"
[[ $(count_functions pgcrypto_upgrade_23 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 2.3 -> 2.4 upgrade"

run pgcrypto_upgrade_fresh "CREATE EXTENSION pgcrypto"
check_version pgcrypto_upgrade_fresh 2.4
assert_key_bindings pgcrypto_upgrade_fresh 2.4
[[ $(count_functions pgcrypto_upgrade_fresh) == 62 ]] \
    || fail "fresh 2.4 install should have exactly 62 functions"

catalogue pgcrypto_upgrade_fresh >"$tmp/fresh"
catalogue pgcrypto_upgrade_13 >"$tmp/from13"
catalogue pgcrypto_upgrade_14 >"$tmp/from14"
catalogue pgcrypto_upgrade_20 >"$tmp/from20"
catalogue pgcrypto_upgrade_21 >"$tmp/from21"
catalogue pgcrypto_upgrade_22 >"$tmp/from22"
catalogue pgcrypto_upgrade_23 >"$tmp/from23"
diff -u "$tmp/fresh" "$tmp/from13" || fail "catalogue differs after the 1.3 upgrade"
diff -u "$tmp/fresh" "$tmp/from14" || fail "catalogue differs after the 1.4 upgrade"
diff -u "$tmp/fresh" "$tmp/from20" || fail "catalogue differs after the 2.0 upgrade"
diff -u "$tmp/fresh" "$tmp/from21" || fail "catalogue differs after the 2.1 upgrade"
diff -u "$tmp/fresh" "$tmp/from22" || fail "catalogue differs after the 2.2 upgrade"
diff -u "$tmp/fresh" "$tmp/from23" || fail "catalogue differs after the 2.3 upgrade"
[[ $(wc -l <"$tmp/fresh") == 62 ]] \
    || fail "fresh 2.4 install has $(wc -l <"$tmp/fresh") functions, expected 62"

echo "NOTICE:  upgrade path verified: 1.3 -> 2.4, 1.4 -> 2.4, 2.0 -> 2.4, 2.1 -> 2.4, 2.2 -> 2.4, 2.3 -> 2.4, catalogue identical ($(wc -l <"$tmp/fresh") functions)"
