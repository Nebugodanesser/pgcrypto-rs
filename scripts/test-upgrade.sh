#!/usr/bin/env bash
# Test the extension's install and upgrade path for the older versions.
#
#   * CREATE EXTENSION pgcrypto VERSION '1.3' -> ALTER EXTENSION ... UPDATE TO
#     '2.4' (through 1.3--1.4--2.0--2.1--2.2--2.3--2.4), like a database
#     restored from an old contrib installation
#   * CREATE EXTENSION pgcrypto VERSION '1.4' -> update to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.0' -> update through 2.1/2.2/2.3 to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.1' -> update through 2.2/2.3 to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.2' -> update through 2.3 to 2.4
#   * CREATE EXTENSION pgcrypto VERSION '2.3' (frozen V4-only API) -> update to 2.4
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
for version in 1.3 1.4 2.0 2.1 2.2 2.3 2.4; do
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

dearmor_hex() { # path
    python3 - "$1" <<'PYARMOR'
from pathlib import Path
import base64
import sys

body = []
in_payload = False
for line in Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("-----BEGIN"):
        continue
    if line.startswith("-----END"):
        break
    if not in_payload:
        if not line.strip():
            in_payload = True
        continue
    if line.startswith("="):
        continue
    body.append(line.strip())
sys.stdout.write(base64.b64decode("".join(body)).hex())
PYARMOR
}

v6_pub_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed25519-x25519-v6.pub.gpg" | tr -d ' \n')
v6_sec_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed25519-x25519-v6.sec.gpg" | tr -d ' \n')
v6_protected_pub_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg" | tr -d ' \n')
v6_protected_sec_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed25519-x25519-v6-protected.sec.gpg" | tr -d ' \n')
v6_ed448_pub_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed448-x448-v6.pub.gpg" | tr -d ' \n')
v6_ed448_sec_hex=$(od -An -tx1 -v "$root/tests/v6/generated/ed448-x448-v6.sec.gpg" | tr -d ' \n')
v6_signed_hex=$(od -An -tx1 -v "$root/tests/v6/generated/signed-ed25519-v6.msg" | tr -d ' \n')
v6_detached_hex=$(od -An -tx1 -v "$root/tests/v6/generated/detached-ed25519-v6.sig" | tr -d ' \n')
v6_payload_hex=$(od -An -tx1 -v "$root/tests/v6/generated/message.txt" | tr -d ' \n')
v6_encrypted_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed25519-x25519-v6.msg" | tr -d ' \n')
v6_encrypted_aes128_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed25519-x25519-v6-aes128.msg" | tr -d ' \n')
v6_encrypted_aes192_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed25519-x25519-v6-aes192.msg" | tr -d ' \n')
v6_encrypted_protected_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed25519-x25519-v6-protected.msg" | tr -d ' \n')
v6_encrypted_ed448_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed448-x448-v6.msg" | tr -d ' \n')
v6_encrypted_text_hex=$(od -An -tx1 -v "$root/tests/v6/generated/encrypted-ed25519-x25519-v6-text.msg" | tr -d ' \n')
v6_rfc_a4_hex=$(dearmor_hex "$root/tests/v6/rfc9580/rfc9580-a4-v6-secret.asc")
v6_rfc_a8_hex=$(dearmor_hex "$root/tests/v6/rfc9580/rfc9580-a8-x25519-ocb.asc")
v6_rfc_a9_hex=$(dearmor_hex "$root/tests/v6/rfc9580/rfc9580-a9-eax.asc")
v6_rfc_a10_hex=$(dearmor_hex "$root/tests/v6/rfc9580/rfc9580-a10-ocb.asc")
v6_rfc_a11_hex=$(dearmor_hex "$root/tests/v6/rfc9580/rfc9580-a11-gcm.asc")
rsa_pub_hex=$(od -An -tx1 -v "$root/tests/keys/rsa2048.pub.gpg" | tr -d ' \n')
rsa_sec_hex=$(od -An -tx1 -v "$root/tests/keys/rsa2048.sec.gpg" | tr -d ' \n')
v6_fpr=D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D
v6_protected_fpr=0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA
v6_t0="timestamptz '2026-01-01 00:00:00+00'"
control_pub_hex=$(od -An -tx1 -v "$root/tests/keys/lifecycle-control.pub.gpg" | tr -d ' \n')
lifecycle_signed_hex=$(od -An -tx1 -v "$root/tests/keys/lifecycle-control.bin" | tr -d ' \n')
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

assert_unified_key_inspection() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE key_id text; rows integer;
BEGIN
    key_id := pgp_key_id(decode('$v6_pub_hex', 'hex'));
    IF key_id <> 'EF17768708971326' THEN
        RAISE EXCEPTION 'unified pgp_key_id returned %', key_id;
    END IF;
    SELECT count(*) INTO rows FROM pgp_key_status(
        decode('$v6_pub_hex', 'hex'),
        $v6_t0,
        ARRAY['$v6_fpr']);
    IF rows <> 2 THEN
        RAISE EXCEPTION 'unified pgp_key_status returned % rows for V6 key', rows;
    END IF;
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

assert_verify_bindings() { # db version
    local db=$1 version=$2 suffix
    if [[ $version == 2.4 ]]; then
        suffix=_unified_at_wrapper
    else
        suffix=_at_wrapper
    fi
    if [[ $version != 2.1 ]]; then
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_verify'
              AND pg_get_function_identity_arguments(p.oid) = 'bytea, bytea, timestamp with time zone, text[]'") == "pgp_verify$suffix" ]] \
            || fail "$db: pgp_verify(..., timestamptz, text[]) is not bound to pgp_verify$suffix at SQL $version"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_verify_bytea'
              AND pg_get_function_identity_arguments(p.oid) = 'bytea, bytea, timestamp with time zone, text[]'") == "pgp_verify_bytea$suffix" ]] \
            || fail "$db: pgp_verify_bytea(..., timestamptz, text[]) is not bound to pgp_verify_bytea$suffix at SQL $version"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_verify_detached'
              AND pg_get_function_identity_arguments(p.oid) = 'text, bytea, bytea, timestamp with time zone, text[]'") == "pgp_verify_detached$suffix" ]] \
            || fail "$db: pgp_verify_detached(..., timestamptz, text[]) is not bound to pgp_verify_detached$suffix at SQL $version"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_verify_detached_bytea'
              AND pg_get_function_identity_arguments(p.oid) = 'bytea, bytea, bytea, timestamp with time zone, text[]'") == "pgp_verify_detached_bytea$suffix" ]] \
            || fail "$db: pgp_verify_detached_bytea(..., timestamptz, text[]) is not bound to pgp_verify_detached_bytea$suffix at SQL $version"
    fi
    # The lifecycle-blind overloads stay on the V4-only wrapper in every
    # version, including SQL 2.4 (there is no lifecycle-blind V6 API).
    [[ $(scalar "$db" "
        SELECT p.prosrc FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
          AND p.proname = 'pgp_verify'
          AND pg_get_function_identity_arguments(p.oid) = 'bytea, bytea'") == "pgp_verify_wrapper" ]] \
        || fail "$db: lifecycle-blind pgp_verify(bytea, bytea) is not V4-only at SQL $version"
    [[ $(count_functions "$db" "AND p.proname IN ('pgp_verify_v6', 'pgp_verify_bytea_v6', 'pgp_verify_detached_v6', 'pgp_verify_detached_bytea_v6')") == 0 ]] \
        || fail "$db: unexpected _v6 SQL verification functions at SQL $version"
}

assert_frozen_verification_v4_only() { # db version (2.1-2.3)
    local db=$1 version=$2
    "${psql[@]}" -d "$db" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text;
BEGIN
    BEGIN
        PERFORM pgp_verify_bytea(
            decode('$v6_signed_hex', 'hex'),
            decode('$v6_pub_hex', 'hex'));
        RAISE EXCEPTION 'lifecycle-blind pgp_verify_bytea accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected frozen V6 verification error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
    if [[ $version == 2.1 ]]; then
        return
    fi
    "${psql[@]}" -d "$db" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text; verified bytea;
BEGIN
    BEGIN
        PERFORM pgp_verify_bytea(
            decode('$v6_signed_hex', 'hex'),
            decode('$v6_pub_hex', 'hex'),
            $v6_t0,
            ARRAY['$control_fpr']);
        RAISE EXCEPTION 'frozen lifecycle-aware verify accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected frozen V6 lifecycle verification error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_verify_bytea(
            decode('$lifecycle_signed_hex', 'hex'),
            decode('$control_pub_hex', 'hex'),
            timestamptz '2025-01-01 01:00:00+00',
            ARRAY['$v6_fpr']);
        RAISE EXCEPTION 'frozen lifecycle-aware verify accepted a 64-hex anchor';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '22023' OR msg <> 'Malformed trust anchor "$v6_fpr"' THEN
            RAISE EXCEPTION 'unexpected frozen 64-hex anchor error %: %', state, msg;
        END IF;
    END;
    verified := pgp_verify_bytea(
        decode('$lifecycle_signed_hex', 'hex'),
        decode('$control_pub_hex', 'hex'),
        timestamptz '2025-01-01 01:00:00+00',
        ARRAY['$control_fpr']);
    IF verified <> convert_to(E'lifecycle payload lifecycle-control\n', 'UTF8') THEN
        RAISE EXCEPTION 'frozen lifecycle-aware V4 verification returned unexpected payload';
    END IF;
END
\$check\$;
SQL
}

assert_unified_v6_verification() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE verified bytea; detached boolean;
BEGIN
    verified := pgp_verify_bytea(
        decode('$v6_signed_hex', 'hex'),
        decode('$v6_pub_hex', 'hex'),
        $v6_t0,
        ARRAY['$v6_fpr']);
    IF verified <> decode('$v6_payload_hex', 'hex') THEN
        RAISE EXCEPTION 'unified pgp_verify_bytea returned unexpected V6 payload';
    END IF;
    detached := pgp_verify_detached_bytea(
        decode('$v6_payload_hex', 'hex'),
        decode('$v6_detached_hex', 'hex'),
        decode('$v6_pub_hex', 'hex'),
        $v6_t0,
        ARRAY['$v6_fpr']);
    IF NOT detached THEN
        RAISE EXCEPTION 'unified pgp_verify_detached_bytea rejected a V6 signature';
    END IF;
END
\$check\$;
SQL
}

assert_sign_bindings() { # db version (2.1-2.4)
    local db=$1 version=$2 suffix spec proname args wrapper expected
    if [[ $version == 2.4 ]]; then
        suffix=_unified_at_wrapper
    else
        suffix=_at_wrapper
    fi
    for spec in \
        "pgp_sign|text, bytea, text, text, timestamp with time zone" \
        "pgp_sign_bytea|bytea, bytea, text, text, timestamp with time zone" \
        "pgp_sign_detached|text, bytea, text, text, timestamp with time zone" \
        "pgp_sign_detached_bytea|bytea, bytea, text, text, timestamp with time zone"; do
        IFS='|' read -r proname args <<<"$spec"
        if [[ $version != 2.1 ]]; then
            expected="$proname$suffix"
            [[ $(scalar "$db" "
                SELECT p.prosrc FROM pg_proc p
                JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
                WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
                  AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
                  AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
                  AND p.proname = '$proname'
                  AND pg_get_function_identity_arguments(p.oid) = '$args'") == "$expected" ]] \
                || fail "$db: $proname($args) is not bound to $expected at SQL $version"
        fi
    done
    # The lifecycle-blind 2.1 signing overloads stay V4-only in every version,
    # including SQL 2.4 (there is no lifecycle-blind V6 signing API).
    for spec in \
        "pgp_sign|text, bytea|pgp_sign_wrapper" \
        "pgp_sign|text, bytea, text|pgp_sign_password_wrapper" \
        "pgp_sign|text, bytea, text, text|pgp_sign_options_wrapper" \
        "pgp_sign_bytea|bytea, bytea|pgp_sign_bytea_wrapper" \
        "pgp_sign_bytea|bytea, bytea, text|pgp_sign_bytea_password_wrapper" \
        "pgp_sign_bytea|bytea, bytea, text, text|pgp_sign_bytea_options_wrapper" \
        "pgp_sign_detached|text, bytea|pgp_sign_detached_wrapper" \
        "pgp_sign_detached|text, bytea, text|pgp_sign_detached_password_wrapper" \
        "pgp_sign_detached|text, bytea, text, text|pgp_sign_detached_options_wrapper" \
        "pgp_sign_detached_bytea|bytea, bytea|pgp_sign_detached_bytea_wrapper" \
        "pgp_sign_detached_bytea|bytea, bytea, text|pgp_sign_detached_bytea_password_wrapper" \
        "pgp_sign_detached_bytea|bytea, bytea, text, text|pgp_sign_detached_bytea_options_wrapper"; do
        IFS='|' read -r proname args wrapper <<<"$spec"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = '$proname'
              AND pg_get_function_identity_arguments(p.oid) = '$args'") == "$wrapper" ]] \
            || fail "$db: lifecycle-blind $proname($args) is not bound to $wrapper at SQL $version"
    done
    [[ $(count_functions "$db" "AND p.proname IN ('pgp_sign_v6', 'pgp_sign_bytea_v6', 'pgp_sign_detached_v6', 'pgp_sign_detached_bytea_v6')") == 0 ]] \
        || fail "$db: unexpected _v6 SQL signing functions at SQL $version"
    if [[ $version == 2.4 ]]; then
        [[ $(count_functions "$db" "AND p.proname IN ('pgp_sign', 'pgp_sign_bytea', 'pgp_sign_detached', 'pgp_sign_detached_bytea') AND p.prosrc LIKE '%_unified_at_wrapper'") == 4 ]] \
            || fail "$db: SQL 2.4 should bind exactly four unified lifecycle-aware signing functions"
    fi
}

assert_frozen_signing_v4_only() { # db version (2.1-2.3)
    local db=$1 version=$2
    "${psql[@]}" -d "$db" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text;
BEGIN
    BEGIN
        PERFORM pgp_sign('frozen'::text, decode('$v6_sec_hex', 'hex'));
        RAISE EXCEPTION 'frozen lifecycle-blind pgp_sign accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected frozen V6 signing error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
    if [[ $version != 2.1 ]]; then
        "${psql[@]}" -d "$db" >/dev/null <<SQL
DO \$check\$
DECLARE msg text; state text;
BEGIN
    BEGIN
        PERFORM pgp_sign(
            'frozen'::text,
            decode('$v6_sec_hex', 'hex'),
            ''::text,
            ''::text,
            $v6_t0);
        RAISE EXCEPTION 'frozen lifecycle-aware pgp_sign accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected frozen lifecycle V6 signing error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_sign_detached_bytea(
            decode('$v6_payload_hex', 'hex'),
            decode('$v6_sec_hex', 'hex'),
            ''::text,
            ''::text,
            $v6_t0);
        RAISE EXCEPTION 'frozen lifecycle-aware pgp_sign_detached_bytea accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
            RAISE EXCEPTION 'unexpected frozen detached V6 signing error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
    fi
}

assert_unified_v6_signing() { # db
    local db=$1
    "${psql[@]}" -d "$db" >/dev/null <<SQL
DO \$check\$
DECLARE payload bytea := convert_to('v6 unified signing', 'UTF8');
    message bytea;
    detached bytea;
    detached_again bytea;
    verified bytea;
    ok boolean;
BEGIN
    message := pgp_sign_bytea(
        payload,
        decode('$v6_sec_hex', 'hex'),
        ''::text,
        ''::text,
        $v6_t0);
    verified := pgp_verify_bytea(
        message,
        decode('$v6_pub_hex', 'hex'),
        now() + interval '1 hour',
        ARRAY['$v6_fpr']);
    IF verified <> payload THEN
        RAISE EXCEPTION 'unified V6 inline signing returned unexpected payload';
    END IF;
    detached := pgp_sign_detached_bytea(
        payload,
        decode('$v6_protected_sec_hex', 'hex'),
        'secret'::text,
        ''::text,
        $v6_t0);
    detached_again := pgp_sign_detached_bytea(
        payload,
        decode('$v6_protected_sec_hex', 'hex'),
        'secret'::text,
        ''::text,
        $v6_t0);
    IF detached = detached_again THEN
        RAISE EXCEPTION 'unified V6 detached signatures must use fresh salts';
    END IF;
    ok := pgp_verify_detached_bytea(
        payload,
        detached,
        decode('$v6_protected_pub_hex', 'hex'),
        now() + interval '1 hour',
        ARRAY['$v6_protected_fpr']);
    IF NOT ok THEN
        RAISE EXCEPTION 'unified V6 protected detached signature failed verification';
    END IF;
    ok := pgp_verify_detached_bytea(
        payload,
        detached_again,
        decode('$v6_protected_pub_hex', 'hex'),
        now() + interval '1 hour',
        ARRAY['$v6_protected_fpr']);
    IF NOT ok THEN
        RAISE EXCEPTION 'second unified V6 protected detached signature failed verification';
    END IF;
END
\$check\$;
SQL
}

assert_encryption_bindings() { # db version
    local db=$1 version=$2 proname args wrapper spec
    local -a specs
    if [[ $version == 2.4 ]]; then
        specs=(
            "pgp_sym_decrypt|bytea, text|pgp_sym_decrypt_unified_wrapper"
            "pgp_sym_decrypt|bytea, text, text|pgp_sym_decrypt_options_unified_wrapper"
            "pgp_sym_decrypt_bytea|bytea, text|pgp_sym_decrypt_bytea_unified_wrapper"
            "pgp_sym_decrypt_bytea|bytea, text, text|pgp_sym_decrypt_bytea_options_unified_wrapper"
            "pgp_pub_encrypt|text, bytea|pgp_pub_encrypt_unified_wrapper"
            "pgp_pub_encrypt|text, bytea, text|pgp_pub_encrypt_options_unified_wrapper"
            "pgp_pub_encrypt_bytea|bytea, bytea|pgp_pub_encrypt_bytea_unified_wrapper"
            "pgp_pub_encrypt_bytea|bytea, bytea, text|pgp_pub_encrypt_bytea_options_unified_wrapper"
            "pgp_pub_decrypt|bytea, bytea|pgp_pub_decrypt_unified_wrapper"
            "pgp_pub_decrypt|bytea, bytea, text|pgp_pub_decrypt_password_unified_wrapper"
            "pgp_pub_decrypt|bytea, bytea, text, text|pgp_pub_decrypt_options_unified_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea|pgp_pub_decrypt_bytea_unified_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea, text|pgp_pub_decrypt_bytea_password_unified_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea, text, text|pgp_pub_decrypt_bytea_options_unified_wrapper"
        )
    else
        specs=(
            "pgp_sym_decrypt|bytea, text|pgp_sym_decrypt_wrapper"
            "pgp_sym_decrypt|bytea, text, text|pgp_sym_decrypt_options_wrapper"
            "pgp_sym_decrypt_bytea|bytea, text|pgp_sym_decrypt_bytea_wrapper"
            "pgp_sym_decrypt_bytea|bytea, text, text|pgp_sym_decrypt_bytea_options_wrapper"
            "pgp_pub_encrypt|text, bytea|pgp_pub_encrypt_wrapper"
            "pgp_pub_encrypt|text, bytea, text|pgp_pub_encrypt_options_wrapper"
            "pgp_pub_encrypt_bytea|bytea, bytea|pgp_pub_encrypt_bytea_wrapper"
            "pgp_pub_encrypt_bytea|bytea, bytea, text|pgp_pub_encrypt_bytea_options_wrapper"
            "pgp_pub_decrypt|bytea, bytea|pgp_pub_decrypt_wrapper"
            "pgp_pub_decrypt|bytea, bytea, text|pgp_pub_decrypt_password_wrapper"
            "pgp_pub_decrypt|bytea, bytea, text, text|pgp_pub_decrypt_options_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea|pgp_pub_decrypt_bytea_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea, text|pgp_pub_decrypt_bytea_password_wrapper"
            "pgp_pub_decrypt_bytea|bytea, bytea, text, text|pgp_pub_decrypt_bytea_options_wrapper"
        )
    fi
    for spec in "${specs[@]}"; do
        IFS='|' read -r proname args wrapper <<<"$spec"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = '$proname'
              AND pg_get_function_identity_arguments(p.oid) = '$args'") == "$wrapper" ]] \
            || fail "$db: $proname($args) is not bound to $wrapper at SQL $version"
    done
    # Symmetric encryption stays on the frozen V4 wrappers in every version;
    # Stage 4 adds v6/Argon2 decryption and v6 public-key encryption only.
    for spec in \
        "pgp_sym_encrypt|text, text|pgp_sym_encrypt_wrapper" \
        "pgp_sym_encrypt|text, text, text|pgp_sym_encrypt_options_wrapper" \
        "pgp_sym_encrypt_bytea|bytea, text|pgp_sym_encrypt_bytea_wrapper" \
        "pgp_sym_encrypt_bytea|bytea, text, text|pgp_sym_encrypt_bytea_options_wrapper"; do
        IFS='|' read -r proname args wrapper <<<"$spec"
        [[ $(scalar "$db" "
            SELECT p.prosrc FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = '$proname'
              AND pg_get_function_identity_arguments(p.oid) = '$args'") == "$wrapper" ]] \
            || fail "$db: $proname($args) is not bound to $wrapper at SQL $version"
    done
    [[ $(count_functions "$db" "AND p.proname LIKE 'pgp%v6%'") == 0 ]] \
        || fail "$db: unexpected _v6 SQL encryption functions at SQL $version"
    if [[ $version == 2.4 ]]; then
        [[ $(count_functions "$db" "AND p.prosrc LIKE '%unified%'") == 24 ]] \
            || fail "$db: SQL 2.4 should bind 24 unified functions"
        [[ $(count_functions "$db" "AND p.proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', 'pgp_pub_encrypt', 'pgp_pub_encrypt_bytea', 'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') AND p.prosrc LIKE '%unified%'") == 14 ]] \
            || fail "$db: SQL 2.4 should bind 14 unified encryption/decryption functions"
    else
        [[ $(count_functions "$db" "AND p.prosrc LIKE '%unified%'") == 0 ]] \
            || fail "$db: SQL $version should not bind unified wrappers"
    fi
}

assert_frozen_encryption_v4_only() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE
    msg text;
    state text;
    payload bytea := convert_to('frozen v4 encryption payload', 'UTF8');
    text_payload text := 'frozen v4 text payload';
    ct bytea;
BEGIN
    ct := pgp_sym_encrypt_bytea(payload, 'frozen-pw');
    IF pgp_sym_decrypt_bytea(ct, 'frozen-pw') <> payload THEN
        RAISE EXCEPTION 'frozen symmetric bytea round-trip failed';
    END IF;
    ct := pgp_sym_encrypt(text_payload, 'frozen-pw', 'cipher-algo=aes256');
    IF pgp_sym_decrypt(ct, 'frozen-pw', '') <> text_payload THEN
        RAISE EXCEPTION 'frozen symmetric text options round-trip failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(payload, decode('$rsa_pub_hex', 'hex'));
    IF pgp_pub_decrypt_bytea(ct, decode('$rsa_sec_hex', 'hex')) <> payload THEN
        RAISE EXCEPTION 'frozen public-key bytea round-trip failed';
    END IF;
    BEGIN
        PERFORM pgp_pub_encrypt_bytea(payload, decode('$v6_pub_hex', 'hex'));
        RAISE EXCEPTION 'frozen pgp_pub_encrypt accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
            RAISE EXCEPTION 'unexpected frozen V6 public encryption error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(
            decode('$v6_encrypted_hex', 'hex'),
            decode('$v6_sec_hex', 'hex'));
        RAISE EXCEPTION 'frozen pgp_pub_decrypt accepted a V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
            RAISE EXCEPTION 'unexpected frozen V6 public decryption error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_sym_decrypt_bytea(decode('$v6_rfc_a9_hex', 'hex'), 'password');
        RAISE EXCEPTION 'frozen pgp_sym_decrypt accepted a V6 SKESK message';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Wrong key or corrupt data' THEN
            RAISE EXCEPTION 'unexpected frozen V6 symmetric decryption error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
}

assert_unified_v6_encryption() { # db
    "${psql[@]}" -d "$1" >/dev/null <<SQL
DO \$check\$
DECLARE
    msg text;
    state text;
    payload bytea := convert_to('unified v6 encryption payload', 'UTF8');
    text_payload text := 'unified v6 text payload';
    ct bytea;
    hello bytea := convert_to('Hello, world!', 'UTF8');
    v6_pub bytea := decode('$v6_pub_hex', 'hex');
    v6_sec bytea := decode('$v6_sec_hex', 'hex');
BEGIN
    -- Frozen V4 symmetric and public-key round trips still work unchanged.
    ct := pgp_sym_encrypt_bytea(payload, 'unified-pw');
    IF pgp_sym_decrypt_bytea(ct, 'unified-pw') <> payload
        OR pgp_sym_decrypt_bytea(ct, 'unified-pw', '') <> payload THEN
        RAISE EXCEPTION 'unified V4 symmetric bytea round-trip failed';
    END IF;
    ct := pgp_sym_encrypt(text_payload, 'unified-pw', 'cipher-algo=aes256');
    IF pgp_sym_decrypt(ct, 'unified-pw') <> text_payload
        OR pgp_sym_decrypt(ct, 'unified-pw', '') <> text_payload THEN
        RAISE EXCEPTION 'unified V4 symmetric text options round-trip failed';
    END IF;
    ct := pgp_pub_encrypt(text_payload, decode('$rsa_pub_hex', 'hex'));
    IF pgp_pub_decrypt(ct, decode('$rsa_sec_hex', 'hex')) <> text_payload
        OR pgp_pub_decrypt(ct, decode('$rsa_sec_hex', 'hex'), '') <> text_payload
        OR pgp_pub_decrypt(ct, decode('$rsa_sec_hex', 'hex'), '', '') <> text_payload THEN
        RAISE EXCEPTION 'unified V4 public-key text round-trip failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(payload, decode('$rsa_pub_hex', 'hex'));
    IF pgp_pub_decrypt_bytea(ct, decode('$rsa_sec_hex', 'hex')) <> payload THEN
        RAISE EXCEPTION 'unified V4 public-key bytea round-trip failed';
    END IF;

    -- Generated V6 public-key fixtures (AES-128/192/256 OCB, Ed448/X448,
    -- protected key and text literal).
    IF pgp_pub_decrypt_bytea(decode('$v6_encrypted_hex', 'hex'), v6_sec)
        <> convert_to(E'pgcrypto RFC 9580 v6 encrypted fixture\\n', 'UTF8') THEN
        RAISE EXCEPTION 'unified V6 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt_bytea(decode('$v6_encrypted_aes128_hex', 'hex'), v6_sec)
        <> convert_to(E'pgcrypto RFC 9580 v6 AES-128 fixture\\n', 'UTF8')
        OR pgp_pub_decrypt_bytea(decode('$v6_encrypted_aes192_hex', 'hex'), v6_sec)
        <> convert_to(E'pgcrypto RFC 9580 v6 AES-192 fixture\\n', 'UTF8') THEN
        RAISE EXCEPTION 'unified V6 AES-128/192 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt_bytea(decode('$v6_encrypted_ed448_hex', 'hex'),
            decode('$v6_ed448_sec_hex', 'hex'))
        <> convert_to(E'pgcrypto RFC 9580 v6 Ed448+X448 fixture\\n', 'UTF8') THEN
        RAISE EXCEPTION 'unified V6 Ed448/X448 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt(decode('$v6_encrypted_text_hex', 'hex'), v6_sec)
        <> E'Hello, world!\\n' THEN
        RAISE EXCEPTION 'unified V6 text fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt_bytea(decode('$v6_encrypted_protected_hex', 'hex'),
            decode('$v6_protected_sec_hex', 'hex'), 'secret')
        <> convert_to(E'pgcrypto RFC 9580 v6 protected-key fixture\\n', 'UTF8') THEN
        RAISE EXCEPTION 'unified V6 protected-key fixture decrypt failed';
    END IF;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(decode('$v6_encrypted_protected_hex', 'hex'),
            decode('$v6_protected_sec_hex', 'hex'));
        RAISE EXCEPTION 'protected V6 decrypt accepted an absent password';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Need password for secret key' THEN
            RAISE EXCEPTION 'unexpected protected V6 missing-password error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(decode('$v6_encrypted_protected_hex', 'hex'),
            decode('$v6_protected_sec_hex', 'hex'), '');
        RAISE EXCEPTION 'protected V6 decrypt accepted an empty password';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Need password for secret key' THEN
            RAISE EXCEPTION 'unexpected protected V6 empty-password error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(decode('$v6_encrypted_protected_hex', 'hex'),
            decode('$v6_protected_sec_hex', 'hex'), 'wrong');
        RAISE EXCEPTION 'protected V6 decrypt accepted a wrong password';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Wrong password for secret key' THEN
            RAISE EXCEPTION 'unexpected protected V6 wrong-password error %: %', state, msg;
        END IF;
    END;

    -- RFC 9580 A.8 and A.9-A.11 (A.12 is covered by the unit/pg_test suite).
    IF pgp_pub_decrypt_bytea(decode('$v6_rfc_a8_hex', 'hex'),
            decode('$v6_rfc_a4_hex', 'hex')) <> hello THEN
        RAISE EXCEPTION 'unified RFC 9580 A.8 decrypt failed';
    END IF;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(decode('$v6_rfc_a8_hex', 'hex'), v6_sec);
        RAISE EXCEPTION 'unified RFC 9580 A.8 accepted the wrong V6 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Wrong key' THEN
            RAISE EXCEPTION 'unexpected wrong-key V6 error %: %', state, msg;
        END IF;
    END;
    FOR ct IN SELECT unnest(ARRAY[
        decode('$v6_rfc_a9_hex', 'hex'),
        decode('$v6_rfc_a10_hex', 'hex'),
        decode('$v6_rfc_a11_hex', 'hex')
    ]) LOOP
        IF pgp_sym_decrypt_bytea(ct, 'password') <> hello THEN
            RAISE EXCEPTION 'unified RFC 9580 A.9-A.11 decrypt failed';
        END IF;
        IF pgp_sym_decrypt_bytea(ct, 'password',
                'expect-cipher-algo=aes128,expect-s2k-mode=3,expect-s2k-digest-algo=sha256,expect-sess-key=1')
            <> hello THEN
            RAISE EXCEPTION 'unified RFC 9580 A.9-A.11 expect options decrypt failed';
        END IF;
        BEGIN
            PERFORM pgp_sym_decrypt_bytea(ct, 'wrong');
            RAISE EXCEPTION 'unified V6 SKESK accepted a wrong password';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Wrong key or corrupt data' THEN
                RAISE EXCEPTION 'unexpected wrong-password V6 SKESK error %: %', state, msg;
            END IF;
        END;
        BEGIN
            PERFORM pgp_sym_decrypt(ct, 'password');
            RAISE EXCEPTION 'unified V6 SKESK text decrypt accepted binary plaintext';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Not text data' THEN
                RAISE EXCEPTION 'unexpected V6 text-mode error %: %', state, msg;
            END IF;
        END;
    END LOOP;
    BEGIN
        PERFORM pgp_sym_decrypt_bytea(decode('$v6_rfc_a9_hex', 'hex'), '');
        RAISE EXCEPTION 'unified V6 SKESK accepted an empty passphrase';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Illegal argument to function' THEN
            RAISE EXCEPTION 'unexpected empty-passphrase V6 SKESK error %: %', state, msg;
        END IF;
    END;

    -- Unified V6 encryption dispatch writes PKESK v6 + SEIPDv2.
    ct := pgp_pub_encrypt_bytea(payload, v6_pub);
    IF get_byte(ct, 2) <> 6 THEN
        RAISE EXCEPTION 'unified pgp_pub_encrypt_bytea did not write a V6 PKESK';
    END IF;
    IF pgp_pub_decrypt_bytea(ct, v6_sec) <> payload THEN
        RAISE EXCEPTION 'unified V6 public-key bytea round-trip failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(payload, v6_pub, 'cipher-algo=aes128,compress-algo=1');
    IF get_byte(ct, 2) <> 6
        OR pgp_pub_decrypt_bytea(ct, v6_sec, '', '') <> payload THEN
        RAISE EXCEPTION 'unified V6 public-key options/compression round-trip failed';
    END IF;
    ct := pgp_pub_encrypt(text_payload, v6_pub);
    IF pgp_pub_decrypt(ct, v6_sec) <> text_payload
        OR pgp_pub_decrypt(ct, v6_sec, '', '') <> text_payload THEN
        RAISE EXCEPTION 'unified V6 public-key text round-trip failed';
    END IF;
    ct := pgp_pub_encrypt(text_payload, v6_pub, 'unicode-mode=1');
    IF pgp_pub_decrypt(ct, v6_sec) <> text_payload THEN
        RAISE EXCEPTION 'unified V6 public-key unicode round-trip failed';
    END IF;
    BEGIN
        PERFORM pgp_pub_encrypt_bytea(payload, v6_sec);
        RAISE EXCEPTION 'unified V6 encryption accepted a secret key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Refusing to encrypt with secret key' THEN
            RAISE EXCEPTION 'unexpected V6 secret-key encryption error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(ct, v6_pub);
        RAISE EXCEPTION 'unified V6 decryption accepted a public key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Cannot decrypt with public key' THEN
            RAISE EXCEPTION 'unexpected V6 public-key decryption error %: %', state, msg;
        END IF;
    END;

    -- V5 and mixed V4/V6 keyrings are rejected explicitly.
    BEGIN
        PERFORM pgp_pub_encrypt_bytea(payload, set_byte(v6_pub, 2, 5));
        RAISE EXCEPTION 'unified V6 encryption accepted a V5 key';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Only V4 and V6 key packets are supported' THEN
            RAISE EXCEPTION 'unexpected V5 key error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_encrypt_bytea(payload,
            v6_pub || decode('$rsa_pub_hex', 'hex'));
        RAISE EXCEPTION 'unified V6 encryption accepted a mixed keyring';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Cannot mix V4 and V6 keys in one keyring' THEN
            RAISE EXCEPTION 'unexpected mixed-keyring error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_sym_decrypt_bytea(set_byte(decode('$v6_rfc_a9_hex', 'hex'), 2, 5), 'password');
        RAISE EXCEPTION 'unified symmetric decryption accepted a V5 SKESK';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Only V4 and V6 key packets are supported' THEN
            RAISE EXCEPTION 'unexpected V5 SKESK error %: %', state, msg;
        END IF;
    END;
END
\$check\$;
SQL
}

for db in pgcrypto_upgrade_13 pgcrypto_upgrade_14 pgcrypto_upgrade_20 pgcrypto_upgrade_21 pgcrypto_upgrade_22 pgcrypto_upgrade_23 pgcrypto_upgrade_fresh; do
    run postgres "DROP DATABASE IF EXISTS $db" 2>/dev/null
    run postgres "CREATE DATABASE $db"
done

# 1.3 as installed by contrib before 1.4: no fips_mode(), digest still works.
run pgcrypto_upgrade_13 "CREATE EXTENSION pgcrypto VERSION '1.3'"
check_version pgcrypto_upgrade_13 1.3
assert_key_bindings pgcrypto_upgrade_13 1.3
assert_encryption_bindings pgcrypto_upgrade_13 1.3
assert_legacy_v4_only pgcrypto_upgrade_13
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'fips_mode'") == 0 ]] \
    || fail "1.3 should not have fips_mode()"
[[ $(scalar pgcrypto_upgrade_13 "SELECT encode(digest('abc', 'sha256'), 'hex')") == \
    ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] \
    || fail "digest() does not work at version 1.3"

# Chained upgrade 1.3 -> 1.4 -> 2.0 -> 2.1 -> 2.2 -> 2.3. First stop at frozen
# 2.3 to check V4-only behavior, then upgrade to the unified 2.4 API.
run pgcrypto_upgrade_13 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_13 2.3
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'fips_mode'") == 1 ]] \
    || fail "fips_mode() is missing after the 1.3 -> 2.3 upgrade"
[[ $(count_functions pgcrypto_upgrade_13 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 1.3 -> 2.3 upgrade"
assert_key_bindings pgcrypto_upgrade_13 2.3
assert_verify_bindings pgcrypto_upgrade_13 2.3
assert_sign_bindings pgcrypto_upgrade_13 2.3
assert_encryption_bindings pgcrypto_upgrade_13 2.3
assert_legacy_v4_only pgcrypto_upgrade_13
assert_legacy_status_v4_only pgcrypto_upgrade_13
assert_frozen_verification_v4_only pgcrypto_upgrade_13 2.3
assert_frozen_signing_v4_only pgcrypto_upgrade_13 2.3
assert_frozen_encryption_v4_only pgcrypto_upgrade_13
[[ $(count_functions pgcrypto_upgrade_13) == 62 ]] \
    || fail "2.3 should have exactly 62 functions after the 1.3 -> 2.3 upgrade"
run pgcrypto_upgrade_13 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_13 2.4
assert_key_bindings pgcrypto_upgrade_13 2.4
assert_verify_bindings pgcrypto_upgrade_13 2.4
assert_sign_bindings pgcrypto_upgrade_13 2.4
assert_encryption_bindings pgcrypto_upgrade_13 2.4
assert_unified_key_inspection pgcrypto_upgrade_13
assert_unified_v6_verification pgcrypto_upgrade_13
assert_unified_v6_signing pgcrypto_upgrade_13
assert_unified_v6_encryption pgcrypto_upgrade_13
[[ $(count_functions pgcrypto_upgrade_13) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 1.3 -> 2.4 upgrade"

# 1.4 already has fips_mode(); update through 2.0/2.1/2.2/2.3 to 2.4.
run pgcrypto_upgrade_14 "CREATE EXTENSION pgcrypto VERSION '1.4'"
check_version pgcrypto_upgrade_14 1.4
assert_key_bindings pgcrypto_upgrade_14 1.4
assert_encryption_bindings pgcrypto_upgrade_14 1.4
assert_legacy_v4_only pgcrypto_upgrade_14
[[ $(scalar pgcrypto_upgrade_14 "SELECT fips_mode()") == f ]] \
    || fail "fips_mode() is missing at version 1.4"
run pgcrypto_upgrade_14 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_14 2.4
assert_key_bindings pgcrypto_upgrade_14 2.4
assert_verify_bindings pgcrypto_upgrade_14 2.4
assert_sign_bindings pgcrypto_upgrade_14 2.4
assert_encryption_bindings pgcrypto_upgrade_14 2.4
assert_unified_key_inspection pgcrypto_upgrade_14
assert_unified_v6_verification pgcrypto_upgrade_14
assert_unified_v6_signing pgcrypto_upgrade_14
assert_unified_v6_encryption pgcrypto_upgrade_14
[[ $(count_functions pgcrypto_upgrade_14) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 1.4 -> 2.4 upgrade"

# 2.0 is frozen and can be installed directly; 2.0--2.1 adds the signing API,
# 2.1--2.2 adds the lifecycle-aware overloads, 2.2--2.3 adds key status, and
# 2.3--2.4 rebinds key inspection, verification and signing to unified V4/V6.
run pgcrypto_upgrade_20 "CREATE EXTENSION pgcrypto VERSION '2.0'"
check_version pgcrypto_upgrade_20 2.0
assert_key_bindings pgcrypto_upgrade_20 2.0
assert_encryption_bindings pgcrypto_upgrade_20 2.0
assert_legacy_v4_only pgcrypto_upgrade_20
assert_frozen_encryption_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 37 ]] \
    || fail "2.0 should have exactly 37 functions"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.1'"
check_version pgcrypto_upgrade_20 2.1
assert_key_bindings pgcrypto_upgrade_20 2.1
assert_verify_bindings pgcrypto_upgrade_20 2.1
assert_sign_bindings pgcrypto_upgrade_20 2.1
assert_encryption_bindings pgcrypto_upgrade_20 2.1
assert_frozen_verification_v4_only pgcrypto_upgrade_20 2.1
assert_frozen_signing_v4_only pgcrypto_upgrade_20 2.1
assert_frozen_encryption_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 53 ]] \
    || fail "2.1 should have exactly 53 functions"
[[ $(count_functions pgcrypto_upgrade_20 "AND p.proname LIKE 'pgp_sign%'") == 12 ]] \
    || fail "2.1 signing functions are missing after the 2.0 -> 2.1 upgrade"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.2'"
check_version pgcrypto_upgrade_20 2.2
assert_key_bindings pgcrypto_upgrade_20 2.2
assert_verify_bindings pgcrypto_upgrade_20 2.2
assert_sign_bindings pgcrypto_upgrade_20 2.2
assert_encryption_bindings pgcrypto_upgrade_20 2.2
assert_frozen_verification_v4_only pgcrypto_upgrade_20 2.2
assert_frozen_signing_v4_only pgcrypto_upgrade_20 2.2
assert_frozen_encryption_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 61 ]] \
    || fail "2.2 should have exactly 61 functions"
[[ $(count_functions pgcrypto_upgrade_20 "AND p.proname = 'pgp_key_status'") == 0 ]] \
    || fail "2.2 should not have pgp_key_status()"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_20 2.3
assert_key_bindings pgcrypto_upgrade_20 2.3
assert_verify_bindings pgcrypto_upgrade_20 2.3
assert_sign_bindings pgcrypto_upgrade_20 2.3
assert_encryption_bindings pgcrypto_upgrade_20 2.3
assert_legacy_v4_only pgcrypto_upgrade_20
assert_legacy_status_v4_only pgcrypto_upgrade_20
assert_frozen_verification_v4_only pgcrypto_upgrade_20 2.3
assert_frozen_signing_v4_only pgcrypto_upgrade_20 2.3
assert_frozen_encryption_v4_only pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 62 ]] \
    || fail "2.3 should have exactly 62 functions"
run pgcrypto_upgrade_20 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_20 2.4
assert_key_bindings pgcrypto_upgrade_20 2.4
assert_verify_bindings pgcrypto_upgrade_20 2.4
assert_sign_bindings pgcrypto_upgrade_20 2.4
assert_encryption_bindings pgcrypto_upgrade_20 2.4
assert_unified_key_inspection pgcrypto_upgrade_20
assert_unified_v6_verification pgcrypto_upgrade_20
assert_unified_v6_signing pgcrypto_upgrade_20
assert_unified_v6_encryption pgcrypto_upgrade_20
[[ $(count_functions pgcrypto_upgrade_20) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"

# 2.1 can be installed directly and upgraded through 2.2/2.3 to 2.4.
run pgcrypto_upgrade_21 "CREATE EXTENSION pgcrypto VERSION '2.1'"
check_version pgcrypto_upgrade_21 2.1
assert_key_bindings pgcrypto_upgrade_21 2.1
assert_verify_bindings pgcrypto_upgrade_21 2.1
assert_sign_bindings pgcrypto_upgrade_21 2.1
assert_encryption_bindings pgcrypto_upgrade_21 2.1
assert_legacy_v4_only pgcrypto_upgrade_21
assert_frozen_verification_v4_only pgcrypto_upgrade_21 2.1
assert_frozen_signing_v4_only pgcrypto_upgrade_21 2.1
assert_frozen_encryption_v4_only pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 53 ]] \
    || fail "2.1 should have exactly 53 functions"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.2'"
check_version pgcrypto_upgrade_21 2.2
assert_key_bindings pgcrypto_upgrade_21 2.2
assert_verify_bindings pgcrypto_upgrade_21 2.2
assert_sign_bindings pgcrypto_upgrade_21 2.2
assert_encryption_bindings pgcrypto_upgrade_21 2.2
assert_frozen_verification_v4_only pgcrypto_upgrade_21 2.2
assert_frozen_signing_v4_only pgcrypto_upgrade_21 2.2
assert_frozen_encryption_v4_only pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 61 ]] \
    || fail "2.2 should have exactly 61 functions after the 2.1 -> 2.2 upgrade"
[[ $(count_functions pgcrypto_upgrade_21 "AND p.proname LIKE 'pgp_verify%'") == 8 ]] \
    || fail "2.2 verify functions are missing after the 2.1 -> 2.2 upgrade"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_21 2.3
assert_key_bindings pgcrypto_upgrade_21 2.3
assert_verify_bindings pgcrypto_upgrade_21 2.3
assert_sign_bindings pgcrypto_upgrade_21 2.3
assert_encryption_bindings pgcrypto_upgrade_21 2.3
assert_legacy_status_v4_only pgcrypto_upgrade_21
assert_frozen_verification_v4_only pgcrypto_upgrade_21 2.3
assert_frozen_signing_v4_only pgcrypto_upgrade_21 2.3
assert_frozen_encryption_v4_only pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 62 ]] \
    || fail "2.3 should have exactly 62 functions after the 2.2 -> 2.3 upgrade"
run pgcrypto_upgrade_21 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_21 2.4
assert_key_bindings pgcrypto_upgrade_21 2.4
assert_verify_bindings pgcrypto_upgrade_21 2.4
assert_sign_bindings pgcrypto_upgrade_21 2.4
assert_encryption_bindings pgcrypto_upgrade_21 2.4
assert_unified_key_inspection pgcrypto_upgrade_21
assert_unified_v6_verification pgcrypto_upgrade_21
assert_unified_v6_signing pgcrypto_upgrade_21
assert_unified_v6_encryption pgcrypto_upgrade_21
[[ $(count_functions pgcrypto_upgrade_21) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"

# 2.2 can be installed directly and upgraded via 2.3 to 2.4.
run pgcrypto_upgrade_22 "CREATE EXTENSION pgcrypto VERSION '2.2'"
check_version pgcrypto_upgrade_22 2.2
assert_key_bindings pgcrypto_upgrade_22 2.2
assert_verify_bindings pgcrypto_upgrade_22 2.2
assert_sign_bindings pgcrypto_upgrade_22 2.2
assert_encryption_bindings pgcrypto_upgrade_22 2.2
assert_legacy_v4_only pgcrypto_upgrade_22
assert_frozen_verification_v4_only pgcrypto_upgrade_22 2.2
assert_frozen_signing_v4_only pgcrypto_upgrade_22 2.2
assert_frozen_encryption_v4_only pgcrypto_upgrade_22
[[ $(count_functions pgcrypto_upgrade_22) == 61 ]] \
    || fail "2.2 should have exactly 61 functions"
run pgcrypto_upgrade_22 "ALTER EXTENSION pgcrypto UPDATE TO '2.3'"
check_version pgcrypto_upgrade_22 2.3
assert_key_bindings pgcrypto_upgrade_22 2.3
assert_verify_bindings pgcrypto_upgrade_22 2.3
assert_sign_bindings pgcrypto_upgrade_22 2.3
assert_encryption_bindings pgcrypto_upgrade_22 2.3
assert_legacy_status_v4_only pgcrypto_upgrade_22
assert_frozen_verification_v4_only pgcrypto_upgrade_22 2.3
assert_frozen_signing_v4_only pgcrypto_upgrade_22 2.3
assert_frozen_encryption_v4_only pgcrypto_upgrade_22
[[ $(count_functions pgcrypto_upgrade_22) == 62 ]] \
    || fail "2.3 should have exactly 62 functions after the 2.2 -> 2.3 upgrade"
[[ $(count_functions pgcrypto_upgrade_22 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 2.2 -> 2.3 upgrade"
run pgcrypto_upgrade_22 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_22 2.4
assert_key_bindings pgcrypto_upgrade_22 2.4
assert_verify_bindings pgcrypto_upgrade_22 2.4
assert_sign_bindings pgcrypto_upgrade_22 2.4
assert_encryption_bindings pgcrypto_upgrade_22 2.4
assert_unified_key_inspection pgcrypto_upgrade_22
assert_unified_v6_verification pgcrypto_upgrade_22
assert_unified_v6_signing pgcrypto_upgrade_22
assert_unified_v6_encryption pgcrypto_upgrade_22
[[ $(count_functions pgcrypto_upgrade_22) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"

# 2.3 is frozen V4 and upgrades directly to unified 2.4.
run pgcrypto_upgrade_23 "CREATE EXTENSION pgcrypto VERSION '2.3'"
check_version pgcrypto_upgrade_23 2.3
assert_key_bindings pgcrypto_upgrade_23 2.3
assert_verify_bindings pgcrypto_upgrade_23 2.3
assert_sign_bindings pgcrypto_upgrade_23 2.3
assert_encryption_bindings pgcrypto_upgrade_23 2.3
assert_legacy_v4_only pgcrypto_upgrade_23
assert_legacy_status_v4_only pgcrypto_upgrade_23
assert_frozen_verification_v4_only pgcrypto_upgrade_23 2.3
assert_frozen_signing_v4_only pgcrypto_upgrade_23 2.3
assert_frozen_encryption_v4_only pgcrypto_upgrade_23
[[ $(count_functions pgcrypto_upgrade_23) == 62 ]] \
    || fail "2.3 should have exactly 62 functions"
[[ $(count_functions pgcrypto_upgrade_23 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing at version 2.3"
run pgcrypto_upgrade_23 "ALTER EXTENSION pgcrypto UPDATE TO '2.4'"
check_version pgcrypto_upgrade_23 2.4
assert_key_bindings pgcrypto_upgrade_23 2.4
assert_verify_bindings pgcrypto_upgrade_23 2.4
assert_sign_bindings pgcrypto_upgrade_23 2.4
assert_encryption_bindings pgcrypto_upgrade_23 2.4
assert_unified_key_inspection pgcrypto_upgrade_23
assert_unified_v6_verification pgcrypto_upgrade_23
assert_unified_v6_signing pgcrypto_upgrade_23
assert_unified_v6_encryption pgcrypto_upgrade_23
[[ $(count_functions pgcrypto_upgrade_23) == 62 ]] \
    || fail "2.4 should have exactly 62 functions after the 2.3 -> 2.4 upgrade"
[[ $(count_functions pgcrypto_upgrade_23 "AND p.proname = 'pgp_key_status'") == 1 ]] \
    || fail "pgp_key_status() is missing after the 2.3 -> 2.4 upgrade"

# Fresh default install is 2.4 with unified V4/V6 key inspection, verification
# and signing.
run pgcrypto_upgrade_fresh "CREATE EXTENSION pgcrypto"
check_version pgcrypto_upgrade_fresh 2.4
assert_key_bindings pgcrypto_upgrade_fresh 2.4
assert_verify_bindings pgcrypto_upgrade_fresh 2.4
assert_sign_bindings pgcrypto_upgrade_fresh 2.4
assert_encryption_bindings pgcrypto_upgrade_fresh 2.4
assert_unified_key_inspection pgcrypto_upgrade_fresh
assert_unified_v6_verification pgcrypto_upgrade_fresh
assert_unified_v6_signing pgcrypto_upgrade_fresh
assert_unified_v6_encryption pgcrypto_upgrade_fresh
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
