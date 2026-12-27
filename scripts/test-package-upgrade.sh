#!/usr/bin/env bash
# Install a built pgcrypto package over contrib, verify that it owns the
# packaged files, upgrade an existing SQL 1.3 database plus direct 1.4/2.0/2.1/
# 2.2/2.3 upgrades and fresh 2.4 installations to 2.4, and optionally test
# clean removal.
#
# Usage:
#   scripts/test-package-upgrade.sh --package PATH [--pg-config PATH] [--remove]
#
# The package type is detected from the suffix (.deb or .rpm).  A throwaway
# cluster on a local socket is created at SQL 1.3 before the package is
# installed; it stores symmetric ciphertext and a digest, stops, then restarts
# after the package takes over contrib's pgcrypto files.  The legacy contrib C
# entry points must remain callable on the unchanged 1.3 catalogue, the old
# data must still decrypt and match, and the new signing and key-status APIs
# must work after the upgrade.
# Additional databases exercise fresh 2.4, direct 1.4, 2.0, 2.1, 2.2 and 2.3
# upgrades to 2.4, including the frozen 2.3 intermediate step.  Every payload
# file in the package is checked for ownership and, with --remove, for clean
# removal.
#
# Environment:
#   PG_CONFIG=...                 pg_config path (or --pg-config)
#   PGCRYPTO_CONTRIB_ROOT=...     optional root containing the distro contrib
#                                 pgcrypto.control, pgcrypto--1.3.sql and lib
#                                 (if unset, existing installed files are used)
#   PGCRYPTO_TEST_PORT=...        throwaway cluster port (default 55434)
#
# The script needs root or passwordless sudo for package installation and for
# writing the PostgreSQL extension directories.  When invoked as root it runs
# initdb/pg_ctl through the postgres OS user.
#
# .rpm packages use the PGDG /usr/pgsql-<major> layout.  When that differs from
# pg_config's directories (for example when testing an .rpm on Ubuntu), the
# script temporarily bridges the server's extension directory and pgcrypto.so
# to the RPM-installed files and restores the original files on exit.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
pg_config=${PG_CONFIG:-pg_config}
package=
remove=0

usage() {
    cat <<'EOF'
usage: scripts/test-package-upgrade.sh --package PATH [--pg-config PATH] [--remove]
EOF
}

while [[ $# -gt 0 ]]; do
    case $1 in
    --package)
        package=${2:?--package needs a path}
        shift 2
        ;;
    --pg-config)
        pg_config=${2:?--pg-config needs a path}
        shift 2
        ;;
    --remove)
        remove=1
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        usage >&2
        exit 2
        ;;
    esac
done

if [[ -z $package ]]; then
    usage >&2
    exit 2
fi
if [[ ! -f $package ]]; then
    echo "error: package not found: $package" >&2
    exit 1
fi
package=$(cd -- "$(dirname -- "$package")" && pwd)/$(basename -- "$package")
case $package in
*.deb) manager=deb ;;
*.rpm) manager=rpm ;;
*)
    echo "error: expected a .deb or .rpm package: $package" >&2
    exit 1
    ;;
esac

if [[ $pg_config == */* ]]; then
    pg_config=$(cd -- "$(dirname -- "$pg_config")" && pwd)/$(basename -- "$pg_config")
else
    pg_config=$(command -v "$pg_config" || true)
fi
if [[ -z $pg_config || ! -x $pg_config ]]; then
    echo "error: pg_config not found or not executable" >&2
    exit 1
fi
major=$("$pg_config" --version | awk '{print $2}' | cut -d. -f1)
bindir=$("$pg_config" --bindir)
sharedir=$("$pg_config" --sharedir)
pkglibdir=$("$pg_config" --pkglibdir)
if [[ ! $major =~ ^[0-9]+$ ]]; then
    echo "error: could not determine the PostgreSQL major version" >&2
    exit 1
fi

if [[ $EUID -eq 0 ]]; then
    sudo=()
    if ! id postgres >/dev/null 2>&1; then
        echo "error: running as root but there is no postgres OS user for initdb/pg_ctl" >&2
        exit 1
    fi
    pg_run=(runuser -u postgres --)
else
    if ! command -v sudo >/dev/null 2>&1; then
        echo "error: sudo is required to install packages" >&2
        exit 1
    fi
    sudo=(sudo)
    pg_run=()
fi

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

dearmor_to_file() { # source.asc destination.bin
    python3 - "$1" "$2" <<'PYARMOR'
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
Path(sys.argv[2]).write_bytes(base64.b64decode("".join(body)))
PYARMOR
}

package_name=
package_version=
package_files=()
case $manager in
deb)
    command -v dpkg >/dev/null || {
        echo "error: dpkg is required for .deb packages" >&2
        exit 1
    }
    command -v dpkg-deb >/dev/null || {
        echo "error: dpkg-deb is required for .deb packages" >&2
        exit 1
    }
    package_name=$(dpkg-deb -f "$package" Package)
    package_version=$(dpkg-deb -f "$package" Version)
    while IFS= read -r file; do
        [[ -n $file ]] && package_files+=("/${file#./}")
    done < <(dpkg-deb -c "$package" | awk '$1 ~ /^-/ {print $6}')
    ;;
rpm)
    command -v rpm >/dev/null || {
        echo "error: rpm is required for .rpm packages" >&2
        exit 1
    }
    package_name=$(rpm -qp --qf '%{NAME}' "$package")
    package_version=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$package")
    while IFS= read -r file; do
        [[ -n $file ]] && package_files+=("$file")
    done < <(rpm -qp --qf '[%{FILEMODES:perms}|%{FILENAMES}\n]' "$package" |
        awk -F'|' '$1 ~ /^-/ {print $2}')
    ;;
esac
if [[ -z $package_name || -z $package_version || ${#package_files[@]} -eq 0 ]]; then
    echo "error: could not read the package metadata or payload from $package" >&2
    exit 1
fi

# Package layout.  Debian packages install directly into pg_config's
# directories; PGDG .rpm packages install under /usr/pgsql-<major>.
pkg_lib=
pkg_ext=
pkg_control=
for file in "${package_files[@]}"; do
    case $file in
    */lib/pgcrypto.so) pkg_lib=${file%/pgcrypto.so} ;;
    */share/extension/pgcrypto.control) pkg_control=$file ;;
    esac
done
if [[ $manager == deb ]]; then
    pkg_lib=$pkglibdir
    pkg_control=$sharedir/extension/pgcrypto.control
fi
if [[ -z $pkg_lib || -z $pkg_control ]]; then
    fail "could not determine the package's pgcrypto library/control paths"
fi
pkg_ext=${pkg_control%/pgcrypto.control}

required_files=(
    "$pkg_lib/pgcrypto.so"
    "$pkg_ext/pgcrypto.control"
    "$pkg_ext/pgcrypto--1.3.sql"
    "$pkg_ext/pgcrypto--1.4.sql"
    "$pkg_ext/pgcrypto--2.0.sql"
    "$pkg_ext/pgcrypto--2.1.sql"
    "$pkg_ext/pgcrypto--2.2.sql"
    "$pkg_ext/pgcrypto--2.3.sql"
    "$pkg_ext/pgcrypto--2.4.sql"
    "$pkg_ext/pgcrypto--1.3--1.4.sql"
    "$pkg_ext/pgcrypto--1.4--2.0.sql"
    "$pkg_ext/pgcrypto--2.0--2.1.sql"
    "$pkg_ext/pgcrypto--2.1--2.2.sql"
    "$pkg_ext/pgcrypto--2.2--2.3.sql"
    "$pkg_ext/pgcrypto--2.3--2.4.sql"
)
for required in "${required_files[@]}"; do
    found=0
    for file in "${package_files[@]}"; do
        if [[ $file == "$required" ]]; then
            found=1
            break
        fi
    done
    [[ $found -eq 1 ]] || fail "package is missing $required"
done

system_lib=$pkglibdir/pgcrypto.so
system_ext=$sharedir/extension
# On an RPM-based server these are usually equal; on Ubuntu with a PGDG-layout
# .rpm they differ and a temporary bridge is needed.
bridge=0
if [[ $pkg_lib != "$pkglibdir" || $pkg_ext != "$sharedir/extension" ]]; then
    bridge=1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/pgcrypto-package-upgrade.XXXXXX")
data=$tmp/data
socket=$tmp/socket
log=$tmp/postgres.log
fixtures=$tmp/fixtures
db=pgcrypto_package_upgrade
default_db=pgcrypto_package_contrib_default
paths_db=pgcrypto_package_paths
port=${PGCRYPTO_TEST_PORT:-55434}
cluster_running=0
bridge_active=0
bridge_had_backup=0
bridge_backup=$tmp/system-pgcrypto.tar
bridge_links=()

mkdir -p "$socket" "$fixtures"
for fixture in \
    lifecycle-control.bin \
    lifecycle-control.pub.gpg \
    lifecycle-control.sec.gpg \
    rsa2048.pub.gpg \
    rsa2048.sec.gpg; do
    [[ -f $root/tests/keys/$fixture ]] ||
        fail "missing test fixture $root/tests/keys/$fixture"
    cp "$root/tests/keys/$fixture" "$fixtures/$fixture"
done
for fixture in \
    ed25519-x25519-v6.pub.gpg \
    ed25519-x25519-v6.sec.gpg \
    ed25519-x25519-v6-protected.pub.gpg \
    ed25519-x25519-v6-protected.sec.gpg \
    ed448-x448-v6.pub.gpg \
    ed448-x448-v6.sec.gpg \
    signed-ed25519-v6.msg \
    detached-ed25519-v6.sig \
    encrypted-ed25519-x25519-v6.msg \
    encrypted-ed25519-x25519-v6-protected.msg \
    encrypted-ed25519-x25519-v6-text.msg \
    encrypted-ed448-x448-v6.msg \
    message.txt; do
    [[ -f $root/tests/v6/generated/$fixture ]] ||
        fail "missing test fixture $root/tests/v6/generated/$fixture"
    cp "$root/tests/v6/generated/$fixture" "$fixtures/$fixture"
done
rfc9580_a9=$root/tests/v6/rfc9580/rfc9580-a9-eax.asc
[[ -f $rfc9580_a9 ]] || fail "missing test fixture $rfc9580_a9"
dearmor_to_file "$rfc9580_a9" "$fixtures/rfc9580-a9-eax.msg"
if [[ $EUID -eq 0 ]]; then
    chown -R postgres:postgres "$tmp"
fi

stop_cluster() {
    if [[ $cluster_running -eq 1 ]]; then
        "${pg_run[@]}" "$bindir/pg_ctl" -D "$data" -m fast -w stop >/dev/null 2>&1 || true
        cluster_running=0
    fi
}

cleanup_bridge() {
    if [[ $bridge_active -eq 1 ]]; then
        local link
        for link in "${bridge_links[@]}"; do
            "${sudo[@]}" rm -f "$link" || true
        done
        bridge_links=()
        if [[ $bridge_had_backup -eq 1 ]]; then
            "${sudo[@]}" tar -C / -xf "$bridge_backup" || true
        fi
        bridge_active=0
    fi
}

cleanup() {
    stop_cluster
    cleanup_bridge
    rm -rf "$tmp"
}
trap cleanup EXIT

start_cluster() {
    "${pg_run[@]}" "$bindir/pg_ctl" -D "$data" \
        -o "-k $socket -p $port -c listen_addresses=''" \
        -l "$log" -w start >/dev/null
    cluster_running=1
}

psql_run() {
    PGHOST="$socket" PGPORT="$port" PGUSER=postgres \
        "$bindir/psql" -X -q -v ON_ERROR_STOP=1 "$@"
}

owner_of() {
    local file=$1
    if [[ $manager == deb ]]; then
        dpkg-query -S "$file" 2>/dev/null | awk -F: '{print $1}' || true
    else
        "${sudo[@]}" rpm -qf --qf '%{NAME}\n' "$file" 2>/dev/null || true
    fi
}

check_owner() {
    local file=$1
    if [[ ! -e $file ]]; then
        fail "installed file is missing: $file"
    fi
    if ! owner_of "$file" | grep -Fqx "$package_name"; then
        fail "$file is not owned by $package_name"
    fi
}

check_removed() {
    local file=$1
    if [[ -e $file || -L $file ]]; then
        fail "uninstall left $file behind"
    fi
}

sync_bridge() {
    local link file
    for link in "${bridge_links[@]}"; do
        "${sudo[@]}" rm -f "$link"
    done
    bridge_links=()
    "${sudo[@]}" mkdir -p "$system_ext" "$pkglibdir"
    shopt -s nullglob
    for file in "$pkg_ext"/pgcrypto*; do
        [[ -f $file ]] || continue
        link="$system_ext/$(basename -- "$file")"
        "${sudo[@]}" ln -sfn "$file" "$link"
        bridge_links+=("$link")
    done
    shopt -u nullglob
    "${sudo[@]}" ln -sfn "$pkg_lib/pgcrypto.so" "$system_lib"
    bridge_links+=("$system_lib")
}

# Back up and remove existing system-wide pgcrypto files before bridging an
# RPM package whose install paths differ from pg_config's directories.
if [[ $bridge -eq 1 ]]; then
    existing=()
    if [[ -e $system_lib || -L $system_lib ]]; then
        existing+=("${system_lib#/}")
    fi
    shopt -s nullglob
    for file in "$system_ext"/pgcrypto*; do
        existing+=("${file#/}")
    done
    shopt -u nullglob
    if [[ ${#existing[@]} -gt 0 ]]; then
        "${sudo[@]}" tar -C / -cf "$bridge_backup" "${existing[@]}"
        bridge_had_backup=1
        for path in "${existing[@]}"; do
            "${sudo[@]}" rm -f "/$path"
        done
    fi
    bridge_active=1
fi

# Optional: stage the distro/contrib pgcrypto files at the package's install
# paths before installing, so the package overrides contrib-owned files and
# the extension at 1.3 is created by contrib rather than by a Rust package.
if [[ -n ${PGCRYPTO_CONTRIB_ROOT:-} ]]; then
    contrib=${PGCRYPTO_CONTRIB_ROOT%/}
    contrib_lib="$contrib$pkglibdir/pgcrypto.so"
    contrib_control="$contrib$sharedir/extension/pgcrypto.control"
    contrib_13="$contrib$sharedir/extension/pgcrypto--1.3.sql"
    for file in "$contrib_lib" "$contrib_control" "$contrib_13"; do
        [[ -f $file ]] || {
            echo "error: missing contrib file: $file" >&2
            exit 1
        }
    done
    if ! grep -q "'pg_digest'" "$contrib_13"; then
        echo "error: $contrib_13 is not contrib's script" >&2
        echo "       extract the distro postgresql package and point PGCRYPTO_CONTRIB_ROOT at it" >&2
        exit 1
    fi
    "${sudo[@]}" install -d -m 0755 "$pkg_lib" "$pkg_ext"
    "${sudo[@]}" rm -f "$pkg_ext"/pgcrypto.control "$pkg_ext"/pgcrypto--*.sql
    "${sudo[@]}" install -m 0755 "$contrib_lib" "$pkg_lib/pgcrypto.so"
    "${sudo[@]}" install -m 0644 "$contrib_control" "$pkg_ext/pgcrypto.control"
    shopt -s nullglob
    for script in "$contrib$sharedir/extension"/pgcrypto--*.sql; do
        "${sudo[@]}" install -m 0644 "$script" "$pkg_ext/$(basename -- "$script")"
    done
    shopt -u nullglob
elif [[ $bridge -eq 1 ]]; then
    for file in "$system_lib" "$system_ext/pgcrypto.control" "$system_ext/pgcrypto--1.3.sql"; do
        [[ -f $file ]] || fail "missing $file; install PostgreSQL contrib pgcrypto or set PGCRYPTO_CONTRIB_ROOT"
    done
    if ! grep -q "'pg_digest'" "$system_ext/pgcrypto--1.3.sql"; then
        fail "$system_ext/pgcrypto--1.3.sql is not contrib's script; install distro contrib pgcrypto or set PGCRYPTO_CONTRIB_ROOT"
    fi
    "${sudo[@]}" install -d -m 0755 "$pkg_lib" "$pkg_ext"
    "${sudo[@]}" rm -f "$pkg_ext"/pgcrypto.control "$pkg_ext"/pgcrypto--*.sql
    "${sudo[@]}" install -m 0755 "$system_lib" "$pkg_lib/pgcrypto.so"
    "${sudo[@]}" install -m 0644 "$system_ext/pgcrypto.control" "$pkg_ext/pgcrypto.control"
    shopt -s nullglob
    for script in "$system_ext"/pgcrypto--*.sql; do
        "${sudo[@]}" install -m 0644 "$script" "$pkg_ext/$(basename -- "$script")"
    done
    shopt -u nullglob
fi

if [[ $bridge -eq 1 ]]; then
    sync_bridge
fi

[[ -f "$system_ext/pgcrypto.control" ]] ||
    fail "missing $system_ext/pgcrypto.control; install PostgreSQL contrib pgcrypto or set PGCRYPTO_CONTRIB_ROOT"
[[ -f "$system_ext/pgcrypto--1.3.sql" ]] ||
    fail "missing $system_ext/pgcrypto--1.3.sql; install PostgreSQL contrib pgcrypto or set PGCRYPTO_CONTRIB_ROOT"
if ! grep -q "'pg_digest'" "$system_ext/pgcrypto--1.3.sql"; then
    fail "$system_ext/pgcrypto--1.3.sql is not contrib's script; install distro contrib pgcrypto or set PGCRYPTO_CONTRIB_ROOT"
fi
contrib_default_version=$(sed -n \
    "s/^default_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" \
    "$pkg_control")
[[ -n $contrib_default_version ]] ||
    fail "could not read contrib's default_version from $pkg_control"

echo "creating a SQL 1.3 cluster with $($pg_config --version)"
"${pg_run[@]}" "$bindir/initdb" -D "$data" -A trust -U postgres --no-locale --encoding=UTF8 >/dev/null
start_cluster
psql_run -d postgres -c "CREATE DATABASE $db" >/dev/null
if [[ $contrib_default_version != 1.3 ]]; then
    psql_run -d postgres -c "CREATE DATABASE $default_db" >/dev/null
fi
psql_run -d "$db" <<'SQL'
CREATE EXTENSION pgcrypto VERSION '1.3';

DO $check$
DECLARE
    version text;
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version <> '1.3' THEN
        RAISE EXCEPTION 'expected SQL 1.3 before packaging, got %', version;
    END IF;
END
$check$;

CREATE TABLE package_state AS
SELECT pgp_sym_encrypt_bytea(convert_to('package upgrade payload', 'UTF8'), 'package-pw') AS ciphertext,
       digest(convert_to('package upgrade payload', 'UTF8'), 'sha256') AS digest;
SQL
if [[ $contrib_default_version != 1.3 ]]; then
    psql_run -d "$default_db" -v expected_version="$contrib_default_version" <<'SQL'
SELECT set_config('app.expected_version', :'expected_version', false);
CREATE EXTENSION pgcrypto;

DO $check$
DECLARE
    version text;
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version <> current_setting('app.expected_version', true) THEN
        RAISE EXCEPTION 'expected contrib default SQL %, got %',
            current_setting('app.expected_version', true), version;
    END IF;
    IF fips_mode() THEN
        RAISE EXCEPTION 'fips_mode() unexpectedly true without OpenSSL';
    END IF;
END
$check$;

CREATE TABLE package_state AS
SELECT pgp_sym_encrypt_bytea(convert_to('package default payload', 'UTF8'), 'package-pw') AS ciphertext,
       digest(convert_to('package default payload', 'UTF8'), 'sha256') AS digest;
SQL
fi

stop_cluster
echo "installing $package_name $package_version"
case $manager in
deb)
    "${sudo[@]}" env DEBIAN_FRONTEND=noninteractive dpkg -i "$package" >/dev/null
    installed_version=$(dpkg-query -W -f='${Version}' "$package_name")
    installed_status=$(dpkg-query -W -f='${Status}' "$package_name")
    [[ $installed_version == "$package_version" ]] ||
        fail "installed version is $installed_version, expected $package_version"
    [[ $installed_status == "install ok installed" ]] ||
        fail "package state is '$installed_status'"
    ;;
rpm)
    "${sudo[@]}" rpm -Uvh --replacefiles --replacepkgs --nodeps "$package" >/dev/null
    installed_version=$("${sudo[@]}" rpm -q --qf '%{VERSION}-%{RELEASE}' "$package_name" 2>/dev/null || true)
    [[ $installed_version == "$package_version" ]] ||
        fail "installed version is '${installed_version:-missing}', expected $package_version"
    ;;
esac

if [[ $bridge -eq 1 ]]; then
    sync_bridge
fi

for file in "${package_files[@]}"; do
    check_owner "$file"
done

start_cluster
echo "checking contrib function compatibility after package takeover"
psql_run -d "$db" -v fixture_root="$fixtures" <<'SQL'
SELECT set_config('app.fixture_root', :'fixture_root', false);

DO $check$
DECLARE
    payload bytea := convert_to('package compat payload', 'UTF8');
    text_payload text := 'package compat text';
    digest_expected bytea := decode('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'hex');
    key bytea := convert_to('0123456789abcdef', 'UTF8');
    iv bytea := decode('00112233445566778899aabbccddeeff', 'hex');
    pub bytea := pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.pub.gpg');
    sec bytea := pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.sec.gpg');
    old_state record;
    ct bytea;
    key_id text;
    header_key text;
    header_value text;
    version text;
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version <> '1.3' THEN
        RAISE EXCEPTION 'expected SQL 1.3 during takeover check, got %', version;
    END IF;

    SELECT * INTO old_state FROM package_state;
    IF pgp_sym_decrypt_bytea(old_state.ciphertext, 'package-pw') <>
        convert_to('package upgrade payload', 'UTF8') THEN
        RAISE EXCEPTION 'old symmetric ciphertext did not decrypt after package takeover';
    END IF;
    IF old_state.digest <> digest(convert_to('package upgrade payload', 'UTF8'), 'sha256') THEN
        RAISE EXCEPTION 'digest stored before package takeover changed';
    END IF;
    IF digest('abc', 'sha256') <> digest_expected OR
        digest(convert_to('abc', 'UTF8'), 'sha256') <> digest_expected THEN
        RAISE EXCEPTION 'contrib digest compatibility symbol failed';
    END IF;
    IF hmac(text_payload, 'key', 'sha256') <>
        hmac(convert_to(text_payload, 'UTF8'), convert_to('key', 'UTF8'), 'sha256') THEN
        RAISE EXCEPTION 'contrib hmac compatibility symbol failed';
    END IF;
    IF crypt('package-pw', gen_salt('bf', 4)) NOT LIKE '$2%' OR
        crypt('package-pw', gen_salt('md5')) NOT LIKE '$1$%' THEN
        RAISE EXCEPTION 'contrib crypt/gen_salt compatibility symbols failed';
    END IF;
    IF encrypt(payload, key, 'aes-cbc') IS NULL OR
        decrypt(encrypt(payload, key, 'aes-cbc'), key, 'aes-cbc') <> payload OR
        decrypt_iv(encrypt_iv(payload, key, iv, 'aes-cbc'), key, iv, 'aes-cbc') <> payload THEN
        RAISE EXCEPTION 'contrib cipher compatibility symbols failed';
    END IF;
    IF dearmor(armor(payload)) <> payload THEN
        RAISE EXCEPTION 'contrib armor/dearmor compatibility symbols failed';
    END IF;
    SELECT h.key, h.value INTO header_key, header_value
      FROM pgp_armor_headers(armor(payload, ARRAY['Comment'], ARRAY['compat'])) AS h
     WHERE h.key = 'Comment';
    IF header_value IS DISTINCT FROM 'compat' THEN
        RAISE EXCEPTION 'contrib armor headers compatibility symbols failed';
    END IF;
    key_id := pgp_key_id(pub);
    IF key_id <> '80D0F0E1A2F8AC9D' THEN
        RAISE EXCEPTION 'contrib pgp_key_id compatibility symbol returned %', key_id;
    END IF;
    IF octet_length(gen_random_bytes(16)) <> 16 OR gen_random_uuid() IS NULL THEN
        RAISE EXCEPTION 'contrib random compatibility symbols failed';
    END IF;

    ct := pgp_sym_encrypt(text_payload, 'package-pw');
    IF pgp_sym_decrypt(ct, 'package-pw') <> text_payload THEN
        RAISE EXCEPTION 'contrib pgp_sym_encrypt/decrypt text symbols failed';
    END IF;
    ct := pgp_sym_encrypt(text_payload, 'package-pw', 'cipher-algo=aes256');
    IF pgp_sym_decrypt(ct, 'package-pw', '') <> text_payload THEN
        RAISE EXCEPTION 'contrib symmetric text options symbols failed';
    END IF;
    ct := pgp_sym_encrypt_bytea(payload, 'package-pw');
    IF pgp_sym_decrypt_bytea(ct, 'package-pw') <> payload THEN
        RAISE EXCEPTION 'contrib pgp_sym_encrypt/decrypt bytea symbols failed';
    END IF;
    ct := pgp_sym_encrypt_bytea(payload, 'package-pw', 'cipher-algo=aes256');
    IF pgp_sym_decrypt_bytea(ct, 'package-pw', '') <> payload THEN
        RAISE EXCEPTION 'contrib symmetric bytea options symbols failed';
    END IF;

    ct := pgp_pub_encrypt(text_payload, pub);
    IF pgp_pub_decrypt(ct, sec) <> text_payload OR
        pgp_pub_decrypt(ct, sec, '') <> text_payload OR
        pgp_pub_decrypt(ct, sec, '', '') <> text_payload THEN
        RAISE EXCEPTION 'contrib pgp_pub_encrypt/decrypt text symbols failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(payload, pub);
    IF pgp_pub_decrypt_bytea(ct, sec) <> payload OR
        pgp_pub_decrypt_bytea(ct, sec, '') <> payload OR
        pgp_pub_decrypt_bytea(ct, sec, '', '') <> payload THEN
        RAISE EXCEPTION 'contrib pgp_pub_encrypt/decrypt bytea symbols failed';
    END IF;
    ct := pgp_pub_encrypt(text_payload, pub, 'cipher-algo=aes256');
    IF pgp_pub_decrypt(ct, sec, '', '') <> text_payload THEN
        RAISE EXCEPTION 'contrib pgp_pub_encrypt text options symbols failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(payload, pub, 'cipher-algo=aes256');
    IF pgp_pub_decrypt_bytea(ct, sec, '', '') <> payload THEN
        RAISE EXCEPTION 'contrib pgp_pub_encrypt bytea options symbols failed';
    END IF;
END
$check$;
SQL
if [[ $contrib_default_version != 1.3 ]]; then
    psql_run -d "$default_db" <<'SQL'
DO $check$
DECLARE
    old_state record;
BEGIN
    SELECT * INTO old_state FROM package_state;
    IF fips_mode() THEN
        RAISE EXCEPTION 'fips_mode() unexpectedly true after package takeover';
    END IF;
    IF pgp_sym_decrypt_bytea(old_state.ciphertext, 'package-pw') <>
        convert_to('package default payload', 'UTF8') THEN
        RAISE EXCEPTION 'default contrib database ciphertext did not decrypt after package takeover';
    END IF;
END
$check$;
SQL
fi

echo "upgrading SQL 1.3 -> 2.4 with the packaged extension"
psql_run -d "$db" -v fixture_root="$fixtures" <<'SQL'
ALTER EXTENSION pgcrypto UPDATE TO '2.4';

SELECT set_config('app.fixture_root', :'fixture_root', false);

DO $check$
DECLARE
    version text;
    functions integer;
    old_state record;
    payload bytea := convert_to('package upgrade payload', 'UTF8');
    verified bytea;
    is_trusted boolean;
    is_valid boolean;
    all_valid_status boolean;
    status text;
    can_sign boolean;
    signed bytea;
    v6_detached boolean;
    ct bytea;
    hello bytea := convert_to('Hello, world!', 'UTF8');
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version <> '2.4' THEN
        RAISE EXCEPTION 'expected SQL 2.4 after upgrade, got %', version;
    END IF;

    SELECT count(*) INTO functions
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto');
    IF functions <> 62 THEN
        RAISE EXCEPTION 'expected 62 functions after upgrade, got %', functions;
    END IF;

    SELECT * INTO old_state FROM package_state;
    IF pgp_sym_decrypt_bytea(old_state.ciphertext, 'package-pw') <> payload THEN
        RAISE EXCEPTION 'old symmetric ciphertext did not decrypt after package upgrade';
    END IF;
    IF old_state.digest <> digest(payload, 'sha256') THEN
        RAISE EXCEPTION 'digest stored before the package upgrade changed';
    END IF;

    verified := pgp_verify_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.bin'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
        timestamptz '2025-01-01 01:00:00+00',
        ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']);
    IF verified <> convert_to(E'lifecycle payload lifecycle-control\n', 'UTF8') THEN
        RAISE EXCEPTION 'packaged verify API returned the wrong payload';
    END IF;

    SELECT s.trusted, s.valid, s.status, s.can_sign
      INTO is_trusted, is_valid, status, can_sign
      FROM pgp_key_status(
          pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
          timestamptz '2025-01-01 01:00:00+00',
          ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']) s
     WHERE NOT s.is_subkey;
    IF NOT is_trusted OR NOT is_valid OR status <> 'valid' OR NOT can_sign THEN
        RAISE EXCEPTION 'packaged pgp_key_status returned an unexpected row';
    END IF;

    IF pgp_key_id(pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'))
        <> 'EF17768708971326' THEN
        RAISE EXCEPTION 'packaged pgp_key_id returned an unexpected key ID';
    END IF;

    SELECT count(*), max(CASE WHEN NOT s.is_subkey THEN s.fingerprint END),
           bool_and(s.valid), bool_and(s.status = 'valid'), bool_and(s.trusted)
      INTO functions, version, is_valid, all_valid_status, is_trusted
      FROM pgp_key_status(
          pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
          timestamptz '2026-01-01 00:00:00+00',
          ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']) s;
    IF functions <> 2 OR version <> 'D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D'
        OR NOT is_valid OR NOT all_valid_status OR NOT is_trusted THEN
        RAISE EXCEPTION 'packaged pgp_key_status returned unexpected rows';
    END IF;

    verified := pgp_verify_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') || '/signed-ed25519-v6.msg'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
        timestamptz '2026-01-01 00:00:00+00',
        ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
    IF verified <> pg_read_binary_file(current_setting('app.fixture_root') || '/message.txt') THEN
        RAISE EXCEPTION 'packaged unified V6 message verification returned the wrong payload';
    END IF;
    v6_detached := pgp_verify_detached_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') || '/message.txt'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/detached-ed25519-v6.sig'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
        timestamptz '2026-01-01 00:00:00+00',
        ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
    IF NOT v6_detached THEN
        RAISE EXCEPTION 'packaged unified V6 detached verification failed';
    END IF;

    signed := pgp_sign_bytea(
        'package v6 smoke'::bytea,
        pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.sec.gpg'),
        '', '',
        timestamptz '2026-01-01 00:00:00+00');
    IF pgp_verify_bytea(
        signed,
        pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
        now() + interval '1 hour',
        ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D'])
        <> 'package v6 smoke'::bytea THEN
        RAISE EXCEPTION 'packaged unified V6 signing round-trip failed';
    END IF;
    signed := pgp_sign_detached_bytea(
        'package v6 protected detached'::bytea,
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6-protected.sec.gpg'),
        'secret', '',
        timestamptz '2026-01-01 00:00:00+00');
    IF NOT pgp_verify_detached_bytea(
        'package v6 protected detached'::bytea,
        signed,
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6-protected.pub.gpg'),
        now() + interval '1 hour',
        ARRAY['0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA']) THEN
        RAISE EXCEPTION 'packaged unified protected V6 detached signing failed';
    END IF;

    IF pgp_pub_decrypt_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/encrypted-ed25519-x25519-v6.msg'),
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6.sec.gpg'))
        <> convert_to(E'pgcrypto RFC 9580 v6 encrypted fixture\n', 'UTF8') THEN
        RAISE EXCEPTION 'packaged unified V6 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/encrypted-ed25519-x25519-v6-protected.msg'),
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6-protected.sec.gpg'),
        'secret')
        <> convert_to(E'pgcrypto RFC 9580 v6 protected-key fixture\n', 'UTF8') THEN
        RAISE EXCEPTION 'packaged unified protected V6 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/encrypted-ed448-x448-v6.msg'),
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed448-x448-v6.sec.gpg'))
        <> convert_to(E'pgcrypto RFC 9580 v6 Ed448+X448 fixture\n', 'UTF8') THEN
        RAISE EXCEPTION 'packaged unified Ed448/X448 V6 fixture decrypt failed';
    END IF;
    IF pgp_pub_decrypt(
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/encrypted-ed25519-x25519-v6-text.msg'),
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6.sec.gpg')) <> E'Hello, world!\n' THEN
        RAISE EXCEPTION 'packaged unified V6 text literal decrypt failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(
        'package v6 encrypted'::bytea,
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6.pub.gpg'));
    IF get_byte(ct, 2) <> 6 OR pgp_pub_decrypt_bytea(
        ct,
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/ed25519-x25519-v6.sec.gpg')) <> 'package v6 encrypted'::bytea THEN
        RAISE EXCEPTION 'packaged unified V6 public-key encryption round-trip failed';
    END IF;
    IF pgp_sym_decrypt_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') ||
            '/rfc9580-a9-eax.msg'), 'password') <> hello THEN
        RAISE EXCEPTION 'packaged unified RFC 9580 A.9 symmetric decrypt failed';
    END IF;
    ct := pgp_sym_encrypt_bytea(payload, 'package-v4-pw');
    IF pgp_sym_decrypt_bytea(ct, 'package-v4-pw') <> payload THEN
        RAISE EXCEPTION 'packaged V4 symmetric round-trip failed';
    END IF;
    ct := pgp_pub_encrypt_bytea(
        payload,
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.pub.gpg'));
    IF pgp_pub_decrypt_bytea(
        ct,
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.sec.gpg'))
        <> payload THEN
        RAISE EXCEPTION 'packaged V4 public-key round-trip failed';
    END IF;

    signed := pgp_sign_bytea(
        'package smoke'::bytea,
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.sec.gpg'),
        '', '', now());
    IF pgp_verify_bytea(
        signed,
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.pub.gpg'),
        now() + interval '1 minute',
        ARRAY['24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9']) <> 'package smoke'::bytea THEN
        RAISE EXCEPTION 'packaged sign/verify round-trip failed';
    END IF;
END
$check$;

DO $check$
DECLARE
    msg text;
    state text;
BEGIN
    BEGIN
        PERFORM pgp_verify_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.bin'),
            pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
            timestamptz '2025-01-01 01:00:00+00',
            ARRAY['not-a-fingerprint']);
        RAISE EXCEPTION 'expected malformed-anchor error';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '22023' OR msg <> 'Malformed trust anchor "not-a-fingerprint"' THEN
            RAISE EXCEPTION 'unexpected malformed-anchor error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_verify_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.bin'),
            pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
            timestamptz '2025-01-01 01:00:00+00',
            ARRAY[]::text[]);
        RAISE EXCEPTION 'expected untrusted-key error';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Key is not trusted' THEN
            RAISE EXCEPTION 'unexpected untrusted-key error %: %', state, msg;
        END IF;
    END;
    BEGIN
        PERFORM pgp_pub_decrypt_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/encrypted-ed25519-x25519-v6-protected.msg'),
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6-protected.sec.gpg'),
            'wrong');
        RAISE EXCEPTION 'expected protected V6 wrong-password error';
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
        IF state <> '39000' OR msg <> 'Wrong password for secret key' THEN
            RAISE EXCEPTION 'unexpected protected V6 wrong-password error %: %', state, msg;
        END IF;
    END;
END
$check$;
SQL
if [[ $contrib_default_version != 1.3 ]]; then
    psql_run -d "$default_db" <<'SQL'
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
DO $check$
DECLARE
    version text;
    old_state record;
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version <> '2.4' THEN
        RAISE EXCEPTION 'expected SQL 2.4 after contrib default upgrade, got %', version;
    END IF;
    IF fips_mode() THEN
        RAISE EXCEPTION 'fips_mode() unexpectedly true after upgrade';
    END IF;
    SELECT * INTO old_state FROM package_state;
    IF pgp_sym_decrypt_bytea(old_state.ciphertext, 'package-pw') <>
        convert_to('package default payload', 'UTF8') THEN
        RAISE EXCEPTION 'default contrib database ciphertext did not decrypt after upgrade';
    END IF;
    IF old_state.digest <> digest(convert_to('package default payload', 'UTF8'), 'sha256') THEN
        RAISE EXCEPTION 'default contrib database digest changed after upgrade';
    END IF;
END
$check$;
SQL
fi

# Exercise fresh 2.4 and direct upgrades through the frozen 2.3/2.4 scripts
# using the package-installed scripts.
psql_run -d postgres -c "CREATE DATABASE $paths_db" >/dev/null
echo "checking fresh 2.4 and direct 1.4/2.0/2.1/2.2/2.3 -> 2.4 upgrades with the packaged extension"
psql_run -d "$paths_db" -v fixture_root="$fixtures" <<'SQL'
CREATE FUNCTION pg_temp.assert_extension(
    expected_version text, expected_functions integer, expect_key_status boolean,
    expect_unified boolean
) RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    version text;
    functions integer;
    expected_key_status integer := CASE WHEN expect_key_status THEN 1 ELSE 0 END;
    key_status integer;
    v6_functions integer;
    id_src text;
    status_src text;
    verify_src text;
    sign_src text;
    pub_encrypt_src text;
    pub_decrypt_src text;
    sym_decrypt_src text;
    sym_encrypt_src text;
    unified_functions integer;
    expected_unified_functions integer := CASE WHEN expect_unified THEN 24 ELSE 0 END;
    expected_id text := CASE WHEN expect_unified
        THEN 'pgp_key_id_unified_wrapper' ELSE 'pgp_key_id_wrapper' END;
    expected_status text := CASE WHEN expect_unified
        THEN 'pgp_key_status_unified_wrapper' ELSE 'pgp_key_status_wrapper' END;
    expected_verify text := CASE WHEN expect_unified
        THEN 'pgp_verify_bytea_unified_at_wrapper'
        ELSE 'pgp_verify_bytea_at_wrapper' END;
    expected_sign text := CASE WHEN expect_unified
        THEN 'pgp_sign_bytea_unified_at_wrapper'
        ELSE 'pgp_sign_bytea_at_wrapper' END;
    expected_pub_encrypt text := CASE WHEN expect_unified
        THEN 'pgp_pub_encrypt_bytea_unified_wrapper'
        ELSE 'pgp_pub_encrypt_bytea_wrapper' END;
    expected_pub_decrypt text := CASE WHEN expect_unified
        THEN 'pgp_pub_decrypt_bytea_options_unified_wrapper'
        ELSE 'pgp_pub_decrypt_bytea_options_wrapper' END;
    expected_sym_decrypt text := CASE WHEN expect_unified
        THEN 'pgp_sym_decrypt_bytea_options_unified_wrapper'
        ELSE 'pgp_sym_decrypt_bytea_options_wrapper' END;
    verified bytea;
    signed bytea;
    detached boolean;
    ct bytea;
    hello bytea := convert_to('Hello, world!', 'UTF8');
    msg text;
    state text;
BEGIN
    SELECT extversion INTO version FROM pg_extension WHERE extname = 'pgcrypto';
    IF version IS DISTINCT FROM expected_version THEN
        RAISE EXCEPTION 'expected SQL %, got %', expected_version, version;
    END IF;

    SELECT count(*) INTO functions
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto');
    IF functions <> expected_functions THEN
        RAISE EXCEPTION 'SQL % has % functions, expected %', expected_version, functions, expected_functions;
    END IF;

    SELECT count(*) INTO key_status
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_key_status';
    IF key_status <> expected_key_status THEN
        RAISE EXCEPTION 'SQL % pgp_key_status count is %, expected %',
            expected_version, key_status, expected_key_status;
    END IF;

    SELECT count(*) INTO v6_functions
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname IN ('pgp_key_id_v6', 'pgp_key_status_v6',
                        'pgp_verify_v6', 'pgp_verify_bytea_v6',
                        'pgp_verify_detached_v6', 'pgp_verify_detached_bytea_v6',
                        'pgp_sign_v6', 'pgp_sign_bytea_v6',
                        'pgp_sign_detached_v6', 'pgp_sign_detached_bytea_v6',
                        'pgp_sym_decrypt_v6', 'pgp_sym_decrypt_bytea_v6',
                        'pgp_pub_encrypt_v6', 'pgp_pub_encrypt_bytea_v6',
                        'pgp_pub_decrypt_v6', 'pgp_pub_decrypt_bytea_v6');
    IF v6_functions <> 0 THEN
        RAISE EXCEPTION 'SQL % has % unexpected _v6 functions',
            expected_version, v6_functions;
    END IF;

    SELECT p.prosrc INTO id_src
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_key_id' AND p.pronargs = 1;
    IF id_src IS DISTINCT FROM expected_id THEN
        RAISE EXCEPTION 'SQL % pgp_key_id is bound to %, expected %',
            expected_version, id_src, expected_id;
    END IF;

    SELECT p.prosrc INTO pub_encrypt_src
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_pub_encrypt_bytea'
      AND pg_get_function_identity_arguments(p.oid) = 'bytea, bytea';
    IF pub_encrypt_src IS DISTINCT FROM expected_pub_encrypt THEN
        RAISE EXCEPTION 'SQL % pgp_pub_encrypt_bytea is bound to %, expected %',
            expected_version, pub_encrypt_src, expected_pub_encrypt;
    END IF;

    SELECT p.prosrc INTO pub_decrypt_src
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_pub_decrypt_bytea'
      AND pg_get_function_identity_arguments(p.oid) =
            'bytea, bytea, text, text';
    IF pub_decrypt_src IS DISTINCT FROM expected_pub_decrypt THEN
        RAISE EXCEPTION 'SQL % pgp_pub_decrypt_bytea(options) is bound to %, expected %',
            expected_version, pub_decrypt_src, expected_pub_decrypt;
    END IF;

    SELECT p.prosrc INTO sym_decrypt_src
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_sym_decrypt_bytea'
      AND pg_get_function_identity_arguments(p.oid) = 'bytea, text, text';
    IF sym_decrypt_src IS DISTINCT FROM expected_sym_decrypt THEN
        RAISE EXCEPTION 'SQL % pgp_sym_decrypt_bytea(options) is bound to %, expected %',
            expected_version, sym_decrypt_src, expected_sym_decrypt;
    END IF;

    SELECT p.prosrc INTO sym_encrypt_src
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.proname = 'pgp_sym_encrypt_bytea'
      AND pg_get_function_identity_arguments(p.oid) = 'bytea, text';
    IF sym_encrypt_src IS DISTINCT FROM 'pgp_sym_encrypt_bytea_wrapper' THEN
        RAISE EXCEPTION 'SQL % pgp_sym_encrypt_bytea is bound to %, expected legacy wrapper',
            expected_version, sym_encrypt_src;
    END IF;

    SELECT count(*) INTO unified_functions
    FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
    WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
      AND d.refclassid = 'pg_extension'::regclass
      AND d.deptype = 'e'
      AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
      AND p.prosrc LIKE '%unified%';
    IF unified_functions <> expected_unified_functions THEN
        RAISE EXCEPTION 'SQL % has % unified bindings, expected %',
            expected_version, unified_functions, expected_unified_functions;
    END IF;

    IF expected_key_status THEN
        SELECT p.prosrc INTO status_src
        FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass
          AND d.deptype = 'e'
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
          AND p.proname = 'pgp_key_status' AND p.pronargs = 3;
        IF status_src IS DISTINCT FROM expected_status THEN
            RAISE EXCEPTION 'SQL % pgp_key_status is bound to %, expected %',
                expected_version, status_src, expected_status;
        END IF;
    END IF;

    IF expected_version IN ('2.2', '2.3', '2.4') THEN
        SELECT p.prosrc INTO verify_src
        FROM pg_proc p
        JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
        WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
          AND d.refclassid = 'pg_extension'::regclass
          AND d.deptype = 'e'
          AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
          AND p.proname = 'pgp_verify_bytea'
          AND p.pronargs = 4;
        IF verify_src IS DISTINCT FROM expected_verify THEN
            RAISE EXCEPTION 'SQL % pgp_verify_bytea(bytea, bytea, timestamptz, text[]) is bound to %, expected %',
                expected_version, verify_src, expected_verify;
        END IF;
    END IF;

    IF expected_version NOT IN ('1.3', '1.4', '2.0') THEN
        IF expected_version <> '2.1' THEN
            SELECT p.prosrc INTO sign_src
            FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass
            WHERE d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto')
              AND d.refclassid = 'pg_extension'::regclass
              AND d.deptype = 'e'
              AND p.pronamespace = (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')
              AND p.proname = 'pgp_sign_bytea'
              AND pg_get_function_identity_arguments(p.oid) =
                    'bytea, bytea, text, text, timestamp with time zone';
            IF sign_src IS DISTINCT FROM expected_sign THEN
                RAISE EXCEPTION 'SQL % pgp_sign_bytea(bytea, bytea, text, text, timestamptz) is bound to %, expected %',
                    expected_version, sign_src, expected_sign;
            END IF;
        END IF;
    END IF;

    IF NOT expect_unified THEN
        -- Legacy SQL versions must stay strict V4 and reject 64-hex anchors.
        BEGIN
            PERFORM pgp_key_id(pg_read_binary_file(
                current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'));
            RAISE EXCEPTION 'legacy pgp_key_id accepted a V6 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
                RAISE EXCEPTION 'unexpected legacy V6 key-ID error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
        IF expected_key_status THEN
            BEGIN
                PERFORM count(*) FROM pgp_key_status(
                    pg_read_binary_file(current_setting('app.fixture_root') ||
                        '/ed25519-x25519-v6.pub.gpg'),
                    timestamptz '2026-01-01 00:00:00+00',
                    ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']);
                RAISE EXCEPTION 'legacy pgp_key_status accepted a V6 key';
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
                IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
                    RAISE EXCEPTION 'unexpected legacy V6 key-status error at SQL %: % %',
                        expected_version, state, msg;
                END IF;
            END;
            BEGIN
                PERFORM count(*) FROM pgp_key_status(
                    pg_read_binary_file(current_setting('app.fixture_root') ||
                        '/lifecycle-control.pub.gpg'),
                    timestamptz '2025-01-01 01:00:00+00',
                    ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
                RAISE EXCEPTION 'legacy pgp_key_status accepted a 64-hex anchor';
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
                IF state <> '22023' OR
                    msg <> 'Malformed trust anchor "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D"' THEN
                    RAISE EXCEPTION 'unexpected legacy 64-hex anchor error at SQL %: % %',
                        expected_version, state, msg;
                END IF;
            END;
        END IF;
    END IF;

    -- Frozen V4 verification stays in force through SQL 2.3; SQL 2.4
    -- switches the lifecycle-aware overloads to unified V4/V6 verification.
    IF NOT expect_unified THEN
        IF expected_version IN ('2.1', '2.2', '2.3') THEN
            BEGIN
                PERFORM pgp_verify_bytea(
                    pg_read_binary_file(current_setting('app.fixture_root') || '/signed-ed25519-v6.msg'),
                    pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'));
                RAISE EXCEPTION 'frozen pgp_verify_bytea accepted a V6 key';
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
                IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
                    RAISE EXCEPTION 'unexpected frozen V6 verification error at SQL %: % %',
                        expected_version, state, msg;
                END IF;
            END;
        END IF;
        IF expected_version IN ('2.2', '2.3') THEN
            BEGIN
                PERFORM pgp_verify_bytea(
                    pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.bin'),
                    pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
                    timestamptz '2025-01-01 01:00:00+00',
                    ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
                RAISE EXCEPTION 'frozen pgp_verify_bytea accepted a 64-hex anchor';
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
                IF state <> '22023' OR
                    msg <> 'Malformed trust anchor "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D"' THEN
                    RAISE EXCEPTION 'unexpected frozen 64-hex verification anchor error at SQL %: % %',
                        expected_version, state, msg;
                END IF;
            END;
        END IF;
    ELSE
        verified := pgp_verify_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') || '/signed-ed25519-v6.msg'),
            pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
            timestamptz '2026-01-01 00:00:00+00',
            ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
        IF verified <> pg_read_binary_file(current_setting('app.fixture_root') || '/message.txt') THEN
            RAISE EXCEPTION 'unified V6 message verification returned the wrong payload';
        END IF;
        detached := pgp_verify_detached_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') || '/message.txt'),
            pg_read_binary_file(current_setting('app.fixture_root') || '/detached-ed25519-v6.sig'),
            pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
            timestamptz '2026-01-01 00:00:00+00',
            ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
        IF NOT detached THEN
            RAISE EXCEPTION 'unified V6 detached verification failed';
        END IF;
    END IF;

    -- Frozen V4-only signing stays in force through SQL 2.3; SQL 2.4
    -- switches the four lifecycle-aware overloads to unified V4/V6 signing.
    IF expect_unified THEN
        signed := pgp_sign_bytea(
            'package v6 sign'::bytea,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.sec.gpg'),
            ''::text, ''::text,
            timestamptz '2026-01-01 00:00:00+00');
        verified := pgp_verify_bytea(
            signed,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.pub.gpg'),
            now() + interval '1 hour',
            ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']);
        IF verified <> 'package v6 sign'::bytea THEN
            RAISE EXCEPTION 'unified V6 signing returned the wrong payload';
        END IF;
        signed := pgp_sign_detached_bytea(
            'package v6 protected sign'::bytea,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6-protected.sec.gpg'),
            'secret'::text, ''::text,
            timestamptz '2026-01-01 00:00:00+00');
        IF NOT pgp_verify_detached_bytea(
            'package v6 protected sign'::bytea,
            signed,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6-protected.pub.gpg'),
            now() + interval '1 hour',
            ARRAY['0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA']) THEN
            RAISE EXCEPTION 'unified protected V6 detached signing failed';
        END IF;
    ELSIF expected_version = '2.1' THEN
        BEGIN
            PERFORM pgp_sign_bytea(
                'frozen'::bytea,
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6.sec.gpg'));
            RAISE EXCEPTION 'frozen lifecycle-blind pgp_sign_bytea accepted a V6 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
                RAISE EXCEPTION 'unexpected frozen V6 signing error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
    ELSIF expected_version IN ('2.2', '2.3') THEN
        BEGIN
            PERFORM pgp_sign_bytea(
                'frozen'::bytea,
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6.sec.gpg'),
                ''::text, ''::text,
                timestamptz '2026-01-01 00:00:00+00');
            RAISE EXCEPTION 'frozen lifecycle-aware pgp_sign_bytea accepted a V6 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Corrupt key packet' THEN
                RAISE EXCEPTION 'unexpected frozen lifecycle V6 signing error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
    END IF;

    -- V4 symmetric and public-key encryption/decryption stay byte-compatible
    -- in every SQL version.
    ct := pgp_sym_encrypt_bytea(convert_to('package v4 encryption', 'UTF8'), 'package-v4-pw');
    IF pgp_sym_decrypt_bytea(ct, 'package-v4-pw') <>
        convert_to('package v4 encryption', 'UTF8') THEN
        RAISE EXCEPTION 'SQL % V4 symmetric round-trip failed', expected_version;
    END IF;
    ct := pgp_pub_encrypt_bytea(
        convert_to('package v4 encryption', 'UTF8'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.pub.gpg'));
    IF pgp_pub_decrypt_bytea(
        ct,
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.sec.gpg')) <>
        convert_to('package v4 encryption', 'UTF8') THEN
        RAISE EXCEPTION 'SQL % V4 public-key round-trip failed', expected_version;
    END IF;

    -- Frozen SQL versions stay strict V4 for encryption/decryption; SQL 2.4
    -- switches the decryption and public-key encryption overloads to unified
    -- V4/V6 dispatch.
    IF NOT expect_unified THEN
        BEGIN
            PERFORM pgp_pub_encrypt_bytea(
                'frozen'::bytea,
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6.pub.gpg'));
            RAISE EXCEPTION 'frozen pgp_pub_encrypt_bytea accepted a V6 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
                RAISE EXCEPTION 'unexpected frozen V6 public encryption error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
        BEGIN
            PERFORM pgp_pub_decrypt_bytea(
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/encrypted-ed25519-x25519-v6.msg'),
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6.sec.gpg'));
            RAISE EXCEPTION 'frozen pgp_pub_decrypt_bytea accepted a V6 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Only V4 key packets are supported' THEN
                RAISE EXCEPTION 'unexpected frozen V6 public decryption error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
        BEGIN
            PERFORM pgp_sym_decrypt_bytea(
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/rfc9580-a9-eax.msg'),
                'password');
            RAISE EXCEPTION 'frozen pgp_sym_decrypt_bytea accepted a V6 SKESK message';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Wrong key or corrupt data' THEN
                RAISE EXCEPTION 'unexpected frozen V6 symmetric decryption error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
    ELSE
        IF pgp_pub_decrypt_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/encrypted-ed25519-x25519-v6.msg'),
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.sec.gpg')) <>
            convert_to(E'pgcrypto RFC 9580 v6 encrypted fixture\n', 'UTF8') THEN
            RAISE EXCEPTION 'unified V6 fixture decrypt failed';
        END IF;
        IF pgp_pub_decrypt_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/encrypted-ed25519-x25519-v6-protected.msg'),
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6-protected.sec.gpg'),
            'secret') <>
            convert_to(E'pgcrypto RFC 9580 v6 protected-key fixture\n', 'UTF8') THEN
            RAISE EXCEPTION 'unified protected V6 fixture decrypt failed';
        END IF;
        IF pgp_pub_decrypt(
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/encrypted-ed25519-x25519-v6-text.msg'),
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.sec.gpg')) <> E'Hello, world!\n' THEN
            RAISE EXCEPTION 'unified V6 text literal decrypt failed';
        END IF;
        ct := pgp_pub_encrypt_bytea(
            'unified v6 encryption'::bytea,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.pub.gpg'));
        IF get_byte(ct, 2) <> 6 OR pgp_pub_decrypt_bytea(
            ct,
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/ed25519-x25519-v6.sec.gpg')) <> 'unified v6 encryption'::bytea THEN
            RAISE EXCEPTION 'unified V6 public-key encryption round-trip failed';
        END IF;
        IF pgp_sym_decrypt_bytea(
            pg_read_binary_file(current_setting('app.fixture_root') ||
                '/rfc9580-a9-eax.msg'), 'password') <> hello THEN
            RAISE EXCEPTION 'unified RFC 9580 A.9 symmetric decrypt failed';
        END IF;
        BEGIN
            PERFORM pgp_pub_decrypt_bytea(
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/encrypted-ed25519-x25519-v6-protected.msg'),
                pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6-protected.sec.gpg'),
                'wrong');
            RAISE EXCEPTION 'unified protected V6 decrypt accepted a wrong password';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Wrong password for secret key' THEN
                RAISE EXCEPTION 'unexpected unified protected V6 error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
        BEGIN
            PERFORM pgp_pub_encrypt_bytea(
                'v5 key'::bytea,
                set_byte(pg_read_binary_file(current_setting('app.fixture_root') ||
                    '/ed25519-x25519-v6.pub.gpg'), 2, 5));
            RAISE EXCEPTION 'unified V6 encryption accepted a V5 key';
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE;
            IF state <> '39000' OR msg <> 'Only V4 and V6 key packets are supported' THEN
                RAISE EXCEPTION 'unexpected unified V5 key error at SQL %: % %',
                    expected_version, state, msg;
            END IF;
        END;
    END IF;
END
$fn$;

CREATE FUNCTION pg_temp.assert_signing_21() RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    verified bytea;
BEGIN
    verified := pgp_verify_bytea(
        pgp_sign_bytea(
            'package sign'::bytea,
            pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.sec.gpg')),
        pg_read_binary_file(current_setting('app.fixture_root') || '/rsa2048.pub.gpg'));
    IF verified <> 'package sign'::bytea THEN
        RAISE EXCEPTION '2.1 signing round-trip failed';
    END IF;
END
$fn$;

CREATE FUNCTION pg_temp.assert_lifecycle_22() RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    verified bytea;
BEGIN
    verified := pgp_verify_bytea(
        pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.bin'),
        pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
        timestamptz '2025-01-01 01:00:00+00',
        ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']);
    IF verified <> convert_to(E'lifecycle payload lifecycle-control\n', 'UTF8') THEN
        RAISE EXCEPTION '2.2 lifecycle verification failed';
    END IF;
END
$fn$;

CREATE FUNCTION pg_temp.assert_key_status_23() RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    is_trusted boolean;
    is_valid boolean;
    status text;
    can_sign boolean;
BEGIN
    SELECT s.trusted, s.valid, s.status, s.can_sign
      INTO is_trusted, is_valid, status, can_sign
      FROM pgp_key_status(
          pg_read_binary_file(current_setting('app.fixture_root') || '/lifecycle-control.pub.gpg'),
          timestamptz '2025-01-01 01:00:00+00',
          ARRAY['295F44C997A36054D83CEF79F0834C7C7C189CF7']) s
     WHERE NOT s.is_subkey;
    IF NOT is_trusted OR NOT is_valid OR status <> 'valid' OR NOT can_sign THEN
        RAISE EXCEPTION '2.3 key-status introspection returned an unexpected row';
    END IF;
END
$fn$;

CREATE FUNCTION pg_temp.assert_unified_24() RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    key_id text;
    row_count integer;
    primary_fingerprint text;
    all_valid boolean;
    all_valid_status boolean;
    all_trusted boolean;
BEGIN
    key_id := pgp_key_id(
        pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'));
    IF key_id <> 'EF17768708971326' THEN
        RAISE EXCEPTION '2.4 pgp_key_id returned %', key_id;
    END IF;
    SELECT count(*), max(CASE WHEN NOT s.is_subkey THEN s.fingerprint END),
           bool_and(s.valid), bool_and(s.status = 'valid'), bool_and(s.trusted)
      INTO row_count, primary_fingerprint, all_valid, all_valid_status, all_trusted
      FROM pgp_key_status(
          pg_read_binary_file(current_setting('app.fixture_root') || '/ed25519-x25519-v6.pub.gpg'),
          timestamptz '2026-01-01 00:00:00+00',
          ARRAY['D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D']) s;
    IF row_count <> 2
        OR primary_fingerprint <> 'D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D'
        OR NOT all_valid OR NOT all_valid_status OR NOT all_trusted THEN
        RAISE EXCEPTION '2.4 pgp_key_status returned unexpected rows';
    END IF;
END
$fn$;

SELECT set_config('app.fixture_root', :'fixture_root', false);

-- Fresh default install (2.4).
CREATE EXTENSION pgcrypto;
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_signing_21();
SELECT pg_temp.assert_lifecycle_22();
SELECT pg_temp.assert_key_status_23();
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;

-- Direct 2.2 -> 2.3 -> 2.4 upgrade.
CREATE EXTENSION pgcrypto VERSION '2.2';
SELECT pg_temp.assert_extension('2.2', 61, false, false);
SELECT pg_temp.assert_lifecycle_22();
ALTER EXTENSION pgcrypto UPDATE TO '2.3';
SELECT pg_temp.assert_extension('2.3', 62, true, false);
SELECT pg_temp.assert_key_status_23();
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;

-- Direct 2.3 -> 2.4 upgrade.
CREATE EXTENSION pgcrypto VERSION '2.3';
SELECT pg_temp.assert_extension('2.3', 62, true, false);
SELECT pg_temp.assert_key_status_23();
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;

-- Direct 1.4 -> 2.4 upgrade (runs 1.4 -> 2.0 -> 2.1 -> 2.2 -> 2.3 -> 2.4).
CREATE EXTENSION pgcrypto VERSION '1.4';
SELECT pg_temp.assert_extension('1.4', 37, false, false);
DO $check$
BEGIN
    IF fips_mode() THEN
        RAISE EXCEPTION 'fips_mode() unexpectedly true without OpenSSL';
    END IF;
END
$check$;
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_signing_21();
SELECT pg_temp.assert_lifecycle_22();
SELECT pg_temp.assert_key_status_23();
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;

-- Direct 2.1 -> 2.4 upgrade (runs 2.1 -> 2.2 -> 2.3 -> 2.4).
CREATE EXTENSION pgcrypto VERSION '2.1';
SELECT pg_temp.assert_extension('2.1', 53, false, false);
SELECT pg_temp.assert_signing_21();
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_key_status_23();
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;

-- Direct 2.0 -> 2.4 upgrade (runs 2.0 -> 2.1 -> 2.2 -> 2.3 -> 2.4).
CREATE EXTENSION pgcrypto VERSION '2.0';
SELECT pg_temp.assert_extension('2.0', 37, false, false);
DO $check$
DECLARE
    expected text := 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
BEGIN
    IF encode(digest('abc', 'sha256'), 'hex') <> expected THEN
        RAISE EXCEPTION 'digest() failed at SQL 2.0';
    END IF;
END
$check$;
ALTER EXTENSION pgcrypto UPDATE TO '2.4';
SELECT pg_temp.assert_extension('2.4', 62, true, true);
SELECT pg_temp.assert_signing_21();
SELECT pg_temp.assert_lifecycle_22();
SELECT pg_temp.assert_key_status_23();
SELECT pg_temp.assert_unified_24();
DROP EXTENSION pgcrypto;
SQL

if [[ $remove -eq 1 ]]; then
    stop_cluster
    echo "removing $package_name"
    case $manager in
    deb)
        "${sudo[@]}" env DEBIAN_FRONTEND=noninteractive dpkg --purge "$package_name" >/dev/null
        ;;
    rpm)
        "${sudo[@]}" rpm -e "$package_name" >/dev/null
        ;;
    esac
    for file in "${package_files[@]}"; do
        check_removed "$file"
    done
    case $manager in
    deb)
        if dpkg-query -W -f='${Status}' "$package_name" 2>/dev/null |
            grep -q 'install ok installed'; then
            fail "$package_name is still installed after purge"
        fi
        ;;
    rpm)
        if rpm -q "$package_name" >/dev/null 2>&1; then
            fail "$package_name is still installed after rpm -e"
        fi
        ;;
    esac
    if [[ $bridge -eq 1 ]]; then
        cleanup_bridge
    fi
fi

echo "package upgrade verified: $package_name $package_version (contrib takeover, SQL 1.3 -> 2.4 and direct 1.4/2.0/2.1/2.2/2.3/fresh 2.4, 62 functions, old ciphertext and digest preserved$([[ $remove -eq 1 ]] && printf ', clean removal'))"
