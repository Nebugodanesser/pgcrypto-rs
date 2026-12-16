#!/usr/bin/env bash
# Install or remove an aliased copy of the contrib pgcrypto extension.
#
# The alias (`pgcrypto_contrib`) lets the contrib implementation and the Rust
# implementation coexist on one server, which is what the differential test
# harness needs. Both use the same library code; only the extension name and
# module path differ.
#
# Usage:
#   scripts/contrib-alias.sh install [PG_CONFIG]
#   scripts/contrib-alias.sh remove  [PG_CONFIG]
#
# The source files are read from the directories reported by pg_config.  If
# the Rust extension has already replaced them, extract the distro package and
# point PGCRYPTO_CONTRIB_ROOT at the extraction root:
#
#   mkdir -p /tmp/pgcrypto-contrib
#   apt-get download postgresql-17
#   dpkg-deb -x postgresql-17_*.deb /tmp/pgcrypto-contrib
#   PGCRYPTO_CONTRIB_ROOT=/tmp/pgcrypto-contrib scripts/contrib-alias.sh install \
#       /usr/lib/postgresql/17/bin/pg_config
#
# After `install`, run once per test database:
#   CREATE SCHEMA pgcrypto_contrib;
#   CREATE EXTENSION pgcrypto_contrib SCHEMA pgcrypto_contrib;
#
# The alias's default version follows the source control file (1.3 on
# PostgreSQL 15-17, 1.4 on 18-19).
#
# Load the alias library before the Rust one in any session that uses both
# (`LOAD 'pgcrypto_contrib'; LOAD 'pgcrypto';`): each `_PG_init()` defines
# `pgcrypto.builtin_crypto_enabled`, and loading contrib first lets the Rust
# library keep its definition instead of failing to redefine the parameter.
set -euo pipefail

action=${1:-}
pg_config=${2:-${PG_CONFIG:-pg_config}}
alias_name=pgcrypto_contrib

if [[ $action != install && $action != remove ]]; then
    echo "usage: $0 {install|remove} [pg_config]" >&2
    exit 2
fi

pkglibdir=$("$pg_config" --pkglibdir)
sharedir=$("$pg_config" --sharedir)
extdir=$sharedir/extension

# Optional prefix of an extracted distro package (without a trailing slash).
source_root=${PGCRYPTO_CONTRIB_ROOT:-}
source_root=${source_root%/}
src_pkglibdir="$source_root$pkglibdir"
src_extdir="$source_root$extdir"

# Use sudo only when the target directories are not writable by the caller.
if [[ -w $pkglibdir && -w $extdir ]]; then
    sudo=()
else
    sudo=(sudo)
fi

if [[ $action == install ]]; then
    for required in "$src_pkglibdir/pgcrypto.so" "$src_extdir/pgcrypto.control" \
        "$src_extdir/pgcrypto--1.3.sql"; do
        if [[ ! -e $required ]]; then
            echo "missing $required; install the distro postgresql package first" >&2
            echo "or set PGCRYPTO_CONTRIB_ROOT to an extracted package" >&2
            exit 1
        fi
    done

    # The Rust extension installs its own 1.3 script with wrapper symbols.
    # Refuse to build an alias from it: it would load the C library and fail
    # with undefined wrapper symbols.
    if ! grep -q "'pg_digest'" "$src_extdir/pgcrypto--1.3.sql"; then
        echo "error: $src_extdir/pgcrypto--1.3.sql is not contrib's script" >&2
        echo "       extract the distro package and set PGCRYPTO_CONTRIB_ROOT" >&2
        exit 1
    fi

    default_version=$(sed -n \
        "s/^default_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" \
        "$src_extdir/pgcrypto.control")
    if [[ -z $default_version ]]; then
        echo "error: cannot determine the source extension's default version" >&2
        exit 1
    fi
    # Debian/Ubuntu ship only the base 1.3 script plus the 1.3--1.4 upgrade
    # for PostgreSQL 18+, because the SQL is identical apart from fips_mode().
    # PostgreSQL chains the upgrade at CREATE EXTENSION time, so the alias
    # only needs *some* install script, not one named after default_version.
    if [[ ! -f $src_extdir/pgcrypto--$default_version.sql ]] \
        && ! compgen -G "$src_extdir/pgcrypto--*.sql" >/dev/null; then
        echo "error: no install script for the source extension" >&2
        exit 1
    fi

    "${sudo[@]}" install -m 0644 "$src_pkglibdir/pgcrypto.so" \
        "$pkglibdir/$alias_name.so"

    tmp=$(mktemp)
    sed -e "s|^module_pathname = .*|module_pathname = '\$libdir/$alias_name'|" \
        -e "s|^# pgcrypto extension|# contrib pgcrypto alias for differential tests|" \
        "$src_extdir/pgcrypto.control" >"$tmp"
    "${sudo[@]}" install -m 0644 "$tmp" "$extdir/$alias_name.control"
    rm -f "$tmp"

    for script in "$src_extdir"/pgcrypto--*.sql; do
        name=$(basename "$script")
        "${sudo[@]}" install -m 0644 "$script" \
            "$extdir/$alias_name${name#pgcrypto}"
    done

    echo "installed $alias_name (version $default_version); create it with:"
    echo "  CREATE SCHEMA $alias_name;"
    echo "  CREATE EXTENSION $alias_name SCHEMA $alias_name;"
else
    "${sudo[@]}" rm -f "$pkglibdir/$alias_name.so" \
        "$extdir/$alias_name.control" \
        "$extdir/$alias_name"--*.sql
    echo "removed $alias_name files (existing databases keep their catalog entries)"
fi
