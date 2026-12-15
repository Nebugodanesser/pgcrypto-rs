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
# After `install`, run once per test database:
#   CREATE SCHEMA pgcrypto_contrib;
#   CREATE EXTENSION pgcrypto_contrib SCHEMA pgcrypto_contrib VERSION '1.4';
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

# Use sudo only when the target directories are not writable by the caller.
if [[ -w $pkglibdir && -w $extdir ]]; then
    sudo=()
else
    sudo=(sudo)
fi

if [[ $action == install ]]; then
    for required in "$pkglibdir/pgcrypto.so" "$extdir/pgcrypto.control" \
        "$extdir/pgcrypto--1.3.sql" "$extdir/pgcrypto--1.3--1.4.sql"; do
        if [[ ! -e $required ]]; then
            echo "missing $required; install the distro postgresql-contrib package first" >&2
            exit 1
        fi
    done

    "${sudo[@]}" install -m 0644 "$pkglibdir/pgcrypto.so" "$pkglibdir/$alias_name.so"

    tmp=$(mktemp)
    sed -e "s|^module_pathname = .*|module_pathname = '\$libdir/$alias_name'|" \
        -e "s|^default_version = .*|default_version = '1.4'|" \
        -e "s|^# pgcrypto extension|# contrib pgcrypto alias for differential tests|" \
        "$extdir/pgcrypto.control" >"$tmp"
    "${sudo[@]}" install -m 0644 "$tmp" "$extdir/$alias_name.control"
    rm -f "$tmp"

    "${sudo[@]}" install -m 0644 "$extdir/pgcrypto--1.3.sql" "$extdir/$alias_name--1.3.sql"
    "${sudo[@]}" install -m 0644 "$extdir/pgcrypto--1.3--1.4.sql" \
        "$extdir/$alias_name--1.3--1.4.sql"

    echo "installed $alias_name; create it with:"
    echo "  CREATE SCHEMA $alias_name;"
    echo "  CREATE EXTENSION $alias_name SCHEMA $alias_name VERSION '1.4';"
else
    "${sudo[@]}" rm -f "$pkglibdir/$alias_name.so" \
        "$extdir/$alias_name.control" \
        "$extdir/$alias_name--1.3.sql" \
        "$extdir/$alias_name--1.3--1.4.sql"
    echo "removed $alias_name files (existing databases keep their catalog entries)"
fi
