#!/usr/bin/env bash
# Install the extension plus the base scripts for the legacy versions.
#
# `cargo pgrx install` writes the generated script for the current default
# version and copies the upgrade scripts from `sql/`, but not the base
# scripts for 1.3, 1.4, 2.0, 2.1, 2.2, 2.3 and 2.4.  They are needed for
# `CREATE EXTENSION pgcrypto VERSION '...'` and for restoring a database that
# pins an older version, so install them next to the generated SQL.
#
# Usage:
#   scripts/install.sh                       # uses pg_config from PATH
#   PG_CONFIG=/usr/lib/postgresql/17/bin/pg_config scripts/install.sh
#   scripts/install.sh --pg-config /usr/lib/postgresql/17/bin/pg_config
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
pg_config=${PG_CONFIG:-pg_config}
sharedir=$("$pg_config" --sharedir)

args=("$@")
if [[ ${#args[@]} -eq 0 ]]; then
    args=(--pg-config "$(command -v "$pg_config")")
fi

"${CARGO:-cargo}" pgrx install "${args[@]}"
install -m 644 \
    "$root/sql/pgcrypto--1.3.sql" \
    "$root/sql/pgcrypto--1.4.sql" \
    "$root/sql/pgcrypto--2.0.sql" \
    "$root/sql/pgcrypto--2.1.sql" \
    "$root/sql/pgcrypto--2.2.sql" \
    "$root/sql/pgcrypto--2.3.sql" \
    "$root/sql/pgcrypto--2.4.sql" \
    "$sharedir/extension/"
echo "installed legacy install scripts into $sharedir/extension"
