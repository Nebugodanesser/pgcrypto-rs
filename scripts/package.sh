#!/usr/bin/env bash
# Build .deb and .rpm packages with cargo pgrx package for one PostgreSQL
# major version.
#
# Usage:
#   scripts/package.sh                         # pg_config from PATH
#   PG_CONFIG=/usr/lib/postgresql/17/bin/pg_config scripts/package.sh
#   scripts/package.sh --pg-config /usr/lib/postgresql/17/bin/pg_config
#
# The packages are written to dist/ by default (override with
# PGCRYPTO_DIST_DIR or --dist-dir).  The Cargo build is a full release build
# (fat LTO) and may take a few minutes on the first run.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
pg_config=${PG_CONFIG:-pg_config}
out_dir=
dist_dir=${PGCRYPTO_DIST_DIR:-$root/dist}

usage() {
    cat <<'EOF'
usage: scripts/package.sh [--pg-config PATH] [--out-dir DIR] [--dist-dir DIR]
EOF
}

while [[ $# -gt 0 ]]; do
    case $1 in
    --pg-config)
        pg_config=${2:?--pg-config needs a path}
        shift 2
        ;;
    --out-dir)
        out_dir=${2:?--out-dir needs a path}
        shift 2
        ;;
    --dist-dir)
        dist_dir=${2:?--dist-dir needs a path}
        shift 2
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

if [[ $pg_config == */* ]]; then
    pg_config=$(cd -- "$(dirname -- "$pg_config")" && pwd)/$(basename -- "$pg_config")
else
    pg_config=$(command -v "$pg_config")
fi
major=$("$pg_config" --version | awk '{print $2}' | cut -d. -f1)
if [[ ! $major =~ ^[0-9]+$ ]]; then
    echo "error: could not determine the PostgreSQL major version from $pg_config" >&2
    exit 1
fi

[[ -n $out_dir ]] || out_dir=$root/target/package/pg$major
# pgrx packages every SQL file it finds in the staging directory; clear stale
# files so a rebuild cannot ship an old script.
rm -rf "$out_dir"
mkdir -p "$out_dir" "$dist_dir"

cd "$root"
cargo pgrx package --pg-config "$pg_config" --out-dir "$out_dir"

shopt -s nullglob
packages=("$out_dir"/*.deb "$out_dir"/*.rpm)
if [[ ${#packages[@]} -eq 0 ]]; then
    echo "error: cargo pgrx package produced no .deb or .rpm in $out_dir" >&2
    exit 1
fi
for package in "${packages[@]}"; do
    cp -f "$package" "$dist_dir/"
    echo "packaged $(basename "$package") -> $dist_dir/"
done
