#!/usr/bin/env bash
# Differential test for the public-key PGP functions: Rust pgcrypto vs contrib.
#
# Prerequisites:
#   * a running PostgreSQL with the Rust extension installed as `pgcrypto`
#     (run `cargo pgrx install`, not a leftover `cargo pgrx test` build)
#   * the contrib alias installed by scripts/contrib-alias.sh
#   * the key corpus in tests/keys/ (see tests/keys/README.md for how the
#     keys were generated; the protected keys use the password `secret`)
#
# Usage:
#   scripts/differential-pgp-pubkey.sh [database]
#
# Honour PGHOST/PGPORT/PGUSER to target a throwaway cluster.  Exits non-zero
# on any behavioural difference between the two implementations.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
keys=$root/tests/keys
db=${1:-pgcrypto_pgp_pubkey_differential}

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

hex() {
    if [[ ! -f $1 ]]; then
        echo "error: missing key material $1" >&2
        exit 1
    fi
    xxd -p -c 100000 "$1"
}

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

"${psql[@]}" -d "$db" -q \
    -v rsa_pub="$(hex "$keys/rsa2048.pub.gpg")" \
    -v rsa_sec="$(hex "$keys/rsa2048.sec.gpg")" \
    -v rsa_protected_pub="$(hex "$keys/rsa2048-protected.pub.gpg")" \
    -v rsa_protected_sec="$(hex "$keys/rsa2048-protected.sec.gpg")" \
    -v elgamal_pub="$(hex "$keys/elgamal2048.pub.gpg")" \
    -v elgamal_sec="$(hex "$keys/elgamal2048.sec.gpg")" \
    -v elgamal_protected_pub="$(hex "$keys/elgamal2048-protected.pub.gpg")" \
    -v elgamal_protected_sec="$(hex "$keys/elgamal2048-protected.sec.gpg")" \
    -v signonly_pub="$(hex "$keys/signonly.pub.gpg")" \
    -v cv25519_pub="$(hex "$keys/cv25519.pub.gpg")" \
    -v cv25519_sec="$(hex "$keys/cv25519.sec.gpg")" \
    -v nistp256_pub="$(hex "$keys/ecdh-nistp256.pub.gpg")" \
    -v nistp256_sec="$(hex "$keys/ecdh-nistp256.sec.gpg")" \
    -v nistp384_pub="$(hex "$keys/ecdh-nistp384.pub.gpg")" \
    -v nistp384_sec="$(hex "$keys/ecdh-nistp384.sec.gpg")" \
    -v nistp521_pub="$(hex "$keys/ecdh-nistp521.pub.gpg")" \
    -v nistp521_sec="$(hex "$keys/ecdh-nistp521.sec.gpg")" \
    -f "$here/differential-pgp-pubkey.sql"
