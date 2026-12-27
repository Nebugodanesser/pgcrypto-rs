#!/usr/bin/env bash
# Optional third-party RFC 9580 v6 interoperability check using OpenPGP.js
# 6.3.3 against the SQL 2.4 unified V4/V6 API.
#
# The JavaScript driver in tests/v6/interop/ exercises both directions:
#   * OpenPGP.js parses committed V6/RFC keys, verifies SQL 2.4 inline and
#     detached signatures (Ed25519, Ed448, protected keys, signing subkeys,
#     SHA-384 and binary payloads), decrypts SQL 2.4 public-key ciphertexts
#     (AES-128/192/256, compression, protected recipients, Ed448/X448) and
#     decrypts frozen-V4 SQL symmetric ciphertexts.
#   * SQL 2.4 verifies OpenPGP.js signatures with committed and freshly
#     generated V6 Ed25519/Ed448 keys (protected and unprotected), decrypts
#     OpenPGP.js public-key ciphertexts (PKESK v6 + SEIPDv2 with EAX/OCB/GCM
#     and AES-128/256) and v6/v4 SKESK ciphertexts, signs/encrypts with
#     OpenPGP.js-generated keys and cross-checks pgp_key_status fingerprints
#     and capabilities.
#   * OpenPGP.js independently verifies and decrypts RFC 9580 Appendix A.7,
#     A.8 and A.9–A.11 vectors.
#
# Prerequisites:
#   * a running PostgreSQL with the Rust pgcrypto extension installed
#     (extversion 2.4)
#   * Node.js >= 18 and the pinned dependencies:
#       npm ci --prefix tests/v6/interop
#
# Usage:
#   scripts/interop-v6-openpgp.sh [database]
#
# The database is dropped and recreated, then left in place for inspection.
# Honour PGHOST/PGPORT/PGUSER to target another cluster; without PGHOST the
# script connects as the postgres OS user on the local socket.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
interop=$root/tests/v6/interop

command -v node >/dev/null 2>&1 || {
    echo "error: node is required for the OpenPGP.js v6 interoperability check" >&2
    exit 1
}
if [[ ! -d $interop/node_modules/openpgp ]]; then
    echo "error: pinned OpenPGP.js dependencies are not installed; run:" >&2
    echo "  npm ci --prefix tests/v6/interop" >&2
    exit 1
fi

exec node "$interop/openpgp-interop.mjs" "$@"
