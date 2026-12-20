#!/usr/bin/env bash
# Populate the cargo-fuzz seed corpus from the committed signing fixtures.
#
# Usage:
#   scripts/fuzz-seeds.sh [corpus-dir]
#
# The default destination is fuzz/corpus (ignored by git).  Re-running the
# script replaces the generated corpus; it never touches fuzz/artifacts.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
corpus=${1:-"$root/fuzz/corpus"}

rm -rf "$corpus"
mkdir -p \
    "$corpus/verify_message" \
    "$corpus/detached_signature" \
    "$corpus/parse_key_block" \
    "$corpus/key_status"

# Signed messages accepted by pgp_verify*.
cp "$root"/tests/signed/*.bin "$corpus/verify_message/"

# Detached signatures: GnuPG fixtures plus the deterministic lifecycle ones.
cp "$root"/tests/detached/*.sig "$root"/tests/keys/lifecycle-*.sig \
    "$corpus/detached_signature/"

# Every committed key block (public, secret and armored) for the key parser.
for key in "$root"/tests/keys/*.gpg "$root"/tests/keys/*.asc; do
    [ -f "$key" ] || continue
    cp "$key" "$corpus/parse_key_block/$(basename -- "$key")"
done

# key_status inputs encode an arbitrary signed Unix time (8 bytes, little
# endian) followed by a key block.  Seed the lifecycle fixtures around their
# creation, signing, revocation and expiration timestamps.
python3 - "$root" "$corpus/key_status" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
out = Path(sys.argv[2])
timestamps = [
    -1,
    0,
    1_735_689_600 - 1,
    1_735_689_600,
    1_735_689_600 + 3_600 - 1,
    1_735_689_600 + 3_600,
    1_735_689_600 + 7_200 - 1,
    1_735_689_600 + 7_200,
    1_735_689_600 + 10_800,
    1_735_689_600 + 86_400 - 1,
    1_735_689_600 + 86_400,
    1_735_689_600 + 86_400 + 1,
    2**63 - 1,
]
for pattern in ("lifecycle-*.pub.gpg", "lifecycle-*.sec.gpg"):
    for key in sorted((root / "tests" / "keys").glob(pattern)):
        data = key.read_bytes()
        for timestamp in timestamps:
            seed = timestamp.to_bytes(8, "little", signed=True) + data
            (out / f"{key.stem}-{timestamp}.seed").write_bytes(seed)
PY

echo "seeded cargo-fuzz corpus in $corpus"
