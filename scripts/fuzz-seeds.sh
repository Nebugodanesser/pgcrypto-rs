#!/usr/bin/env bash
# Populate the cargo-fuzz seed corpus from the committed fixtures.
#
# Usage:
#   scripts/fuzz-seeds.sh [corpus-dir]
#
# The default destination is fuzz/corpus (ignored by git).  The script is
# additive: it adds or refreshes the fixture seeds but preserves inputs that
# libFuzzer has evolved in place.  It never touches fuzz/artifacts.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
corpus=${1:-"$root/fuzz/corpus"}

mkdir -p \
    "$corpus/verify_message" \
    "$corpus/detached_signature" \
    "$corpus/parse_key_block" \
    "$corpus/key_status" \
    "$corpus/key_status_v6" \
    "$corpus/sym_decrypt" \
    "$corpus/pub_decrypt" \
    "$corpus/sym_decrypt_v6" \
    "$corpus/pub_decrypt_v6" \
    "$corpus/pub_encrypt_v6" \
    "$corpus/armor"

# Signed messages accepted by pgp_verify* (V4 fixtures and SQL 2.4+ V6 ones).
cp "$root"/tests/signed/*.bin "$corpus/verify_message/"
cp "$root"/tests/v6/generated/signed-*.msg "$corpus/verify_message/"

# Detached signatures: GnuPG, deterministic lifecycle and SQL 2.4+ V6 fixtures.
cp "$root"/tests/detached/*.sig "$root"/tests/keys/lifecycle-*.sig \
    "$root"/tests/v6/generated/detached-*.sig "$corpus/detached_signature/"

# Every committed key block (public, secret and armored) for the key parser.
for key in "$root"/tests/keys/*.gpg "$root"/tests/keys/*.asc \
           "$root"/tests/v6/generated/*.gpg "$root"/tests/v6/generated/*.asc \
           "$root"/tests/v6/rfc9580/*.asc; do
    [ -f "$key" ] || continue
    cp "$key" "$corpus/parse_key_block/$(basename -- "$key")"
done

# Symmetric and public-key ciphertext fixtures (passphrase "secret", matching
# the keys in tests/keys/) for the decryption parsers.  The public-key target
# takes a leading selector byte choosing the key/debug/text path; refresh the
# fixture seed in place so older unprefixed copies are replaced.
cp "$root"/tests/encrypted/sym-*.bin "$corpus/sym_decrypt/"
python3 - "$root" "$corpus/pub_decrypt" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
out = Path(sys.argv[2])
selectors = [
    ("pub-rsa2048-protected", 5),
    ("pub-rsa2048-text", 1),
    ("pub-rsa2048", 0),
    ("pub-elgamal", 2),
    ("pub-cv25519", 3),
    ("pub-nistp256", 4),
]
for fixture in sorted((root / "tests" / "encrypted").glob("pub-*.bin")):
    selector = next(s for prefix, s in selectors if fixture.name.startswith(prefix))
    (out / fixture.name).write_bytes(bytes([selector]) + fixture.read_bytes())
PY

# SQL 2.4 unified/V6 decryption and encryption targets. RFC 9580 Appendix
# A.9-A.11 are small v6 SKESK/SEIPDv2 vectors with passphrase "password";
# Appendix A.12 is deliberately excluded because its Argon2 headers request
# 2 GiB per run. Generated V6 encrypted fixtures seed pub_decrypt_v6 with a
# leading selector byte (key index + text/debug bits). The protected-key
# fixture is not seeded there because unlocking it runs Argon2.
python3 - "$root" "$corpus" <<'PY'
from pathlib import Path
import base64
import sys

root = Path(sys.argv[1])
corpus = Path(sys.argv[2])


def dearmor(text: str) -> bytes:
    body = []
    in_payload = False
    for line in text.splitlines():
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
    return base64.b64decode("".join(body))


rfc = root / "tests" / "v6" / "rfc9580"
sym_out = corpus / "sym_decrypt_v6"
for name in (
    "rfc9580-a9-eax.asc",
    "rfc9580-a10-ocb.asc",
    "rfc9580-a11-gcm.asc",
):
    message = dearmor((rfc / name).read_text())
    (sym_out / (Path(name).stem + ".msg")).write_bytes(message)

pub_decrypt_out = corpus / "pub_decrypt_v6"
generated = root / "tests" / "v6" / "generated"
decrypt_seeds = [
    ("encrypted-ed25519-x25519-v6.msg", 0),
    ("encrypted-ed25519-x25519-v6-aes128.msg", 0),
    ("encrypted-ed25519-x25519-v6-aes192.msg", 0),
    ("encrypted-ed25519-x25519-v6-text.msg", 0x10),
    ("encrypted-ed448-x448-v6.msg", 1),
]
for name, selector in decrypt_seeds:
    data = (generated / name).read_bytes()
    (pub_decrypt_out / name).write_bytes(bytes([selector]) + data)
a8 = dearmor((rfc / "rfc9580-a8-x25519-ocb.asc").read_text())
(pub_decrypt_out / "rfc9580-a8-x25519-ocb.msg").write_bytes(bytes([4]) + a8)

pub_encrypt_out = corpus / "pub_encrypt_v6"
for key in sorted(generated.glob("*.pub.gpg")):
    (pub_encrypt_out / f"key-{key.name}").write_bytes(b"\x00" + key.read_bytes())
a3 = dearmor((rfc / "rfc9580-a3-v6-cert.asc").read_text())
(pub_encrypt_out / "key-rfc9580-a3-v6-cert.bin").write_bytes(b"\x00" + a3)
secret = generated / "ed25519-x25519-v6.sec.gpg"
(pub_encrypt_out / "key-secret-rejected.bin").write_bytes(b"\x00" + secret.read_bytes())
option_seeds = [
    b"",
    b"cipher-algo=aes128",
    b"cipher-algo=aes192",
    b"cipher-algo=aes256",
    b"cipher-algo=aes256,compress-algo=1,compress-level=9",
    b"compress-algo=2,unicode-mode=1",
    b"bogus=1",
]
for index, options in enumerate(option_seeds):
    (pub_encrypt_out / f"options-{index}.bin").write_bytes(b"\x01" + options)
data_seeds = [
    (2, b""),
    (2, b"hello, fuzz\n"),
    (2, b"\x00\xff\x01binary"),
    (3, b"hello, text\nsecond line\n"),
    (3, "привет, мир\n".encode()),
]
for index, (selector, payload) in enumerate(data_seeds):
    (pub_encrypt_out / f"data-{index}.bin").write_bytes(bytes([selector]) + payload)
PY

# Real ASCII-armored blocks for the armor decoder/header extractor, including a
# block with comment/version headers and the RFC 9580 V6 vectors.
cp "$root"/tests/keys/*.asc "$root"/tests/encrypted/*.asc \
    "$root"/tests/v6/generated/*.asc "$root"/tests/v6/rfc9580/*.asc "$corpus/armor/"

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

# key_status_v6 uses the same 8-byte little-endian Unix time prefix followed by
# a v6 key block. Seed every generated fixture around the v6 creation, future
# self-signature, revocation and expiration boundaries.
python3 - "$root" "$corpus/key_status_v6" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
out = Path(sys.argv[2])
base = 1_767_225_600
timestamps = [
    -1,
    0,
    base - 1,
    base,
    base + 3_600 - 1,
    base + 3_600,
    base + 7_200 - 1,
    base + 7_200,
    base + 8_640 - 1,
    base + 8_640,
    base + 86_400 - 1,
    base + 86_400,
    base + 86_400 + 1,
    2**63 - 1,
]
for pattern in ("*.pub.gpg", "*.sec.gpg"):
    for key in sorted((root / "tests" / "v6" / "generated").glob(pattern)):
        data = key.read_bytes()
        for timestamp in timestamps:
            seed = timestamp.to_bytes(8, "little", signed=True) + data
            (out / f"{key.stem}-{timestamp}.seed").write_bytes(seed)
PY

echo "seeded cargo-fuzz corpus in $corpus"
