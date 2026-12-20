# Encrypted PGP fixtures

These small binary OpenPGP messages seed the `sym_decrypt` and `pub_decrypt`
fuzz targets. They were produced with this repository's extension and the
committed keys in `tests/keys/`; the symmetric passphrase and all protected
key passwords are `secret`. They are not secret and are not used for
production data.

| File | Passphrase / key | Options |
| --- | --- | --- |
| `sym-default.bin` | `secret` | defaults (AES-128, iterated+salted S2K, MDC) |
| `sym-options.bin` | `secret` | AES-256, ZIP compression, session key, SHA-256 S2K |
| `sym-s2k-simple.bin` | `secret` | CAST5, simple S2K mode 0, MD5 |
| `sym-disable-mdc.bin` | `secret` | 3DES, `disable-mdc=1` (old tag 9 packet) |
| `sym-text.bin` | `secret` | text mode with `unicode-mode=1,convert-crlf=1` |
| `pub-rsa2048.bin` | `rsa2048.pub.gpg` / `rsa2048.sec.gpg` | defaults |
| `pub-rsa2048-options.bin` | `rsa2048.pub.gpg` / `rsa2048.sec.gpg` | AES-256, ZIP compression, `disable-mdc=1` |
| `pub-rsa2048-text.bin` | `rsa2048.pub.gpg` / `rsa2048.sec.gpg` | text mode with Unicode/CRLF conversion and ZIP |
| `pub-rsa2048-protected.bin` | `rsa2048-protected.pub.gpg` / `.sec.gpg` (`secret`) | AES-256, ZIP compression |
| `pub-elgamal2048.bin` | `elgamal2048.pub.gpg` / `.sec.gpg` | defaults |
| `pub-cv25519.bin` | `cv25519.pub.gpg` / `.sec.gpg` | defaults |
| `pub-nistp256.bin` | `ecdh-nistp256.pub.gpg` / `.sec.gpg` | defaults |
| `armor-headers.asc` | `rsa2048.pub.gpg` | ASCII armor with `Comment`/`Version` headers (armor seed, not encrypted) |

OpenPGP encryption uses fresh random session keys and padding, so regenerating
a fixture does not reproduce the same bytes, only an equivalent message.
Regenerate them with the installed extension and `tests/keys/*.pub.gpg` as
public key inputs, using the options listed above; `scripts/fuzz-seeds.sh`
picks up `sym-*.bin` and `pub-*.bin` automatically. For `pub_decrypt` the seed
script prefixes each public-key fixture with a selector byte chosen by the
target's match arm (RSA bytea `0`, RSA text/debug `1`, ElGamal `2`, Curve25519
`3`, NIST P-256 `4`, RSA-protected `5`).
