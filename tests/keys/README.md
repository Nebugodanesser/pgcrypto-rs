# PGP test keys

All keys were generated with GnuPG 2.2 into a throwaway `GNUPGHOME` and are
only used to exercise the public-key paths in both directions: encryption /
decryption against contrib, and OpenPGP signing / verification (including
GnuPG interop). The test keys are also used for signature verification, key
selection and error paths. Nothing here is secret.

The protected keys use the passphrase `secret`.

## Encryption and key-parsing corpus

| File | Primary | Encryption subkey | `pgp_key_id()` |
| --- | --- | --- | --- |
| `rsa2048.*` | RSA 2048 sign/cert | RSA 2048 encrypt | `80D0F0E1A2F8AC9D` |
| `rsa2048-protected.*` | RSA 2048 sign/cert | RSA 2048 encrypt, S2K-protected | `5FB2493C27ACEFF4` |
| `elgamal2048.*` | DSA 2048 sign/cert | ElGamal 2048 encrypt | `E9D3524EF5206793` |
| `elgamal2048-protected.*` | DSA 2048 sign/cert | ElGamal 2048 encrypt, S2K-protected | `FBEE955E7029CC0A` |
| `cv25519.*` | Ed25519 sign/cert | ECDH Curve25519Legacy | `E7F7E51628CCC51C` |
| `ecdh-nistp256.*` | Ed25519 sign/cert | ECDH NIST P-256 | `31E16B9E5015D425` |
| `ecdh-nistp384.*` | Ed25519 sign/cert | ECDH NIST P-384 | `51B8F8D376B8B784` |
| `ecdh-nistp521.*` | Ed25519 sign/cert | ECDH NIST P-521 | `15C1EBDA8510CF26` |
| `dsa2048.pub.gpg` | DSA 2048 sign/cert | — | n/a |
| `signonly.pub.gpg` | RSA 2048 sign/cert only | — | n/a |

`rsa2048.pub.asc` is the ASCII-armored form of `rsa2048.pub.gpg` and feeds
the `dearmor` / `armor` round-trip tests.

`pgp_key_id()` reports the encryption subkey ID (upper-case hex in the table
above); the primary key ID is the one used for signing.

## Signing keys and fixtures

| File | Type / capabilities | Key ID | Fingerprint | Notes |
| --- | --- | --- | --- | --- |
| `cv25519.sec.gpg`, `cv25519.pub.gpg` | Ed25519 sign/cert primary | `37DBADC7A5CB9205` | `05E72A622FAE00E42C47F38737DBADC7A5CB9205` | Unprotected; primary signs |
| `ed25519-prot.sec.gpg`, `ed25519-prot.sec.pub.gpg` | Ed25519 sign/cert primary | `3D7E5EFE1CCBA7F7` | `B7B9EDE9E9BD0C2259AC32043D7E5EFE1CCBA7F7` | S2K-protected, passphrase `secret` |
| `ed25519-sub.sec.gpg`, `ed25519-sub.pub.gpg` | Ed25519 cert-only primary + Ed25519 signing subkey | primary `AB6540799E6611A7`, subkey `C591D95199EB9B60` | primary `CE4285311BAC8FDBF4728D7CAB6540799E6611A7`, subkey `E1F587D5023DB72501126628C591D95199EB9B60` | Unprotected; primary has key flags `0x01`, subkey `0x02` |
| `ed25519-certonly.sec.gpg`, `ed25519-certonly.pub.gpg` | Ed25519 cert-only primary | `CB46B0E96D57FEF1` | `C7E5808760D0BDEAA88B4173CB46B0E96D57FEF1` | Unprotected; has no signing key (negative fixture) |
| `ed25519-multisub.sec.gpg`, `ed25519-multisub.pub.gpg` | Ed25519 cert-only primary + two Ed25519 signing subkeys | primary `D504FA48FC34C8B7`, subkeys `5333ED1678BBB2F0` and `953DC0ED7F1664CB` | primary `C305944BE8386253856B2142D504FA48FC34C8B7`, subkeys `8536C2F28D7EDE080A429F7A5333ED1678BBB2F0` and `832490B5EAFF56601680DA99953DC0ED7F1664CB` | Unprotected; ambiguous signing-subkey fixture |
| `ed25519-primary-sub.sec.gpg`, `ed25519-primary-sub.pub.gpg` | Ed25519 sign/cert primary + Ed25519 signing subkey | primary `FC67B869AE564FA1`, subkey `D647ABA414A3822D` | primary `836F14709E9AFB5E1B1F0B43FC67B869AE564FA1`, subkey `58DC9BFBC7177645FEB5820AD647ABA414A3822D` | Unprotected; primary must be preferred over the subkey |
| `ecdsa-p256.sec.gpg`, `ecdsa-p256.sec.pub.gpg` | ECDSA NIST P-256 sign/cert | `6014CA2AC8EC3CD3` | `EA2B8A528582F0084DD2EBDA6014CA2AC8EC3CD3` | Unprotected |
| `ecdsa-p256-protected.sec.gpg`, `ecdsa-p256-protected.sec.pub.gpg` | ECDSA NIST P-256 sign/cert | `BACDDC8A53B81618` | `1944B470E51E6492884C07E8BACDDC8A53B81618` | S2K-protected, passphrase `secret` |
| `ecdsa-p384.sec.gpg`, `ecdsa-p384.sec.pub.gpg` | ECDSA NIST P-384 sign/cert | `90E24865EC1770DD` | `CA508AB3CC0C5F4377EEA18090E24865EC1770DD` | Unprotected |
| `ecdsa-p521.sec.gpg`, `ecdsa-p521.sec.pub.gpg` | ECDSA NIST P-521 sign/cert | `28518ECD4CDBABA8` | `6732FC11BECBC09F4608BA0F28518ECD4CDBABA8` | Unprotected |
| `rsa2048.sec.gpg`, `rsa2048.pub.gpg` | RSA 2048 sign/cert primary | `9D7B090BFF9D67F9` | `24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9` | Unprotected; also has an RSA 2048 encryption subkey |
| `rsa2048-protected.sec.gpg`, `rsa2048-protected.pub.gpg` | RSA 2048 sign/cert primary | `473DE7A1F37D3877` | `176CF5C6D79CA2B03CCEE074473DE7A1F37D3877` | S2K-protected, passphrase `secret`; also has a protected RSA 2048 encryption subkey |
| `rsa3072.sec.gpg`, `rsa3072.pub.gpg` | RSA 3072 sign/cert primary | `8CD0C824009A7979` | `651AC7854CF13D5DF0290E2F8CD0C824009A7979` | Unprotected; also has an RSA 3072 encryption subkey |
| `rsa3072-protected.sec.gpg`, `rsa3072-protected.pub.gpg` | RSA 3072 sign/cert primary | `81986E94A1310CA9` | `E81D6AC4F0A43A188C095C2281986E94A1310CA9` | S2K-protected, passphrase `secret`; also has a protected RSA 3072 encryption subkey |
| `rsa4096.sec.gpg`, `rsa4096.pub.gpg` | RSA 4096 sign/cert primary | `8759E2DC89396E79` | `B0ADBEFAF0D6A44A891615B78759E2DC89396E79` | Unprotected; also has an RSA 4096 encryption subkey |
| `rsa4096-protected.sec.gpg`, `rsa4096-protected.pub.gpg` | RSA 4096 sign/cert primary | `9FC2AD56763F7778` | `73E5075EAFA5BB188B21E4409FC2AD56763F7778` | S2K-protected, passphrase `secret`; also has a protected RSA 4096 encryption subkey |
| `encrypt-only.sec.gpg`, `encrypt-only.pub.gpg` | RSA 2048 cert-only primary + RSA 2048 encryption subkey | primary `1757E54A3752A8C7`, subkey `1798668DAB5CED0C` | primary `CAE160422C3A273B92814B8C1757E54A3752A8C7`, subkey `D674D0360F0258FB81F5F5941798668DAB5CED0C` | Unprotected; encryption-only key with no signing capability (negative fixture) |
| `dsa2048-verify.sec.gpg`, `dsa2048-verify.pub.gpg` | DSA 2048 sign/cert | `BFA604F5E1F8985B` | `170D2063D839F77F63CF472FBFA604F5E1F8985B` | Unprotected; verification-only in the SQL signing API |

## Derived binding-validation fixtures

These keys are derived from the existing fixtures above and are used only for
the negative key-binding regression tests. No new secret material is
introduced; `rogue-subkey.sec.gpg` combines the public RSA primary key with the
Ed25519 signing subkey from `ed25519-sub.sec.gpg`.

| File | Purpose |
| --- | --- |
| `rogue-subkey.pub.gpg`, `rogue-subkey.sec.gpg` | `rsa2048` primary/UID/self-cert plus the `ed25519-sub` signing subkey and its binding signature (issued by the wrong primary) |
| `forged-binding.pub.gpg` | the same block with the attacker's issuer key ID patched to the victim primary key ID |
| `unsigned-subkey.pub.gpg` | `ed25519-sub.pub.gpg` without the subkey binding signature |
| `missing-backsig.pub.gpg` | `ed25519-sub.pub.gpg` with a cryptographically valid signing-subkey binding that has no embedded back-signature |
| `unsigned-userid.pub.gpg` | `ed25519-sub.pub.gpg` without the primary user ID self-certification |
| `invalid-usersig.pub.gpg` | `rsa2048.pub.gpg` with one bit flipped in the user ID self-signature |
| `thirdparty-cert.pub.gpg`, `thirdparty-cert.sec.gpg` | `encrypt-only` with an extra third-party user ID certification carrying a signing key flag; the certification must be ignored |

The packet-splicing fixtures are regenerated from the existing keys with:

```python
from pathlib import Path

def split_packets(data):
    out = []
    i = 0
    while i < len(data):
        start, first = i, data[i]
        i += 1
        if first & 0x40:
            tag = first & 0x3F
            l = data[i]; i += 1
            if l < 192:
                ln = l
            elif l < 224:
                ln = ((l - 192) << 8) + data[i] + 192; i += 1
            elif l == 255:
                ln = int.from_bytes(data[i:i + 4], "big"); i += 4
            else:
                raise ValueError("partial body length")
            i += ln
        else:
            tag = (first >> 2) & 0x0F
            lt = first & 3
            if lt == 0:
                ln = data[i]; i += 1
            elif lt == 1:
                ln = int.from_bytes(data[i:i + 2], "big"); i += 2
            elif lt == 2:
                ln = int.from_bytes(data[i:i + 4], "big"); i += 4
            else:
                ln = len(data) - i
            i += ln
        out.append((tag, data[start:i]))
    return out

keys = Path("tests/keys")
rsa_pub = split_packets((keys / "rsa2048.pub.gpg").read_bytes())
sub_pub = split_packets((keys / "ed25519-sub.pub.gpg").read_bytes())
sub_sec = split_packets((keys / "ed25519-sub.sec.gpg").read_bytes())
enc_pub = split_packets((keys / "encrypt-only.pub.gpg").read_bytes())
enc_sec = split_packets((keys / "encrypt-only.sec.gpg").read_bytes())

rogue = b"".join(p for _, p in rsa_pub[:3]) + sub_pub[3][1] + sub_pub[4][1]
(keys / "rogue-subkey.pub.gpg").write_bytes(rogue)
rogue_sec = b"".join(p for _, p in rsa_pub[:3]) + sub_sec[3][1] + sub_sec[4][1]
(keys / "rogue-subkey.sec.gpg").write_bytes(rogue_sec)

att_id = bytes.fromhex("AB6540799E6611A7")
vic_id = bytes.fromhex("9D7B090BFF9D67F9")
forged_binding = sub_pub[4][1].replace(att_id, vic_id)
forged = b"".join(p for _, p in rsa_pub[:3]) + sub_pub[3][1] + forged_binding
(keys / "forged-binding.pub.gpg").write_bytes(forged)

(keys / "unsigned-subkey.pub.gpg").write_bytes(b"".join(p for _, p in sub_pub[:4]))
(keys / "unsigned-userid.pub.gpg").write_bytes(
    b"".join(p for _, p in sub_pub[:2] + sub_pub[3:])
)
invalid_user = bytearray().join(p for _, p in rsa_pub)
sig_offset = sum(len(p) for _, p in rsa_pub[:2])
invalid_user[sig_offset + len(rsa_pub[2][1]) - 1] ^= 1
(keys / "invalid-usersig.pub.gpg").write_bytes(bytes(invalid_user))

(keys / "thirdparty-cert.pub.gpg").write_bytes(
    b"".join(p for _, p in enc_pub[:3] + [sub_pub[2]] + enc_pub[3:])
)
(keys / "thirdparty-cert.sec.gpg").write_bytes(
    b"".join(p for _, p in enc_sec[:3] + [sub_pub[2]] + enc_sec[3:])
)
```

`missing-backsig.pub.gpg` was produced from `ed25519-sub.pub.gpg` by replacing
the binding signature with one generated by rPGP 0.22.1's
`PublicSubkey::sign(..., keyflags = sign, embedded = None)` using the
unprotected primary key from `ed25519-sub.sec.gpg`.

`tests/signed/` contains binary OpenPGP messages produced by `gpg --sign`
(compressed) for the GnuPG-to-extension verification tests:

| Fixture | Signing key | GnuPG digest | Payload |
| --- | --- | --- | --- |
| `gpg-ed25519-primary.bin` | `cv25519.sec.gpg` primary Ed25519 | SHA-256 | `GnuPG Ed25519 primary\n` |
| `gpg-ed25519-protected.bin` | `ed25519-prot.sec.gpg` protected primary | SHA-256 | `GnuPG Ed25519 protected: привет\n` |
| `gpg-ed25519-subkey.bin` | `ed25519-sub.sec.gpg` signing subkey | SHA-256 | `GnuPG Ed25519 subkey\n` |
| `gpg-rsa2048.bin` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-256 | `GnuPG RSA2048\n` |
| `gpg-rsa2048-protected.bin` | `rsa2048-protected.sec.gpg` protected primary | SHA-256 | `GnuPG RSA2048 protected\n` |
| `gpg-rsa2048-sha1.bin` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-1 (verify-only) | `GnuPG RSA2048 SHA1\n` |
| `gpg-rsa3072.bin` | `rsa3072.sec.gpg` primary RSA 3072 | SHA-256 | `GnuPG RSA3072\n` |
| `gpg-rsa4096.bin` | `rsa4096.sec.gpg` primary RSA 4096 | SHA-512 | `GnuPG RSA4096\n` |
| `gpg-ecdsa-p256.bin` | `ecdsa-p256.sec.gpg` P-256 | SHA-256 | `GnuPG ECDSA P-256\n` |
| `gpg-ecdsa-p384.bin` | `ecdsa-p384.sec.gpg` P-384 | SHA-384 | `GnuPG ECDSA P-384\n` |
| `gpg-ecdsa-p521.bin` | `ecdsa-p521.sec.gpg` P-521 | SHA-512 | `GnuPG ECDSA P-521\n` |
| `gpg-dsa2048.bin` | `dsa2048-verify.sec.gpg` DSA 2048 | SHA-256 (verify-only) | `GnuPG DSA verify\n` |

The fixtures include GnuPG's creation timestamp, so regenerating them changes
their bytes; the tests verify validity and payload rather than exact bytes.

`tests/detached/` contains binary detached signature packets produced by
`gpg --detach-sign` for the same keys and payloads, plus one `--textmode`
OpenPGP text signature:

| Fixture | Signing key | GnuPG digest | Payload |
| --- | --- | --- | --- |
| `gpg-ed25519-primary.sig` | `cv25519.sec.gpg` primary Ed25519 | SHA-256 | `GnuPG Ed25519 primary\n` |
| `gpg-ed25519-protected.sig` | `ed25519-prot.sec.gpg` protected primary | SHA-256 | `GnuPG Ed25519 protected: привет\n` |
| `gpg-ed25519-subkey.sig` | `ed25519-sub.sec.gpg` signing subkey | SHA-256 | `GnuPG Ed25519 subkey\n` |
| `gpg-ed25519-textmode.sig` | `cv25519.sec.gpg` primary Ed25519, `--textmode` | SHA-256 | `GnuPG Ed25519 text\n` |
| `gpg-rsa2048.sig` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-256 | `GnuPG RSA2048\n` |
| `gpg-rsa2048-sha1.sig` | `rsa2048.sec.gpg` primary RSA 2048 | SHA-1 (verify-only) | `GnuPG RSA2048 SHA1\n` |
| `gpg-rsa2048-protected.sig` | `rsa2048-protected.sec.gpg` protected primary | SHA-256 | `GnuPG RSA2048 protected\n` |
| `gpg-rsa3072.sig` | `rsa3072.sec.gpg` primary RSA 3072 | SHA-256 | `GnuPG RSA3072\n` |
| `gpg-rsa4096.sig` | `rsa4096.sec.gpg` primary RSA 4096 | SHA-512 | `GnuPG RSA4096\n` |
| `gpg-ecdsa-p256.sig` | `ecdsa-p256.sec.gpg` P-256 | SHA-256 | `GnuPG ECDSA P-256\n` |
| `gpg-ecdsa-p384.sig` | `ecdsa-p384.sec.gpg` P-384 | SHA-384 | `GnuPG ECDSA P-384\n` |
| `gpg-ecdsa-p521.sig` | `ecdsa-p521.sec.gpg` P-521 | SHA-512 | `GnuPG ECDSA P-521\n` |
| `gpg-dsa2048.sig` | `dsa2048-verify.sec.gpg` DSA 2048 | SHA-256 (verify-only) | `GnuPG DSA verify\n` |

## Regenerating

```sh
export GNUPGHOME=$(mktemp -d)
chmod 700 "$GNUPGHOME"

fpr_of() {
    gpg --list-keys --with-colons "$1" | awk -F: '/^fpr:/{print $10; exit}'
}

# RSA 2048, unprotected.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'RSA <rsa@example.org>' rsa2048 sign,cert never
fpr=$(fpr_of rsa@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" rsa2048 encr never

# The same key with protected primary and subkey (passphrase "secret").
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-gen-key 'RSA Protected <rsaprot@example.org>' rsa2048 sign,cert never
fpr=$(fpr_of rsaprot@example.org)
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-add-key "$fpr" rsa2048 encr never

# RSA 3072 and 4096, unprotected and protected.
for bits in 3072 4096; do
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-gen-key "RSA$bits <rsa$bits@example.org>" "rsa$bits" sign,cert never
    fpr=$(fpr_of "rsa$bits@example.org")
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-add-key "$fpr" "rsa$bits" encr never
    gpg --export "rsa$bits@example.org" > "rsa$bits.pub.gpg"
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --export-secret-keys "rsa$bits@example.org" > "rsa$bits.sec.gpg"

    gpg --batch --pinentry-mode loopback --passphrase secret \
        --quick-gen-key "RSA$bits Protected <rsa${bits}prot@example.org>" "rsa$bits" sign,cert never
    fpr=$(fpr_of "rsa${bits}prot@example.org")
    gpg --batch --pinentry-mode loopback --passphrase secret \
        --quick-add-key "$fpr" "rsa$bits" encr never
    gpg --export "rsa${bits}prot@example.org" > "rsa$bits-protected.pub.gpg"
    gpg --batch --pinentry-mode loopback --passphrase secret \
        --export-secret-keys "rsa${bits}prot@example.org" > "rsa$bits-protected.sec.gpg"
done

# ElGamal (GnuPG can still create ElGamal encryption subkeys).
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'ElGamal <elg@example.org>' dsa2048 sign,cert never
fpr=$(fpr_of elg@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" elg2048 encr never

# Curve25519 and NIST curves need an Ed25519 primary, because ECDH cannot be a
# primary algorithm.
for curve in cv25519 nistp256 nistp384 nistp521; do
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-gen-key "ECDH $curve <$curve@example.org>" ed25519 sign,cert never
    fpr=$(fpr_of "$curve@example.org")
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-add-key "$fpr" "$curve" encr never
done

# Export the encryptions keys.
gpg --export rsa@example.org > rsa2048.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys rsa@example.org > rsa2048.sec.gpg
gpg --armor --export rsa@example.org > rsa2048.pub.asc
# ... and likewise for the other encryption identities.

# Signing: protected Ed25519 primary (passphrase "secret").
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-gen-key 'Ed Prot <edprot@example.org>' ed25519 sign,cert never
gpg --export edprot@example.org > ed25519-prot.sec.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase secret \
    --export-secret-keys edprot@example.org > ed25519-prot.sec.gpg

# Signing: cert-only primary with a signing-only subkey.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Ed Sub <edsub@example.org>' ed25519 cert never
fpr=$(fpr_of edsub@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" ed25519 sign never
gpg --export edsub@example.org > ed25519-sub.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys edsub@example.org > ed25519-sub.sec.gpg

# Signing: cert-only primary without any signing key (negative fixture).
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'No Sign <nosign@example.org>' ed25519 cert never
gpg --export nosign@example.org > ed25519-certonly.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys nosign@example.org > ed25519-certonly.sec.gpg

# Signing: cert-only primary with two signing subkeys (ambiguous fixture).
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Ed Multi <edmulti@example.org>' ed25519 cert never
fpr=$(fpr_of edmulti@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" ed25519 sign never
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" ed25519 sign never
gpg --export edmulti@example.org > ed25519-multisub.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys edmulti@example.org > ed25519-multisub.sec.gpg

# Signing: signing primary plus an additional signing subkey (primary must win).
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Ed Primary Sub <edprisub@example.org>' ed25519 sign,cert never
fpr=$(fpr_of edprisub@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" ed25519 sign never
gpg --export edprisub@example.org > ed25519-primary-sub.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys edprisub@example.org > ed25519-primary-sub.sec.gpg

# Encryption-only key: cert-only RSA primary plus RSA encryption subkey.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Encrypt Only <enconly@example.org>' rsa2048 cert never
fpr=$(fpr_of enconly@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" rsa2048 encr never
gpg --export enconly@example.org > encrypt-only.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys enconly@example.org > encrypt-only.sec.gpg

# Signing: ECDSA NIST P-256/P-384/P-521, plus a protected P-256 key.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC256 <p256@example.org>' nistp256 sign,cert never
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-gen-key 'EC256 Protected <p256prot@example.org>' nistp256 sign,cert never
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC384 <p384@example.org>' nistp384 sign,cert never
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC521 <p521@example.org>' nistp521 sign,cert never
gpg --export p256@example.org > ecdsa-p256.sec.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys p256@example.org > ecdsa-p256.sec.gpg
gpg --export p256prot@example.org > ecdsa-p256-protected.sec.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase secret \
    --export-secret-keys p256prot@example.org > ecdsa-p256-protected.sec.gpg
for name in p384:ecdsa-p384 p521:ecdsa-p521; do
    address=${name%%:*}@example.org
    file=${name##*:}
    gpg --export "$address" > "$file.sec.pub.gpg"
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --export-secret-keys "$address" > "$file.sec.gpg"
done

# Signing: DSA 2048 key used for verification-only tests.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'DSA Verify <dsaverify@example.org>' dsa2048 sign never
gpg --export dsaverify@example.org > dsa2048-verify.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys dsaverify@example.org > dsa2048-verify.sec.gpg

# GnuPG-signed fixtures.
tmp=$(mktemp -d)
sign_fixture() { # fpr passphrase digest payload output
    printf '%s' "$4" > "$tmp/msg.txt"
    gpg --batch --yes --pinentry-mode loopback --passphrase "$2" \
        --compress-algo ZIP --digest-algo "$3" \
        --local-user "$1!" --output "$5" --sign "$tmp/msg.txt"
}
sign_fixture 05E72A622FAE00E42C47F38737DBADC7A5CB9205 '' SHA256 \
    $'GnuPG Ed25519 primary\n' tests/signed/gpg-ed25519-primary.bin
sign_fixture B7B9EDE9E9BD0C2259AC32043D7E5EFE1CCBA7F7 secret SHA256 \
    $'GnuPG Ed25519 protected: привет\n' tests/signed/gpg-ed25519-protected.bin
sign_fixture E1F587D5023DB72501126628C591D95199EB9B60 '' SHA256 \
    $'GnuPG Ed25519 subkey\n' tests/signed/gpg-ed25519-subkey.bin
sign_fixture 24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9 '' SHA256 \
    $'GnuPG RSA2048\n' tests/signed/gpg-rsa2048.bin
sign_fixture 24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9 '' SHA1 \
    $'GnuPG RSA2048 SHA1\n' tests/signed/gpg-rsa2048-sha1.bin
sign_fixture 176CF5C6D79CA2B03CCEE074473DE7A1F37D3877 secret SHA256 \
    $'GnuPG RSA2048 protected\n' tests/signed/gpg-rsa2048-protected.bin
sign_fixture 651AC7854CF13D5DF0290E2F8CD0C824009A7979 '' SHA256 \
    $'GnuPG RSA3072\n' tests/signed/gpg-rsa3072.bin
sign_fixture B0ADBEFAF0D6A44A891615B78759E2DC89396E79 '' SHA512 \
    $'GnuPG RSA4096\n' tests/signed/gpg-rsa4096.bin
sign_fixture EA2B8A528582F0084DD2EBDA6014CA2AC8EC3CD3 '' SHA256 \
    $'GnuPG ECDSA P-256\n' tests/signed/gpg-ecdsa-p256.bin
sign_fixture CA508AB3CC0C5F4377EEA18090E24865EC1770DD '' SHA384 \
    $'GnuPG ECDSA P-384\n' tests/signed/gpg-ecdsa-p384.bin
sign_fixture 6732FC11BECBC09F4608BA0F28518ECD4CDBABA8 '' SHA512 \
    $'GnuPG ECDSA P-521\n' tests/signed/gpg-ecdsa-p521.bin
sign_fixture 170D2063D839F77F63CF472FBFA604F5E1F8985B '' SHA256 \
    $'GnuPG DSA verify\n' tests/signed/gpg-dsa2048.bin

# GnuPG detached-signature fixtures.
mkdir -p tests/detached
detach_fixture() { # fpr passphrase digest payload output [extra gpg args...]
    local fpr=$1 pass=$2 digest=$3 payload=$4 output=$5
    shift 5
    printf '%s' "$payload" > "$tmp/msg.txt"
    gpg --batch --yes --pinentry-mode loopback --passphrase "$pass" \
        --digest-algo "$digest" "$@" \
        --local-user "$fpr!" --output "$output" --detach-sign "$tmp/msg.txt"
}
detach_fixture 05E72A622FAE00E42C47F38737DBADC7A5CB9205 '' SHA256 \
    $'GnuPG Ed25519 primary\n' tests/detached/gpg-ed25519-primary.sig
detach_fixture B7B9EDE9E9BD0C2259AC32043D7E5EFE1CCBA7F7 secret SHA256 \
    $'GnuPG Ed25519 protected: привет\n' tests/detached/gpg-ed25519-protected.sig
detach_fixture E1F587D5023DB72501126628C591D95199EB9B60 '' SHA256 \
    $'GnuPG Ed25519 subkey\n' tests/detached/gpg-ed25519-subkey.sig
detach_fixture 05E72A622FAE00E42C47F38737DBADC7A5CB9205 '' SHA256 \
    $'GnuPG Ed25519 text\n' tests/detached/gpg-ed25519-textmode.sig --textmode
detach_fixture 24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9 '' SHA256 \
    $'GnuPG RSA2048\n' tests/detached/gpg-rsa2048.sig
detach_fixture 24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9 '' SHA1 \
    $'GnuPG RSA2048 SHA1\n' tests/detached/gpg-rsa2048-sha1.sig
detach_fixture 176CF5C6D79CA2B03CCEE074473DE7A1F37D3877 secret SHA256 \
    $'GnuPG RSA2048 protected\n' tests/detached/gpg-rsa2048-protected.sig
detach_fixture 651AC7854CF13D5DF0290E2F8CD0C824009A7979 '' SHA256 \
    $'GnuPG RSA3072\n' tests/detached/gpg-rsa3072.sig
detach_fixture B0ADBEFAF0D6A44A891615B78759E2DC89396E79 '' SHA512 \
    $'GnuPG RSA4096\n' tests/detached/gpg-rsa4096.sig
detach_fixture EA2B8A528582F0084DD2EBDA6014CA2AC8EC3CD3 '' SHA256 \
    $'GnuPG ECDSA P-256\n' tests/detached/gpg-ecdsa-p256.sig
detach_fixture CA508AB3CC0C5F4377EEA18090E24865EC1770DD '' SHA384 \
    $'GnuPG ECDSA P-384\n' tests/detached/gpg-ecdsa-p384.sig
detach_fixture 6732FC11BECBC09F4608BA0F28518ECD4CDBABA8 '' SHA512 \
    $'GnuPG ECDSA P-521\n' tests/detached/gpg-ecdsa-p521.sig
detach_fixture 170D2063D839F77F63CF472FBFA604F5E1F8985B '' SHA256 \
    $'GnuPG DSA verify\n' tests/detached/gpg-dsa2048.sig
```
