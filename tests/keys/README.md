# PGP test keys

All keys were generated with GnuPG 2.2 into a throwaway `GNUPGHOME` and are
only used to exercise the public-key paths in both directions: encryption /
decryption against contrib, and OpenPGP signing / verification (including
GnuPG interop). The test keys are also used for signature verification, key
selection and error paths. Nothing here is secret.

The protected keys use the passphrase `secret`.

RFC 9580 v6 fixtures (deterministic rPGP keys, detached signatures and
inline-signed messages, plus extracted Appendix A vectors) live in
[`tests/v6/`](../v6/README.md); they are additive fixtures for the unified SQL
2.4 V4/V6 key inspection (`pgp_key_id` and `pgp_key_status` detect V6 keys),
SQL 2.5 V4/V6 lifecycle-aware verification (`pgp_verify*` verifies V6 signed
messages and detached signatures) and SQL 2.6 unified V4/V6 signing
(`pgp_sign*` / `pgp_sign_detached*` sign with unprotected/protected V6 keys,
including protected Ed448 and signing-subkey fixtures). Frozen SQL 2.0–2.5
signing and frozen 2.0–2.4 verification stay strict V4 and reject V6 input;
these fixtures do not affect the V4 fixtures below.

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

## Lifecycle fixtures (SQL 2.2 and 2.3)

These fixtures exercise explicit-time signature/key expiration and revocation
in the lifecycle-aware SQL 2.2 API and the SQL 2.3 `pgp_key_status`
introspection helper. All key generations, certifications, revocations and
signatures were made with GnuPG `--faked-system-time` at fixed Unix
timestamps, so their OpenPGP creation/revocation/expiration times are
deterministic. The key material itself is random and these committed files are
the test corpus.

| File prefix | Scenario | Primary fingerprint | Expected lifecycle |
| --- | --- | --- | --- |
| `lifecycle-control` | no expiry, not revoked | `295F44C997A36054D83CEF79F0834C7C7C189CF7` | valid from `T0` |
| `lifecycle-expired-key` | primary expires at `T0 + 1d` | `0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F` | expired at `T0 + 1d` |
| `lifecycle-expired-subkey` | cert-only primary; signing subkey expires at `T0 + 1d` | `80ACFEC86E57B39DBAB7E394AC52E43A8B28ECDA` (subkey `8C71B8B51A20A89CB6E5E090D6282482197548FA`) | expired at `T0 + 1d` |
| `lifecycle-expired-signature` | control key, `--default-sig-expire 1d` | `295F44C997A36054D83CEF79F0834C7C7C189CF7` | signature expired at `T0 + 1h + 1d` |
| `lifecycle-revoked-key` | primary revoked at `T0 + 2h` | `B49C6F436E9826130826C762101ADF9F6C0004E7` | revoked from `T0 + 2h` |
| `lifecycle-revoked-subkey` | signing subkey revoked at `T0 + 2h` | `F7B5EC41968E875CE4D045A71E727920291496AB` | revoked from `T0 + 2h` |
| `lifecycle-revoked-uid` | second UID revoked at `T0 + 2h` | `F84C21A75F84A9C89CAF816E884ED17A870CB4F0` | primary remains valid through the first UID |
| `lifecycle-designated-revoker` | designated-revoker subpacket present | `7DE4679358958404FDF72A529D4BAD522C9B79C9` | unsupported revocation fails closed |
| `lifecycle-multi-uid` | cert-only primary + signing subkey; second UID certified at `TSIGN` | `E70C79F7337FAC3202E0580CDC8C1EF6EA4584FD` (subkey `BEDB80229D2DCD2D46192A93EEA79F38B534E466`) | primary/subkey valid from `T0`; second UID self-assertion becomes active at `TSIGN` |
| `lifecycle-revoked-primary-subkey` | cert-only primary + signing subkey; primary revoked at `TREV` | `0B74A29F0F462574FA3E99A321AAEB6748300DFF` (subkey `14DF3365FAE61BFEC9C9C585CDAF288CE2D0D1D6`) | primary and subkey revoked from `TREV` (cascade) |
| `lifecycle-double-revoked-key` | primary carries two verified revocations at `TREV` and `TREV2` | `233C1BE7BA910703A01D7E541501C01DAAAFFE37` | revoked from `TREV`; earliest revocation timestamp is `TREV` |

Fixed times: `T0=1735689600` (2025-01-01 00:00:00 UTC), signatures made at
`TSIGN=1735693200` (`T0 + 1h`), revocations made at `TREV=1735696800`
(`T0 + 2h`) and `TREV2=1735700400` (`TREV + 1h`), key expiry `T0 + 1d` =
`1735776000`, signature expiry `TSIGN + 1d` = `1735779600`. Each `*.bin` is a
binary signed message over `lifecycle payload <prefix>\n`; each `*.sig` is the
matching detached signature over the same text. Secret keys are unprotected.
The three 1.3.0 hardening fixtures (`lifecycle-multi-uid`,
`lifecycle-revoked-primary-subkey` and `lifecycle-double-revoked-key`) are
public-only blocks without `.sec.gpg` or `.sig` files; `lifecycle-multi-uid`
has a secondary UID `Lifecycle Future UID <future@example.org>`, and the other
two record the labelled revocation reasons shown above.

Regeneration script (produces a work directory; copy the `.bin`, `.sig`,
`.pub.gpg` and `.sec.gpg` files into `tests/keys/`):

```bash
set -euo pipefail
export GNUPGHOME=$(mktemp -d)
chmod 700 "$GNUPGHOME"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

T0=1735689600
TSIGN=$((T0 + 3600))
TREV=$((T0 + 7200))
WORK=/tmp/lifecycle-fixtures
rm -rf "$WORK" && mkdir -p "$WORK"

fpr_of() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr:/{print $10; exit}'; }
subfpr_of() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^sub:/{f=1} /^fpr:/ && f {print $10; exit}'; }
genkey() { # uid expire
  gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
      --quick-gen-key "$1" ed25519 sign,cert "${2:-never}"
}
sign_both() { # prefix fpr
  local prefix=$1 fpr=$2
  printf 'lifecycle payload %s\n' "$prefix" > "$WORK/$prefix.txt"
  gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
      --digest-algo SHA256 --local-user "$fpr!" --output "$WORK/$prefix.bin" --sign "$WORK/$prefix.txt"
  gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
      --digest-algo SHA256 --local-user "$fpr!" --output "$WORK/$prefix.sig" --detach-sign "$WORK/$prefix.txt"
}

# Control (no expiry, not revoked).
genkey 'Lifecycle Control <control@example.org>'
fpr_c=$(fpr_of control@example.org)
sign_both lifecycle-control "$fpr_c"
gpg --export "$fpr_c" > "$WORK/lifecycle-control.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_c" > "$WORK/lifecycle-control.sec.gpg"

# Expired primary key (1 day).
genkey 'Lifecycle Expired Key <expkey@example.org>' 1d
fpr_e=$(fpr_of expkey@example.org)
sign_both lifecycle-expired-key "$fpr_e"
gpg --export "$fpr_e" > "$WORK/lifecycle-expired-key.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_e" > "$WORK/lifecycle-expired-key.sec.gpg"

# Cert-only primary with a signing subkey that expires in 1 day.
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Expired Subkey <expsub@example.org>' ed25519 cert never
fpr_es=$(fpr_of expsub@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-add-key "$fpr_es" ed25519 sign 1d
sub_es=$(subfpr_of "$fpr_es")
sign_both lifecycle-expired-subkey "$sub_es"
gpg --export "$fpr_es" > "$WORK/lifecycle-expired-subkey.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_es" > "$WORK/lifecycle-expired-subkey.sec.gpg"

# Expired signature (control key, --default-sig-expire 1d).
printf 'lifecycle payload expired-signature\n' > "$WORK/lifecycle-expired-signature.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
    --default-sig-expire 1d --digest-algo SHA256 --local-user "$fpr_c!" \
    --output "$WORK/lifecycle-expired-signature.bin" --sign "$WORK/lifecycle-expired-signature.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
    --default-sig-expire 1d --digest-algo SHA256 --local-user "$fpr_c!" \
    --output "$WORK/lifecycle-expired-signature.sig" --detach-sign "$WORK/lifecycle-expired-signature.txt"

# Revoked primary key (old public block exported before revocation).
genkey 'Lifecycle Revoked Key <revkey@example.org>'
fpr_r=$(fpr_of revkey@example.org)
sign_both lifecycle-revoked-key "$fpr_r"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --export "$fpr_r" > "$WORK/lifecycle-revoked-key-old.pub.gpg"
printf 'revkey\ny\n0\nkey rotated\n\ny\nsave\n' | gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --faked-system-time "${TREV}!" --command-fd 0 --edit-key "$fpr_r" > "$WORK/revkey.log" 2>&1
gpg --export "$fpr_r" > "$WORK/lifecycle-revoked-key.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_r" > "$WORK/lifecycle-revoked-key.sec.gpg"

# Revoked signing subkey (old public block exported before revocation).
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Revoked Subkey <revsub@example.org>' ed25519 cert never
fpr_rs=$(fpr_of revsub@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-add-key "$fpr_rs" ed25519 sign never
sub_rs=$(subfpr_of "$fpr_rs")
sign_both lifecycle-revoked-subkey "$sub_rs"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --export "$fpr_rs" > "$WORK/lifecycle-revoked-subkey-old.pub.gpg"
printf 'key 1\nrevkey\ny\n0\nsubkey rotated\n\ny\nsave\n' | gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --faked-system-time "${TREV}!" --command-fd 0 --edit-key "$fpr_rs" > "$WORK/revsub.log" 2>&1
gpg --export "$fpr_rs" > "$WORK/lifecycle-revoked-subkey.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_rs" > "$WORK/lifecycle-revoked-subkey.sec.gpg"

# Second user ID; the "revoked-uid" block has that UID revoked while the
# primary UID remains valid.
genkey 'Lifecycle Revoked UID <revuid@example.org>'
fpr_u=$(fpr_of revuid@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-add-uid "$fpr_u" 'Lifecycle Secondary UID <revuid2@example.org>'
sign_both lifecycle-revoked-uid "$fpr_u"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TREV}!" \
    --quick-revoke-uid "$fpr_u" 'Lifecycle Secondary UID <revuid2@example.org>'
gpg --export "$fpr_u" > "$WORK/lifecycle-revoked-uid.pub.gpg"
gpg --batch --pinentry-mode loopback --passphrase '' --export-secret-keys "$fpr_u" > "$WORK/lifecycle-revoked-uid.sec.gpg"

# Multi-UID key: cert-only primary and signing subkey created at T0, then a
# second UID self-certification made at TSIGN (future relative to T0).
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Multi UID <multi@example.org>' ed25519 cert never
fpr_mu=$(fpr_of multi@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-add-key "$fpr_mu" ed25519 sign never
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
    --quick-add-uid "$fpr_mu" 'Lifecycle Future UID <future@example.org>'
gpg --export "$fpr_mu" > "$WORK/lifecycle-multi-uid.pub.gpg"

# Cert-only primary with a signing subkey, with the primary revoked at TREV.
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Revoked Primary Subkey <revps@example.org>' ed25519 cert never
fpr_rps=$(fpr_of revps@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-add-key "$fpr_rps" ed25519 sign never
printf 'revkey\ny\n0\nprimary rotated\n\ny\nsave\n' | gpg --batch --yes \
    --pinentry-mode loopback --passphrase '' --faked-system-time "${TREV}!" \
    --command-fd 0 --edit-key "$fpr_rps" > "$WORK/revps.log" 2>&1
gpg --export "$fpr_rps" > "$WORK/lifecycle-revoked-primary-subkey.pub.gpg"
```

The designated-revoker fixture is generated with a separate revoker key and a
designated-revoker subpacket on the target key:

```bash
T0=1735689600
TSIGN=$((T0 + 3600))
WORK=/tmp/lifecycle-fixtures
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Revoker <revoker@example.org>' ed25519 sign,cert never
rev=$(fpr_of revoker@example.org)
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Designated Revoker <desigrev@example.org>' ed25519 sign,cert never
tgt=$(fpr_of desigrev@example.org)
printf 'addrevoker\n%s\ny\nsave\n' "$rev" | gpg --batch --yes --pinentry-mode loopback \
    --passphrase '' --faked-system-time "${T0}!" --command-fd 0 --edit-key "$tgt" >/dev/null 2>&1
gpg --export "$tgt" > "$WORK/lifecycle-designated-revoker.pub.gpg"
printf 'lifecycle payload lifecycle-designated-revoker\n' > "$WORK/lifecycle-designated-revoker.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
    --digest-algo SHA256 --local-user "$tgt!" \
    --output "$WORK/lifecycle-designated-revoker.sig" --detach-sign "$WORK/lifecycle-designated-revoker.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --faked-system-time "${TSIGN}!" \
    --digest-algo SHA256 --local-user "$tgt!" \
    --output "$WORK/lifecycle-designated-revoker.bin" --sign "$WORK/lifecycle-designated-revoker.txt"
```

The double-revoked fixture is produced by revoking two copies of the same T0
key at `TREV` (`first`) and `TREV2` (`second`) and splicing the second
revocation signature packet into the first export (GnuPG exports only the
latest revocation from a single keyring):

```bash
set -euo pipefail
export GNUPGHOME=$(mktemp -d)
chmod 700 "$GNUPGHOME"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

T0=1735689600
TREV=$((T0 + 7200))
TREV2=$((T0 + 10800))
WORK=/tmp/lifecycle-fixtures
rm -rf "$WORK" && mkdir -p "$WORK"

fpr_of() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr:/{print $10; exit}'; }
gpg --batch --pinentry-mode loopback --passphrase '' --faked-system-time "${T0}!" \
    --quick-gen-key 'Lifecycle Double Revoked <dblrev@example.org>' ed25519 sign,cert never
fpr_dr=$(fpr_of dblrev@example.org)
gpgconf --homedir "$GNUPGHOME" --kill gpg-agent >/dev/null 2>&1 || true
cp -a "$GNUPGHOME" "$WORK/gnupg-double-orig"

printf 'revkey\ny\n0\nfirst\n\ny\nsave\n' | gpg --batch --yes \
    --pinentry-mode loopback --passphrase '' --faked-system-time "${TREV}!" \
    --command-fd 0 --edit-key "$fpr_dr" > "$WORK/drev1.log" 2>&1
gpg --export "$fpr_dr" > "$WORK/double-revoked-first.pub.gpg"

gpgconf --homedir "$GNUPGHOME" --kill gpg-agent >/dev/null 2>&1 || true
rm -rf "$GNUPGHOME"
cp -a "$WORK/gnupg-double-orig" "$GNUPGHOME"
printf 'revkey\ny\n0\nsecond\n\ny\nsave\n' | gpg --batch --yes \
    --pinentry-mode loopback --passphrase '' --faked-system-time "${TREV2}!" \
    --command-fd 0 --edit-key "$fpr_dr" > "$WORK/drev2.log" 2>&1
gpg --export "$fpr_dr" > "$WORK/double-revoked-second.pub.gpg"
```

The exported blocks each have packet tags `[6, 2, 13, 2]` (primary,
revocation, UID, UID self-certification). Combine them with the packet splitter
below: keep the primary and first revocation from the first export, insert the
second export's revocation packet, then append the remaining packets from the
first export. The result has tags `[6, 2, 2, 13, 2]`.

The revoked-UID `-only` and `-old` variants are derived by splicing packets
from `lifecycle-revoked-uid.pub.gpg` (they are not separate GnuPG exports):

- `lifecycle-revoked-uid-only.pub.gpg`: primary packet + secondary UID packet +
  its 0x30 certification-revocation signature + its original 0x13
  certification (packets 0, 3, 4, 5). It is a key block whose only UID is
  revoked.
- `lifecycle-revoked-uid-old.pub.gpg`: the same packets without the 0x30
  revocation packet (packets 0, 3, 5), modelling an old key block exported
  before the revocation.

```python
from pathlib import Path

def split_packets(data):
    out, i = [], 0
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
packets = split_packets((keys / "lifecycle-revoked-uid.pub.gpg").read_bytes())
(keys / "lifecycle-revoked-uid-only.pub.gpg").write_bytes(
    b"".join(packets[i][1] for i in (0, 3, 4, 5))
)
(keys / "lifecycle-revoked-uid-old.pub.gpg").write_bytes(
    b"".join(packets[i][1] for i in (0, 3, 5))
)

first = split_packets(Path("/tmp/lifecycle-fixtures/double-revoked-first.pub.gpg").read_bytes())
second = split_packets(Path("/tmp/lifecycle-fixtures/double-revoked-second.pub.gpg").read_bytes())
assert [tag for tag, _ in first] == [6, 2, 13, 2]
assert [tag for tag, _ in second] == [6, 2, 13, 2]
(keys / "lifecycle-double-revoked-key.pub.gpg").write_bytes(
    b"".join(first[i][1] for i in (0, 1))
    + second[1][1]
    + b"".join(first[i][1] for i in (2, 3))
)
```
