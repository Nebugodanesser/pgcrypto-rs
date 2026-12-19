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
| `ecdsa-p256.sec.gpg`, `ecdsa-p256.sec.pub.gpg` | ECDSA NIST P-256 sign/cert | `6014CA2AC8EC3CD3` | `EA2B8A528582F0084DD2EBDA6014CA2AC8EC3CD3` | Unprotected |
| `ecdsa-p384.sec.gpg`, `ecdsa-p384.sec.pub.gpg` | ECDSA NIST P-384 sign/cert | `90E24865EC1770DD` | `CA508AB3CC0C5F4377EEA18090E24865EC1770DD` | Unprotected |
| `ecdsa-p521.sec.gpg`, `ecdsa-p521.sec.pub.gpg` | ECDSA NIST P-521 sign/cert | `28518ECD4CDBABA8` | `6732FC11BECBC09F4608BA0F28518ECD4CDBABA8` | Unprotected |
| `rsa2048.sec.gpg`, `rsa2048.pub.gpg` | RSA 2048 sign/cert primary | `9D7B090BFF9D67F9` | `24D2D21FBCA29D6043DAB8E59D7B090BFF9D67F9` | Unprotected |
| `rsa2048-protected.sec.gpg`, `rsa2048-protected.pub.gpg` | RSA 2048 sign/cert primary | `473DE7A1F37D3877` | `176CF5C6D79CA2B03CCEE074473DE7A1F37D3877` | S2K-protected, passphrase `secret` |

`tests/signed/` contains binary OpenPGP messages produced by `gpg --sign`
(compressed, SHA-256 digest) for the GnuPG-to-extension verification tests:

| Fixture | Signing key | Payload |
| --- | --- | --- |
| `gpg-ed25519-primary.bin` | `cv25519.sec.gpg` primary Ed25519 | `GnuPG Ed25519 primary\n` |
| `gpg-ed25519-protected.bin` | `ed25519-prot.sec.gpg` protected primary | `GnuPG Ed25519 protected: привет\n` |
| `gpg-ed25519-subkey.bin` | `ed25519-sub.sec.gpg` signing subkey | `GnuPG Ed25519 subkey\n` |

The fixtures include GnuPG's creation timestamp, so regenerating them changes
their bytes; the tests verify validity and payload rather than exact bytes.

## Regenerating

```sh
export GNUPGHOME=$(mktemp -d)
chmod 700 "$GNUPGHOME"

# RSA, unprotected.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'RSA <rsa@example.org>' rsa2048 sign,cert never
fpr=$(gpg --list-keys --with-colons rsa@example.org | awk -F: '/^fpr:/{print $10; exit}')
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" rsa2048 encr never

# The same key with a protected secret subkey.
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-gen-key 'RSA Protected <rsaprot@example.org>' rsa2048 sign,cert never
fpr=$(gpg --list-keys --with-colons rsaprot@example.org | awk -F: '/^fpr:/{print $10; exit}')
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-add-key "$fpr" rsa2048 encr never

# ElGamal (GnuPG can still create ElGamal encryption subkeys).
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'ElGamal <elg@example.org>' dsa2048 sign,cert never
fpr=$(gpg --list-keys --with-colons elg@example.org | awk -F: '/^fpr:/{print $10; exit}')
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$fpr" elg2048 encr never

# Curve25519 and NIST curves need an Ed25519 primary, because ECDH cannot be a
# primary algorithm.
for curve in cv25519 nistp256 nistp384 nistp521; do
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-gen-key "ECDH $curve <$curve@example.org>" ed25519 sign,cert never
    fpr=$(gpg --list-keys --with-colons "$curve@example.org" | awk -F: '/^fpr:/{print $10; exit}')
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --quick-add-key "$fpr" "$curve" encr never
done

# Export.
gpg --export rsa@example.org > rsa2048.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase '' \
    --export-secret-keys rsa@example.org > rsa2048.sec.gpg
gpg --armor --export rsa@example.org > rsa2048.pub.asc
# ... and likewise for the other identities.

# Signing: protected Ed25519 primary (passphrase "secret").
gpg --batch --pinentry-mode loopback --passphrase secret \
    --quick-gen-key 'Ed Prot <edprot@example.org>' ed25519 sign,cert never
gpg --export edprot@example.org > ed25519-prot.sec.pub.gpg
gpg --batch --pinentry-mode loopback --passphrase secret \
    --export-secret-keys edprot@example.org > ed25519-prot.sec.gpg

# Signing: cert-only primary with a signing-only subkey.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'Ed Sub <edsub@example.org>' ed25519 cert never
fpr=$(gpg --list-keys --with-colons edsub@example.org | awk -F: '/^fpr:/{print $10; exit}')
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

# Signing: ECDSA NIST P-256/P-384/P-521.
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC256 <p256@example.org>' nistp256 sign,cert never
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC384 <p384@example.org>' nistp384 sign,cert never
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'EC521 <p521@example.org>' nistp521 sign,cert never
for name in p256:ecdsa-p256 p384:ecdsa-p384 p521:ecdsa-p521; do
    address=${name%%:*}@example.org
    file=${name##*:}
    gpg --export "$address" > "$file.sec.pub.gpg"
    gpg --batch --pinentry-mode loopback --passphrase '' \
        --export-secret-keys "$address" > "$file.sec.gpg"
done

# GnuPG-signed fixtures (examples; substitute a temporary message filename).
tmp=$(mktemp -d)
printf '%s' 'GnuPG Ed25519 primary' > "$tmp/msg.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --compress-algo ZIP --digest-algo SHA256 \
    --local-user '05E72A622FAE00E42C47F38737DBADC7A5CB9205!' \
    --output tests/signed/gpg-ed25519-primary.bin --sign "$tmp/msg.txt"
printf '%s' 'GnuPG Ed25519 protected: привет' > "$tmp/msg.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase secret \
    --compress-algo ZIP --digest-algo SHA256 \
    --local-user 'B7B9EDE9E9BD0C2259AC32043D7E5EFE1CCBA7F7!' \
    --output tests/signed/gpg-ed25519-protected.bin --sign "$tmp/msg.txt"
printf '%s' 'GnuPG Ed25519 subkey' > "$tmp/msg.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' \
    --compress-algo ZIP --digest-algo SHA256 \
    --local-user 'E1F587D5023DB72501126628C591D95199EB9B60!' \
    --output tests/signed/gpg-ed25519-subkey.bin --sign "$tmp/msg.txt"
```
