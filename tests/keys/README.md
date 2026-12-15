# PGP test keys

All keys were generated with GnuPG 2.2 into a throwaway `GNUPGHOME` and are
only used to exercise the public-key paths in two directions: our
implementation encrypts and contrib decrypts, then the other way round.
Nothing here is secret.

The protected keys use the passphrase `secret`.

| File | Primary | Encryption subkey | Key ID |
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

`rsa2048.pub.asc` is the ASCII-armored form of `rsa2048.pub.gpg` and feeds the
`dearmor`/`armor` round-trip tests.

## Regenerating

```sh
export GNUPGHOME=$(mktemp -d)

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
```

The key IDs above come from `gpg --list-keys --with-colons`; `pgp_key_id()`
reports the encryption subkey's ID, not the primary's.
