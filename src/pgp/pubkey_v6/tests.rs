//! Unit tests for RFC 9580 V6 public-key encryption, PKESK and SEIPDv2.
use super::*;
use crate::pgp::test_support::*;

const V6_RFC_A5: &str = include_str!("../../../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc");
const V6_RFC_A8: &str = include_str!("../../../tests/v6/rfc9580/rfc9580-a8-x25519-ocb.asc");
const V6_RFC_A4: &str = include_str!("../../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc");

fn decrypt_with(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    text_mode: bool,
) -> Result<Decrypted, Error> {
    let mut notice = |_message: &str| {};
    decrypt(data, key, password, options, text_mode, &mut notice)
}

fn encrypted_parts() -> Vec<(u8, Vec<u8>)> {
    let message = encrypt(b"payload", V6_ED25519_PUB, None, false).expect("encrypt");
    let parts = split(&message);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, TAG_PUBENCRYPTED_SESSKEY);
    assert_eq!(parts[1].0, super::TAG_SEIPD);
    parts
}

fn with_pkesk(mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut parts = encrypted_parts();
    mutate(&mut parts[0].1);
    repackage(&parts)
}

fn with_seipd(mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut parts = encrypted_parts();
    mutate(&mut parts[1].1);
    repackage(&parts)
}

fn rewrite_v6_secret_packet(
    key: &[u8],
    target_tag: u8,
    mutate: impl FnOnce(&mut Vec<u8>, usize),
) -> Vec<u8> {
    let mut parts = split(key);
    let mut mutate = Some(mutate);
    let mut rewritten = 0usize;
    for (tag, body) in &mut parts {
        if *tag != target_tag {
            continue;
        }
        if let Some(mutate) = mutate.take() {
            let public = key::parse_public_v6(body).expect("v6 public part");
            mutate(body, public.public_len);
            rewritten += 1;
        }
    }
    assert_eq!(rewritten, 1, "one V6 secret packet with tag {target_tag}");
    repackage(&parts)
}

#[test]
fn rfc_a8_public_key_decrypts() {
    let message = dearmor(V6_RFC_A8);
    let key = dearmor(V6_RFC_A4);
    let out = decrypt_with(&message, &key, None, None, false)
        .unwrap_or_else(|error| panic!("A.8: {error:?}"));
    assert_eq!(out.data, b"Hello, world!");
    // The same message decrypted with the locked form of the same key
    // (A.5) exercises protected PKESK decryption and error precedence.
    let locked = dearmor(V6_RFC_A5);
    assert_eq!(
        decrypt_with(&message, &locked, None, None, false).unwrap_err(),
        Error::NeedSecretPassword
    );
    assert_eq!(
        decrypt_with(&message, &locked, Some(b""), None, false).unwrap_err(),
        Error::NeedSecretPassword
    );
    assert_eq!(
        decrypt_with(&message, &locked, Some(b"wrong"), None, false).unwrap_err(),
        Error::WrongPassword
    );
    let out = decrypt_with(
        &message,
        &locked,
        Some(b"correct horse battery staple"),
        None,
        false,
    )
    .expect("A.5 decrypts A.8");
    assert_eq!(out.data, b"Hello, world!");
    // A.8 contains a binary literal packet.
    assert_eq!(
        decrypt_with(&message, &key, None, None, true).unwrap_err(),
        Error::NotText
    );
}

#[test]
fn unified_dispatch_and_v6_round_trips() {
    for (public, secret, password, label) in [
        (V6_ED25519_PUB, V6_ED25519_SEC, None, "ed25519+x25519"),
        (V6_DIRECT_PUB, V6_DIRECT_SEC, None, "direct"),
        (V6_SIGNSUB_PUB, V6_SIGNSUB_SEC, None, "signsub"),
        (V6_ED448_PUB, V6_ED448_SEC, None, "ed448+x448"),
        (
            V6_PROTECTED_PUB,
            V6_PROTECTED_SEC,
            Some(&b"secret"[..]),
            "protected",
        ),
    ] {
        let message = encrypt(b"\x00binary\xff", public, None, false)
            .unwrap_or_else(|error| panic!("{label} encrypt: {error:?}"));
        let out = decrypt_with(&message, secret, password, None, false)
            .unwrap_or_else(|error| panic!("{label} decrypt: {error:?}"));
        assert_eq!(out.data, b"\x00binary\xff", "{label}");

        // Passing a password for an unprotected key is ignored.
        if password.is_none() {
            let out = decrypt_with(&message, secret, Some(b"ignored"), None, false)
                .unwrap_or_else(|error| panic!("{label} ignored password: {error:?}"));
            assert_eq!(out.data, b"\x00binary\xff", "{label}");
        }
    }

    // Text, unicode, CRLF and compression options.
    let text = b"Hello, world!\nSecond line\n";
    for (options, decrypt_options, text_mode, payload, unicode) in [
        (None, None, true, &text[..], false),
        (
            Some(&b"unicode-mode=1"[..]),
            None,
            true,
            "привет, мир\n".as_bytes(),
            true,
        ),
        (
            Some(&b"convert-crlf=1"[..]),
            Some(&b"convert-crlf=1"[..]),
            true,
            &b"line one\nline two\n"[..],
            false,
        ),
        (Some(&b"compress-algo=1"[..]), None, false, &text[..], false),
        (
            Some(&b"compress-algo=2,cipher-algo=aes256"[..]),
            None,
            false,
            &text[..],
            false,
        ),
    ] {
        let message = encrypt(payload, V6_ED25519_PUB, options, text_mode).expect("encrypt");
        let out = decrypt_with(&message, V6_ED25519_SEC, None, decrypt_options, text_mode)
            .expect("decrypt");
        assert_eq!(out.data, payload);
        assert_eq!(out.unicode, unicode);
    }
}

#[test]
fn v6_encryption_rejects_bad_options_and_keys() {
    assert_eq!(
        encrypt(b"x", V6_ED25519_PUB, Some(b"cipher-algo=3des"), false).unwrap_err(),
        Error::UnsupportedCipher
    );
    assert_eq!(
        encrypt(b"x", V6_ED25519_PUB, Some(b"cipher-algo=cast5"), false).unwrap_err(),
        Error::UnsupportedCipher
    );
    assert_eq!(
        encrypt(b"x", V6_ED25519_PUB, Some(b"bogus=1"), false).unwrap_err(),
        Error::Argument
    );
    // Secret keys are refused for encryption and public keys for decryption.
    assert_eq!(
        encrypt(b"x", V6_ED25519_SEC, None, false).unwrap_err(),
        Error::ExpectPublicKey
    );
    assert_eq!(
        encrypt(b"x", V6_PROTECTED_SEC, None, false).unwrap_err(),
        Error::ExpectPublicKey
    );
    let message = encrypt(b"x", V6_ED25519_PUB, None, false).expect("encrypt");
    assert_eq!(
        decrypt_with(&message, V6_ED25519_PUB, None, None, false).unwrap_err(),
        Error::ExpectSecretKey
    );

    // Expired, revoked and fail-closed-revocation keys have no usable
    // encryption component at the current time.
    for key in [
        V6_EXPIRED_SUB_PUB,
        V6_REVOKED_KEY_PUB,
        V6_REVOKED_SUB_PUB,
        V6_DESIGNATED_PUB,
        V6_FOREIGN_PUB,
    ] {
        assert_eq!(
            encrypt(b"x", key, None, false).unwrap_err(),
            Error::NoUsableKey
        );
    }

    // Strip the encryption subkey from a key to leave only a signing key.
    let signing_only: Vec<(u8, Vec<u8>)> = split(V6_ED25519_PUB)
        .into_iter()
        .take_while(|(tag, _)| !matches!(tag, 14 | 7))
        .collect();
    assert_eq!(
        encrypt(b"x", &repackage(&signing_only), None, false).unwrap_err(),
        Error::NoUsableKey
    );

    // V6-only helper rejects V4, V5 and mixed keyrings explicitly.
    assert_eq!(
        encrypt(b"x", RSA_PUB, None, false).unwrap_err(),
        Error::NotV6Key
    );
    let mut v5_parts = split(V6_ED25519_PUB);
    v5_parts[0].1[0] = 5;
    let v5 = repackage(&v5_parts);
    assert_eq!(
        encrypt(b"x", &v5, None, false).unwrap_err(),
        Error::UnsupportedKeyVersion
    );
    let mut mixed = V6_ED25519_PUB.to_vec();
    mixed.extend_from_slice(RSA_PUB);
    assert_eq!(
        encrypt(b"x", &mixed, None, false).unwrap_err(),
        Error::MixedKeyVersions
    );
    let mut mixed2 = RSA_PUB.to_vec();
    mixed2.extend_from_slice(V6_ED25519_PUB);
    assert_eq!(
        decrypt_with(&message, &mixed2, None, None, false).unwrap_err(),
        Error::MixedKeyVersions
    );
}

#[test]
fn v6_protected_key_password_errors() {
    let message = encrypt(b"secret payload", V6_PROTECTED_PUB, None, false).expect("encrypt");
    assert_eq!(
        decrypt_with(&message, V6_PROTECTED_SEC, None, None, false).unwrap_err(),
        Error::NeedSecretPassword
    );
    assert_eq!(
        decrypt_with(&message, V6_PROTECTED_SEC, Some(b""), None, false).unwrap_err(),
        Error::NeedSecretPassword
    );
    assert_eq!(
        decrypt_with(&message, V6_PROTECTED_SEC, Some(b"wrong"), None, false).unwrap_err(),
        Error::WrongPassword
    );
}

#[test]
fn v6_protected_key_header_tampering_and_error_precedence() {
    // The fixtures encrypt to their protected X25519/X448 encryption
    // subkeys.
    let target = TAG_SECRET_SUBKEY;
    for (fixture, public, secret) in [
        ("ed25519", V6_PROTECTED_PUB, V6_PROTECTED_SEC),
        ("ed448", V6_PROTECTED_ED448_PUB, V6_PROTECTED_ED448_SEC),
    ] {
        let message = encrypt(b"secret payload", public, None, false)
            .unwrap_or_else(|error| panic!("{fixture} encrypt: {error:?}"));
        let tampered = [
            (
                "usage",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    assert_eq!(body[public_len], 0xfd);
                    body[public_len] = 0xff;
                }),
                Error::CorruptKey,
            ),
            (
                "cipher",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    assert_eq!(body[public_len + 2], 9);
                    body[public_len + 2] = 6;
                }),
                Error::UnsupportedCipher,
            ),
            (
                "aead",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    assert_eq!(body[public_len + 3], 2);
                    body[public_len + 3] = 99;
                }),
                Error::UnsupportedCipher,
            ),
            (
                "outer-length",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 1] -= 1;
                }),
                Error::CorruptKey,
            ),
            (
                "s2k-length",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 4] += 1;
                }),
                Error::CorruptKey,
            ),
            (
                "s2k-type",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    assert_eq!(body[public_len + 5], 4);
                    body[public_len + 5] = 1;
                }),
                Error::CorruptKey,
            ),
            (
                "argon2-t",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 22] = 0;
                }),
                Error::CorruptKey,
            ),
            (
                "argon2-p",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 23] = 33;
                }),
                Error::CorruptKey,
            ),
            (
                "argon2-m",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 24] = 22;
                }),
                Error::CorruptKey,
            ),
        ];
        for (label, key, expected) in &tampered {
            // Header validation runs before password checks and KDF work,
            // so missing, empty, wrong and even correct passwords all
            // report the same structural error.
            for password in [
                None,
                Some(&b""[..]),
                Some(&b"wrong"[..]),
                Some(&b"secret"[..]),
            ] {
                assert_eq!(
                    decrypt_with(&message, key, password, None, false).unwrap_err(),
                    *expected,
                    "{fixture} {label} {password:?}"
                );
            }
        }

        // Tampering with the AEAD nonce or encrypted private material fails
        // the unlock check as WrongPassword without panicking or leaking
        // data.
        for (label, key) in [
            (
                "nonce",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 25] ^= 1;
                }),
            ),
            (
                "secret-ciphertext",
                rewrite_v6_secret_packet(secret, target, |body, public_len| {
                    body[public_len + 40] ^= 1;
                }),
            ),
        ] {
            for password in [Some(&b"wrong"[..]), Some(&b"secret"[..])] {
                assert_eq!(
                    decrypt_with(&message, &key, password, None, false).unwrap_err(),
                    Error::WrongPassword,
                    "{fixture} {label} {password:?}"
                );
            }
        }
    }
}

#[test]
fn v6_pkesk_recipients_algorithms_and_framing() {
    // Recipient fingerprint mismatch.
    assert_eq!(
        decrypt_with(
            &with_pkesk(|body| body[3] ^= 1),
            V6_ED25519_SEC,
            None,
            None,
            false
        )
        .unwrap_err(),
        Error::WrongKey
    );
    // A.8 is encrypted to the A.3/A.4 subkey; a different v6 secret key
    // must fail as WrongKey.
    let a8 = dearmor(V6_RFC_A8);
    assert_eq!(
        decrypt_with(&a8, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::WrongKey
    );

    // Anonymous v6 PKESK (fingerprint size 0) selects the single
    // encryption subkey.
    let anonymous = with_pkesk(|body| {
        let values = body[35..].to_vec();
        body.clear();
        body.extend_from_slice(&[6, 0]);
        body.extend_from_slice(&values);
    });
    let out = decrypt_with(&anonymous, V6_ED25519_SEC, None, None, false)
        .expect("anonymous PKESK decrypts");
    assert_eq!(out.data, b"payload");

    // Unknown/unsupported public-key algorithms report UnknownPubAlgo.
    for algorithm in [0, 3, 16, 17, 19, 27, 99] {
        assert_eq!(
            decrypt_with(
                &with_pkesk(|body| body[35] = algorithm),
                V6_ED25519_SEC,
                None,
                None,
                false
            )
            .unwrap_err(),
            Error::UnknownPubAlgo,
            "algorithm {algorithm}"
        );
    }
    // v3 PKESK, invalid fingerprint lengths/versions and truncation are
    // corrupt data.
    for mutate in [
        |body: &mut Vec<u8>| body[0] = 3,
        |body: &mut Vec<u8>| body[1] = 0xff,
        |body: &mut Vec<u8>| body[1] = 32,
        |body: &mut Vec<u8>| body[1] = 34,
        |body: &mut Vec<u8>| body[2] = 5,
        |body: &mut Vec<u8>| body.truncate(35),
        |body: &mut Vec<u8>| body.truncate(40),
        |body: &mut Vec<u8>| body.push(0),
    ] {
        assert_eq!(
            decrypt_with(&with_pkesk(mutate), V6_ED25519_SEC, None, None, false).unwrap_err(),
            Error::CorruptData
        );
    }
}

#[test]
fn v6_message_packet_order_and_duplicates() {
    // Missing PKESK or data packet.
    let mut parts = encrypted_parts();
    let seipd_only = repackage(&parts.split_off(1));
    assert_eq!(
        decrypt_with(&seipd_only, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    let parts = encrypted_parts();
    assert_eq!(
        decrypt_with(&repackage(&parts[..1]), V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    // Swapped order, duplicate PKESK, duplicate SEIPD and unexpected tags.
    let swapped = repackage(&[parts[1].clone(), parts[0].clone()]);
    assert_eq!(
        decrypt_with(&swapped, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    let duplicate_pkesk = repackage(&[parts[0].clone(), parts[0].clone(), parts[1].clone()]);
    assert_eq!(
        decrypt_with(&duplicate_pkesk, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    let duplicate_seipd = repackage(&[parts[0].clone(), parts[1].clone(), parts[1].clone()]);
    assert_eq!(
        decrypt_with(&duplicate_seipd, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    for tag in [3, 9, 11, 21] {
        let mut extra = parts.clone();
        extra.insert(0, (tag, vec![6, 0]));
        assert_eq!(
            decrypt_with(&repackage(&extra), V6_ED25519_SEC, None, None, false).unwrap_err(),
            Error::CorruptData,
            "outer tag {tag}"
        );
    }
    // A marker packet is ignored.
    let mut marker = vec![(super::TAG_MARKER, b"PGP".to_vec())];
    marker.extend(parts);
    let out = decrypt_with(&repackage(&marker), V6_ED25519_SEC, None, None, false)
        .expect("marker ignored");
    assert_eq!(out.data, b"payload");
}

#[test]
#[allow(clippy::type_complexity)]
fn v6_encryption_decryption_soak() {
    let keys: [(&[u8], &[u8], Option<&[u8]>, &str); 5] = [
        (V6_ED25519_PUB, V6_ED25519_SEC, None, "ed25519+x25519"),
        (V6_DIRECT_PUB, V6_DIRECT_SEC, None, "direct"),
        (V6_SIGNSUB_PUB, V6_SIGNSUB_SEC, None, "signsub"),
        (V6_ED448_PUB, V6_ED448_SEC, None, "ed448+x448"),
        (
            V6_PROTECTED_PUB,
            V6_PROTECTED_SEC,
            Some(&b"secret"[..]),
            "protected",
        ),
    ];
    let lengths = [0usize, 1, 15, 128, 4096, 8192, 16384];
    let options: [Option<&[u8]>; 5] = [
        None,
        Some(b"cipher-algo=aes128"),
        Some(b"cipher-algo=aes192"),
        Some(b"cipher-algo=aes256,compress-algo=1"),
        Some(b"cipher-algo=aes128,compress-algo=2"),
    ];

    for round in 0..35 {
        let (public, secret, password, label) = keys[round % keys.len()];
        let len = lengths[round % lengths.len()];
        let payload: Vec<u8> = (0..len)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(7))
            .collect();
        let opts = options[round % options.len()];
        let message = encrypt(&payload, public, opts, false)
            .unwrap_or_else(|error| panic!("{label} round {round}: encrypt {error:?}"));
        let out = decrypt_with(&message, secret, password, None, false)
            .unwrap_or_else(|error| panic!("{label} round {round}: decrypt {error:?}"));
        assert_eq!(out.data, payload, "{label} round {round}");
        assert!(!out.unicode, "{label} round {round}");
    }

    let text_cases: [(&[u8], Option<&[u8]>, Option<&[u8]>, &str); 5] = [
        (b"plain text\n", None, None, "plain"),
        (
            "привет, мир\n".as_bytes(),
            Some(b"unicode-mode=1"),
            None,
            "unicode",
        ),
        (
            b"line one\nline two\n",
            Some(b"convert-crlf=1"),
            Some(b"convert-crlf=1"),
            "crlf",
        ),
        (b"compressed text\n", Some(b"compress-algo=1"), None, "zip"),
        (b"compressed text\n", Some(b"compress-algo=2"), None, "zlib"),
    ];
    for round in 0..20 {
        let (payload, encrypt_options, decrypt_options, label) =
            text_cases[round % text_cases.len()];
        let message = encrypt(payload, V6_ED25519_PUB, encrypt_options, true)
            .unwrap_or_else(|error| panic!("{label} text round {round}: {error:?}"));
        let out = decrypt_with(&message, V6_ED25519_SEC, None, decrypt_options, true)
            .unwrap_or_else(|error| panic!("{label} text round {round}: {error:?}"));
        assert_eq!(out.data, payload, "{label} text round {round}");
        assert_eq!(
            out.unicode,
            encrypt_options == Some(&b"unicode-mode=1"[..]),
            "{label} text round {round}"
        );
    }
}

#[test]
fn v6_encrypted_message_mutation_soak() {
    let message = encrypt(
        b"mutation soak payload for RFC 9580 SEIPDv2\n",
        V6_ED25519_PUB,
        None,
        false,
    )
    .expect("encrypt");
    // Every truncation must be rejected without panicking.
    for len in 0..message.len() {
        assert!(
            decrypt_with(&message[..len], V6_ED25519_SEC, None, None, false).is_err(),
            "truncation to {len} bytes was accepted"
        );
    }
    // Every single-byte mutation must be rejected by framing, PKESK or
    // AEAD authentication.
    for index in 0..message.len() {
        for mask in [0x01u8, 0x80] {
            let mut mutated = message.clone();
            mutated[index] ^= mask;
            assert!(
                decrypt_with(&mutated, V6_ED25519_SEC, None, None, false).is_err(),
                "byte {index} xor {mask:#04x} was accepted"
            );
        }
    }
    // Extra/duplicate/misordered packets and wrong recipient keys fail
    // cleanly as well.
    let parts = split(&message);
    let mut extra = parts.clone();
    extra.push((super::super::TAG_PADDING, vec![0x00]));
    assert!(decrypt_with(&repackage(&extra), V6_ED25519_SEC, None, None, false).is_err());
    assert!(decrypt_with(&message, V6_ED448_SEC, None, None, false).is_err());
    assert!(decrypt_with(&message, V6_DIRECT_SEC, None, None, false).is_err());
    assert!(decrypt_with(&message, RSA_PUB, None, None, false).is_err());
}

#[test]
fn v6_seipdv2_rejects_v1_malformed_and_tampered_data() {
    // SEIPDv1 is not valid with a PKESK v6.
    let seipdv1 = with_seipd(|body| {
        body.clear();
        body.push(1);
    });
    assert_eq!(
        decrypt_with(&seipdv1, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    // Non-AES cipher and unsupported AEAD mode.
    assert_eq!(
        decrypt_with(
            &with_seipd(|body| body[1] = 3),
            V6_ED25519_SEC,
            None,
            None,
            false
        )
        .unwrap_err(),
        Error::UnsupportedCipher
    );
    for (offset, value) in [(2, 0), (2, 4), (2, 99), (3, 0), (3, 255)] {
        assert_eq!(
            decrypt_with(
                &with_seipd(|body| body[offset] = value),
                V6_ED25519_SEC,
                None,
                None,
                false
            )
            .unwrap_err(),
            Error::CorruptData,
            "offset {offset} value {value}"
        );
    }
    // Truncated salt/header/ciphertext and tampered AEAD tag/chunks.
    for mutate in [
        |body: &mut Vec<u8>| {
            body.truncate(4);
        },
        |body: &mut Vec<u8>| {
            body.truncate(35);
        },
        |body: &mut Vec<u8>| {
            body.pop();
        },
        |body: &mut Vec<u8>| {
            let len = body.len();
            body[len - 1] ^= 1;
        },
        |body: &mut Vec<u8>| {
            body[40] ^= 1;
        },
    ] {
        assert_eq!(
            decrypt_with(&with_seipd(mutate), V6_ED25519_SEC, None, None, false).unwrap_err(),
            Error::CorruptData
        );
    }
    // Truncated outer framing.
    let mut message = encrypt(b"payload", V6_ED25519_PUB, None, false).expect("encrypt");
    message.pop();
    assert_eq!(
        decrypt_with(&message, V6_ED25519_SEC, None, None, false).unwrap_err(),
        Error::CorruptData
    );
    // Inner data errors surface after successful decryption.
    let message = encrypt(b"binary", V6_ED25519_PUB, None, false).expect("encrypt");
    assert_eq!(
        decrypt_with(&message, V6_ED25519_SEC, None, None, true).unwrap_err(),
        Error::NotText
    );
}
