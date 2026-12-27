//! Unit tests for key IDs and key/secret packet parsing.
use super::*;
use crate::pgp::test_support::*;

const SIGN_ONLY: &[u8] = include_bytes!("../../../tests/keys/signonly.pub.gpg");
const CV25519: &[u8] = include_bytes!("../../../tests/keys/cv25519.pub.gpg");
const NISTP256: &[u8] = include_bytes!("../../../tests/keys/ecdh-nistp256.pub.gpg");
const NISTP384: &[u8] = include_bytes!("../../../tests/keys/ecdh-nistp384.pub.gpg");
const NISTP521: &[u8] = include_bytes!("../../../tests/keys/ecdh-nistp521.pub.gpg");

fn id(data: &[u8]) -> String {
    key_id(data).unwrap().as_text()
}

#[test]
fn rsa_key_block_reports_the_encryption_subkey() {
    // The primary key is signing-only; the encryption subkey's ID comes
    // from `gpg --list-keys`.
    assert_eq!(id(RSA_PUB), "80D0F0E1A2F8AC9D");
    // Secret key blocks produce the same ID from the public part.
    assert_eq!(id(RSA_SEC), "80D0F0E1A2F8AC9D");
}

#[test]
fn dsa_key_block_reports_no_encryption_key() {
    assert_eq!(key_id(DSA_PUB), Err(Error::NoUsableKey));
}

#[test]
fn rsa_sign_only_key_reports_no_encryption_key() {
    assert_eq!(key_id(SIGN_ONLY), Err(Error::NoUsableKey));
}

#[test]
fn curve25519_keys_are_understood_as_a_superset() {
    assert_eq!(id(CV25519), "E7F7E51628CCC51C");
}

#[test]
fn nist_ecdh_keys_are_understood_as_a_superset() {
    assert_eq!(id(NISTP256), "31E16B9E5015D425");
    assert_eq!(id(NISTP384), "51B8F8D376B8B784");
    assert_eq!(id(NISTP521), "15C1EBDA8510CF26");
}

#[test]
fn symmetric_packets_report_symkey() {
    // A bare SKESK packet: tag 3, version 4, AES-128.
    assert_eq!(key_id(&[0xc3, 2, 4, 7]), Ok(KeyId::Symmetric));
}

#[test]
fn multiple_keys_are_rejected() {
    let mut both = RSA_PUB.to_vec();
    both.extend_from_slice(RSA_PUB);
    assert_eq!(key_id(&both), Err(Error::MultipleKeys));
}

#[test]
fn garbage_is_corrupt_data() {
    assert_eq!(key_id(b"\xde\xad\xbe\xef"), Err(Error::CorruptData));
    assert_eq!(
        key_id(b"\x99\x00\x01\x01\x04\x00\x00\x00\x00\x01"),
        Err(Error::CorruptData)
    );
}

const V6_ED448_PROTECTED_SEC: &[u8] =
    include_bytes!("../../../tests/v6/generated/ed448-x448-v6-protected.sec.gpg");

fn v6_id(data: &[u8]) -> String {
    key_id_v6(data).unwrap().as_text()
}

/// A minimal single V6 public-key packet (tag 6) with no subkeys.
fn minimal_v6_key(version: u8, algorithm: u8, material: &[u8]) -> Vec<u8> {
    let mut body = vec![version];
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(algorithm);
    body.extend_from_slice(&(material.len() as u32).to_be_bytes());
    body.extend_from_slice(material);
    let mut packet = vec![0xC0 | 6];
    if body.len() < 192 {
        packet.push(body.len() as u8);
    } else {
        packet.push(255);
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    packet.extend_from_slice(&body);
    packet
}

#[test]
fn v6_key_id_uses_the_high_64_bits_of_the_encryption_subkey() {
    assert_eq!(v6_id(V6_ED25519_PUB), "EF17768708971326");
    assert_eq!(v6_id(V6_ED25519_SEC), "EF17768708971326");
    assert_eq!(v6_id(V6_PROTECTED_PUB), "0B45E404BFD180F0");
    assert_eq!(v6_id(V6_DIRECT_PUB), "D5CD6C179D09AF6C");
    assert_eq!(v6_id(V6_ED448_PUB), "14679FF4B0E95EFC");
    assert_eq!(v6_id(V6_SHA384_PUB), "FBCE3482A635EAFF");
    // A signing subkey is ignored; the encryption subkey is selected.
    assert_eq!(v6_id(V6_SIGNSUB_PUB), "46AE2BD6DD45F46E");
    let a3 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
    ));
    assert_eq!(v6_id(&a3), "12C83F1E706F6308");
    let a4 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc"
    ));
    assert_eq!(v6_id(&a4), "12C83F1E706F6308");
    let a5 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc"
    ));
    assert_eq!(v6_id(&a5), "12C83F1E706F6308");
}

#[test]
fn unified_key_id_dispatches_v4_v6_and_rejects_v5_and_mixed() {
    assert_eq!(
        key_id_unified(RSA_PUB).map(KeyId::as_text),
        Ok("80D0F0E1A2F8AC9D".to_owned())
    );
    assert_eq!(
        key_id_unified(V6_ED25519_PUB).map(KeyId::as_text),
        Ok("EF17768708971326".to_owned())
    );
    // Existing message inspection stays on the V4/Unknown path.
    assert_eq!(key_id_unified(&[0xc3, 2, 4, 7]), Ok(KeyId::Symmetric));
    // Malformed PKESK on the V4/Unknown path still fails in the V4
    // message parser (not as an unexpected V6 packet).
    assert_eq!(key_id_unified(&[0xc1, 2, 3, 0]), Err(Error::CorruptData));
    assert_eq!(key_id_unified(&[0xfc, 1, 0]), Err(Error::CorruptData));

    let v5 = minimal_v6_key(5, ALG_ED25519, &[0u8; 32]);
    assert_eq!(key_id_unified(&v5), Err(Error::UnsupportedKeyVersion));
    let mut mixed = RSA_PUB.to_vec();
    mixed.extend_from_slice(V6_ED25519_PUB);
    assert_eq!(key_id_unified(&mixed), Err(Error::MixedKeyVersions));
    let mut mixed = V6_ED25519_PUB.to_vec();
    mixed.extend_from_slice(RSA_PUB);
    assert_eq!(key_id_unified(&mixed), Err(Error::MixedKeyVersions));
}

#[test]
fn v6_key_id_rejects_v4_v5_and_non_key_packets() {
    for v4 in [RSA_PUB, SIGN_ONLY, DSA_PUB] {
        assert_eq!(key_id_v6(v4), Err(Error::NotV6Key));
    }
    // A structurally valid V6-shaped key with version 5 is still V5.
    let v5 = minimal_v6_key(5, ALG_ED25519, &[0u8; 32]);
    assert_eq!(key_id_v6(&v5), Err(Error::NotV6Key));
    // PKESK and SKESK/SKESK-encrypted messages are rejected, not inspected.
    assert_eq!(key_id_v6(&[0xc1, 2, 3, 0]), Err(Error::UnexpectedPacket));
    assert_eq!(key_id_v6(&[0xc3, 2, 4, 7]), Err(Error::UnexpectedPacket));
    assert_eq!(key_id_v6(&[0xc9, 2, 4, 7]), Err(Error::UnexpectedPacket));
    // Unknown packet tags are corrupt, not silently skipped.
    assert_eq!(key_id_v6(&[0xfc, 1, 0]), Err(Error::CorruptData));
}

#[test]
fn v6_key_id_reports_missing_or_multiple_encryption_keys() {
    let signing_only = minimal_v6_key(6, ALG_ED25519, &[0u8; 32]);
    assert_eq!(key_id_v6(&signing_only), Err(Error::NoUsableKey));
    let unknown_algorithm = minimal_v6_key(6, 99, &[0u8; 32]);
    assert_eq!(key_id_v6(&unknown_algorithm), Err(Error::UnknownPubAlgo));
    let mut keyring = V6_ED25519_PUB.to_vec();
    keyring.extend_from_slice(V6_DIRECT_PUB);
    assert_eq!(key_id_v6(&keyring), Err(Error::MultipleKeys));
    assert_eq!(key_id_v6(b"\xde\xad\xbe\xef"), Err(Error::CorruptData));
}

#[test]
fn v6_public_parser_requires_exact_material_length() {
    let mut packet = minimal_v6_key(6, ALG_ED25519, &[0u8; 32]);
    let body_len = packet[1] as usize;
    // Truncate the 32-byte Ed25519 material to 31 bytes but keep the
    // declared material length, and adjust the packet length.
    let mut body = packet[2..2 + body_len].to_vec();
    body[6..10].copy_from_slice(&32u32.to_be_bytes());
    body.pop();
    let mut truncated = vec![packet[0], body.len() as u8];
    truncated.extend_from_slice(&body);
    let err = parse_public_v6(&body).unwrap_err();
    assert_eq!(err, Error::CorruptData);
    assert_eq!(key_id_v6(&truncated), Err(Error::CorruptData));

    // Material length zero, trailing public-packet bytes, and a bad
    // version.
    let empty = minimal_v6_key(6, ALG_ED25519, &[]);
    assert_eq!(key_id_v6(&empty), Err(Error::CorruptData));
    let mut trailing = packet.clone();
    trailing[1] += 1;
    trailing.push(1);
    assert_eq!(key_id_v6(&trailing), Err(Error::CorruptData));
    let mut body = packet[2..2 + body_len].to_vec();
    body[0] = 4;
    assert_eq!(parse_public_v6(&body).unwrap_err(), Error::NotV6Key);

    // Wrong material size for X25519/X448/Ed448.
    let x25519_short = minimal_v6_key(6, ALG_X25519, &[0u8; 31]);
    assert_eq!(key_id_v6(&x25519_short), Err(Error::CorruptData));
    let x448_short = minimal_v6_key(6, ALG_X448, &[0u8; 55]);
    assert_eq!(key_id_v6(&x448_short), Err(Error::CorruptData));
    let ed448_short = minimal_v6_key(6, ALG_ED448, &[0u8; 56]);
    assert_eq!(key_id_v6(&ed448_short), Err(Error::CorruptData));
    let _ = &mut packet;
}
/// Build a V6 packet body with a fake public prefix of `public_len`
/// bytes followed by the supplied secret protection header.
fn v6_secret_body(public_len: usize, header: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; public_len];
    body.extend_from_slice(header);
    body
}

fn v6_salted_spec(hash: u8) -> Vec<u8> {
    let mut spec = vec![1, hash];
    spec.extend_from_slice(&[0x11; 8]);
    spec
}

fn v6_iterated_spec(hash: u8) -> Vec<u8> {
    let mut spec = vec![3, hash];
    spec.extend_from_slice(&[0x22; 8]);
    spec.push(96);
    spec
}

fn v6_argon2_spec(t: u8, p: u8, m_enc: u8) -> Vec<u8> {
    let mut spec = vec![4];
    spec.extend_from_slice(&[0x33; 16]);
    spec.extend_from_slice(&[t, p, m_enc]);
    spec
}

fn v6_aead_header(sym: u8, aead: u8, spec: &[u8], nonce_len: usize) -> Vec<u8> {
    let mut params = vec![sym, aead, spec.len() as u8];
    params.extend_from_slice(spec);
    params.extend_from_slice(&vec![0x44; nonce_len]);
    let mut header = vec![253, params.len() as u8];
    header.extend_from_slice(&params);
    header
}

fn v6_cfb_header(sym: u8, spec: &[u8], iv_len: usize) -> Vec<u8> {
    let mut params = vec![sym, spec.len() as u8];
    params.extend_from_slice(spec);
    params.extend_from_slice(&vec![0x55; iv_len]);
    let mut header = vec![254, params.len() as u8];
    header.extend_from_slice(&params);
    header
}

#[test]
fn v6_secret_headers_accept_fixture_protection_and_unprotected_keys() {
    for packet in parse_packets(V6_ED25519_SEC).expect("unprotected packets") {
        if !matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
            continue;
        }
        let public = parse_public_v6(&packet.body).expect("v6 public part");
        assert_eq!(
            validate_v6_secret_header(&packet.body, public.public_len),
            Ok(V6SecretProtection::Unprotected)
        );
    }
    for key in [
        V6_PROTECTED_SEC,
        V6_ED448_PROTECTED_SEC,
        V6_SIGNSUB_PROTECTED_SEC,
    ] {
        let mut secret_packets = 0usize;
        for packet in parse_packets(key).expect("protected packets") {
            if !matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
                continue;
            }
            secret_packets += 1;
            let public = parse_public_v6(&packet.body).expect("v6 public part");
            assert_eq!(
                validate_v6_secret_header(&packet.body, public.public_len),
                Ok(V6SecretProtection::Encrypted)
            );
        }
        assert!(secret_packets >= 2, "primary and subkey are protected");
    }
}

#[test]
fn v6_secret_header_covers_aead_and_cfb_cipher_and_s2k_variants() {
    const PUBLIC_LEN: usize = 42;
    let check = |header: Vec<u8>| {
        validate_v6_secret_header(&v6_secret_body(PUBLIC_LEN, &header), PUBLIC_LEN)
    };

    // S2K usage 0 is the only unprotected form.
    assert_eq!(check(vec![0]), Ok(V6SecretProtection::Unprotected));

    // AEAD (usage 253): AES-128/192/256 with EAX/OCB/GCM nonce sizes and
    // Argon2 or iterated-and-salted S2K.
    for (sym, aead, nonce_len) in [
        (7, 1, 16),
        (7, 2, 15),
        (7, 3, 12),
        (8, 1, 16),
        (8, 3, 12),
        (9, 2, 15),
    ] {
        for spec in [v6_argon2_spec(1, 1, 16), v6_iterated_spec(10)] {
            assert_eq!(
                check(v6_aead_header(sym, aead, &spec, nonce_len)),
                Ok(V6SecretProtection::Encrypted),
                "sym {sym}, aead {aead}, spec {spec:?}"
            );
        }
    }
    for hash in [8, 9, 10, 11, 12, 14] {
        assert_eq!(
            check(v6_aead_header(9, 2, &v6_iterated_spec(hash), 15)),
            Ok(V6SecretProtection::Encrypted)
        );
    }

    // CFB (usage 254): both block sizes and salted/iterated S2K, with the
    // allowed V6 S2K hashes.
    for (sym, iv_len) in [
        (1, 8),
        (2, 8),
        (3, 8),
        (4, 8),
        (7, 16),
        (8, 16),
        (9, 16),
        (10, 16),
        (11, 16),
        (12, 16),
        (13, 16),
    ] {
        for hash in [8, 9, 10, 11, 12, 14] {
            for spec in [v6_salted_spec(hash), v6_iterated_spec(hash)] {
                assert_eq!(
                    check(v6_cfb_header(sym, &spec, iv_len)),
                    Ok(V6SecretProtection::Encrypted),
                    "sym {sym}, hash {hash}"
                );
            }
        }
    }
}

#[test]
fn v6_argon2_bounds_and_s2k_helpers_match_rfc9580_and_rpgp() {
    for p in 1..=32u8 {
        let min_m = 3 + f32::from(p).log2().ceil() as u8;
        assert_eq!(
            min_m,
            {
                let mut exponent = 0u8;
                while (1u16 << exponent) < u16::from(p) {
                    exponent += 1;
                }
                3 + exponent
            },
            "minimum memory exponent for p={p}"
        );
        for (t, expected) in [
            (0u8, false),
            (1, true),
            (32, true),
            (33, false),
            (255, false),
        ] {
            if expected {
                if min_m > 0 {
                    assert!(!v6_argon2_params_valid(t, p, min_m - 1));
                }
                assert!(v6_argon2_params_valid(t, p, min_m));
                assert!(v6_argon2_params_valid(t, p, 21));
                assert!(!v6_argon2_params_valid(t, p, 22));
                assert!(!v6_argon2_params_valid(t, p, 255));
            } else {
                assert!(!v6_argon2_params_valid(t, p, min_m));
            }
        }
    }
    for p in [0u8, 33, 255] {
        assert!(!v6_argon2_params_valid(1, p, 21));
    }

    // The hash allowlist and AEAD nonce sizes are shared with SKESK v6
    // parsing so protected V6 keys and SKESK packets accept the same
    // algorithms.
    for hash in [8, 9, 10, 11, 12, 14] {
        assert!(v6_s2k_hash_supported(hash), "hash {hash}");
    }
    for hash in [0, 1, 2, 3, 4, 5, 6, 7, 13, 15, 255] {
        assert!(!v6_s2k_hash_supported(hash), "hash {hash}");
    }
    assert_eq!(v6_aead_nonce_size(1), Some(16));
    assert_eq!(v6_aead_nonce_size(2), Some(15));
    assert_eq!(v6_aead_nonce_size(3), Some(12));
    for aead in [0, 4, 5, 99, 255] {
        assert_eq!(v6_aead_nonce_size(aead), None, "AEAD {aead}");
    }
}

#[test]
fn v6_secret_header_rejects_malformed_or_unsupported_protection() {
    const PUBLIC_LEN: usize = 42;
    let body = |header: &[u8]| v6_secret_body(PUBLIC_LEN, header);
    let validate = |header: &[u8]| validate_v6_secret_header(&body(header), PUBLIC_LEN);

    // Invalid public boundary and S2K usage values.
    assert_eq!(
        validate_v6_secret_header(&[0], 0),
        Err(SecretError::CorruptKey)
    );
    assert_eq!(
        validate_v6_secret_header(&[0; 8], 8),
        Err(SecretError::CorruptKey)
    );
    for usage in [1, 2, 3, 252, 255] {
        assert_eq!(validate(&[usage]), Err(SecretError::CorruptKey));
    }

    // AEAD cipher/AEAD mode errors are reported as unsupported cipher.
    let valid_aead = v6_aead_header(9, 2, &v6_argon2_spec(1, 1, 16), 15);
    for sym in [0, 1, 5, 6, 10, 14, 99] {
        let mut header = valid_aead.clone();
        header[2] = sym;
        assert_eq!(
            validate(&header),
            Err(SecretError::UnsupportedCipher),
            "AEAD cipher {sym}"
        );
    }
    for aead in [0, 4, 99] {
        let mut header = valid_aead.clone();
        header[3] = aead;
        assert_eq!(
            validate(&header),
            Err(SecretError::UnsupportedCipher),
            "AEAD mode {aead}"
        );
    }

    // CFB cipher errors are reported as unsupported cipher.
    let valid_cfb = v6_cfb_header(7, &v6_salted_spec(8), 16);
    for sym in [0, 5, 6, 14, 99] {
        let mut header = valid_cfb.clone();
        header[2] = sym;
        assert_eq!(
            validate(&header),
            Err(SecretError::UnsupportedCipher),
            "CFB cipher {sym}"
        );
    }

    // Outer and inner S2K lengths must match the encoded header.
    for header in [&valid_aead, &valid_cfb] {
        let mut zero_outer = header.clone();
        zero_outer[1] = 0;
        assert_eq!(validate(&zero_outer), Err(SecretError::CorruptKey));
        let mut short_outer = header.clone();
        short_outer[1] -= 1;
        assert_eq!(validate(&short_outer), Err(SecretError::CorruptKey));
        let mut long_outer = header.clone();
        long_outer[1] += 1;
        assert_eq!(validate(&long_outer), Err(SecretError::CorruptKey));
        let mut wrong_s2k_len = header.clone();
        wrong_s2k_len[4] += 1;
        assert_eq!(validate(&wrong_s2k_len), Err(SecretError::CorruptKey));
        // Every truncated prefix fails closed.
        for end in 0..header.len() {
            assert_eq!(
                validate(&header[..end]),
                Err(SecretError::CorruptKey),
                "truncated at {end}"
            );
        }
    }

    // Simple, salted-with-AEAD and unknown S2K types are invalid for the
    // selected protection mode.
    let simple = vec![0];
    let mut h = v6_aead_header(9, 2, &simple, 15);
    h[1] = (h.len() - 2) as u8;
    assert_eq!(validate(&h), Err(SecretError::CorruptKey));
    let salted = v6_salted_spec(8);
    let h = v6_aead_header(9, 2, &salted, 15);
    // Header already carries a correct outer length; only the S2K type
    // makes it invalid.
    assert_eq!(validate(&h), Err(SecretError::CorruptKey));
    for typ in [2, 5, 255] {
        let mut spec = v6_salted_spec(8);
        spec[0] = typ;
        assert_eq!(
            validate(&v6_cfb_header(7, &spec, 16)),
            Err(SecretError::CorruptKey)
        );
        assert_eq!(
            validate(&v6_aead_header(9, 2, &spec, 15)),
            Err(SecretError::CorruptKey)
        );
    }

    // CFB rejects Argon2; AEAD rejects hashes outside the V6 allowlist.
    let argon2 = v6_argon2_spec(1, 1, 16);
    assert_eq!(
        validate(&v6_cfb_header(7, &argon2, 16)),
        Err(SecretError::CorruptKey)
    );
    for hash in [0, 1, 2, 3, 4, 5, 6, 7, 13, 255] {
        assert_eq!(
            validate(&v6_cfb_header(7, &v6_salted_spec(hash), 16)),
            Err(SecretError::CorruptKey),
            "CFB hash {hash}"
        );
        assert_eq!(
            validate(&v6_cfb_header(7, &v6_iterated_spec(hash), 16)),
            Err(SecretError::CorruptKey),
            "CFB iterated hash {hash}"
        );
        assert_eq!(
            validate(&v6_aead_header(9, 2, &v6_iterated_spec(hash), 15)),
            Err(SecretError::CorruptKey),
            "AEAD iterated hash {hash}"
        );
    }

    // Argon2 parameters mirror rPGP's bounds.
    for (t, p, m_enc) in [
        (0, 1, 16),
        (1, 0, 16),
        (33, 1, 16),
        (1, 33, 16),
        (1, 2, 0),
        (1, 32, 4),
        (1, 1, 32),
        (1, 1, 255),
    ] {
        let spec = v6_argon2_spec(t, p, m_enc);
        assert_eq!(
            validate(&v6_aead_header(9, 2, &spec, 15)),
            Err(SecretError::CorruptKey),
            "Argon2 t={t} p={p} m={m_enc}"
        );
    }

    // A short AEAD nonce or CFB IV is corrupt.
    let mut short_nonce = valid_aead.clone();
    short_nonce.pop();
    short_nonce[1] -= 1;
    assert_eq!(validate(&short_nonce), Err(SecretError::CorruptKey));
    let mut short_iv = valid_cfb.clone();
    short_iv.pop();
    short_iv[1] -= 1;
    assert_eq!(validate(&short_iv), Err(SecretError::CorruptKey));
}
