//! Unit tests for signing, verification, lifecycle evaluation and key status.
use super::super::key::parse_public_v6;
use super::super::packet::parse_packets;
use super::super::packet::write_packet;
use super::super::{TAG_SECRET_KEY, TAG_SECRET_SUBKEY, TAG_SIGNATURE};
use super::*;
use crate::pgp::test_support::*;
use ::pgp::composed::MessageBuilder;
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::packet::SignatureVersionSpecific;
use ::pgp::packet::{SignatureType, SignatureVersion};
use ::pgp::types::Password;

// Deterministic GnuPG --faked-system-time lifecycle fixtures.

fn anchors(fingerprints: &[&str]) -> Vec<[u8; 20]> {
    parse_trust_anchors(fingerprints.iter().map(|fingerprint| Some(*fingerprint)))
        .expect("valid trust anchors")
}

#[test]
fn options_only_accept_digest_algo() {
    assert_eq!(parse_signing_options(None), Ok(ParsedOptions::default()));
    assert_eq!(
        parse_signing_options(Some(b"  \t\n")),
        Ok(ParsedOptions::default())
    );
    assert_eq!(
        parse_signing_options(Some(b" DIGEST-ALGO=SHA256 ")),
        Ok(ParsedOptions {
            digest: Some(HashAlgorithm::Sha256)
        })
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo=sha384\0junk")),
        Ok(ParsedOptions {
            digest: Some(HashAlgorithm::Sha384)
        })
    );
    assert_eq!(
        parse_signing_options(Some(b"text-mode=1")),
        Err(SignError::UnknownOption("text-mode".to_owned()))
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo=sha1")),
        Err(SignError::UnsupportedDigest("sha1".to_owned()))
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo")),
        Err(SignError::MalformedOptions)
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo=sha256,")),
        Err(SignError::MalformedOptions)
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo=sha256=1")),
        Err(SignError::MalformedOptions)
    );
    assert_eq!(
        parse_signing_options(Some(b"digest-algo=sha512")),
        Ok(ParsedOptions {
            digest: Some(HashAlgorithm::Sha512)
        })
    );
}

fn signed_digest(message: &[u8]) -> HashAlgorithm {
    let packets = parse_packets(message).expect("signed message packets");
    let signature = packets
        .iter()
        .find(|packet| packet.tag == TAG_SIGNATURE)
        .expect("signature packet");
    parse_signature(&signature.body)
        .expect("signature")
        .config()
        .expect("signature config")
        .hash_alg
}

fn assert_digest(algorithm: &str) -> HashAlgorithm {
    match algorithm {
        "sha256" => HashAlgorithm::Sha256,
        "sha384" => HashAlgorithm::Sha384,
        "sha512" => HashAlgorithm::Sha512,
        other => panic!("unexpected digest {other}"),
    }
}

#[test]
fn rsa_round_trip_all_digests_and_protected_key() {
    for digest in ["sha256", "sha384", "sha512"] {
        let options = format!("digest-algo={digest}");
        let signed =
            sign_message(b"rsa data", RSA_SEC, None, Some(options.as_bytes())).expect("rsa sign");
        assert_eq!(signed_digest(&signed), assert_digest(digest));
        assert_eq!(
            verify_message(&signed, RSA_PUB).expect("rsa verify"),
            b"rsa data"
        );
    }

    let signed = sign_message(b"rsa default", RSA_SEC, None, None).expect("rsa default");
    assert_eq!(signed_digest(&signed), HashAlgorithm::Sha256);

    let signed = sign_message(b"rsa protected", RSA_PROT_SEC, Some(b"secret"), None)
        .expect("protected rsa sign");
    assert_eq!(
        verify_message(&signed, RSA_PROT_PUB).expect("protected rsa verify"),
        b"rsa protected"
    );
    assert_eq!(
        sign_message(b"data", RSA_PROT_SEC, None, None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_message(b"data", RSA_PROT_SEC, Some(b"wrong"), None),
        Err(SignError::WrongPassword)
    );

    let mut tampered = sign_message(b"rsa tamper", RSA_SEC, None, None).expect("sign");
    let pos = tampered
        .windows(b"rsa tamper".len())
        .position(|window| window == b"rsa tamper")
        .expect("payload in message");
    tampered[pos] ^= 1;
    assert_eq!(
        verify_message(&tampered, RSA_PUB),
        Err(SignError::SignatureMismatch)
    );
}

#[test]
fn ecdsa_round_trip_and_digest_minimums() {
    for (secret, public, default) in [
        (ECDSA_P256_SEC, ECDSA_P256_PUB, HashAlgorithm::Sha256),
        (ECDSA_P384_SEC, ECDSA_P384_PUB, HashAlgorithm::Sha384),
        (ECDSA_P521_SEC, ECDSA_P521_PUB, HashAlgorithm::Sha512),
    ] {
        let signed = sign_message(b"ecdsa default", secret, None, None).expect("ecdsa sign");
        assert_eq!(signed_digest(&signed), default);
        assert_eq!(
            verify_message(&signed, public).expect("ecdsa verify"),
            b"ecdsa default"
        );
    }

    for digest in ["sha256", "sha384", "sha512"] {
        let options = format!("digest-algo={digest}");
        let signed = sign_message(b"p256", ECDSA_P256_SEC, None, Some(options.as_bytes()))
            .expect("p256 sign");
        assert_eq!(signed_digest(&signed), assert_digest(digest));
        assert_eq!(
            verify_message(&signed, ECDSA_P256_PUB).expect("p256 verify"),
            b"p256"
        );
    }
    for digest in ["sha384", "sha512"] {
        let options = format!("digest-algo={digest}");
        let signed = sign_message(b"p384", ECDSA_P384_SEC, None, Some(options.as_bytes()))
            .expect("p384 sign");
        assert_eq!(signed_digest(&signed), assert_digest(digest));
        assert_eq!(
            verify_message(&signed, ECDSA_P384_PUB).expect("p384 verify"),
            b"p384"
        );
    }
    assert_eq!(
        sign_message(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256")),
        Err(SignError::DigestTooWeak {
            digest: "sha256",
            curve: "NIST P-384",
        })
    );
    for digest in ["sha256", "sha384"] {
        let options = format!("digest-algo={digest}");
        assert_eq!(
            sign_message(b"data", ECDSA_P521_SEC, None, Some(options.as_bytes())),
            Err(SignError::DigestTooWeak {
                digest: if digest == "sha256" {
                    "sha256"
                } else {
                    "sha384"
                },
                curve: "NIST P-521",
            })
        );
    }
    let mut signed = sign_message(b"p521", ECDSA_P521_SEC, None, Some(b"digest-algo=sha512"))
        .expect("p521 sign");
    assert_eq!(
        verify_message(&signed, ECDSA_P521_PUB).expect("p521 verify"),
        b"p521"
    );
    *signed.last_mut().expect("signature byte") ^= 1;
    assert_eq!(
        verify_message(&signed, ECDSA_P521_PUB),
        Err(SignError::SignatureMismatch)
    );
}

#[test]
fn unsupported_and_non_secret_keys_are_rejected() {
    assert_eq!(
        sign_message(b"data", DSA_PUB, None, None),
        Err(SignError::UnsupportedSigningAlgorithm)
    );
    // DSA is verify-only in 2.1: even a secret DSA key cannot sign.
    assert_eq!(
        sign_message(b"data", DSA_VERIFY_SEC, None, None),
        Err(SignError::UnsupportedSigningAlgorithm)
    );
    assert_eq!(
        sign_message(b"data", RSA_SIGN_ONLY_PUB, None, None),
        Err(SignError::ExpectSecretKey)
    );
}

#[test]
fn keyring_with_distinct_keys_selects_the_signer() {
    let signed = sign_message(b"keyring", RSA_SEC, None, None).expect("rsa sign");
    let mut keyring = ED25519_PRIMARY_PUB.to_vec();
    keyring.extend_from_slice(RSA_PUB);
    assert_eq!(
        verify_message(&signed, &keyring).expect("verify with keyring"),
        b"keyring"
    );
    let mut keyring = ED25519_PRIMARY_PUB.to_vec();
    keyring.extend_from_slice(RSA_PROT_PUB);
    assert_eq!(verify_message(&signed, &keyring), Err(SignError::WrongKey));
}

#[test]
fn rsa_key_sizes_and_protection_round_trip() {
    for (secret, public, password, label) in [
        (RSA3072_SEC, RSA3072_PUB, None, "rsa3072"),
        (
            RSA3072_PROT_SEC,
            RSA3072_PROT_PUB,
            Some(b"secret".as_slice()),
            "rsa3072-prot",
        ),
        (RSA4096_SEC, RSA4096_PUB, None, "rsa4096"),
        (
            RSA4096_PROT_SEC,
            RSA4096_PROT_PUB,
            Some(b"secret".as_slice()),
            "rsa4096-prot",
        ),
    ] {
        for digest in ["sha256", "sha384", "sha512"] {
            let options = format!("digest-algo={digest}");
            let signed = sign_message(label.as_bytes(), secret, password, Some(options.as_bytes()))
                .unwrap_or_else(|err| panic!("{label} sign ({digest}): {err:?}"));
            assert_eq!(signed_digest(&signed), assert_digest(digest));
            assert_eq!(
                verify_message(&signed, public)
                    .unwrap_or_else(|err| panic!("{label} verify ({digest}): {err:?}")),
                label.as_bytes()
            );
        }
    }
    assert_eq!(
        sign_message(b"data", RSA4096_PROT_SEC, None, None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_message(b"data", RSA4096_PROT_SEC, Some(b"wrong"), None),
        Err(SignError::WrongPassword)
    );
}

#[test]
fn protected_ecdsa_round_trip_and_password_errors() {
    let signed = sign_message(
        b"protected p256",
        ECDSA_P256_PROT_SEC,
        Some(b"secret"),
        None,
    )
    .expect("protected p256 sign");
    assert_eq!(signed_digest(&signed), HashAlgorithm::Sha256);
    assert_eq!(
        verify_message(&signed, ECDSA_P256_PROT_PUB).expect("protected p256 verify"),
        b"protected p256"
    );
    assert_eq!(
        sign_message(b"data", ECDSA_P256_PROT_SEC, None, None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_message(b"data", ECDSA_P256_PROT_SEC, Some(b"wrong"), None),
        Err(SignError::WrongPassword)
    );
}

#[test]
fn signing_key_selection_cases() {
    assert_eq!(
        sign_message(b"data", ENCRYPT_ONLY_SEC, None, None),
        Err(SignError::NoSigningKey)
    );
    assert_eq!(
        sign_message(b"data", ED25519_MULTISUB_SEC, None, None),
        Err(SignError::MultipleSigningKeys)
    );

    let signed = sign_message(b"primary wins", ED25519_PRIMARY_SUB_SEC, None, None)
        .expect("primary with signing subkey signs");
    assert!(
        signed
            .windows(8)
            .any(|window| window == [0xFC, 0x67, 0xB8, 0x69, 0xAE, 0x56, 0x4F, 0xA1])
    );
    assert!(
        !signed
            .windows(8)
            .any(|window| window == [0xD6, 0x47, 0xAB, 0xA4, 0x14, 0xA3, 0x82, 0x2D])
    );
    assert_eq!(
        verify_message(&signed, ED25519_PRIMARY_SUB_PUB).expect("verify primary-sub"),
        b"primary wins"
    );
}

#[test]
fn gpg_rsa_and_ecdsa_signed_messages_verify() {
    for (message, public, expected) in [
        (GPG_RSA2048, RSA_PUB, b"GnuPG RSA2048\n".as_slice()),
        (
            GPG_RSA2048_SHA1,
            RSA_PUB,
            b"GnuPG RSA2048 SHA1\n".as_slice(),
        ),
        (
            GPG_RSA2048_PROTECTED,
            RSA_PROT_PUB,
            b"GnuPG RSA2048 protected\n".as_slice(),
        ),
        (GPG_RSA3072, RSA3072_PUB, b"GnuPG RSA3072\n".as_slice()),
        (GPG_RSA4096, RSA4096_PUB, b"GnuPG RSA4096\n".as_slice()),
        (
            GPG_ECDSA_P256,
            ECDSA_P256_PUB,
            b"GnuPG ECDSA P-256\n".as_slice(),
        ),
        (
            GPG_ECDSA_P384,
            ECDSA_P384_PUB,
            b"GnuPG ECDSA P-384\n".as_slice(),
        ),
        (
            GPG_ECDSA_P521,
            ECDSA_P521_PUB,
            b"GnuPG ECDSA P-521\n".as_slice(),
        ),
        (
            GPG_DSA2048,
            DSA_VERIFY_PUB,
            b"GnuPG DSA verify\n".as_slice(),
        ),
    ] {
        assert_eq!(verify_message(message, public), Ok(expected.to_vec()));
    }
}

#[test]
fn ed25519_protected_round_trip() {
    let signed =
        sign_message(b"hello protected", ED25519_PROT_SEC, Some(b"secret"), None).expect("sign");
    let payload = verify_message(&signed, ED25519_PROT_PUB).expect("verify");
    assert_eq!(payload, b"hello protected");
}

#[test]
fn digest_must_meet_curve_minimum() {
    assert_eq!(
        sign_message(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256")),
        Err(SignError::DigestTooWeak {
            digest: "sha256",
            curve: "NIST P-384",
        })
    );
}

#[test]
fn multiple_key_blocks_are_rejected() {
    let mut two_blocks = ED25519_PROT_SEC.to_vec();
    two_blocks.extend_from_slice(ED25519_SUB_SEC);
    assert_eq!(
        sign_message(b"data", &two_blocks, Some(b"secret"), None),
        Err(SignError::MultipleKeys)
    );
}

#[test]
fn ed25519_protected_password_errors() {
    assert_eq!(
        sign_message(b"data", ED25519_PROT_SEC, None, None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_message(b"data", ED25519_PROT_SEC, Some(b""), None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_message(b"data", ED25519_PROT_SEC, Some(b"wrong"), None),
        Err(SignError::WrongPassword)
    );
}

#[test]
fn protected_key_reports_unsupported_cipher_and_corrupt_packet() {
    // The protected fixture uses S2K usage 254 and AES-128 (cipher 7);
    // offsets are relative to the key block start (two-byte packet header).
    let mut unsupported_cipher = ED25519_PROT_SEC.to_vec();
    assert_eq!(unsupported_cipher[53], 254);
    assert_eq!(unsupported_cipher[54], 7);
    unsupported_cipher[54] = 99;
    assert_eq!(
        sign_message(b"data", &unsupported_cipher, None, None),
        Err(SignError::UnsupportedCipher)
    );
    assert_eq!(
        sign_message(b"data", &unsupported_cipher, Some(b"secret"), None),
        Err(SignError::UnsupportedCipher)
    );

    let mut corrupt_usage = ED25519_PROT_SEC.to_vec();
    corrupt_usage[53] = 1;
    assert_eq!(
        sign_message(b"data", &corrupt_usage, Some(b"secret"), None),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        sign_message(b"data", &ED25519_PROT_SEC[..10], Some(b"secret"), None),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn ed25519_signing_subkey_round_trip() {
    let signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
    // The primary key is certify-only; the signature must come from the
    // signing subkey (key ID C591D95199EB9B60).
    assert!(
        signed
            .windows(8)
            .any(|window| window == [0xC5, 0x91, 0xD9, 0x51, 0x99, 0xEB, 0x9B, 0x60])
    );
    assert!(
        !signed
            .windows(8)
            .any(|window| window == [0xAB, 0x65, 0x40, 0x79, 0x9E, 0x66, 0x11, 0xA7])
    );
    let payload = verify_message(&signed, ED25519_SUB_PUB).expect("verify");
    assert_eq!(payload, b"hello subkey");
}

#[test]
fn key_without_signing_capability_is_rejected() {
    assert_eq!(
        sign_message(b"data", ED25519_CERTONLY_SEC, None, None),
        Err(SignError::NoSigningKey)
    );
}

#[test]
fn gpg_ed25519_signed_messages_verify() {
    assert_eq!(
        verify_message(GPG_ED25519_PRIMARY, ED25519_PRIMARY_PUB),
        Ok(b"GnuPG Ed25519 primary\n".to_vec())
    );
    assert_eq!(
        verify_message(GPG_ED25519_PROTECTED, ED25519_PROT_PUB),
        Ok("GnuPG Ed25519 protected: привет\n".as_bytes().to_vec())
    );
    // Verification accepts a secret key block and only needs its public
    // part, without unlocking the secret material.
    assert_eq!(
        verify_message(GPG_ED25519_PROTECTED, ED25519_PROT_SEC),
        Ok("GnuPG Ed25519 protected: привет\n".as_bytes().to_vec())
    );
    assert_eq!(
        verify_message(GPG_ED25519_SUBKEY, ED25519_SUB_PUB),
        Ok(b"GnuPG Ed25519 subkey\n".to_vec())
    );
}

#[test]
fn ed25519_public_key_rejected_and_wrong_key_detected() {
    assert_eq!(
        sign_message(b"data", ED25519_PROT_PUB, None, None),
        Err(SignError::ExpectSecretKey)
    );
    let signed = sign_message(b"data", ED25519_SUB_SEC, None, None).expect("sign");
    assert_eq!(
        verify_message(&signed, ED25519_PROT_PUB),
        Err(SignError::WrongKey)
    );
}

#[test]
fn tampered_payload_is_rejected() {
    let mut signed =
        sign_message(b"hello protected", ED25519_PROT_SEC, Some(b"secret"), None).expect("sign");
    let pos = signed
        .windows(b"hello protected".len())
        .position(|window| window == b"hello protected")
        .expect("payload in message");
    signed[pos] ^= 1;
    assert_eq!(
        verify_message(&signed, ED25519_PROT_PUB),
        Err(SignError::SignatureMismatch)
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let mut signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
    *signed.last_mut().expect("signature byte") ^= 1;
    assert_eq!(
        verify_message(&signed, ED25519_SUB_PUB),
        Err(SignError::SignatureMismatch)
    );
}

#[test]
fn malformed_and_unsigned_messages_are_rejected() {
    assert_eq!(
        verify_message(b"not an OpenPGP message", ED25519_SUB_PUB),
        Err(SignError::MalformedMessage)
    );
    // Literal data packet containing "hi" and no signature packets.
    let literal = [0xCB, 0x08, b'b', 0x00, 0, 0, 0, 0, b'h', b'i'];
    assert_eq!(
        verify_message(&literal, ED25519_SUB_PUB),
        Err(SignError::UnsignedMessage)
    );
}

#[test]
fn multiple_matching_keys_are_rejected() {
    let signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
    let mut two_blocks = ED25519_SUB_PUB.to_vec();
    two_blocks.extend_from_slice(ED25519_SUB_PUB);
    assert_eq!(
        verify_message(&signed, &two_blocks),
        Err(SignError::MultipleKeys)
    );
}

#[test]
fn multiple_signatures_are_rejected() {
    let blocks = parse_key_blocks(ED25519_SUB_SEC).expect("key block");
    let signer = parse_signer_key(&blocks[0].subkeys[0].packet).expect("signer");
    let mut builder = MessageBuilder::from_bytes("", b"two signatures".as_slice());
    builder.sign(
        signer.as_signing_key(),
        Password::empty(),
        HashAlgorithm::Sha256,
    );
    builder.sign(
        signer.as_signing_key(),
        Password::empty(),
        HashAlgorithm::Sha256,
    );
    let signed = builder
        .to_vec(rand::thread_rng())
        .expect("two-signature message");
    assert_eq!(
        verify_message(&signed, ED25519_SUB_PUB),
        Err(SignError::MultipleSignatures)
    );
}

fn detached_config(signature: &[u8]) -> ::pgp::packet::SignatureConfig {
    let packets = parse_packets(signature).expect("detached packets");
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].tag, TAG_SIGNATURE);
    parse_signature(&packets[0].body)
        .expect("signature packet")
        .config()
        .expect("signature config")
        .clone()
}

#[test]
fn detached_signatures_round_trip_all_algorithms() {
    for (secret, public, password, label) in [
        (ED25519_SUB_SEC, ED25519_SUB_PUB, None, "ed25519-sub"),
        (
            ED25519_PROT_SEC,
            ED25519_PROT_PUB,
            Some(b"secret".as_slice()),
            "ed25519-prot",
        ),
        (RSA_SEC, RSA_PUB, None, "rsa2048"),
        (
            RSA_PROT_SEC,
            RSA_PROT_PUB,
            Some(b"secret".as_slice()),
            "rsa2048-prot",
        ),
        (ECDSA_P256_SEC, ECDSA_P256_PUB, None, "p256"),
        (ECDSA_P384_SEC, ECDSA_P384_PUB, None, "p384"),
        (ECDSA_P521_SEC, ECDSA_P521_PUB, None, "p521"),
    ] {
        let data = format!("detached {label}").into_bytes();
        let signature = sign_detached(&data, secret, password, None)
            .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));
        assert_eq!(
            detached_config(&signature).typ,
            SignatureType::Binary,
            "{label} signature type"
        );
        assert_eq!(
            verify_detached(&data, &signature, public),
            Ok(true),
            "{label} verify"
        );
        assert_eq!(
            verify_detached(b"different data", &signature, public),
            Ok(false),
            "{label} mismatching data"
        );
        assert_eq!(
            verify_detached(&data, &signature, ED25519_PRIMARY_PUB),
            Ok(false),
            "{label} mismatching key"
        );
    }
}

#[test]
fn detached_signatures_use_options_and_curve_digests() {
    for (secret, public, digest, default) in [
        (RSA_SEC, RSA_PUB, HashAlgorithm::Sha512, false),
        (ECDSA_P256_SEC, ECDSA_P256_PUB, HashAlgorithm::Sha384, false),
        (ECDSA_P384_SEC, ECDSA_P384_PUB, HashAlgorithm::Sha384, true),
        (ECDSA_P521_SEC, ECDSA_P521_PUB, HashAlgorithm::Sha512, true),
    ] {
        let options = if default {
            None
        } else {
            Some(match digest {
                HashAlgorithm::Sha384 => b"digest-algo=sha384".as_slice(),
                HashAlgorithm::Sha512 => b"digest-algo=sha512".as_slice(),
                _ => unreachable!(),
            })
        };
        let signature = sign_detached(b"detached options", secret, None, options)
            .expect("detached sign with options");
        assert_eq!(detached_config(&signature).hash_alg, digest);
        assert_eq!(
            verify_detached(b"detached options", &signature, public),
            Ok(true)
        );
    }
    assert_eq!(
        sign_detached(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256"),),
        Err(SignError::DigestTooWeak {
            digest: "sha256",
            curve: "NIST P-384",
        })
    );
}

#[test]
fn detached_signing_errors_match_message_signing() {
    assert_eq!(
        sign_detached(b"data", ED25519_PROT_SEC, None, None),
        Err(SignError::NeedSecretPassword)
    );
    assert_eq!(
        sign_detached(b"data", ED25519_PROT_SEC, Some(b"wrong"), None),
        Err(SignError::WrongPassword)
    );
    assert_eq!(
        sign_detached(b"data", ED25519_SUB_PUB, None, None),
        Err(SignError::ExpectSecretKey)
    );
    assert_eq!(
        sign_detached(b"data", DSA_VERIFY_SEC, None, None),
        Err(SignError::UnsupportedSigningAlgorithm)
    );
    assert_eq!(
        sign_detached(b"data", ED25519_CERTONLY_SEC, None, None),
        Err(SignError::NoSigningKey)
    );
    assert_eq!(
        sign_detached(b"data", ED25519_MULTISUB_SEC, None, None),
        Err(SignError::MultipleSigningKeys)
    );
    assert_eq!(
        sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"text-mode=1")),
        Err(SignError::UnknownOption("text-mode".to_owned()))
    );
    assert_eq!(
        sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"digest-algo=sha1")),
        Err(SignError::UnsupportedDigest("sha1".to_owned()))
    );
    assert_eq!(
        sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"digest-algo")),
        Err(SignError::MalformedOptions)
    );
    let mut two_blocks = ED25519_PROT_SEC.to_vec();
    two_blocks.extend_from_slice(ED25519_SUB_SEC);
    assert_eq!(
        sign_detached(b"data", &two_blocks, Some(b"secret"), None),
        Err(SignError::MultipleKeys)
    );
}

#[test]
fn gpg_detached_fixtures_verify() {
    for (signature, public, payload) in [
        (
            GPG_DETACHED_ED25519_PRIMARY,
            ED25519_PRIMARY_PUB,
            b"GnuPG Ed25519 primary
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_ED25519_PROTECTED,
            ED25519_PROT_PUB,
            "GnuPG Ed25519 protected: привет
"
            .as_bytes(),
        ),
        (
            GPG_DETACHED_ED25519_SUBKEY,
            ED25519_SUB_PUB,
            b"GnuPG Ed25519 subkey
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_RSA2048,
            RSA_PUB,
            b"GnuPG RSA2048
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_RSA2048_SHA1,
            RSA_PUB,
            b"GnuPG RSA2048 SHA1
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_RSA2048_PROTECTED,
            RSA_PROT_PUB,
            b"GnuPG RSA2048 protected
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_RSA3072,
            RSA3072_PUB,
            b"GnuPG RSA3072
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_RSA4096,
            RSA4096_PUB,
            b"GnuPG RSA4096
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_ECDSA_P256,
            ECDSA_P256_PUB,
            b"GnuPG ECDSA P-256
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_ECDSA_P384,
            ECDSA_P384_PUB,
            b"GnuPG ECDSA P-384
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_ECDSA_P521,
            ECDSA_P521_PUB,
            b"GnuPG ECDSA P-521
"
            .as_slice(),
        ),
        (
            GPG_DETACHED_DSA2048,
            DSA_VERIFY_PUB,
            b"GnuPG DSA verify
"
            .as_slice(),
        ),
    ] {
        assert_eq!(verify_detached(payload, signature, public), Ok(true));
        assert_eq!(
            verify_detached(b"wrong payload", signature, public),
            Ok(false)
        );
    }

    // Verification accepts a secret key block and does not need the password.
    assert_eq!(
        verify_detached(
            "GnuPG Ed25519 protected: привет
"
            .as_bytes(),
            GPG_DETACHED_ED25519_PROTECTED,
            ED25519_PROT_SEC,
        ),
        Ok(true)
    );

    // GnuPG --textmode signatures canonicalize LF/CRLF line endings.
    assert_eq!(
        detached_config(GPG_DETACHED_ED25519_TEXTMODE).typ,
        SignatureType::Text
    );
    for payload in [
        b"GnuPG Ed25519 text
",
        b"GnuPG Ed25519 text
",
    ] {
        assert_eq!(
            verify_detached(payload, GPG_DETACHED_ED25519_TEXTMODE, ED25519_PRIMARY_PUB),
            Ok(true)
        );
    }
    assert_eq!(
        verify_detached(
            b"GnuPG Ed25519 text",
            GPG_DETACHED_ED25519_TEXTMODE,
            ED25519_PRIMARY_PUB
        ),
        Ok(false)
    );
}

#[test]
fn key_bindings_are_verified_and_flags_come_from_valid_signatures() {
    let signed = sign_message(b"rogue payload", ED25519_SUB_SEC, None, None)
        .expect("sign with attacker subkey");
    let detached = sign_detached(b"rogue payload", ED25519_SUB_SEC, None, None)
        .expect("detached sign with attacker subkey");

    // A victim primary key with an attacker-controlled subkey and binding
    // signature (or a forged issuer claim) must be rejected. Verification
    // must not accept the attacker's subkey as belonging to the victim.
    for corrupt in [ROGUE_SUBKEY_PUB, FORGED_BINDING_PUB] {
        assert_eq!(verify_message(&signed, corrupt), Err(SignError::CorruptKey));
        assert_eq!(
            verify_detached(b"rogue payload", &detached, corrupt),
            Err(SignError::CorruptKey)
        );
    }
    assert_eq!(
        sign_message(b"data", ROGUE_SUBKEY_SEC, None, None),
        Err(SignError::CorruptKey)
    );

    // Unsigned subkeys, unsigned user IDs and tampered self-signatures are
    // corrupt key blocks rather than valid keys with ignored components.
    for corrupt in [
        UNSIGNED_SUBKEY_PUB,
        MISSING_BACKSIG_PUB,
        UNSIGNED_USERID_PUB,
        INVALID_USERSIG_PUB,
    ] {
        assert_eq!(verify_message(&signed, corrupt), Err(SignError::CorruptKey));
        assert_eq!(
            verify_detached(b"rogue payload", &detached, corrupt),
            Err(SignError::CorruptKey)
        );
    }

    // A third-party certification carrying a signing key flag must be
    // ignored: it neither invalidates the block nor grants signing
    // capability to the encryption-only primary key.
    let valid = parse_key_blocks(THIRDPARTY_CERT_PUB).expect("valid block");
    assert!(!valid[0].primary.can_sign);
    assert!(!valid[0].subkeys[0].packet.can_sign);
    assert_eq!(
        sign_message(b"data", THIRDPARTY_CERT_SEC, None, None),
        Err(SignError::NoSigningKey)
    );

    // The legitimate signing-subkey block still validates and verifies.
    assert_eq!(
        verify_message(&signed, ED25519_SUB_PUB),
        Ok(b"rogue payload".to_vec())
    );
}

#[test]
fn detached_keyring_matching_and_errors() {
    let data = b"detached keyring";
    let signature = sign_detached(data, RSA_SEC, None, None).expect("rsa detached sign");

    let mut keyring = ED25519_PRIMARY_PUB.to_vec();
    keyring.extend_from_slice(RSA_PUB);
    assert_eq!(verify_detached(data, &signature, &keyring), Ok(true));

    let mut wrong_keyring = ED25519_PRIMARY_PUB.to_vec();
    wrong_keyring.extend_from_slice(RSA_PROT_PUB);
    assert_eq!(verify_detached(data, &signature, &wrong_keyring), Ok(false));

    let mut duplicate = RSA_PUB.to_vec();
    duplicate.extend_from_slice(RSA_PUB);
    assert_eq!(
        verify_detached(data, &signature, &duplicate),
        Err(SignError::MultipleKeys)
    );

    assert_eq!(
        verify_detached(data, b"not a signature", RSA_PUB),
        Err(SignError::MalformedMessage)
    );
    assert_eq!(
        verify_detached(data, b"", RSA_PUB),
        Err(SignError::MalformedMessage)
    );
    assert_eq!(
        verify_detached(data, &signature[..signature.len() - 1], RSA_PUB),
        Err(SignError::MalformedMessage)
    );
    let signed_message = sign_message(data, RSA_SEC, None, None).expect("signed message");
    assert_eq!(
        verify_detached(data, &signed_message, RSA_PUB),
        Err(SignError::MalformedMessage)
    );

    let mut two_signatures = signature.clone();
    two_signatures.extend_from_slice(&signature);
    assert_eq!(
        verify_detached(data, &two_signatures, RSA_PUB),
        Err(SignError::MultipleSignatures)
    );

    let mut tampered = signature.clone();
    *tampered.last_mut().expect("signature byte") ^= 1;
    assert_eq!(verify_detached(data, &tampered, RSA_PUB), Ok(false));

    assert_eq!(
        verify_detached(data, &signature, b"not a key"),
        Err(SignError::CorruptKey)
    );
}
#[test]
fn trust_anchors_are_full_v4_primary_fingerprints() {
    let upper = anchors(&[CONTROL_FPR]);
    let lower = anchors(&["295f44c997a36054d83cef79f0834c7c7c189cf7"]);
    let padded = anchors(&["  295F44C997A36054D83CEF79F0834C7C7C189CF7\t\n"]);
    assert_eq!(upper, lower);
    assert_eq!(upper, padded);
    assert_eq!(upper.len(), 1);
    assert_eq!(upper[0][0], 0x29);
    assert_eq!(upper[0][19], 0xF7);

    for invalid in [
        "",
        "295F44C997A36054D83CEF79F0834C7C7C189CF",
        "295F44C997A36054D83CEF79F0834C7C7C189CF70",
        "295F44C997A36054D83CEF79F0834C7C7C189CFG",
        "295F 44C997A36054D83CEF79F0834C7C7C189CF7",
    ] {
        assert_eq!(
            parse_trust_anchors([Some(invalid)]),
            Err(SignError::InvalidTrustAnchor(invalid.to_owned()))
        );
    }
    assert_eq!(
        parse_trust_anchors([None]),
        Err(SignError::InvalidTrustAnchor(String::new()))
    );
    assert_eq!(parse_trust_anchors([]), Ok(Vec::new()));
}

#[test]
fn lifecycle_control_requires_explicit_trust_anchor_and_time() {
    let payload = b"lifecycle payload lifecycle-control\n";
    let good = anchors(&[CONTROL_FPR]);
    assert_eq!(
        verify_message_at(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Ok(payload.to_vec())
    );
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Ok(true)
    );
    // Exact creation time is valid; one second earlier is not yet valid.
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT - 1,
            &good
        ),
        Err(SignError::SignatureNotYetValid)
    );
    // Explicit trust policy: an empty list, another key, or the subkey
    // fingerprint of a different key is not trusted.
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &[]
        ),
        Err(SignError::UntrustedKey)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &anchors(&[EXPIRED_KEY_FPR])
        ),
        Err(SignError::UntrustedKey)
    );

    // Signing has an explicit lifecycle check too, but never backdates
    // the generated signature.
    assert_eq!(
        sign_detached_at(payload, LIFECYCLE_CONTROL_SEC, None, None, LIFECYCLE_T0 - 1),
        Err(SignError::KeyNotYetValid)
    );
    let detached = sign_detached_at(
        payload,
        LIFECYCLE_CONTROL_SEC,
        None,
        None,
        LIFECYCLE_SIGNED_AT,
    )
    .expect("sign control at explicit time");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("now")
        .as_secs() as i64;
    assert_eq!(
        verify_detached_at(payload, &detached, LIFECYCLE_CONTROL_PUB, now + 1, &good),
        Ok(true)
    );
    let message = sign_message_at(
        payload,
        LIFECYCLE_CONTROL_SEC,
        None,
        None,
        LIFECYCLE_SIGNED_AT,
    )
    .expect("sign message at explicit time");
    assert_eq!(
        verify_message_at(&message, LIFECYCLE_CONTROL_PUB, now + 1, &good),
        Ok(payload.to_vec())
    );
}

#[test]
fn expired_primary_key_boundary() {
    let payload = b"lifecycle payload lifecycle-expired-key\n";
    let good = anchors(&[EXPIRED_KEY_FPR]);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_KEY_SIG,
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_KEY_EXPIRES - 1,
            &good
        ),
        Ok(true)
    );
    for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_KEY_SIG,
                LIFECYCLE_EXPIRED_KEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyExpired)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_KEY_MESSAGE,
                LIFECYCLE_EXPIRED_KEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyExpired)
        );
    }
    assert_eq!(
        verify_message_at(
            LIFECYCLE_EXPIRED_KEY_MESSAGE,
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_KEY_EXPIRES - 1,
            &good
        ),
        Ok(payload.to_vec())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_EXPIRED_KEY_SEC,
            None,
            None,
            LIFECYCLE_KEY_EXPIRES - 1
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_EXPIRED_KEY_SEC,
            None,
            None,
            LIFECYCLE_KEY_EXPIRES
        ),
        Err(SignError::KeyExpired)
    );
    assert_eq!(
        sign_message_at(
            payload,
            LIFECYCLE_EXPIRED_KEY_SEC,
            None,
            None,
            LIFECYCLE_KEY_EXPIRES
        ),
        Err(SignError::KeyExpired)
    );

    // The SQL 2.1 API keeps its lifecycle-blind contract.
    assert_eq!(
        verify_detached(
            payload,
            LIFECYCLE_EXPIRED_KEY_SIG,
            LIFECYCLE_EXPIRED_KEY_PUB
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message(LIFECYCLE_EXPIRED_KEY_MESSAGE, LIFECYCLE_EXPIRED_KEY_PUB),
        Ok(payload.to_vec())
    );
}

#[test]
fn expired_signing_subkey_boundary() {
    let payload = b"lifecycle payload lifecycle-expired-subkey\n";
    let good = anchors(&[EXPIRED_SUBKEY_PRIMARY_FPR]);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SUBKEY_SIG,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_KEY_EXPIRES - 1,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_KEY_EXPIRES - 1,
            &good
        ),
        Ok(payload.to_vec())
    );
    for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SIG,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyExpired)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyExpired)
        );
    }
    // Trust anchors are primary fingerprints; the subkey fingerprint is
    // not a trust anchor and does not grant trust.
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SUBKEY_SIG,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_KEY_EXPIRES - 1,
            &anchors(&[EXPIRED_SUBKEY_FPR])
        ),
        Err(SignError::UntrustedKey)
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SUBKEY_SEC,
            None,
            None,
            LIFECYCLE_KEY_EXPIRES - 1
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SUBKEY_SEC,
            None,
            None,
            LIFECYCLE_KEY_EXPIRES
        ),
        Err(SignError::KeyExpired)
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SUBKEY_SEC,
            None,
            None,
            LIFECYCLE_T0 - 1
        ),
        Err(SignError::KeyNotYetValid)
    );
}

#[test]
fn expired_signature_boundary() {
    let payload = b"lifecycle payload expired-signature\n";
    let good = anchors(&[CONTROL_FPR]);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SIGNATURE_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SIGNATURE_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIG_EXPIRES - 1,
            &good
        ),
        Ok(true)
    );
    for at_time in [LIFECYCLE_SIG_EXPIRES, LIFECYCLE_SIG_EXPIRES + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                at_time,
                &good
            ),
            Err(SignError::SignatureExpired)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                at_time,
                &good
            ),
            Err(SignError::SignatureExpired)
        );
    }
    assert_eq!(
        verify_message_at(
            LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIG_EXPIRES - 1,
            &good
        ),
        Ok(payload.to_vec())
    );
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_EXPIRED_SIGNATURE_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT - 1,
            &good
        ),
        Err(SignError::SignatureNotYetValid)
    );
}

#[test]
fn revoked_primary_key_boundary_and_old_key_block_caveat() {
    let payload = b"lifecycle payload lifecycle-revoked-key\n";
    let good = anchors(&[REVOKED_KEY_FPR]);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &good
        ),
        Ok(true)
    );
    for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
    }
    // An old exported key block cannot reveal a later revocation.
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_REVOKED_KEY_MESSAGE,
            LIFECYCLE_REVOKED_KEY_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &good
        ),
        Ok(payload.to_vec())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SEC,
            None,
            None,
            LIFECYCLE_REVOKED_AT - 1
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SEC,
            None,
            None,
            LIFECYCLE_REVOKED_AT
        ),
        Err(SignError::KeyRevoked)
    );
    assert_eq!(
        sign_message_at(
            payload,
            LIFECYCLE_REVOKED_KEY_SEC,
            None,
            None,
            LIFECYCLE_REVOKED_AT
        ),
        Err(SignError::KeyRevoked)
    );
}

#[test]
fn revoked_signing_subkey_boundary_and_old_key_block_caveat() {
    let payload = b"lifecycle payload lifecycle-revoked-subkey\n";
    let good = anchors(&[REVOKED_SUBKEY_PRIMARY_FPR]);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_SUBKEY_SIG,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &good
        ),
        Ok(payload.to_vec())
    );
    for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_SUBKEY_SIG,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
    }
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_SUBKEY_SIG,
            LIFECYCLE_REVOKED_SUBKEY_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_REVOKED_SUBKEY_SEC,
            None,
            None,
            LIFECYCLE_REVOKED_AT - 1
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        sign_detached_at(
            payload,
            LIFECYCLE_REVOKED_SUBKEY_SEC,
            None,
            None,
            LIFECYCLE_REVOKED_AT
        ),
        Err(SignError::KeyRevoked)
    );
}

#[test]
fn revoked_user_id_certification_is_evaluated() {
    let payload = b"lifecycle payload lifecycle-revoked-uid\n";
    let good = anchors(&[REVOKED_UID_FPR]);
    // Revoking a non-primary user ID leaves the key usable through the
    // other certified user ID.
    let block = parse_key_blocks(LIFECYCLE_REVOKED_UID_PUB).expect("valid block");
    assert_eq!(block[0].users.len(), 2);
    assert!(
        block[0]
            .users
            .iter()
            .any(|user| !user.revocations.is_empty())
    );
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_PUB,
            LIFECYCLE_REVOKED_AT,
            &good
        ),
        Ok(true)
    );

    assert_eq!(
        verify_message_at(
            LIFECYCLE_REVOKED_UID_MESSAGE,
            LIFECYCLE_REVOKED_UID_PUB,
            LIFECYCLE_REVOKED_AT,
            &good
        ),
        Ok(payload.to_vec())
    );

    // A key block whose only user ID is revoked has no valid
    // certification at or after the revocation time.
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &good
        ),
        Ok(true)
    );
    for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                at_time,
                &good
            ),
            Err(SignError::KeyRevoked)
        );
    }
    // Without the revocation packet in the supplied key block, the old
    // snapshot still verifies (the caller did not supply the revocation).
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_REVOKED_UID_MESSAGE,
            LIFECYCLE_REVOKED_UID_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &good
        ),
        Ok(payload.to_vec())
    );
}

#[test]
fn key_status_capabilities_and_trust() {
    let good = anchors(&[CONTROL_FPR]);
    let rows = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &good).expect("status");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.fingerprint, CONTROL_FPR);
    assert_eq!(row.key_id, "F0834C7C7C189CF7");
    assert_eq!(row.primary_fingerprint, CONTROL_FPR);
    assert!(!row.is_subkey);
    assert!(row.can_certify);
    assert!(row.can_sign);
    assert!(!row.can_encrypt);
    assert!(!row.can_authenticate);
    assert_eq!(row.created_at, LIFECYCLE_T0);
    assert_eq!(row.expires_at, None);
    assert_eq!(row.revoked_at, None);
    assert!(row.trusted);
    assert!(row.valid);
    assert_eq!(row.status, "valid");
    assert_eq!(row.reason, None);

    // Trust does not change lifecycle validity and accepts case/whitespace
    // through the shared anchor parser.
    let padded = anchors(&[" 295f44c997a36054d83cef79f0834c7c7c189cf7\t"]);
    let rows = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &padded).expect("status");
    assert!(rows[0].trusted && rows[0].valid);
    let untrusted = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &[]).expect("status");
    assert!(!untrusted[0].trusted && untrusted[0].valid);
    let subkey_anchor = anchors(&[EXPIRED_SUBKEY_FPR]);
    let subkey_untrusted =
        key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &subkey_anchor).expect("status");
    assert!(!subkey_untrusted[0].trusted && subkey_untrusted[0].valid);

    // Exact creation is valid; one second early is not yet valid. The
    // conversion helper floors fractional/negative times, so the same
    // boundary holds for arbitrary signed Unix seconds.
    let before = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0 - 1, &good).expect("status");
    assert!(!before[0].valid);
    assert_eq!(before[0].status, "not_yet_valid");
    assert_eq!(before[0].reason, Some("Key is not yet valid"));
    let negative = key_status(LIFECYCLE_CONTROL_PUB, -1, &good).expect("status before Unix epoch");
    assert_eq!(negative[0].status, "not_yet_valid");

    assert_eq!(
        key_status(b"not a key", LIFECYCLE_T0, &good),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        key_status(b"", LIFECYCLE_T0, &good),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn key_status_expiration_and_component_rows() {
    let early =
        key_status(LIFECYCLE_EXPIRED_KEY_PUB, LIFECYCLE_KEY_EXPIRES - 1, &[]).expect("status");
    assert!(early[0].valid && early[0].status == "valid");
    assert_eq!(early[0].expires_at, Some(LIFECYCLE_KEY_EXPIRES));

    for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
        let expired = key_status(LIFECYCLE_EXPIRED_KEY_PUB, at_time, &[]).expect("status");
        assert!(!expired[0].valid);
        assert_eq!(expired[0].status, "expired");
        assert_eq!(expired[0].reason, Some("Key has expired"));
        assert_eq!(expired[0].expires_at, Some(LIFECYCLE_KEY_EXPIRES));
    }

    let rows =
        key_status(LIFECYCLE_EXPIRED_SUBKEY_PUB, LIFECYCLE_KEY_EXPIRES - 1, &[]).expect("status");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
    assert!(!rows[0].is_subkey);
    assert!(rows[0].valid && rows[0].can_certify && !rows[0].can_sign);
    assert_eq!(rows[0].expires_at, None);
    assert_eq!(rows[1].fingerprint, EXPIRED_SUBKEY_FPR);
    assert_eq!(rows[1].key_id, "D6282482197548FA");
    assert_eq!(rows[1].primary_fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
    assert!(rows[1].is_subkey && rows[1].valid && rows[1].can_sign);
    assert_eq!(rows[1].expires_at, Some(LIFECYCLE_KEY_EXPIRES));

    let expired =
        key_status(LIFECYCLE_EXPIRED_SUBKEY_PUB, LIFECYCLE_KEY_EXPIRES, &[]).expect("status");
    assert!(expired[0].valid, "the primary key itself has no expiry");
    assert!(!expired[1].valid);
    assert_eq!(expired[1].status, "expired");
    assert_eq!(expired[1].reason, Some("Key has expired"));
}

#[test]
fn key_status_revocation_multiple_revocations_and_cascade() {
    let before =
        key_status(LIFECYCLE_REVOKED_KEY_PUB, LIFECYCLE_REVOKED_AT - 1, &[]).expect("status");
    assert!(before[0].valid);
    // A verified future revocation is already reported, but only becomes
    // effective at its creation time.
    assert_eq!(before[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));

    for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
        let revoked = key_status(LIFECYCLE_REVOKED_KEY_PUB, at_time, &[]).expect("status");
        assert!(!revoked[0].valid);
        assert_eq!(revoked[0].status, "revoked");
        assert_eq!(revoked[0].reason, Some("Key has been revoked"));
        assert_eq!(revoked[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    }
    let old = key_status(
        LIFECYCLE_REVOKED_KEY_OLD_PUB,
        LIFECYCLE_REVOKED_AT + 1_000,
        &[],
    )
    .expect("status");
    assert!(old[0].valid);
    assert_eq!(old[0].revoked_at, None);

    // Multiple verified revocations select the earliest timestamp.
    let double =
        key_status(LIFECYCLE_DOUBLE_REVOKED_KEY_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
    assert_eq!(double[0].fingerprint, DOUBLE_REVOKED_KEY_FPR);
    assert_eq!(double[0].status, "revoked");
    assert_eq!(double[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    let double_later = key_status(
        LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        LIFECYCLE_REVOKED_AT_2,
        &[],
    )
    .expect("status");
    assert_eq!(double_later[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));

    // Revoked signing subkey leaves the primary valid, then fails itself.
    let primary_valid =
        key_status(LIFECYCLE_REVOKED_SUBKEY_PUB, LIFECYCLE_REVOKED_AT - 1, &[]).expect("status");
    assert_eq!(primary_valid.len(), 2);
    assert!(primary_valid[0].valid && primary_valid[1].valid);
    let subkey_revoked =
        key_status(LIFECYCLE_REVOKED_SUBKEY_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
    assert!(subkey_revoked[0].valid);
    assert!(!subkey_revoked[1].valid);
    assert_eq!(subkey_revoked[1].status, "revoked");
    assert_eq!(subkey_revoked[1].revoked_at, Some(LIFECYCLE_REVOKED_AT));

    // Revoking the primary key makes every subkey row invalid too
    // (primary-first, fail-closed), even though the subkey itself has no
    // revocation packet.
    let cascade_before = key_status(
        LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
        LIFECYCLE_REVOKED_AT - 1,
        &[],
    )
    .expect("status");
    assert_eq!(cascade_before.len(), 2);
    assert!(cascade_before[0].valid && cascade_before[1].valid);
    let cascade = key_status(
        LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
        LIFECYCLE_REVOKED_AT,
        &[],
    )
    .expect("status");
    assert_eq!(cascade[0].fingerprint, REVOKED_PRIMARY_SUBKEY_FPR);
    assert_eq!(cascade[1].fingerprint, REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR);
    assert!(!cascade[0].valid && cascade[0].status == "revoked");
    assert!(!cascade[1].valid);
    assert_eq!(cascade[1].status, "revoked");
    assert_eq!(cascade[1].reason, Some("Key has been revoked"));
    assert_eq!(cascade[1].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    assert!(
        cascade[1].can_sign,
        "capabilities still come from the subkey"
    );
}

#[test]
fn key_status_future_self_signature_and_uid_revocation() {
    let rows = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0, &[]).expect("status");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].fingerprint, MULTI_UID_FPR);
    assert!(rows[0].valid && rows[0].can_certify && !rows[0].can_sign);
    assert_eq!(rows[1].fingerprint, MULTI_UID_SUBKEY_FPR);
    assert!(rows[1].is_subkey && rows[1].valid && rows[1].can_sign);

    let later = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_SIGNED_AT, &[]).expect("status");
    assert!(later[0].valid && later[1].valid);
    let not_yet = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0 - 1, &[]).expect("status");
    assert!(!not_yet[0].valid && !not_yet[1].valid);
    assert_eq!(not_yet[0].status, "not_yet_valid");
    assert_eq!(not_yet[1].status, "not_yet_valid");

    // Revoking a non-primary UID leaves the primary valid; a block whose
    // only UID is revoked becomes revoked at the revocation time.
    let uid_normal =
        key_status(LIFECYCLE_REVOKED_UID_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
    assert!(uid_normal[0].valid);
    assert_eq!(uid_normal[0].revoked_at, None);
    let uid_only =
        key_status(LIFECYCLE_REVOKED_UID_ONLY_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
    assert!(!uid_only[0].valid);
    assert_eq!(uid_only[0].status, "revoked");
    assert_eq!(uid_only[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    let uid_only_before = key_status(
        LIFECYCLE_REVOKED_UID_ONLY_PUB,
        LIFECYCLE_REVOKED_AT - 1,
        &[],
    )
    .expect("status");
    assert!(uid_only_before[0].valid);
}

#[test]
fn key_status_unsupported_revocation_is_fail_closed() {
    let good = anchors(&[DESIGNATED_REVOKER_FPR]);
    let rows =
        key_status(LIFECYCLE_DESIGNATED_REVOKER_PUB, LIFECYCLE_SIGNED_AT, &good).expect("status");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.fingerprint, DESIGNATED_REVOKER_FPR);
    assert!(row.trusted);
    assert!(!row.valid);
    assert_eq!(row.status, "unsupported_revocation");
    assert_eq!(row.reason, Some("Unsupported revocation mechanism"));
    assert!(!row.can_certify && !row.can_sign);
    assert!(!row.can_encrypt && !row.can_authenticate);
    assert_eq!(row.expires_at, None);
    assert_eq!(row.revoked_at, None);
}

#[test]
fn key_status_keyring_order_and_trust_per_block() {
    let mut keyring = LIFECYCLE_CONTROL_PUB.to_vec();
    keyring.extend_from_slice(LIFECYCLE_EXPIRED_SUBKEY_PUB);
    let good = anchors(&[EXPIRED_KEY_FPR]);
    let rows = key_status(&keyring, LIFECYCLE_KEY_EXPIRES, &good).expect("status");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].fingerprint, CONTROL_FPR);
    assert!(!rows[0].trusted && rows[0].valid);
    assert_eq!(rows[1].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
    assert!(!rows[1].trusted && rows[1].valid);
    assert_eq!(rows[2].fingerprint, EXPIRED_SUBKEY_FPR);
    assert!(!rows[2].trusted && !rows[2].valid);
    assert_eq!(rows[2].status, "expired");
}

#[test]
fn key_status_large_keyring_soak() {
    const REPEATS: usize = 64;
    let mixed_keys: [&[u8]; 9] = [
        LIFECYCLE_EXPIRED_KEY_PUB,
        LIFECYCLE_EXPIRED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_KEY_PUB,
        LIFECYCLE_REVOKED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_UID_ONLY_PUB,
        LIFECYCLE_DESIGNATED_REVOKER_PUB,
        LIFECYCLE_MULTI_UID_PUB,
        LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
        LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
    ];
    let mut keyring = Vec::new();
    for _ in 0..REPEATS {
        keyring.extend_from_slice(LIFECYCLE_CONTROL_PUB);
    }
    for key in mixed_keys {
        keyring.extend_from_slice(key);
    }

    let good = anchors(&[CONTROL_FPR]);
    let rows = key_status(&keyring, LIFECYCLE_T0, &good).expect("status");
    const MIXED_ROWS: usize = 13;
    assert_eq!(rows.len(), REPEATS + MIXED_ROWS);

    for row in &rows[..REPEATS] {
        assert_eq!(row.fingerprint, CONTROL_FPR);
        assert_eq!(row.primary_fingerprint, CONTROL_FPR);
        assert!(!row.is_subkey);
        assert!(row.can_certify && row.can_sign);
        assert!(row.trusted && row.valid);
        assert_eq!(row.status, "valid");
        assert_eq!(row.reason, None);
    }

    let mixed = &rows[REPEATS..];
    for row in mixed {
        assert!(!row.trusted, "only the control block is anchored");
    }
    assert_eq!(mixed[0].fingerprint, EXPIRED_KEY_FPR);
    assert!(mixed[0].valid);
    assert_eq!(mixed[1].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
    assert!(!mixed[1].is_subkey && mixed[1].valid);
    assert_eq!(mixed[2].fingerprint, EXPIRED_SUBKEY_FPR);
    assert!(mixed[2].is_subkey && mixed[2].valid);
    assert_eq!(mixed[3].fingerprint, REVOKED_KEY_FPR);
    assert!(mixed[3].valid);
    assert_eq!(mixed[3].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    assert_eq!(mixed[4].fingerprint, REVOKED_SUBKEY_PRIMARY_FPR);
    assert!(!mixed[4].is_subkey && mixed[4].valid);
    assert!(mixed[5].is_subkey && mixed[5].valid);
    assert_eq!(mixed[5].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    assert_eq!(mixed[6].fingerprint, REVOKED_UID_FPR);
    assert!(mixed[6].valid);
    assert_eq!(mixed[7].fingerprint, DESIGNATED_REVOKER_FPR);
    assert!(!mixed[7].valid);
    assert_eq!(mixed[7].status, "unsupported_revocation");
    assert_eq!(mixed[8].fingerprint, MULTI_UID_FPR);
    assert!(!mixed[8].is_subkey && mixed[8].valid);
    assert_eq!(mixed[9].fingerprint, MULTI_UID_SUBKEY_FPR);
    assert!(mixed[9].is_subkey && mixed[9].valid);
    assert_eq!(mixed[10].fingerprint, REVOKED_PRIMARY_SUBKEY_FPR);
    assert!(!mixed[10].is_subkey && mixed[10].valid);
    assert_eq!(mixed[10].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    assert_eq!(mixed[11].fingerprint, REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR);
    assert!(mixed[11].is_subkey && mixed[11].valid);
    assert_eq!(mixed[11].revoked_at, Some(LIFECYCLE_REVOKED_AT));
    assert_eq!(mixed[12].fingerprint, DOUBLE_REVOKED_KEY_FPR);
    assert!(mixed[12].valid);
    assert_eq!(mixed[12].revoked_at, Some(LIFECYCLE_REVOKED_AT));

    // Every block keeps its primary row before its subkey rows, and each
    // subkey names the primary row immediately governing it.
    let mut current_primary = "";
    for row in &rows {
        if row.is_subkey {
            assert_eq!(row.primary_fingerprint, current_primary);
        } else {
            assert_eq!(row.primary_fingerprint, row.fingerprint);
            current_primary = row.fingerprint.as_str();
        }
        assert_eq!(row.valid, row.status == "valid");
        assert_eq!(row.reason.is_none(), row.valid);
    }
}

#[test]
fn key_status_time_boundaries_and_extremes_soak() {
    let fixtures: [&[u8]; 10] = [
        LIFECYCLE_CONTROL_PUB,
        LIFECYCLE_EXPIRED_KEY_PUB,
        LIFECYCLE_EXPIRED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_KEY_PUB,
        LIFECYCLE_REVOKED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_UID_ONLY_PUB,
        LIFECYCLE_DESIGNATED_REVOKER_PUB,
        LIFECYCLE_MULTI_UID_PUB,
        LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
        LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
    ];
    let times = [
        i64::MIN,
        LIFECYCLE_T0 - 1,
        LIFECYCLE_T0,
        LIFECYCLE_SIGNED_AT - 1,
        LIFECYCLE_SIGNED_AT,
        LIFECYCLE_REVOKED_AT - 1,
        LIFECYCLE_REVOKED_AT,
        LIFECYCLE_KEY_EXPIRES - 1,
        LIFECYCLE_KEY_EXPIRES,
        LIFECYCLE_KEY_EXPIRES + 1,
        i64::MAX,
    ];
    let good = anchors(&[CONTROL_FPR]);
    for key in fixtures {
        for at_time in times {
            let rows = key_status(key, at_time, &good).expect("valid key block");
            assert!(!rows.is_empty());
            for row in &rows {
                assert_eq!(row.valid, row.status == "valid");
                assert_eq!(row.reason.is_none(), row.valid);
                if row.is_subkey {
                    assert_ne!(row.primary_fingerprint, row.fingerprint);
                } else {
                    assert_eq!(row.primary_fingerprint, row.fingerprint);
                }
                if at_time < row.created_at && row.status != "unsupported_revocation" {
                    assert_eq!(row.status, "not_yet_valid");
                }
                if row.revoked_at.is_some_and(|at| at <= at_time)
                    && at_time >= row.created_at
                    && row.status != "unsupported_revocation"
                {
                    assert_eq!(row.status, "revoked");
                    assert!(!row.valid);
                }
            }
        }
    }
}

#[test]
fn key_status_malformed_prefixes_and_mutations_soak() {
    let fixtures: [&[u8]; 10] = [
        LIFECYCLE_CONTROL_PUB,
        LIFECYCLE_EXPIRED_KEY_PUB,
        LIFECYCLE_EXPIRED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_KEY_PUB,
        LIFECYCLE_REVOKED_SUBKEY_PUB,
        LIFECYCLE_REVOKED_UID_ONLY_PUB,
        LIFECYCLE_DESIGNATED_REVOKER_PUB,
        LIFECYCLE_MULTI_UID_PUB,
        LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
        LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
    ];
    assert_eq!(
        key_status(b"", LIFECYCLE_T0, &[]),
        Err(SignError::CorruptKey)
    );
    for key in fixtures {
        assert_eq!(
            key_status(&key[..key.len() - 1], LIFECYCLE_T0, &[]),
            Err(SignError::CorruptKey)
        );
        for len in 0..key.len() {
            if let Ok(rows) = key_status(&key[..len], LIFECYCLE_T0, &[]) {
                assert!(!rows.is_empty());
            }
        }
        let stride = (key.len() / 12).max(1);
        for pos in (0..key.len()).step_by(stride) {
            let mut mutated = key.to_vec();
            mutated[pos] ^= 0x01;
            if let Ok(rows) = key_status(&mutated, LIFECYCLE_T0, &[]) {
                assert!(!rows.is_empty());
            }
        }
    }
    // A corrupt trailing block rejects the entire keyring, including the
    // already valid prefix block.
    let mut mixed = LIFECYCLE_CONTROL_PUB.to_vec();
    mixed.extend_from_slice(&LIFECYCLE_EXPIRED_KEY_PUB[..LIFECYCLE_EXPIRED_KEY_PUB.len() - 1]);
    assert_eq!(
        key_status(&mixed, LIFECYCLE_T0, &[]),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn lifecycle_status_helpers_cover_all_statuses_and_precedence() {
    assert_eq!(
        lifecycle_status(10, 20, false, false, false, false, None),
        (false, "not_yet_valid", Some("Key is not yet valid"))
    );
    // Not-yet-valid takes precedence over revocation.
    assert_eq!(
        lifecycle_status(10, 20, true, true, true, true, None),
        (false, "not_yet_valid", Some("Key is not yet valid"))
    );
    assert_eq!(
        lifecycle_status(20, 20, true, true, true, true, None),
        (false, "revoked", Some("Key has been revoked"))
    );
    assert_eq!(
        lifecycle_status(20, 20, false, true, true, true, None),
        (false, "revoked", Some("Key has been revoked"))
    );
    assert_eq!(
        lifecycle_status(20, 20, false, true, false, true, None),
        (false, "expired", Some("Key has expired"))
    );
    assert_eq!(
        lifecycle_status(20, 20, false, true, false, false, None),
        (
            false,
            "no_valid_self_signature",
            Some("Key has no valid self-signature")
        )
    );
    assert_eq!(
        lifecycle_status(20, 10, false, false, false, false, Some(20)),
        (false, "expired", Some("Key has expired"))
    );
    assert_eq!(
        lifecycle_status(19, 10, false, false, false, false, Some(20)),
        (true, "valid", None)
    );
    assert_eq!(
        lifecycle_status(21, 10, false, false, false, false, Some(20)),
        (false, "expired", Some("Key has expired"))
    );
}

#[test]
fn revocation_and_expiry_helpers_select_earliest() {
    fn sig(created: Option<i64>) -> VerifiedSig {
        VerifiedSig {
            created,
            signature_expiration: None,
            key_expiration: None,
            can_certify: false,
            can_sign: false,
            can_encrypt_comms: false,
            can_encrypt_storage: false,
            can_authenticate: false,
        }
    }
    assert_eq!(earliest_revocation_at(&[]), Ok(None));
    assert_eq!(
        earliest_revocation_at(&[sig(Some(100)), sig(Some(50)), sig(Some(75))]),
        Ok(Some(50))
    );
    assert_eq!(
        earliest_revocation_at(&[sig(Some(100)), sig(None)]),
        Err(SignError::CorruptKey)
    );
    assert_eq!(earliest_optional(None, None), None);
    assert_eq!(earliest_optional(Some(100), None), Some(100));
    assert_eq!(earliest_optional(None, Some(100)), Some(100));
    assert_eq!(earliest_optional(Some(100), Some(50)), Some(50));
    assert_eq!(earliest_optional(Some(50), Some(100)), Some(50));

    let capability = |certify, sign, comms, storage, auth| VerifiedSig {
        created: Some(100),
        signature_expiration: None,
        key_expiration: None,
        can_certify: certify,
        can_sign: sign,
        can_encrypt_comms: comms,
        can_encrypt_storage: storage,
        can_authenticate: auth,
    };
    let first = capability(false, true, false, false, false);
    let second = capability(true, false, false, true, true);
    let combined = Capabilities::from_newest(&[&first, &second]);
    assert_eq!(
        combined,
        Capabilities {
            certify: true,
            sign: true,
            encrypt: true,
            authenticate: true,
        }
    );
    let normal = Capabilities::from_newest(&[&first]);
    assert!(!normal.certify && normal.sign && !normal.encrypt && !normal.authenticate);
    let encrypt_comms = capability(false, false, true, false, false);
    assert!(Capabilities::from_newest(&[&encrypt_comms]).encrypt);
    let empty = Capabilities::from_newest(&[]);
    assert_eq!(empty, Capabilities::default());
}

#[test]
fn designated_revoker_fails_closed() {
    let payload = b"lifecycle payload lifecycle-designated-revoker\n";
    let good = anchors(&[DESIGNATED_REVOKER_FPR]);
    let block = parse_key_blocks(LIFECYCLE_DESIGNATED_REVOKER_PUB).expect("valid block");
    assert!(block[0].unsupported_revocation);
    assert_eq!(
        verify_detached_at(
            payload,
            LIFECYCLE_DESIGNATED_REVOKER_SIG,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Err(SignError::UnsupportedRevocation)
    );
    assert_eq!(
        verify_message_at(
            LIFECYCLE_DESIGNATED_REVOKER_MESSAGE,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_SIGNED_AT,
            &good
        ),
        Err(SignError::UnsupportedRevocation)
    );
    // The 2.1 API remains lifecycle-blind and keeps verifying it.
    assert_eq!(
        verify_detached(
            payload,
            LIFECYCLE_DESIGNATED_REVOKER_SIG,
            LIFECYCLE_DESIGNATED_REVOKER_PUB
        ),
        Ok(true)
    );
}

fn v6_anchors(fingerprints: &[&str]) -> Vec<[u8; 32]> {
    parse_trust_anchors_v6(fingerprints.iter().copied().map(Some)).expect("v6 anchors")
}

fn assert_caps(row: &KeyStatus, certify: bool, sign: bool, encrypt: bool, auth: bool) {
    assert_eq!(
        (
            row.can_certify,
            row.can_sign,
            row.can_encrypt,
            row.can_authenticate
        ),
        (certify, sign, encrypt, auth),
        "capabilities for {}",
        row.fingerprint
    );
}

fn assert_valid(row: &KeyStatus, trusted: bool) {
    assert!(row.valid, "{} should be valid: {row:?}", row.fingerprint);
    assert_eq!(row.status, "valid");
    assert_eq!(row.reason, None);
    assert_eq!(row.trusted, trusted);
}

#[test]
fn v6_status_fixture_capabilities_and_order() {
    let now = V6_T0;
    // Ed25519 + X25519, with and without a User ID, and the protected
    // variant all have the same primary/subkey capability split.
    for (name, pubkey, sec, primary, primary_id, sub, sub_id) in [
        (
            "ed25519",
            V6_ED25519_PUB,
            V6_ED25519_SEC,
            V6_ED25519_FPR,
            "D5DE8F51FE9FFD82",
            V6_ED25519_SUB_FPR,
            "EF17768708971326",
        ),
        (
            "protected",
            V6_PROTECTED_PUB,
            V6_PROTECTED_SEC,
            V6_PROTECTED_FPR,
            "0A9448FBC447D9FA",
            V6_PROTECTED_SUB_FPR,
            "0B45E404BFD180F0",
        ),
        (
            "direct",
            V6_DIRECT_PUB,
            V6_DIRECT_SEC,
            V6_DIRECT_FPR,
            "6DF312145CD8E95B",
            V6_DIRECT_SUB_FPR,
            "D5CD6C179D09AF6C",
        ),
        (
            "ed448",
            V6_ED448_PUB,
            V6_ED448_SEC,
            V6_ED448_FPR,
            "7E28DE22CCEABE90",
            V6_ED448_SUB_FPR,
            "14679FF4B0E95EFC",
        ),
        (
            "sha384",
            V6_SHA384_PUB,
            V6_SHA384_SEC,
            V6_SHA384_FPR,
            "3226530229192AD9",
            V6_SHA384_SUB_FPR,
            "FBCE3482A635EAFF",
        ),
    ] {
        let anchors = v6_anchors(&[primary]);
        let rows = key_status_v6(pubkey, now, &anchors)
            .unwrap_or_else(|err| panic!("{name} public: {err:?}"));
        let rows_sec = key_status_v6(sec, now, &anchors)
            .unwrap_or_else(|err| panic!("{name} secret: {err:?}"));
        assert_eq!(rows, rows_sec, "{name}: public and secret rows differ");
        assert_eq!(rows.len(), 2, "{name}");
        assert_eq!(rows[0].fingerprint, primary);
        assert_eq!(rows[0].key_id, primary_id);
        assert_eq!(rows[0].primary_fingerprint, primary);
        assert!(!rows[0].is_subkey);
        assert_eq!(rows[0].created_at, V6_T0);
        assert_eq!(rows[0].expires_at, None);
        assert_eq!(rows[0].revoked_at, None);
        assert_caps(&rows[0], true, true, false, false);
        assert_valid(&rows[0], true);
        assert_eq!(rows[1].fingerprint, sub);
        assert_eq!(rows[1].key_id, sub_id);
        assert_eq!(rows[1].primary_fingerprint, primary);
        assert!(rows[1].is_subkey);
        assert_eq!(rows[1].created_at, V6_T0);
        assert_eq!(rows[1].expires_at, None);
        assert_eq!(rows[1].revoked_at, None);
        assert_caps(&rows[1], false, false, true, false);
        assert_valid(&rows[1], true);
    }

    // Signing subkey first, then encryption subkey in packet order.
    let anchors = v6_anchors(&[V6_SIGNSUB_FPR]);
    let rows = key_status_v6(V6_SIGNSUB_PUB, now, &anchors).expect("signsub");
    assert_eq!(rows.len(), 3);
    let expected = [
        (V6_SIGNSUB_FPR, "10ED9CF07AA2650D", false),
        (V6_SIGNSUB_SIGN_FPR, "C83127AEEB89B8DC", true),
        (V6_SIGNSUB_ENC_FPR, "46AE2BD6DD45F46E", true),
    ];
    for (index, (fingerprint, key_id, is_subkey)) in expected.into_iter().enumerate() {
        assert_eq!(rows[index].fingerprint, fingerprint);
        assert_eq!(rows[index].key_id, key_id);
        assert_eq!(rows[index].primary_fingerprint, V6_SIGNSUB_FPR);
        assert_eq!(rows[index].is_subkey, is_subkey);
        assert_valid(&rows[index], true);
    }
    assert_caps(&rows[0], true, false, false, false);
    assert_caps(&rows[1], false, true, false, false);
    assert_caps(&rows[2], false, false, true, false);
    assert_eq!(
        key_status_v6(V6_SIGNSUB_SEC, now, &anchors).expect("signsub secret"),
        rows
    );

    // RFC 9580 Appendix A.3 certificate, A.4 secret key and A.5 locked
    // secret key all yield identical status rows at the same time.
    let a3 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
    ));
    let a4 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc"
    ));
    let a5 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc"
    ));
    let anchors = v6_anchors(&[V6_RFC_A3_FPR]);
    let rows = key_status_v6(&a3, now, &anchors).expect("rfc a3");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].fingerprint, V6_RFC_A3_FPR);
    assert_eq!(rows[0].key_id, "CB186C4F0609A697");
    assert_eq!(rows[1].fingerprint, V6_RFC_A3_SUB_FPR);
    assert_eq!(rows[1].key_id, "12C83F1E706F6308");
    assert_eq!(rows[0].created_at, 1_669_824_483);
    assert_eq!(rows[1].created_at, 1_669_824_483);
    assert_caps(&rows[0], true, true, false, false);
    assert_caps(&rows[1], false, false, true, false);
    assert_valid(&rows[0], true);
    assert_valid(&rows[1], true);
    assert_eq!(key_status_v6(&a4, now, &anchors).expect("rfc a4"), rows);
    assert_eq!(key_status_v6(&a5, now, &anchors).expect("rfc a5"), rows);
}

#[test]
fn v6_status_trust_anchors_are_strict_and_never_change_lifecycle() {
    // 64-hex anchors ignore surrounding ASCII whitespace and case.
    let padded = format!("  {}  ", V6_ED25519_FPR.to_ascii_lowercase());
    let anchors = parse_trust_anchors_v6([Some(padded.as_str()), Some(V6_ED25519_FPR)])
        .expect("padded v6 anchors");
    assert_eq!(anchors.len(), 2);
    assert_eq!(anchors[0], anchors[1]);
    assert_eq!(anchors[0], v6_anchors(&[V6_ED25519_FPR])[0]);

    let trusted = key_status_v6(V6_ED25519_PUB, V6_T0, &anchors).expect("trusted rows");
    assert!(trusted.iter().all(|row| row.trusted));
    let untrusted = key_status_v6(V6_ED25519_PUB, V6_T0, &[]).expect("untrusted rows");
    assert!(untrusted.iter().all(|row| !row.trusted));
    for (a, b) in trusted.iter().zip(&untrusted) {
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.valid, b.valid);
        assert_eq!(a.status, b.status);
        assert_eq!(a.reason, b.reason);
        assert_eq!(a.expires_at, b.expires_at);
        assert_eq!(a.revoked_at, b.revoked_at);
        assert_eq!(a.can_certify, b.can_certify);
        assert_eq!(a.can_sign, b.can_sign);
        assert_eq!(a.can_encrypt, b.can_encrypt);
        assert_eq!(a.can_authenticate, b.can_authenticate);
    }

    // A subkey fingerprint or another primary fingerprint never trusts
    // the block, including its subkey rows.
    for wrong in [V6_ED25519_SUB_FPR, V6_DIRECT_FPR] {
        let rows =
            key_status_v6(V6_ED25519_PUB, V6_T0, &v6_anchors(&[wrong])).expect("untrusted rows");
        assert!(rows.iter().all(|row| !row.trusted));
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
    }

    // Strict 64-hex parsing: empty input is valid and trusts nothing,
    // malformed entries preserve the caller's original text in the error.
    assert_eq!(
        parse_trust_anchors_v6([]).expect("empty"),
        Vec::<[u8; 32]>::new()
    );
    assert_eq!(
        parse_trust_anchors_v6([None]),
        Err(SignError::InvalidTrustAnchor(String::new()))
    );
    for bad in [
        " ".to_owned(),
        "0".repeat(63),
        "0".repeat(65),
        format!("G{}", "0".repeat(63)),
        "00 00".to_owned(),
        "ff\u{00e9}".to_owned(),
        V6_ED25519_FPR.chars().take(40).collect(),
    ] {
        assert_eq!(
            parse_trust_anchors_v6([Some(bad.as_str())]),
            Err(SignError::InvalidTrustAnchor(bad.clone())),
            "anchor {bad:?} must be rejected"
        );
    }
    // The frozen V4 parser accepts only 40-hex anchors, not 64-hex ones.
    assert_eq!(
        parse_trust_anchors([Some(V6_ED25519_FPR)]),
        Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
    );
    assert_eq!(
        parse_trust_anchors_v6([Some(CONTROL_FPR)]),
        Err(SignError::InvalidTrustAnchor(CONTROL_FPR.to_owned()))
    );
}

#[test]
fn v6_status_lifecycle_expiry_and_revocation() {
    // A direct-key self-signature dated after `at_time` does not count:
    // at the key creation time there is no active self-signature.
    let rows = key_status_v6(V6_NO_SELF_PUB, V6_T0, &[]).expect("no active selfsig");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].fingerprint, V6_NO_SELF_FPR);
    assert_eq!(rows[1].fingerprint, V6_NO_SELF_SUB_FPR);
    assert_eq!(
        key_status_v6(V6_NO_SELF_SEC, V6_T0, &[]).expect("no active selfsig secret"),
        rows
    );
    for row in &rows {
        assert!(!row.valid);
        assert_eq!(row.status, "no_valid_self_signature");
        assert_eq!(row.reason, Some("Key has no valid self-signature"));
        assert_eq!(row.expires_at, None);
        assert_eq!(row.revoked_at, None);
    }
    assert_caps(&rows[0], false, false, false, false);
    assert_caps(&rows[1], false, false, true, false);
    let rows = key_status_v6(V6_NO_SELF_PUB, V6_T0 + 3_600, &[]).expect("selfsig active");
    assert!(rows.iter().all(|row| row.valid && row.status == "valid"));

    // Expired primary: both rows report the primary's expiry boundary and
    // fail closed once it is reached, while the subkey keeps its own
    // capability flags.
    let rows = key_status_v6(V6_EXPIRED_KEY_PUB, V6_EXPIRES_AT - 1, &[]).expect("before");
    assert_eq!(rows[0].fingerprint, V6_EXPIRED_KEY_FPR);
    assert_eq!(rows[1].fingerprint, V6_EXPIRED_KEY_SUB_FPR);
    assert_eq!(
        key_status_v6(V6_EXPIRED_KEY_SEC, V6_EXPIRES_AT - 1, &[]).expect("expired key secret"),
        rows
    );
    assert_eq!(rows[0].expires_at, Some(V6_EXPIRES_AT));
    assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
    assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
    let rows = key_status_v6(V6_EXPIRED_KEY_PUB, V6_EXPIRES_AT, &[]).expect("expired");
    for row in &rows {
        assert!(!row.valid);
        assert_eq!(row.status, "expired");
        assert_eq!(row.reason, Some("Key has expired"));
        assert_eq!(row.expires_at, Some(V6_EXPIRES_AT));
    }
    assert_caps(&rows[0], true, true, false, false);
    assert_caps(&rows[1], false, false, true, false);

    // Expired subkey leaves the primary valid.
    let rows = key_status_v6(V6_EXPIRED_SUB_PUB, V6_EXPIRES_AT - 1, &[]).expect("before");
    assert_eq!(rows[0].fingerprint, V6_EXPIRED_SUB_FPR);
    assert_eq!(rows[1].fingerprint, V6_EXPIRED_ENC_SUB_FPR);
    assert_eq!(
        key_status_v6(V6_EXPIRED_SUB_SEC, V6_EXPIRES_AT - 1, &[]).expect("expired subkey secret"),
        rows
    );
    assert_eq!(rows[0].expires_at, None);
    assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
    assert!(rows.iter().all(|row| row.valid));
    let rows = key_status_v6(V6_EXPIRED_SUB_PUB, V6_EXPIRES_AT, &[]).expect("expired");
    assert_valid(&rows[0], false);
    assert_eq!(rows[0].expires_at, None);
    assert!(!rows[1].valid);
    assert_eq!(rows[1].status, "expired");
    assert_eq!(rows[1].reason, Some("Key has expired"));
    assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
    assert_caps(&rows[1], false, false, true, false);

    // Primary revocation: future revocation is visible in revoked_at but
    // only takes effect at its timestamp; subkey rows cascade.
    let rows = key_status_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT - 1, &[]).expect("before");
    assert_eq!(rows[0].fingerprint, V6_REVOKED_KEY_FPR);
    assert_eq!(rows[1].fingerprint, V6_REVOKED_KEY_SUB_FPR);
    assert_eq!(
        key_status_v6(V6_REVOKED_KEY_SEC, V6_REVOKED_AT - 1, &[]).expect("revoked key secret"),
        rows
    );
    assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
    assert_eq!(rows[0].revoked_at, Some(V6_REVOKED_AT));
    assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
    let rows = key_status_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT, &[]).expect("revoked");
    for row in &rows {
        assert!(!row.valid);
        assert_eq!(row.status, "revoked");
        assert_eq!(row.reason, Some("Key has been revoked"));
        assert_eq!(row.revoked_at, Some(V6_REVOKED_AT));
    }
    assert_caps(&rows[0], true, true, false, false);
    assert_caps(&rows[1], false, false, true, false);

    // Subkey revocation leaves the primary valid.
    let rows = key_status_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT - 1, &[]).expect("before");
    assert_eq!(rows[0].fingerprint, V6_REVOKED_SUB_FPR);
    assert_eq!(rows[1].fingerprint, V6_REVOKED_ENC_SUB_FPR);
    assert_eq!(
        key_status_v6(V6_REVOKED_SUB_SEC, V6_REVOKED_AT - 1, &[]).expect("revoked subkey secret"),
        rows
    );
    assert_eq!(rows[0].revoked_at, None);
    assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
    assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
    let rows = key_status_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT, &[]).expect("revoked");
    assert_valid(&rows[0], false);
    assert_eq!(rows[0].revoked_at, None);
    assert!(!rows[1].valid);
    assert_eq!(rows[1].status, "revoked");
    assert_eq!(rows[1].reason, Some("Key has been revoked"));
    assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
    assert_caps(&rows[1], false, false, true, false);

    // Not-yet-valid applies at the component creation boundary.
    let rows = key_status_v6(V6_ED25519_PUB, V6_T0 - 1, &[]).expect("not yet valid");
    for row in &rows {
        assert!(!row.valid);
        assert_eq!(row.status, "not_yet_valid");
        assert_eq!(row.reason, Some("Key is not yet valid"));
    }
}

#[test]
fn v6_status_unsupported_revocation_fails_closed() {
    for (name, pubkey, sec, primary, sub) in [
        (
            "designated revoker",
            V6_DESIGNATED_PUB,
            V6_DESIGNATED_SEC,
            V6_DESIGNATED_FPR,
            V6_DESIGNATED_SUB_FPR,
        ),
        (
            "foreign revocation",
            V6_FOREIGN_PUB,
            V6_FOREIGN_SEC,
            V6_FOREIGN_FPR,
            V6_FOREIGN_SUB_FPR,
        ),
    ] {
        let anchors = v6_anchors(&[primary]);
        for (label, key, trusted) in [(name, pubkey, true), (name, sec, true)] {
            let rows = key_status_v6(key, V6_T0, &anchors).expect("unsupported rows");
            assert_eq!(rows.len(), 2, "{label}");
            assert_eq!(rows[0].fingerprint, primary);
            assert_eq!(rows[1].fingerprint, sub);
            for row in &rows {
                assert!(!row.valid, "{label}");
                assert_eq!(row.status, "unsupported_revocation");
                assert_eq!(row.reason, Some("Unsupported revocation mechanism"));
                assert_eq!(row.expires_at, None);
                assert_eq!(row.revoked_at, None);
                assert_eq!(row.created_at, V6_T0);
                assert_eq!(row.trusted, trusted);
                assert_caps(row, false, false, false, false);
            }
        }
        let untrusted = key_status_v6(pubkey, V6_T0, &[]).expect("untrusted rows");
        assert!(untrusted.iter().all(|row| !row.trusted));
        assert!(
            untrusted
                .iter()
                .all(|row| row.status == "unsupported_revocation")
        );
        // The status is fail-closed at every time, including the far
        // future.
        let later =
            key_status_v6(pubkey, V6_T0 + 1_000_000, &anchors).expect("unsupported future rows");
        assert!(
            later
                .iter()
                .all(|row| row.status == "unsupported_revocation" && !row.valid)
        );
    }
}

#[test]
fn unified_status_dispatches_and_checks_anchors_before_version_errors() {
    let v6 =
        key_status_unified(V6_ED25519_PUB, V6_T0, [Some(V6_ED25519_FPR)]).expect("unified v6 rows");
    assert_eq!(v6.len(), 2);
    assert_eq!(v6[0].fingerprint, V6_ED25519_FPR);
    assert!(v6.iter().all(|row| row.trusted && row.valid));

    let v4 = key_status_unified(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, [Some(CONTROL_FPR)])
        .expect("unified v4 rows");
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].fingerprint, CONTROL_FPR);
    assert!(v4[0].trusted && v4[0].valid);

    // Each version uses its own strict anchor width.
    assert_eq!(
        key_status_unified(V6_ED25519_PUB, V6_T0, [Some(CONTROL_FPR)],),
        Err(SignError::InvalidTrustAnchor(CONTROL_FPR.to_owned()))
    );
    assert_eq!(
        key_status_unified(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, [Some(V6_ED25519_FPR)],),
        Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
    );

    // V5 is rejected, but malformed anchors still win over the
    // key-version error.
    let mut v5 = V6_ED25519_PUB.to_vec();
    v5[2] = 5;
    for anchor in [CONTROL_FPR, V6_ED25519_FPR] {
        assert_eq!(
            key_status_unified(&v5, V6_T0, [Some(anchor)]),
            Err(SignError::UnsupportedKeyVersion)
        );
    }
    assert_eq!(
        key_status_unified(&v5, V6_T0, [Some("not-a-fingerprint")]),
        Err(SignError::InvalidTrustAnchor(
            "not-a-fingerprint".to_owned()
        ))
    );

    // Mixed V4/V6 keyrings are rejected; anchors are validated first.
    let mut mixed = V6_ED25519_PUB.to_vec();
    mixed.extend_from_slice(LIFECYCLE_CONTROL_PUB);
    for anchor in [CONTROL_FPR, V6_ED25519_FPR] {
        assert_eq!(
            key_status_unified(&mixed, V6_T0, [Some(anchor)]),
            Err(SignError::MixedKeyVersions)
        );
    }
    assert_eq!(
        key_status_unified(&mixed, V6_T0, [Some("not-a-fingerprint")]),
        Err(SignError::InvalidTrustAnchor(
            "not-a-fingerprint".to_owned()
        ))
    );
}

#[test]
fn v6_status_rejects_v4_v5_and_malformed_inputs() {
    // V4 key blocks, including the frozen lifecycle fixtures, are
    // rejected by the v6-only API, and root keys are corrupt. The V4 API
    // mirrors that and rejects V6 blocks.
    assert_eq!(
        key_status_v6(LIFECYCLE_CONTROL_PUB, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
    assert!(key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &[]).is_ok());
    assert_eq!(
        key_status(V6_ED25519_PUB, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
    assert_eq!(key_status_v6(b"", V6_T0, &[]), Err(SignError::CorruptKey));
    assert_eq!(
        key_status_v6(b"not a key", V6_T0, &[]),
        Err(SignError::CorruptKey)
    );

    // Truncated key material or tampered signature bytes fail closed.
    let truncated = &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1];
    assert_eq!(
        key_status_v6(truncated, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
    let mut tampered = V6_ED25519_PUB.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        key_status_v6(&tampered, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        key_status_v6(&tampered, V6_T0, &v6_anchors(&[V6_ED25519_FPR])),
        Err(SignError::CorruptKey)
    );

    // Public-key packets with trailing bytes after the declared material
    // are malformed, as in the ID parser.
    let mut trailing = vec![0xc6, 0x2a];
    trailing.extend_from_slice(&[6]);
    trailing.extend_from_slice(&0u32.to_be_bytes());
    trailing.push(27);
    trailing.extend_from_slice(&32u32.to_be_bytes());
    trailing.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        key_status_v6(&trailing, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
    trailing[1] += 1;
    trailing.push(0);
    assert_eq!(
        key_status_v6(&trailing, V6_T0, &[]),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn v6_status_keyring_order_and_trust_per_block() {
    let mut keyring = V6_DIRECT_PUB.to_vec();
    keyring.extend_from_slice(V6_ED25519_PUB);
    keyring.extend_from_slice(V6_SIGNSUB_PUB);
    let anchors = v6_anchors(&[V6_DIRECT_FPR, V6_SIGNSUB_FPR]);
    let rows = key_status_v6(&keyring, V6_T0, &anchors).expect("v6 keyring");
    let fingerprints: Vec<&str> = rows.iter().map(|row| row.fingerprint.as_str()).collect();
    assert_eq!(
        fingerprints,
        vec![
            V6_DIRECT_FPR,
            V6_DIRECT_SUB_FPR,
            V6_ED25519_FPR,
            V6_ED25519_SUB_FPR,
            V6_SIGNSUB_FPR,
            V6_SIGNSUB_SIGN_FPR,
            V6_SIGNSUB_ENC_FPR,
        ]
    );
    assert_eq!(
        rows.iter().map(|row| row.trusted).collect::<Vec<_>>(),
        vec![true, true, false, false, true, true, true]
    );
    assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
    assert_eq!(rows[0].primary_fingerprint, V6_DIRECT_FPR);
    assert_eq!(rows[1].primary_fingerprint, V6_DIRECT_FPR);
    assert_eq!(rows[2].primary_fingerprint, V6_ED25519_FPR);
    assert_eq!(rows[3].primary_fingerprint, V6_ED25519_FPR);
    assert_eq!(rows[4].primary_fingerprint, V6_SIGNSUB_FPR);
    assert_eq!(rows[5].primary_fingerprint, V6_SIGNSUB_FPR);
    assert_eq!(rows[6].primary_fingerprint, V6_SIGNSUB_FPR);

    // A keyring containing an unsupported revocation block reports it
    // fail-closed while leaving other blocks untouched.
    let mut mixed = V6_DESIGNATED_PUB.to_vec();
    mixed.extend_from_slice(V6_ED25519_PUB);
    let rows = key_status_v6(
        &mixed,
        V6_T0,
        &v6_anchors(&[V6_DESIGNATED_FPR, V6_ED25519_FPR]),
    )
    .expect("mixed keyring");
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].status, "unsupported_revocation");
    assert_eq!(rows[1].status, "unsupported_revocation");
    assert_valid(&rows[2], true);
    assert_valid(&rows[3], true);

    // A trailing malformed block rejects the entire keyring.
    let mut corrupt = keyring.clone();
    corrupt.extend_from_slice(&V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1]);
    assert_eq!(
        key_status_v6(&corrupt, V6_T0, &anchors),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn v6_unified_detached_verification_fixtures() {
    let payload = V6_DETACHED_PAYLOAD;
    let ed25519_anchor = [Some(V6_ED25519_FPR)];
    for (signature, public, anchor) in [
        (V6_DETACHED_SHA384, V6_SHA384_PUB, [Some(V6_SHA384_FPR)]),
        (V6_DETACHED_SHA3_256, V6_ED25519_PUB, ed25519_anchor),
        (V6_DETACHED_SHA3_512, V6_ED25519_PUB, ed25519_anchor),
        (V6_DETACHED_DIRECT, V6_DIRECT_PUB, [Some(V6_DIRECT_FPR)]),
        (V6_DETACHED_KEYID, V6_ED25519_PUB, ed25519_anchor),
    ] {
        assert_eq!(
            verify_detached_unified_at(payload, signature, public, V6_T0, anchor),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified_at(b"wrong payload", signature, public, V6_T0, anchor),
            Ok(false)
        );
    }

    let signsub_anchor = [Some(V6_SIGNSUB_FPR)];
    assert_eq!(
        verify_detached_unified_at(
            payload,
            include_bytes!("../../../tests/v6/generated/detached-ed25519-signsub-v6.sig"),
            V6_SIGNSUB_PUB,
            V6_T0,
            signsub_anchor
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            include_bytes!("../../../tests/v6/generated/detached-ed448-v6.sig"),
            V6_ED448_PUB,
            V6_T0,
            [Some(V6_ED448_FPR)]
        ),
        Ok(true)
    );
    // The primary key of the signing-subkey fixture is certify-only, so
    // the signing-subkey fixture's primary-key signature is not signable.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_NOSIGN,
            V6_SIGNSUB_PUB,
            V6_T0,
            signsub_anchor
        ),
        Err(SignError::KeyNotSigning)
    );

    // Trust anchors are primary fingerprints only; unrelated or subkey
    // fingerprints do not establish trust, while additional valid anchors
    // are ignored.
    let sha384_sig = include_bytes!("../../../tests/v6/generated/detached-ed25519-sha384-v6.sig");
    assert_eq!(
        verify_detached_unified_at(
            payload,
            sha384_sig,
            V6_SHA384_PUB,
            V6_T0,
            [Some(V6_ED25519_FPR), Some(V6_SHA384_FPR)]
        ),
        Ok(true)
    );
    for anchors in [
        vec![Some(V6_DIRECT_FPR)],
        vec![Some(V6_SHA384_SUB_FPR)],
        Vec::<Option<&str>>::new(),
    ] {
        assert_eq!(
            verify_detached_unified_at(payload, sha384_sig, V6_SHA384_PUB, V6_T0, anchors),
            Err(SignError::UntrustedKey)
        );
    }
    let padded = format!("  {}  ", V6_SHA384_FPR.to_ascii_lowercase());
    assert_eq!(
        verify_detached_unified_at(
            payload,
            sha384_sig,
            V6_SHA384_PUB,
            V6_T0,
            [Some(padded.as_str()), Some(V6_SHA384_FPR)]
        ),
        Ok(true)
    );
}

#[test]
fn v6_unified_message_verification_fixtures() {
    let payload = V6_DETACHED_PAYLOAD;
    for (message, key, anchor) in [
        (V6_SIGNED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
        (V6_SIGNED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
        (V6_SIGNED_ED448, V6_ED448_PUB, V6_ED448_FPR),
        (V6_SIGNED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
        (V6_SIGNED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
    ] {
        assert_eq!(
            verify_message_unified_at(message, key, V6_T0, [Some(anchor)]),
            Ok(payload.to_vec())
        );
    }
    // RFC 9580 Appendix A.7 inline-signed message, verified with the A.3
    // certificate and its 64-hex primary fingerprint.
    let a3 = dearmor(include_str!(
        "../../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
    ));
    let a7 = dearmor(V6_RFC_A7);
    assert_eq!(
        verify_message_unified_at(&a7, &a3, 1_700_000_000, [Some(V6_RFC_A3_FPR)]),
        Ok(V6_RFC_A7_PAYLOAD.to_vec())
    );
    assert_eq!(
        verify_message_unified_at(&a7, &a3, 1_700_000_000, [Some(V6_RFC_A3_SUB_FPR)]),
        Err(SignError::UntrustedKey)
    );

    // Tampering the inline message payload is rejected.
    let mut tampered = V6_SIGNED_ED25519.to_vec();
    let pos = tampered
        .windows(payload.len())
        .position(|window| window == payload)
        .expect("v6 payload in message");
    tampered[pos] ^= 1;
    assert_eq!(
        verify_message_unified_at(&tampered, V6_ED25519_PUB, V6_T0, [Some(V6_ED25519_FPR)]),
        Err(SignError::SignatureMismatch)
    );
}

#[test]
fn v6_unified_lifecycle_boundaries_and_unsupported_revocation() {
    let payload = V6_DETACHED_PAYLOAD;
    let ed25519 = [Some(V6_ED25519_FPR)];
    let sha384 = [Some(V6_SHA384_FPR)];

    // Signature creation / expiration boundaries (fixtures are created at
    // T0, with future created at T0 + 1h and expiring at T0 + 1h).
    for at_time in [V6_T0, V6_T0 + 3_599] {
        assert_eq!(
            verify_detached_unified_at(
                payload,
                V6_DETACHED_FUTURE,
                V6_ED25519_PUB,
                at_time,
                ed25519
            ),
            Err(SignError::SignatureNotYetValid)
        );
        assert_eq!(
            verify_detached_unified_at(
                payload,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                at_time,
                ed25519
            ),
            Ok(true)
        );
    }
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_FUTURE,
            V6_ED25519_PUB,
            V6_T0 + 3_600,
            ed25519
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_EXPIRING,
            V6_ED25519_PUB,
            V6_T0 + 3_600,
            ed25519
        ),
        Err(SignError::SignatureExpired)
    );
    for (message, at_time, expected) in [
        (
            V6_SIGNED_FUTURE,
            V6_T0,
            Err(SignError::SignatureNotYetValid),
        ),
        (V6_SIGNED_FUTURE, V6_T0 + 3_600, Ok(payload.to_vec())),
        (V6_SIGNED_EXPIRING, V6_T0, Ok(payload.to_vec())),
        (
            V6_SIGNED_EXPIRING,
            V6_T0 + 3_600,
            Err(SignError::SignatureExpired),
        ),
    ] {
        assert_eq!(
            verify_message_unified_at(message, V6_ED25519_PUB, at_time, ed25519),
            expected
        );
    }

    // A key with only a future direct-key self-signature is not valid at
    // T0, then becomes valid when that self-signature is active.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_NO_SELF,
            V6_NO_SELF_PUB,
            V6_T0,
            [Some(V6_NO_SELF_FPR)]
        ),
        Err(SignError::KeyNotValid)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_NO_SELF,
            V6_NO_SELF_PUB,
            V6_T0 + 3_600,
            [Some(V6_NO_SELF_FPR)]
        ),
        Ok(true)
    );

    // Expired primary key and revoked primary key fail closed at their
    // boundaries while the signature itself is valid.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_EXPIRED_KEY,
            V6_EXPIRED_KEY_PUB,
            V6_EXPIRES_AT - 1,
            [Some(V6_EXPIRED_KEY_FPR)]
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_EXPIRED_KEY,
            V6_EXPIRED_KEY_PUB,
            V6_EXPIRES_AT,
            [Some(V6_EXPIRED_KEY_FPR)]
        ),
        Err(SignError::KeyExpired)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_REVOKED_KEY,
            V6_REVOKED_KEY_PUB,
            V6_REVOKED_AT - 1,
            [Some(V6_REVOKED_KEY_FPR)]
        ),
        Ok(true)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_REVOKED_KEY,
            V6_REVOKED_KEY_PUB,
            V6_REVOKED_AT,
            [Some(V6_REVOKED_KEY_FPR)]
        ),
        Err(SignError::KeyRevoked)
    );
    // The primary of the revoked-subkey fixture is unaffected by the
    // subkey revocation and still verifies at and after the boundary.
    for at_time in [V6_T0, V6_REVOKED_AT] {
        assert_eq!(
            verify_detached_unified_at(
                payload,
                V6_DETACHED_REVOKED_SUBKEY,
                V6_REVOKED_SUB_PUB,
                at_time,
                [Some(V6_REVOKED_SUB_FPR)]
            ),
            Ok(true)
        );
    }

    // Unsupported revocation mechanisms fail closed even when trusted.
    for (signature, public, primary) in [
        (V6_DETACHED_DESIGNATED, V6_DESIGNATED_PUB, V6_DESIGNATED_FPR),
        (V6_DETACHED_FOREIGN, V6_FOREIGN_PUB, V6_FOREIGN_FPR),
    ] {
        assert_eq!(
            verify_detached_unified_at(payload, signature, public, V6_T0, [Some(primary)]),
            Err(SignError::UnsupportedRevocation)
        );
        // Untrusted check wins over key lifecycle evaluation, preserving
        // the 2.2 policy ordering.
        assert_eq!(
            verify_detached_unified_at(
                payload,
                signature,
                public,
                V6_T0,
                Vec::<Option<&str>>::new()
            ),
            Err(SignError::UntrustedKey)
        );
    }

    // The SHA-384 fixture is signed at T0 with no signature expiration.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            V6_DETACHED_SHA384,
            V6_SHA384_PUB,
            V6_T0 + 86_400,
            sha384
        ),
        Ok(true)
    );
}

#[test]
fn v6_unified_verification_rejects_version_mismatch() {
    // V4 key + V6 signature, and V6 key + V4 signature.
    let v6_sig = include_bytes!("../../../tests/v6/generated/detached-ed25519-v6.sig");
    assert_eq!(
        verify_detached_unified_at(
            V6_DETACHED_PAYLOAD,
            v6_sig,
            ED25519_PRIMARY_PUB,
            LIFECYCLE_SIGNED_AT,
            [Some(CONTROL_FPR)]
        ),
        Err(SignError::UnsupportedSignature)
    );
    let v4_sig = LIFECYCLE_CONTROL_SIG;
    assert_eq!(
        verify_detached_unified_at(
            b"lifecycle payload lifecycle-control\n",
            v4_sig,
            V6_ED25519_PUB,
            V6_T0,
            [Some(V6_ED25519_FPR)]
        ),
        Err(SignError::UnsupportedSignature)
    );
    // Inline signed messages enforce the same key/signature version
    // matching before cryptographic verification.
    assert_eq!(
        verify_message_unified_at(
            V6_SIGNED_ED25519,
            ED25519_PRIMARY_PUB,
            LIFECYCLE_SIGNED_AT,
            [Some(CONTROL_FPR)]
        ),
        Err(SignError::UnsupportedSignature)
    );
    assert_eq!(
        verify_message_unified_at(
            LIFECYCLE_CONTROL_MESSAGE,
            V6_ED25519_PUB,
            V6_T0,
            [Some(V6_ED25519_FPR)]
        ),
        Err(SignError::UnsupportedSignature)
    );
    // Frozen V4 helpers and lifecycle-blind helpers reject V6 keys.
    assert_eq!(
        verify_message(V6_SIGNED_ED25519, V6_ED25519_PUB),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        verify_detached(V6_DETACHED_PAYLOAD, v6_sig, V6_ED25519_PUB),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        verify_message_at(
            V6_SIGNED_ED25519,
            V6_ED25519_PUB,
            V6_T0,
            &anchors(&[CONTROL_FPR])
        ),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        verify_detached_at(
            V6_DETACHED_PAYLOAD,
            v6_sig,
            V6_ED25519_PUB,
            V6_T0,
            &anchors(&[CONTROL_FPR])
        ),
        Err(SignError::CorruptKey)
    );
}

#[test]
fn v6_unified_verification_v4_dispatch_and_anchor_widths() {
    let payload = b"lifecycle payload lifecycle-control\n";
    let good = [Some(CONTROL_FPR)];
    assert_eq!(
        verify_detached_unified_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            good
        ),
        Ok(true)
    );
    assert_eq!(
        verify_message_unified_at(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            good
        ),
        Ok(payload.to_vec())
    );
    // V4 anchor parsing keeps strict 40-hex width and precedence.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            [Some(V6_ED25519_FPR)]
        ),
        Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
    );
    assert_eq!(
        verify_message_unified_at(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            [Some(V6_ED25519_FPR)]
        ),
        Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            [None]
        ),
        Err(SignError::InvalidTrustAnchor(String::new()))
    );
    // V4 lifecycle parity through the unified entry point.
    assert_eq!(
        verify_detached_unified_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT - 1,
            good
        ),
        Err(SignError::SignatureNotYetValid)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            Vec::<Option<&str>>::new()
        ),
        Err(SignError::UntrustedKey)
    );
}

#[test]
fn unified_verification_rejects_v5_mixed_and_bad_anchor_precedence() {
    fn minimal_v6_key(version: u8) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(27);
        body.extend_from_slice(&32u32.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        let mut packet = vec![0xc0 | 6, body.len() as u8];
        packet.extend_from_slice(&body);
        packet
    }
    let v5 = minimal_v6_key(5);
    let mut mixed = ED25519_PRIMARY_PUB.to_vec();
    mixed.extend_from_slice(V6_ED25519_PUB);
    let signature = include_bytes!("../../../tests/v6/generated/detached-ed25519-v6.sig");
    let v6_anchor = V6_ED25519_FPR;
    let v4_anchor = CONTROL_FPR;

    for key in [&v5, &mixed] {
        let expected = if key == &v5 {
            SignError::UnsupportedKeyVersion
        } else {
            SignError::MixedKeyVersions
        };
        // Malformed anchors take precedence over key-version rejection.
        for bad in ["", "not-a-fingerprint", "0", "G000"] {
            assert_eq!(
                verify_detached_unified_at(V6_DETACHED_PAYLOAD, signature, key, V6_T0, [Some(bad)]),
                Err(SignError::InvalidTrustAnchor(bad.to_owned()))
            );
            assert_eq!(
                verify_message_unified_at(V6_SIGNED_ED25519, key, V6_T0, [Some(bad)]),
                Err(SignError::InvalidTrustAnchor(bad.to_owned()))
            );
        }
        // Both 40-hex and 64-hex anchors are syntactically accepted before
        // the explicit key-version error, even with corrupt message/signature
        // inputs.
        for anchor in [v4_anchor, v6_anchor] {
            assert_eq!(
                verify_detached_unified_at(
                    b"not a message",
                    b"not a signature",
                    key,
                    V6_T0,
                    [Some(anchor)]
                ),
                Err(expected.clone())
            );
            assert_eq!(
                verify_message_unified_at(b"not a message", key, V6_T0, [Some(anchor)]),
                Err(expected.clone())
            );
        }
    }

    // Anchor errors precede key, message and signature errors for V6 and
    // V4/unknown input as well.
    for (key, bad) in [
        (V6_ED25519_PUB, v4_anchor),
        (V6_ED25519_PUB, "bad"),
        (ED25519_PRIMARY_PUB, v6_anchor),
        (ED25519_PRIMARY_PUB, "bad"),
        (b"not a key".as_slice(), v6_anchor),
        (b"not a key".as_slice(), "bad"),
    ] {
        assert_eq!(
            verify_detached_unified_at(b"not data", b"not a signature", key, V6_T0, [Some(bad)]),
            Err(SignError::InvalidTrustAnchor(bad.to_owned()))
        );
        assert_eq!(
            verify_message_unified_at(b"not a message", key, V6_T0, [Some(bad)]),
            Err(SignError::InvalidTrustAnchor(bad.to_owned()))
        );
    }
    // Valid anchors then surface key/message/signature errors.
    assert_eq!(
        verify_detached_unified_at(
            V6_DETACHED_PAYLOAD,
            signature,
            b"not a key",
            V6_T0,
            [Some(v4_anchor)]
        ),
        Err(SignError::CorruptKey)
    );
    assert_eq!(
        verify_message_unified_at(b"not a message", V6_ED25519_PUB, V6_T0, [Some(v6_anchor)]),
        Err(SignError::MalformedMessage)
    );
    assert_eq!(
        verify_detached_unified_at(
            V6_DETACHED_PAYLOAD,
            b"not a signature",
            V6_ED25519_PUB,
            V6_T0,
            [Some(v6_anchor)]
        ),
        Err(SignError::MalformedMessage)
    );
    // Anchors ignore case and surrounding ASCII whitespace.
    let padded = format!("  {}  ", V6_ED25519_FPR.to_ascii_lowercase());
    assert_eq!(
        verify_detached_unified_at(
            V6_DETACHED_PAYLOAD,
            signature,
            V6_ED25519_PUB,
            V6_T0,
            [Some(padded.as_str()), Some(V6_ED25519_FPR)]
        ),
        Ok(true)
    );
}

#[test]
fn v6_unified_verification_handles_keyrings_and_missing_issuer() {
    let payload = V6_DETACHED_PAYLOAD;
    let mut keyring = V6_DIRECT_PUB.to_vec();
    keyring.extend_from_slice(V6_ED25519_PUB);
    let signature = include_bytes!("../../../tests/v6/generated/detached-ed25519-v6.sig");
    assert_eq!(
        verify_detached_unified_at(payload, signature, &keyring, V6_T0, [Some(V6_ED25519_FPR)]),
        Ok(true)
    );
    assert_eq!(
        verify_detached_unified_at(
            payload,
            signature,
            &keyring,
            V6_T0,
            Vec::<Option<&str>>::new()
        ),
        Err(SignError::UntrustedKey)
    );
    // Duplicate key blocks matching the same signature are ambiguous.
    let mut duplicate = V6_ED25519_PUB.to_vec();
    duplicate.extend_from_slice(V6_ED25519_PUB);
    assert_eq!(
        verify_detached_unified_at(
            payload,
            signature,
            &duplicate,
            V6_T0,
            [Some(V6_ED25519_FPR)]
        ),
        Err(SignError::MultipleKeys)
    );
}

fn v6_now_plus(seconds: u64) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_secs() as i64;
    now + seconds as i64
}

fn signed_signature_config(message: &[u8]) -> ::pgp::packet::SignatureConfig {
    let packets = parse_packets(message).expect("signed message packets");
    let signature = packets
        .iter()
        .find(|packet| packet.tag == TAG_SIGNATURE)
        .expect("signature packet");
    parse_signature(&signature.body)
        .expect("signature")
        .config()
        .expect("signature config")
        .clone()
}

fn config_salt(config: &::pgp::packet::SignatureConfig) -> Vec<u8> {
    match &config.version_specific {
        SignatureVersionSpecific::V6 { salt } => salt.clone(),
        other => panic!("expected a V6 signature, got {other:?}"),
    }
}

fn config_issuer_fingerprint(config: &::pgp::packet::SignatureConfig) -> String {
    let fingerprints = config.issuer_fingerprint();
    assert_eq!(fingerprints.len(), 1, "one Issuer Fingerprint subpacket");
    fingerprints[0].to_string().to_ascii_uppercase()
}

fn minimal_key_packet(version: u8) -> Vec<u8> {
    let mut body = vec![version];
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(27);
    body.extend_from_slice(&32u32.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    let mut packet = vec![0xc0 | 6, body.len() as u8];
    packet.extend_from_slice(&body);
    packet
}

fn rewrite_first_v6_secret(key: &[u8], mutate: impl FnOnce(&mut [u8], usize)) -> Vec<u8> {
    let packets = parse_packets(key).expect("key packets");
    let mut out = Vec::new();
    let mut mutate = Some(mutate);
    for packet in packets {
        let mut body = packet.body.to_vec();
        if matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY)
            && let Some(mutate) = mutate.take()
        {
            let public = parse_public_v6(&body).expect("v6 public part");
            mutate(&mut body, public.public_len);
        }
        write_packet(&mut out, packet.tag, &body);
    }
    assert!(mutate.is_none(), "key has a secret packet");
    out
}

#[test]
fn v6_unified_signing_round_trips_and_uses_salted_v6_packets() {
    type Case<'a> = (
        &'a str,
        &'a [u8],
        &'a [u8],
        Option<&'a [u8]>,
        &'a str,
        &'a str,
        HashAlgorithm,
    );
    let verify_at = v6_now_plus(60);
    let cases: &[Case<'_>] = &[
        (
            "ed25519",
            V6_ED25519_SEC,
            V6_ED25519_PUB,
            None,
            V6_ED25519_FPR,
            V6_ED25519_FPR,
            HashAlgorithm::Sha256,
        ),
        (
            "protected-ed25519",
            V6_PROTECTED_SEC,
            V6_PROTECTED_PUB,
            Some(b"secret"),
            V6_PROTECTED_FPR,
            V6_PROTECTED_FPR,
            HashAlgorithm::Sha256,
        ),
        (
            "direct",
            V6_DIRECT_SEC,
            V6_DIRECT_PUB,
            None,
            V6_DIRECT_FPR,
            V6_DIRECT_FPR,
            HashAlgorithm::Sha256,
        ),
        (
            "signsub",
            V6_SIGNSUB_SEC,
            V6_SIGNSUB_PUB,
            None,
            V6_SIGNSUB_SIGN_FPR,
            V6_SIGNSUB_FPR,
            HashAlgorithm::Sha256,
        ),
        (
            "ed448",
            V6_ED448_SEC,
            V6_ED448_PUB,
            None,
            V6_ED448_FPR,
            V6_ED448_FPR,
            HashAlgorithm::Sha512,
        ),
        (
            "protected-ed448",
            V6_PROTECTED_ED448_SEC,
            V6_PROTECTED_ED448_PUB,
            Some(b"secret"),
            V6_PROTECTED_ED448_FPR,
            V6_PROTECTED_ED448_FPR,
            HashAlgorithm::Sha512,
        ),
        (
            "protected-signsub",
            V6_SIGNSUB_PROTECTED_SEC,
            V6_SIGNSUB_PROTECTED_PUB,
            Some(b"secret"),
            V6_SIGNSUB_PROTECTED_SIGN_FPR,
            V6_SIGNSUB_PROTECTED_FPR,
            HashAlgorithm::Sha256,
        ),
    ];

    for (label, secret, public, password, issuer_fpr, anchor_fpr, digest) in cases {
        let data = format!("pgcrypto unified v6 signing {label}").into_bytes();
        let message = sign_message_unified_at(&data, secret, *password, None, V6_T0)
            .unwrap_or_else(|err| panic!("{label} inline sign: {err:?}"));
        let detached = sign_detached_unified_at(&data, secret, *password, None, V6_T0)
            .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));

        let inline_config = signed_signature_config(&message);
        assert_eq!(inline_config.version(), SignatureVersion::V6, "{label}");
        assert_eq!(inline_config.hash_alg, *digest, "{label}");
        assert!(!config_salt(&inline_config).is_empty(), "{label}");
        assert_eq!(
            config_issuer_fingerprint(&inline_config),
            *issuer_fpr,
            "{label}"
        );
        assert!(
            inline_config.issuer_key_id().is_empty(),
            "{label}: V6 signatures omit the legacy issuer key ID"
        );

        let detached_sig_config = detached_config(&detached);
        assert_eq!(detached_sig_config.typ, SignatureType::Binary, "{label}");
        assert_eq!(
            detached_sig_config.version(),
            SignatureVersion::V6,
            "{label}"
        );
        assert_eq!(detached_sig_config.hash_alg, *digest, "{label}");
        assert!(!config_salt(&detached_sig_config).is_empty(), "{label}");
        assert_eq!(
            config_issuer_fingerprint(&detached_sig_config),
            *issuer_fpr,
            "{label}"
        );
        assert!(
            detached_sig_config.issuer_key_id().is_empty(),
            "{label}: V6 signatures omit the legacy issuer key ID"
        );

        assert_eq!(
            verify_message_unified_at(&message, public, verify_at, [Some(*anchor_fpr)])
                .unwrap_or_else(|err| panic!("{label} inline verify: {err:?}")),
            data,
            "{label}"
        );
        assert!(
            verify_detached_unified_at(&data, &detached, public, verify_at, [Some(*anchor_fpr)])
                .unwrap_or_else(|err| panic!("{label} detached verify: {err:?}")),
            "{label}"
        );
        assert_eq!(
            verify_detached_unified_at(
                b"different data",
                &detached,
                public,
                verify_at,
                [Some(*anchor_fpr)]
            ),
            Ok(false),
            "{label}"
        );

        // V6 signatures carry a random salt and are non-deterministic, so
        // each signature has a fresh salt and verifies independently.
        let detached_again = sign_detached_unified_at(&data, secret, *password, None, V6_T0)
            .unwrap_or_else(|err| panic!("{label} second detached sign: {err:?}"));
        let salt_again = config_salt(&detached_config(&detached_again));
        assert_ne!(config_salt(&detached_sig_config), salt_again, "{label}");
        assert_ne!(detached, detached_again, "{label}");
        assert_eq!(
            verify_detached_unified_at(
                &data,
                &detached_again,
                public,
                verify_at,
                [Some(*anchor_fpr)]
            ),
            Ok(true),
            "{label} second detached verify"
        );
    }
}

#[test]
fn v6_unified_signing_digest_selection_and_ed448_rules() {
    let verify_at = v6_now_plus(60);
    for (options, digest) in [
        ("digest-algo=sha256", HashAlgorithm::Sha256),
        ("digest-algo=sha384", HashAlgorithm::Sha384),
        ("digest-algo=sha512", HashAlgorithm::Sha512),
    ] {
        let message = sign_message_unified_at(
            b"ed25519 digest",
            V6_ED25519_SEC,
            None,
            Some(options.as_bytes()),
            V6_T0,
        )
        .expect("ed25519 inline digest");
        assert_eq!(signed_signature_config(&message).hash_alg, digest);
        let detached = sign_detached_unified_at(
            b"ed25519 digest",
            V6_ED25519_SEC,
            None,
            Some(options.as_bytes()),
            V6_T0,
        )
        .expect("ed25519 detached digest");
        assert_eq!(detached_config(&detached).hash_alg, digest);
        assert_eq!(
            verify_detached_unified_at(
                b"ed25519 digest",
                &detached,
                V6_ED25519_PUB,
                verify_at,
                [Some(V6_ED25519_FPR)]
            ),
            Ok(true),
            "{options}"
        );
    }

    // Ed448 signs only with SHA-512; the default and explicit SHA-512
    // succeed, while SHA-256 and SHA-384 are rejected before signing.
    let ed448_default = sign_detached_unified_at(b"ed448 default", V6_ED448_SEC, None, None, V6_T0)
        .expect("ed448 default digest");
    assert_eq!(
        detached_config(&ed448_default).hash_alg,
        HashAlgorithm::Sha512
    );
    let ed448_sha512 = sign_message_unified_at(
        b"ed448 sha512",
        V6_ED448_SEC,
        None,
        Some(b"digest-algo=sha512"),
        V6_T0,
    )
    .expect("ed448 explicit sha512");
    assert_eq!(
        signed_signature_config(&ed448_sha512).hash_alg,
        HashAlgorithm::Sha512
    );
    assert_eq!(
        verify_message_unified_at(&ed448_sha512, V6_ED448_PUB, verify_at, [Some(V6_ED448_FPR)])
            .expect("ed448 sha512 verify"),
        b"ed448 sha512"
    );
    for digest in ["sha256", "sha384"] {
        let options = format!("digest-algo={digest}");
        let expected = Err(SignError::DigestTooWeak {
            digest,
            curve: "Ed448",
        });
        assert_eq!(
            sign_message_unified_at(
                b"ed448 weak",
                V6_ED448_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            ),
            expected.clone(),
            "{digest} inline"
        );
        assert_eq!(
            sign_detached_unified_at(
                b"ed448 weak",
                V6_ED448_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            ),
            expected,
            "{digest} detached"
        );
    }

    for (options, expected) in [
        (
            "text-mode=1",
            SignError::UnknownOption("text-mode".to_owned()),
        ),
        (
            "digest-algo=sha1",
            SignError::UnsupportedDigest("sha1".to_owned()),
        ),
        ("digest-algo", SignError::MalformedOptions),
    ] {
        assert_eq!(
            sign_message_unified_at(
                b"options",
                V6_ED25519_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            ),
            Err(expected.clone()),
            "{options} inline"
        );
        assert_eq!(
            sign_detached_unified_at(
                b"options",
                V6_ED25519_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            ),
            Err(expected),
            "{options} detached"
        );
    }
}

#[test]
fn v6_unified_signing_lifecycle_boundaries_and_signing_subkeys() {
    let data = b"v6 signing lifecycle";
    let verify_at = v6_now_plus(60);

    // Creation time itself is valid; one second before is not.
    assert!(sign_message_unified_at(data, V6_ED25519_SEC, None, None, V6_T0).is_ok());
    assert_eq!(
        sign_message_unified_at(data, V6_ED25519_SEC, None, None, V6_T0 - 1),
        Err(SignError::KeyNotYetValid)
    );
    assert_eq!(
        sign_detached_unified_at(data, V6_ED25519_SEC, None, None, V6_T0 - 1),
        Err(SignError::KeyNotYetValid)
    );

    // Expiry is checked at the supplied lifecycle time, independent of
    // the signature creation timestamp stamped by rPGP.
    let before_expiry = V6_T0 + 3_600;
    let expired_message =
        sign_message_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, before_expiry)
            .expect("sign before expiry");
    assert_eq!(
        verify_message_inner(
            &expired_message,
            V6_EXPIRED_KEY_PUB,
            KeyPacketVersion::V6,
            None
        )
        .expect("verify cryptographic signature"),
        data
    );
    let expired_detached =
        sign_detached_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, before_expiry)
            .expect("detached sign before expiry");
    assert_eq!(
        verify_detached_inner(
            data,
            &expired_detached,
            V6_EXPIRED_KEY_PUB,
            KeyPacketVersion::V6,
            None
        ),
        Ok(true)
    );
    for at_time in [V6_T0 + 86_400, V6_T0 + 86_401] {
        assert_eq!(
            sign_message_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, at_time),
            Err(SignError::KeyExpired),
            "{at_time}"
        );
        assert_eq!(
            sign_detached_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, at_time),
            Err(SignError::KeyExpired),
            "{at_time}"
        );
    }

    // Revocation takes effect at its exact creation time.
    assert!(
        sign_message_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT - 1).is_ok()
    );
    assert_eq!(
        sign_message_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT),
        Err(SignError::KeyRevoked)
    );
    assert_eq!(
        sign_detached_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT),
        Err(SignError::KeyRevoked)
    );

    // No active self-signature at T0 and unsupported revocations fail
    // closed.
    assert_eq!(
        sign_message_unified_at(data, V6_NO_SELF_SEC, None, None, V6_T0),
        Err(SignError::KeyNotValid)
    );
    for secret in [V6_DESIGNATED_SEC, V6_FOREIGN_SEC] {
        assert_eq!(
            sign_message_unified_at(data, secret, None, None, V6_T0),
            Err(SignError::UnsupportedRevocation)
        );
        assert_eq!(
            sign_detached_unified_at(data, secret, None, None, V6_T0),
            Err(SignError::UnsupportedRevocation)
        );
    }

    // A cert-only primary with one signing subkey selects that subkey;
    // the issuer fingerprint identifies the subkey, not the primary.
    for (secret, public, primary_fpr, signer_fpr, password) in [
        (
            V6_SIGNSUB_SEC,
            V6_SIGNSUB_PUB,
            V6_SIGNSUB_FPR,
            V6_SIGNSUB_SIGN_FPR,
            None,
        ),
        (
            V6_SIGNSUB_PROTECTED_SEC,
            V6_SIGNSUB_PROTECTED_PUB,
            V6_SIGNSUB_PROTECTED_FPR,
            V6_SIGNSUB_PROTECTED_SIGN_FPR,
            Some(b"secret".as_slice()),
        ),
    ] {
        let message = sign_message_unified_at(data, secret, password, None, V6_T0)
            .expect("signing-subkey inline sign");
        let inline_fpr = config_issuer_fingerprint(&signed_signature_config(&message));
        assert_eq!(inline_fpr, signer_fpr);
        assert_ne!(inline_fpr, primary_fpr);
        assert_eq!(
            verify_message_unified_at(&message, public, verify_at, [Some(primary_fpr)])
                .expect("signing-subkey inline verify"),
            data
        );

        let detached = sign_detached_unified_at(data, secret, password, None, V6_T0)
            .expect("signing-subkey detached sign");
        let detached_fpr = config_issuer_fingerprint(&detached_config(&detached));
        assert_eq!(detached_fpr, signer_fpr);
        assert_ne!(detached_fpr, primary_fpr);
        assert_eq!(
            verify_detached_unified_at(data, &detached, public, verify_at, [Some(primary_fpr)]),
            Ok(true)
        );
    }
}

#[test]
fn v6_unified_signing_password_protection_and_version_errors() {
    let data = b"v6 protected signing";
    let verify_at = v6_now_plus(60);
    let protected = [
        (
            "ed25519-protected",
            V6_PROTECTED_SEC,
            V6_PROTECTED_PUB,
            V6_PROTECTED_FPR,
        ),
        (
            "ed448-protected",
            V6_PROTECTED_ED448_SEC,
            V6_PROTECTED_ED448_PUB,
            V6_PROTECTED_ED448_FPR,
        ),
        (
            "signsub-protected",
            V6_SIGNSUB_PROTECTED_SEC,
            V6_SIGNSUB_PROTECTED_PUB,
            V6_SIGNSUB_PROTECTED_FPR,
        ),
    ];
    for (label, secret, public, anchor) in protected {
        for password in [None, Some(b"".as_slice())] {
            assert_eq!(
                sign_message_unified_at(data, secret, password, None, V6_T0),
                Err(SignError::NeedSecretPassword),
                "{label} inline {password:?}"
            );
            assert_eq!(
                sign_detached_unified_at(data, secret, password, None, V6_T0),
                Err(SignError::NeedSecretPassword),
                "{label} detached {password:?}"
            );
        }
        assert_eq!(
            sign_message_unified_at(data, secret, Some(b"wrong"), None, V6_T0),
            Err(SignError::WrongPassword),
            "{label} inline wrong password"
        );
        assert_eq!(
            sign_detached_unified_at(data, secret, Some(b"wrong"), None, V6_T0),
            Err(SignError::WrongPassword),
            "{label} detached wrong password"
        );

        let message = sign_message_unified_at(data, secret, Some(b"secret"), None, V6_T0)
            .unwrap_or_else(|err| panic!("{label} inline sign: {err:?}"));
        assert_eq!(
            verify_message_unified_at(&message, public, verify_at, [Some(anchor)])
                .unwrap_or_else(|err| panic!("{label} inline verify: {err:?}")),
            data
        );
        let detached = sign_detached_unified_at(data, secret, Some(b"secret"), None, V6_T0)
            .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));
        assert!(
            verify_detached_unified_at(data, &detached, public, verify_at, [Some(anchor)])
                .unwrap_or_else(|err| panic!("{label} detached verify: {err:?}"))
        );
    }

    // Public V6 keys cannot sign.
    assert_eq!(
        sign_message_unified_at(data, V6_ED25519_PUB, None, None, V6_T0),
        Err(SignError::ExpectSecretKey)
    );
    assert_eq!(
        sign_detached_unified_at(data, V6_ED25519_PUB, None, None, V6_T0),
        Err(SignError::ExpectSecretKey)
    );

    // Multiple key blocks are rejected before password or signing.
    let mut multiple = V6_ED25519_SEC.to_vec();
    multiple.extend_from_slice(V6_PROTECTED_SEC);
    assert_eq!(
        sign_message_unified_at(data, &multiple, Some(b"secret"), None, V6_T0),
        Err(SignError::MultipleKeys)
    );
    assert_eq!(
        sign_detached_unified_at(data, &multiple, Some(b"secret"), None, V6_T0),
        Err(SignError::MultipleKeys)
    );

    // V5 keys and mixed V4/V6 keyrings are rejected explicitly, after
    // option parsing.
    let v5 = minimal_key_packet(5);
    let mut mixed = ED25519_SUB_SEC.to_vec();
    mixed.extend_from_slice(V6_ED25519_SEC);
    for (key, expected) in [
        (&v5, SignError::UnsupportedKeyVersion),
        (&mixed, SignError::MixedKeyVersions),
    ] {
        assert_eq!(
            sign_message_unified_at(data, key, None, None, V6_T0),
            Err(expected.clone())
        );
        assert_eq!(
            sign_detached_unified_at(data, key, None, None, V6_T0),
            Err(expected.clone())
        );
        assert_eq!(
            sign_message_unified_at(data, key, None, Some(b"digest-algo=sha1"), V6_T0),
            Err(SignError::UnsupportedDigest("sha1".to_owned()))
        );
        assert_eq!(
            sign_detached_unified_at(data, key, None, Some(b"text-mode=1"), V6_T0),
            Err(SignError::UnknownOption("text-mode".to_owned()))
        );
    }

    // Header validation maps an invalid cipher/AEAD to UnsupportedCipher
    // and an inconsistent/truncated protection header to CorruptKey before
    // the password is checked.
    let bad_cipher = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
        assert_eq!(body[public_len], 0xfd);
        body[public_len + 2] = 6;
    });
    let bad_aead = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
        body[public_len + 3] = 99;
    });
    let bad_outer_len = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
        body[public_len + 1] -= 1;
    });
    for (key, expected) in [
        (&bad_cipher, SignError::UnsupportedCipher),
        (&bad_aead, SignError::UnsupportedCipher),
        (&bad_outer_len, SignError::CorruptKey),
    ] {
        assert_eq!(
            sign_message_unified_at(data, key, Some(b"secret"), None, V6_T0),
            Err(expected.clone())
        );
        assert_eq!(
            sign_detached_unified_at(data, key, Some(b"secret"), None, V6_T0),
            Err(expected.clone())
        );
    }

    // An unprotected V6 key ignores a supplied password and still signs.
    let message = sign_message_unified_at(data, V6_ED25519_SEC, Some(b"unused"), None, V6_T0)
        .expect("unprotected key ignores password");
    assert_eq!(
        verify_message_unified_at(&message, V6_ED25519_PUB, verify_at, [Some(V6_ED25519_FPR)])
            .expect("unprotected verify"),
        data
    );

    // The frozen V4-only signing entry points stay V4-only and reject V6
    // keys even though the unified entry points accept both versions.
    for result in [
        sign_message(data, V6_ED25519_SEC, None, None),
        sign_message_at(data, V6_ED25519_SEC, None, None, V6_T0),
        sign_detached(data, V6_ED25519_SEC, None, None),
        sign_detached_at(data, V6_ED25519_SEC, None, None, V6_T0),
    ] {
        assert_eq!(result, Err(SignError::CorruptKey));
    }
}

#[test]
fn v6_unified_signing_protected_header_tampering_and_precedence() {
    let data = b"v6 protected signing hardening";
    for (fixture, secret) in [
        ("ed25519", V6_PROTECTED_SEC),
        ("ed448", V6_PROTECTED_ED448_SEC),
    ] {
        let tampered = [
            (
                "usage",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    assert_eq!(body[public_len], 0xfd);
                    body[public_len] = 0xff;
                }),
                SignError::CorruptKey,
            ),
            (
                "cipher",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    assert_eq!(body[public_len + 2], 9);
                    body[public_len + 2] = 6;
                }),
                SignError::UnsupportedCipher,
            ),
            (
                "aead",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    assert_eq!(body[public_len + 3], 2);
                    body[public_len + 3] = 99;
                }),
                SignError::UnsupportedCipher,
            ),
            (
                "outer-length",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 1] -= 1;
                }),
                SignError::CorruptKey,
            ),
            (
                "s2k-length",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 4] += 1;
                }),
                SignError::CorruptKey,
            ),
            (
                "s2k-type",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    assert_eq!(body[public_len + 5], 4);
                    body[public_len + 5] = 1;
                }),
                SignError::CorruptKey,
            ),
            (
                "argon2-t",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 22] = 0;
                }),
                SignError::CorruptKey,
            ),
            (
                "argon2-p",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 23] = 33;
                }),
                SignError::CorruptKey,
            ),
            (
                "argon2-m",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 24] = 22;
                }),
                SignError::CorruptKey,
            ),
        ];
        for (label, key, expected) in &tampered {
            // The protection header is validated before the password check,
            // so missing, empty, wrong and correct passwords all report the
            // same structural error without running Argon2.
            for password in [
                None,
                Some(&b""[..]),
                Some(&b"wrong"[..]),
                Some(&b"secret"[..]),
            ] {
                assert_eq!(
                    sign_message_unified_at(data, key, password, None, V6_T0),
                    Err(expected.clone()),
                    "{fixture} {label} inline {password:?}"
                );
                assert_eq!(
                    sign_detached_unified_at(data, key, password, None, V6_T0),
                    Err(expected.clone()),
                    "{fixture} {label} detached {password:?}"
                );
            }
        }

        // Tampering with the AEAD nonce or encrypted private key material
        // fails the unlock check as WrongPassword instead of leaking or
        // panicking.
        for (label, key) in [
            (
                "nonce",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 25] ^= 1;
                }),
            ),
            (
                "secret-ciphertext",
                rewrite_first_v6_secret(secret, |body, public_len| {
                    body[public_len + 40] ^= 1;
                }),
            ),
        ] {
            for password in [Some(&b"wrong"[..]), Some(&b"secret"[..])] {
                assert_eq!(
                    sign_message_unified_at(data, &key, password, None, V6_T0),
                    Err(SignError::WrongPassword),
                    "{fixture} {label} inline {password:?}"
                );
                assert_eq!(
                    sign_detached_unified_at(data, &key, password, None, V6_T0),
                    Err(SignError::WrongPassword),
                    "{fixture} {label} detached {password:?}"
                );
            }
        }
    }
}
