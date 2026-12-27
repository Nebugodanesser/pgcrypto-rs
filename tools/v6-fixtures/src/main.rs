//! Deterministic RFC 9580 v6 fixture generator.
//!
//! Every fixture uses a fixed ChaCha8 seed and a fixed creation timestamp, so
//! the generated key material, v6 signature salts, Argon2 salts/nonces and
//! serialized bytes are fully reproducible without relying on the wall clock.
//!
//! Run from the repository root:
//!
//! ```sh
//! cargo run --offline --manifest-path tools/v6-fixtures/Cargo.toml -- tests/v6/generated
//! ```

use std::{
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use pgp::{
    composed::{
        ArmorOptions, KeyType, MessageBuilder, RawSessionKey, SignedKeyDetails, SignedPublicKey,
        SignedSecretKey, SignedSecretSubKey, SubpacketConfig,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        hash::HashAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    errors::Result,
    packet::{
        self, Features, KeyFlags, PacketHeader, PacketTrait, PublicKeyEncryptedSessionKey,
        SignatureConfig, SignatureType, Subpacket, SubpacketData, SymEncryptedProtectedData,
        UserId,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm, ExpirationDuration, KeyDetails, KeyVersion, PacketHeaderVersion,
        Password, RevocationKey, RevocationKeyClass, S2kParams, SigningKey, Tag, Timestamp,
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use smallvec::smallvec;

/// 2026-01-01T00:00:00Z.
const CREATED_AT: u32 = 1_767_225_600;
const PASSPHRASE: &str = "secret";
const DETACHED_PAYLOAD: &[u8] = b"pgcrypto RFC 9580 v6 fixture\n";

#[derive(Clone, Copy)]
struct FixtureSpec {
    stem: &'static str,
    seed: u64,
    primary: PrimaryKind,
    hash: HashAlgorithm,
    primary_can_sign: bool,
    signing_subkey: bool,
    encryption_subkey: Option<EncryptionKind>,
    uid: Option<&'static str>,
    protected: bool,
    self_sig_created_offset: u32,
    primary_expires_in: Option<u32>,
    subkey_expires_in: Option<u32>,
    primary_revoked_offset: Option<u32>,
    subkey_revoked_offset: Option<u32>,
    designated_revoker: bool,
    foreign_revocation: bool,
}

#[derive(Clone, Copy)]
enum PrimaryKind {
    Ed25519,
    Ed448,
}

#[derive(Clone, Copy)]
enum EncryptionKind {
    X25519,
    X448,
}

impl PrimaryKind {
    fn key_type(self) -> KeyType {
        match self {
            Self::Ed25519 => KeyType::Ed25519,
            Self::Ed448 => KeyType::Ed448,
        }
    }
}

impl EncryptionKind {
    fn key_type(self) -> KeyType {
        match self {
            Self::X25519 => KeyType::X25519,
            Self::X448 => KeyType::X448,
        }
    }
}

struct Generated {
    secret: SignedSecretKey,
    primary_fpr: String,
    primary_key_id: String,
    subkey_fprs: Vec<String>,
    subkey_key_ids: Vec<String>,
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("tests/v6/generated"));
    fs::create_dir_all(&out_dir).expect("create output directory");

    let specs = [
        FixtureSpec {
            stem: "ed25519-x25519-v6",
            seed: 0x5636_0001,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some("PGCRYPTO V6 Ed25519+X25519 <v6-ed25519@example.invalid>"),
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-protected",
            seed: 0x5636_0002,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some("PGCRYPTO V6 Protected <v6-protected@example.invalid>"),
            protected: true,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-direct",
            seed: 0x5636_0003,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-signsub",
            seed: 0x5636_0004,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: false,
            signing_subkey: true,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some("PGCRYPTO V6 Signing Subkey <v6-signsub@example.invalid>"),
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed448-x448-v6",
            seed: 0x5636_0005,
            primary: PrimaryKind::Ed448,
            hash: HashAlgorithm::Sha512,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X448),
            uid: Some("PGCRYPTO V6 Ed448+X448 <v6-ed448@example.invalid>"),
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-sha384",
            seed: 0x5636_0006,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha384,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some("PGCRYPTO V6 SHA-384 <v6-sha384@example.invalid>"),
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-no-active-selfsig",
            seed: 0x5636_0007,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 3_600,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-expired-key",
            seed: 0x5636_0008,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some("PGCRYPTO V6 Expired Key <v6-expired-key@example.invalid>"),
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: Some(86_400),
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-expired-subkey",
            seed: 0x5636_0009,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: Some(86_400),
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-revoked-key",
            seed: 0x5636_000a,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: Some(7_200),
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-revoked-subkey",
            seed: 0x5636_000b,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: Some(7_200),
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-designated-revoker",
            seed: 0x5636_000c,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: true,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-foreign-revocation",
            seed: 0x5636_000d,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: None,
            protected: false,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: true,
        },
        FixtureSpec {
            stem: "ed448-x448-v6-protected",
            seed: 0x5636_000e,
            primary: PrimaryKind::Ed448,
            hash: HashAlgorithm::Sha512,
            primary_can_sign: true,
            signing_subkey: false,
            encryption_subkey: Some(EncryptionKind::X448),
            uid: Some("PGCRYPTO V6 Protected Ed448+X448 <v6-ed448-protected@example.invalid>"),
            protected: true,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
        FixtureSpec {
            stem: "ed25519-x25519-v6-signsub-protected",
            seed: 0x5636_000f,
            primary: PrimaryKind::Ed25519,
            hash: HashAlgorithm::Sha256,
            primary_can_sign: false,
            signing_subkey: true,
            encryption_subkey: Some(EncryptionKind::X25519),
            uid: Some(
                "PGCRYPTO V6 Protected Signing Subkey <v6-signsub-protected@example.invalid>",
            ),
            protected: true,
            self_sig_created_offset: 0,
            primary_expires_in: None,
            subkey_expires_in: None,
            primary_revoked_offset: None,
            subkey_revoked_offset: None,
            designated_revoker: false,
            foreign_revocation: false,
        },
    ];

    let mut generated = Vec::new();
    for spec in specs {
        let result = generate_fixture(spec).expect("generate fixture");
        write_key_bundle(&out_dir, spec.stem, &result.secret).expect("write key bundle");
        println!(
            "{}\tprimary_fpr={}\tprimary_key_id={}\tsubkey_fprs={}\tsubkey_key_ids={}",
            spec.stem,
            result.primary_fpr,
            result.primary_key_id,
            result.subkey_fprs.join(","),
            result.subkey_key_ids.join(","),
        );
        generated.push((spec.stem, result));
    }

    // Detached signatures over a fixed payload for verification fixtures.
    for (stem, file_name, seed, use_subkey) in [
        (
            "ed25519-x25519-v6",
            "detached-ed25519-v6.sig",
            0xD37A_0001,
            None,
        ),
        (
            "ed25519-x25519-v6-signsub",
            "detached-ed25519-signsub-v6.sig",
            0xD37A_0002,
            Some(0usize),
        ),
        ("ed448-x448-v6", "detached-ed448-v6.sig", 0xD37A_0003, None),
    ] {
        let (_, result) = generated
            .iter()
            .find(|(name, _)| *name == stem)
            .expect("fixture exists");
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let (signature, issuer) = match use_subkey {
            Some(index) => {
                let signer = &result.secret.secret_subkeys[index].key;
                (
                    detached_signature(&mut rng, signer, HashAlgorithm::Sha256)
                        .expect("sign with subkey"),
                    result.subkey_fprs[index].clone(),
                )
            }
            None => {
                let signer = &result.secret.primary_key;
                let hash = if stem.starts_with("ed448") {
                    HashAlgorithm::Sha512
                } else {
                    HashAlgorithm::Sha256
                };
                (
                    detached_signature(&mut rng, signer, hash).expect("sign with primary"),
                    result.primary_fpr.clone(),
                )
            }
        };
        let mut bytes = Vec::new();
        signature
            .to_writer_with_header(&mut bytes)
            .expect("serialize detached signature");
        fs::write(out_dir.join(file_name), bytes).expect("write detached signature");
        println!("{file_name}\tissuer_fpr={issuer}");
    }
    fs::write(out_dir.join("message.txt"), DETACHED_PAYLOAD).expect("write payload");

    // Additional verification fixtures: digests, issuer matching, lifecycle
    // boundaries and inline-signed messages. Each uses a fixed seed and
    // explicit subpacket timestamps so the bytes stay deterministic.
    let ed25519 = fixture(&generated, "ed25519-x25519-v6");
    let sha384 = fixture(&generated, "ed25519-x25519-v6-sha384");
    let ed448 = fixture(&generated, "ed448-x448-v6");
    let signsub = fixture(&generated, "ed25519-x25519-v6-signsub");
    let direct = fixture(&generated, "ed25519-x25519-v6-direct");
    let no_self = fixture(&generated, "ed25519-x25519-v6-no-active-selfsig");
    let expired_key = fixture(&generated, "ed25519-x25519-v6-expired-key");
    let revoked_key = fixture(&generated, "ed25519-x25519-v6-revoked-key");
    let revoked_subkey = fixture(&generated, "ed25519-x25519-v6-revoked-subkey");
    let designated = fixture(&generated, "ed25519-x25519-v6-designated-revoker");
    let foreign = fixture(&generated, "ed25519-x25519-v6-foreign-revocation");

    let detached_cases: [(&str, u64, &packet::SecretKey, HashAlgorithm, u32, Option<u32>, IssuerMode); 13] = [
        (
            "detached-ed25519-sha384-v6.sig",
            0xD37A_0004,
            &sha384.secret.primary_key,
            HashAlgorithm::Sha384,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-sha3-256-v6.sig",
            0xD37A_0005,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha3_256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-sha3-512-v6.sig",
            0xD37A_0006,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha3_512,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-direct-v6.sig",
            0xD37A_0007,
            &direct.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-nosign-v6.sig",
            0xD37A_0008,
            &signsub.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-keyid-v6.sig",
            0xD37A_0009,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::KeyId,
        ),
        (
            "detached-ed25519-future-v6.sig",
            0xD37A_000A,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT + 3_600,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-expiring-v6.sig",
            0xD37A_000B,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            Some(3_600),
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-no-self-v6.sig",
            0xD37A_000C,
            &no_self.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-expired-key-v6.sig",
            0xD37A_000D,
            &expired_key.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-revoked-key-v6.sig",
            0xD37A_000E,
            &revoked_key.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-revoked-subkey-v6.sig",
            0xD37A_000F,
            &revoked_subkey.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
        (
            "detached-ed25519-designated-v6.sig",
            0xD37A_0010,
            &designated.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
            IssuerMode::Fingerprint,
        ),
    ];
    for (file_name, seed, signer, hash, created, expires_in, issuer) in detached_cases {
        write_detached_fixture(
            &out_dir, file_name, seed, signer, hash, created, expires_in, issuer,
        )
        .expect("write detached fixture");
    }
    write_detached_fixture(
        &out_dir,
        "detached-ed25519-foreign-v6.sig",
        0xD37A_0011,
        &foreign.secret.primary_key,
        HashAlgorithm::Sha256,
        CREATED_AT,
        None,
        IssuerMode::Fingerprint,
    )
    .expect("write foreign-revocation detached fixture");

    write_signed_fixture(
        &out_dir,
        "signed-ed25519-signsub-v6.msg",
        0xD37A_0021,
        &signsub.secret.secret_subkeys[0].key,
        HashAlgorithm::Sha256,
        CREATED_AT,
        None,
    )
    .expect("write signing-subkey signed fixture");

    let signed_cases: [(&str, u64, &packet::SecretKey, HashAlgorithm, u32, Option<u32>); 6] = [
        (
            "signed-ed25519-v6.msg",
            0xD37A_0020,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            None,
        ),
        (
            "signed-ed448-v6.msg",
            0xD37A_0022,
            &ed448.secret.primary_key,
            HashAlgorithm::Sha512,
            CREATED_AT,
            None,
        ),
        (
            "signed-ed25519-sha384-v6.msg",
            0xD37A_0023,
            &sha384.secret.primary_key,
            HashAlgorithm::Sha384,
            CREATED_AT,
            None,
        ),
        (
            "signed-ed25519-sha3-256-v6.msg",
            0xD37A_0024,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha3_256,
            CREATED_AT,
            None,
        ),
        (
            "signed-ed25519-future-v6.msg",
            0xD37A_0025,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT + 3_600,
            None,
        ),
        (
            "signed-ed25519-expiring-v6.msg",
            0xD37A_0026,
            &ed25519.secret.primary_key,
            HashAlgorithm::Sha256,
            CREATED_AT,
            Some(3_600),
        ),
    ];
    for (file_name, seed, signer, hash, created, expires_in) in signed_cases {
        write_signed_fixture(
            &out_dir, file_name, seed, signer, hash, created, expires_in,
        )
        .expect("write signed fixture");
    }

    // Deterministic V6 public-key encryption fixtures (PKESK v6 + SEIPDv2).
    // The session key, ephemeral key, SEIPD salt and literal timestamp are all
    // derived from fixed seeds so the committed bytes are reproducible.
    let encryption_cases: [(&str, u64, &str, SymmetricKeyAlgorithm, AeadAlgorithm, u8, &[u8]); 6] = [
        (
            "encrypted-ed25519-x25519-v6.msg",
            0xE6C0_0001,
            "ed25519-x25519-v6",
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            b'b',
            b"pgcrypto RFC 9580 v6 encrypted fixture\n",
        ),
        (
            "encrypted-ed25519-x25519-v6-aes128.msg",
            0xE6C0_0002,
            "ed25519-x25519-v6",
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            b'b',
            b"pgcrypto RFC 9580 v6 AES-128 fixture\n",
        ),
        (
            "encrypted-ed25519-x25519-v6-aes192.msg",
            0xE6C0_0003,
            "ed25519-x25519-v6",
            SymmetricKeyAlgorithm::AES192,
            AeadAlgorithm::Ocb,
            b'b',
            b"pgcrypto RFC 9580 v6 AES-192 fixture\n",
        ),
        (
            "encrypted-ed25519-x25519-v6-protected.msg",
            0xE6C0_0004,
            "ed25519-x25519-v6-protected",
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            b'b',
            b"pgcrypto RFC 9580 v6 protected-key fixture\n",
        ),
        (
            "encrypted-ed448-x448-v6.msg",
            0xE6C0_0005,
            "ed448-x448-v6",
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            b'b',
            b"pgcrypto RFC 9580 v6 Ed448+X448 fixture\n",
        ),
        (
            "encrypted-ed25519-x25519-v6-text.msg",
            0xE6C0_0006,
            "ed25519-x25519-v6",
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            b't',
            b"Hello, world!\n",
        ),
    ];
    for (file_name, seed, stem, sym_alg, aead, literal_type, payload) in encryption_cases {
        let (_, result) = generated
            .iter()
            .find(|(name, _)| *name == stem)
            .expect("fixture exists");
        write_encrypted_fixture(
            &out_dir,
            file_name,
            seed,
            &result.secret,
            sym_alg,
            aead,
            literal_type,
            payload,
        )
        .expect("write encrypted fixture");
    }
}

fn fixture<'a>(generated: &'a [(&'static str, Generated)], stem: &str) -> &'a Generated {
    &generated
        .iter()
        .find(|(name, _)| *name == stem)
        .expect("fixture exists")
        .1
}

fn generate_fixture(spec: FixtureSpec) -> Result<Generated> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.seed);
    let created = Timestamp::from_secs(CREATED_AT);
    let primary_type = spec.primary.key_type();
    let primary_alg = primary_type.to_alg();

    let (pub_params, secret_params) = primary_type.generate(&mut rng)?;
    let inner = packet::PubKeyInner::new(KeyVersion::V6, primary_alg, created, None, pub_params)?;
    let primary_pub = packet::PublicKey::from_inner(inner)?;
    let mut primary_sec = packet::SecretKey::new(primary_pub, secret_params)?;

    let mut primary_flags = KeyFlags::default();
    primary_flags.set_certify(true);
    primary_flags.set_sign(spec.primary_can_sign);

    let direct_created =
        Timestamp::from_secs(CREATED_AT + spec.self_sig_created_offset);
    let mut config = SignatureConfig::v6(&mut rng, SignatureType::Key, primary_alg, spec.hash)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(direct_created))?,
        Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(smallvec![
            SymmetricKeyAlgorithm::AES256,
            SymmetricKeyAlgorithm::AES192,
            SymmetricKeyAlgorithm::AES128,
        ]))?,
        Subpacket::regular(SubpacketData::PreferredHashAlgorithms(smallvec![
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha256,
        ]))?,
        Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(smallvec![
            CompressionAlgorithm::Uncompressed,
        ]))?,
        Subpacket::regular(SubpacketData::KeyFlags(primary_flags.clone()))?,
        Subpacket::regular(SubpacketData::Features(features()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary_sec.fingerprint()))?,
        Subpacket::regular(SubpacketData::PreferredAeadAlgorithms(smallvec![
            (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb),
            (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Ocb),
        ]))?,
    ];
    if let Some(seconds) = spec.primary_expires_in {
        config.hashed_subpackets.push(Subpacket::regular(
            SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(
                NonZeroU32::new(seconds).expect("non-zero expiration"),
            )),
        )?);
    }
    if spec.designated_revoker {
        config.hashed_subpackets.push(Subpacket::regular(
            SubpacketData::RevocationKey(RevocationKey::new(
                RevocationKeyClass::Default,
                primary_alg,
                &[0x42; 20],
            )),
        )?);
    }
    let direct_signature =
        config.sign_key(&primary_sec, &Password::empty(), primary_sec.public_key())?;

    let mut revocation_signatures = Vec::new();
    if spec.foreign_revocation {
        // A revocation issued by a different key. rPGP's verify_bindings()
        // deliberately rejects non-self revocations, so this fixture skips
        // that self-check: the point is to exercise fail-closed handling when
        // the revocation target cannot be verified.
        let mut other_rng = ChaCha8Rng::seed_from_u64(0x5636_0FFF);
        let other_alg = KeyType::Ed25519.to_alg();
        let (other_pub_params, other_secret_params) =
            KeyType::Ed25519.generate(&mut other_rng)?;
        let other_inner = packet::PubKeyInner::new(
            KeyVersion::V6,
            other_alg,
            created,
            None,
            other_pub_params,
        )?;
        let other_pub = packet::PublicKey::from_inner(other_inner)?;
        let other_sec = packet::SecretKey::new(other_pub, other_secret_params)?;
        let mut config = SignatureConfig::v6(
            &mut rng,
            SignatureType::KeyRevocation,
            other_alg,
            spec.hash,
        )?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(other_sec.fingerprint()))?,
        ];
        revocation_signatures.push(config.sign_key(
            &other_sec,
            &Password::empty(),
            primary_sec.public_key(),
        )?);
    }
    if let Some(offset) = spec.primary_revoked_offset {
        let rev_created = Timestamp::from_secs(CREATED_AT + offset);
        let mut config = SignatureConfig::v6(
            &mut rng,
            SignatureType::KeyRevocation,
            primary_alg,
            spec.hash,
        )?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(rev_created))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary_sec.fingerprint()))?,
        ];
        revocation_signatures.push(config.sign_key(
            &primary_sec,
            &Password::empty(),
            primary_sec.public_key(),
        )?);
    }

    let users = match spec.uid {
        Some(uid_text) => {
            let uid = UserId::from_str(PacketHeaderVersion::New, uid_text)?;
            let mut config = SignatureConfig::v6(
                &mut rng,
                SignatureType::CertPositive,
                primary_alg,
                spec.hash,
            )?;
            config.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(direct_created))?,
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary_sec.fingerprint()))?,
                Subpacket::regular(SubpacketData::IsPrimary(true))?,
            ];
            if let Some(seconds) = spec.primary_expires_in {
                config.hashed_subpackets.push(Subpacket::regular(
                    SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(
                        NonZeroU32::new(seconds).expect("non-zero expiration"),
                    )),
                )?);
            }
            let sig = config.sign_certification(
                &primary_sec,
                primary_sec.public_key(),
                &Password::empty(),
                Tag::UserId,
                &uid,
            )?;
            vec![uid.into_signed(sig)]
        }
        None => Vec::new(),
    };

    let mut subkeys = Vec::new();
    if spec.signing_subkey {
        subkeys.push(build_subkey(
            &mut rng,
            &primary_sec,
            KeyType::Ed25519,
            created,
            spec.hash,
            true,
            false,
            spec.subkey_expires_in,
        )?);
    }
    if let Some(encryption) = spec.encryption_subkey {
        subkeys.push(build_subkey(
            &mut rng,
            &primary_sec,
            encryption.key_type(),
            created,
            spec.hash,
            false,
            true,
            spec.subkey_expires_in,
        )?);
    }

    let mut signed_subkeys = Vec::new();
    for (mut subkey, signature) in subkeys {
        let mut signatures = vec![signature];
        if let Some(offset) = spec.subkey_revoked_offset {
            let rev_created = Timestamp::from_secs(CREATED_AT + offset);
            let mut config = SignatureConfig::v6(
                &mut rng,
                SignatureType::SubkeyRevocation,
                primary_alg,
                spec.hash,
            )?;
            config.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(rev_created))?,
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary_sec.fingerprint()))?,
            ];
            signatures.push(config.sign_subkey_binding(
                &primary_sec,
                primary_sec.public_key(),
                &Password::empty(),
                subkey.public_key(),
            )?);
        }
        if spec.protected {
            let s2k = S2kParams::new_default(&mut rng, KeyVersion::V6);
            subkey.set_password_with_s2k(&Password::from(PASSPHRASE), s2k)?;
        }
        signed_subkeys.push(SignedSecretSubKey::new(subkey, signatures));
    }
    if spec.protected {
        let s2k = S2kParams::new_default(&mut rng, KeyVersion::V6);
        primary_sec.set_password_with_s2k(&Password::from(PASSPHRASE), s2k)?;
    }

    let secret = SignedSecretKey::new(
        primary_sec,
        SignedKeyDetails::new(
            revocation_signatures,
            vec![direct_signature],
            users,
            vec![],
        ),
        vec![],
        signed_subkeys,
    );

    // Verify our own output using rPGP before writing anything.
    if !spec.foreign_revocation {
        secret.verify_bindings()?;
    }
    let public = secret.to_public_key();
    if !spec.foreign_revocation {
        public.verify_bindings()?;
    }

    let primary_fpr = secret.primary_key.fingerprint();
    let primary_key_id = secret.primary_key.legacy_key_id();
    assert_eq!(
        primary_fpr,
        public.primary_key.fingerprint(),
        "public and secret fingerprints must match"
    );
    let subkey_fprs = secret
        .secret_subkeys
        .iter()
        .map(|s| hex_upper(s.key.fingerprint()))
        .collect::<Vec<_>>();
    let subkey_key_ids = secret
        .secret_subkeys
        .iter()
        .map(|s| s.key.legacy_key_id().to_string().to_uppercase())
        .collect::<Vec<_>>();
    assert_eq!(
        secret.secret_subkeys.len(),
        public.public_subkeys.len(),
        "public and secret subkey counts must match"
    );

    Ok(Generated {
        secret,
        primary_fpr: hex_upper(primary_fpr),
        primary_key_id: primary_key_id.to_string().to_uppercase(),
        subkey_fprs,
        subkey_key_ids,
    })
}

fn build_subkey(
    rng: &mut ChaCha8Rng,
    primary: &packet::SecretKey,
    key_type: KeyType,
    created: Timestamp,
    hash: HashAlgorithm,
    can_sign: bool,
    can_encrypt: bool,
    expires_in: Option<u32>,
) -> Result<(packet::SecretSubkey, packet::Signature)> {
    let alg = key_type.to_alg();
    let (pub_params, secret_params) = key_type.generate(&mut *rng)?;
    let inner = packet::PubKeyInner::new(KeyVersion::V6, alg, created, None, pub_params)?;
    let public_subkey = packet::PublicSubkey::from_inner(inner)?;
    let secret_subkey = packet::SecretSubkey::new(public_subkey, secret_params)?;

    let mut flags = KeyFlags::default();
    flags.set_sign(can_sign);
    flags.set_encrypt_comms(can_encrypt);
    flags.set_encrypt_storage(can_encrypt);

    let embedded = if can_sign {
        let mut back = SignatureConfig::v6(&mut *rng, SignatureType::KeyBinding, alg, hash)?;
        back.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                secret_subkey.fingerprint(),
            ))?,
        ];
        Some(back.sign_primary_key_binding(
            &secret_subkey,
            secret_subkey.public_key(),
            &Password::empty(),
            primary.public_key(),
        )?)
    } else {
        None
    };

    let mut binding = SignatureConfig::v6(
        &mut *rng,
        SignatureType::SubkeyBinding,
        primary.algorithm(),
        hash,
    )?;
    binding.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created))?,
        Subpacket::regular(SubpacketData::KeyFlags(flags))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
    ];
    if let Some(seconds) = expires_in {
        binding.hashed_subpackets.push(Subpacket::regular(
            SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(
                NonZeroU32::new(seconds).expect("non-zero expiration"),
            )),
        )?);
    }
    if let Some(embedded) = embedded {
        binding
            .hashed_subpackets
            .push(Subpacket::regular(SubpacketData::EmbeddedSignature(
                Box::new(embedded),
            ))?);
    }
    let signature = binding.sign_subkey_binding(
        primary,
        primary.public_key(),
        &Password::empty(),
        secret_subkey.public_key(),
    )?;
    Ok((secret_subkey, signature))
}

fn features() -> Features {
    let mut features = Features::default();
    features.set_seipd_v1(true);
    features.set_seipd_v2(true);
    features
}

fn detached_signature(
    rng: &mut ChaCha8Rng,
    signer: &impl SigningKey,
    hash: HashAlgorithm,
) -> Result<packet::Signature> {
    let mut config = SignatureConfig::v6(rng, SignatureType::Binary, signer.algorithm(), hash)?;
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            CREATED_AT,
        )))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
    ];
    config.sign(signer, &Password::empty(), DETACHED_PAYLOAD)
}

#[derive(Clone, Copy)]
enum IssuerMode {
    Fingerprint,
    KeyId,
}

#[allow(clippy::too_many_arguments)]
fn detached_signature_with(
    rng: &mut ChaCha8Rng,
    signer: &impl SigningKey,
    hash: HashAlgorithm,
    created: Timestamp,
    expires_in: Option<u32>,
    issuer: IssuerMode,
) -> Result<packet::Signature> {
    let mut config = SignatureConfig::v6(rng, SignatureType::Binary, signer.algorithm(), hash)?;
    let mut hashed = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(created))?];
    if let Some(seconds) = expires_in {
        hashed.push(Subpacket::regular(SubpacketData::SignatureExpirationTime(
            ExpirationDuration::from_secs(
                NonZeroU32::new(seconds).expect("non-zero signature expiration"),
            ),
        ))?);
    }
    match issuer {
        IssuerMode::Fingerprint => hashed.push(Subpacket::regular(
            SubpacketData::IssuerFingerprint(signer.fingerprint()),
        )?),
        IssuerMode::KeyId => config.unhashed_subpackets.push(Subpacket::regular(
            SubpacketData::IssuerKeyId(signer.legacy_key_id()),
        )?),
    }
    config.hashed_subpackets = hashed;
    config.sign(signer, &Password::empty(), DETACHED_PAYLOAD)
}

#[allow(clippy::too_many_arguments)]
fn write_detached_fixture(
    dir: &Path,
    file_name: &str,
    seed: u64,
    signer: &impl SigningKey,
    hash: HashAlgorithm,
    created: u32,
    expires_in: Option<u32>,
    issuer: IssuerMode,
) -> Result<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let signature = detached_signature_with(
        &mut rng,
        signer,
        hash,
        Timestamp::from_secs(created),
        expires_in,
        issuer,
    )?;
    let mut bytes = Vec::new();
    signature.to_writer_with_header(&mut bytes)?;
    fs::write(dir.join(file_name), bytes)?;
    println!("{file_name}");
    Ok(())
}

fn write_signed_fixture(
    dir: &Path,
    file_name: &str,
    seed: u64,
    signer: &dyn SigningKey,
    hash: HashAlgorithm,
    created: u32,
    expires_in: Option<u32>,
) -> Result<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut hashed = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
        Timestamp::from_secs(created),
    ))?];
    if let Some(seconds) = expires_in {
        hashed.push(Subpacket::regular(SubpacketData::SignatureExpirationTime(
            ExpirationDuration::from_secs(
                NonZeroU32::new(seconds).expect("non-zero signature expiration"),
            ),
        ))?);
    }
    hashed.push(Subpacket::regular(SubpacketData::IssuerFingerprint(
        signer.fingerprint(),
    ))?);
    let mut builder = MessageBuilder::from_bytes("", DETACHED_PAYLOAD);
    builder.sign_with_subpackets(
        signer,
        Password::empty(),
        hash,
        SubpacketConfig::UserDefined {
            hashed,
            unhashed: vec![],
        },
    );
    let bytes = builder.to_vec(&mut rng)?;
    fs::write(dir.join(file_name), bytes)?;
    println!("{file_name}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_encrypted_fixture(
    dir: &Path,
    file_name: &str,
    seed: u64,
    secret: &SignedSecretKey,
    sym_alg: SymmetricKeyAlgorithm,
    aead: AeadAlgorithm,
    literal_type: u8,
    payload: &[u8],
) -> Result<()> {
    let public: SignedPublicKey = secret.to_public_key();
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let session_key: Vec<u8> = (0..sym_alg.key_size())
        .map(|index| (index as u8).wrapping_mul(37).wrapping_add(0x5a))
        .collect();
    let raw = RawSessionKey::from(session_key.clone());
    let pkesk = if let Some(subkey) = public.public_subkeys.first() {
        PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &raw, subkey, false)?
    } else {
        PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng, &raw, &public, false)?
    };
    let pkesk_body = pkesk.to_bytes()?;

    let mut literal_body = Vec::with_capacity(6 + payload.len());
    literal_body.push(literal_type);
    literal_body.push(0);
    literal_body.extend_from_slice(&CREATED_AT.to_be_bytes());
    literal_body.extend_from_slice(payload);
    let literal_header = PacketHeader::new_fixed(Tag::LiteralData, literal_body.len() as u32);
    let mut inner = literal_header.to_bytes()?;
    inner.extend_from_slice(&literal_body);

    let seipd = SymEncryptedProtectedData::encrypt_seipdv2(
        &mut rng,
        sym_alg,
        aead,
        ChunkSize::default(),
        &session_key,
        &inner,
    )?;
    let seipd_body = seipd.to_bytes()?;

    let mut out = Vec::new();
    let pkesk_header =
        PacketHeader::new_fixed(Tag::PublicKeyEncryptedSessionKey, pkesk_body.len() as u32);
    out.extend_from_slice(&pkesk_header.to_bytes()?);
    out.extend_from_slice(&pkesk_body);
    let seipd_header =
        PacketHeader::new_fixed(Tag::SymEncryptedProtectedData, seipd_body.len() as u32);
    out.extend_from_slice(&seipd_header.to_bytes()?);
    out.extend_from_slice(&seipd_body);
    fs::write(dir.join(file_name), out)?;
    println!("{file_name}");
    Ok(())
}

fn write_key_bundle(dir: &Path, stem: &str, secret: &SignedSecretKey) -> Result<()> {
    let public: SignedPublicKey = secret.to_public_key();
    fs::write(dir.join(format!("{stem}.sec.gpg")), secret.to_bytes()?)?;
    fs::write(dir.join(format!("{stem}.pub.gpg")), public.to_bytes()?)?;
    fs::write(
        dir.join(format!("{stem}.sec.asc")),
        secret.to_armored_string(ArmorOptions::default())?,
    )?;
    fs::write(
        dir.join(format!("{stem}.pub.asc")),
        public.to_armored_string(ArmorOptions::default())?,
    )?;
    Ok(())
}

fn hex_upper(fpr: impl std::fmt::Display) -> String {
    fpr.to_string().to_uppercase()
}
