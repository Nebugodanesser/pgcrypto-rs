//! Shared helpers and fixtures for the `pgp` unit-test modules.
//!
//! The fixture constants and armor/packet helpers are compiled only for tests
//! so every `pgp` unit-test module reads the same files and parses packets the
//! same way.

#![allow(dead_code)]

use ::pgp::armor::Dearmor;

/// Remove ASCII armor and return the binary bytes.
pub(super) fn dearmor(text: &str) -> Vec<u8> {
    let mut dearmor = Dearmor::new(text.as_bytes());
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("armor");
    bytes
}

/// Decode a hexadecimal string into bytes.
pub(super) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

/// Encode one packet with the extension's own packet writer.
pub(super) fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    crate::pgp::packet::write_packet(&mut out, tag, body);
    out
}

/// Encode a sequence of `(tag, body)` packets.
pub(super) fn repackage(parts: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, body) in parts {
        crate::pgp::packet::write_packet(&mut out, *tag, body);
    }
    out
}

/// Split a packet stream into `(tag, body)` pairs.
pub(super) fn split(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    crate::pgp::packet::parse_packets(data)
        .expect("packets")
        .into_iter()
        .map(|packet| (packet.tag, packet.body.to_vec()))
        .collect()
}

pub(super) const ED25519_PRIMARY_PUB: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");

pub(super) const ED25519_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-prot.sec.gpg");

pub(super) const ED25519_PROT_PUB: &[u8] =
    include_bytes!("../../tests/keys/ed25519-prot.sec.pub.gpg");

pub(super) const ED25519_SUB_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-sub.sec.gpg");

pub(super) const ED25519_SUB_PUB: &[u8] = include_bytes!("../../tests/keys/ed25519-sub.pub.gpg");

pub(super) const ED25519_CERTONLY_SEC: &[u8] =
    include_bytes!("../../tests/keys/ed25519-certonly.sec.gpg");

pub(super) const RSA_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048.sec.gpg");

pub(super) const RSA_PUB: &[u8] = include_bytes!("../../tests/keys/rsa2048.pub.gpg");

pub(super) const RSA_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048-protected.sec.gpg");

pub(super) const RSA_PROT_PUB: &[u8] = include_bytes!("../../tests/keys/rsa2048-protected.pub.gpg");

pub(super) const RSA3072_SEC: &[u8] = include_bytes!("../../tests/keys/rsa3072.sec.gpg");

pub(super) const RSA3072_PUB: &[u8] = include_bytes!("../../tests/keys/rsa3072.pub.gpg");

pub(super) const RSA3072_PROT_SEC: &[u8] =
    include_bytes!("../../tests/keys/rsa3072-protected.sec.gpg");

pub(super) const RSA3072_PROT_PUB: &[u8] =
    include_bytes!("../../tests/keys/rsa3072-protected.pub.gpg");

pub(super) const RSA4096_SEC: &[u8] = include_bytes!("../../tests/keys/rsa4096.sec.gpg");

pub(super) const RSA4096_PUB: &[u8] = include_bytes!("../../tests/keys/rsa4096.pub.gpg");

pub(super) const RSA4096_PROT_SEC: &[u8] =
    include_bytes!("../../tests/keys/rsa4096-protected.sec.gpg");

pub(super) const RSA4096_PROT_PUB: &[u8] =
    include_bytes!("../../tests/keys/rsa4096-protected.pub.gpg");

pub(super) const RSA_SIGN_ONLY_PUB: &[u8] = include_bytes!("../../tests/keys/signonly.pub.gpg");

pub(super) const DSA_PUB: &[u8] = include_bytes!("../../tests/keys/dsa2048.pub.gpg");

pub(super) const DSA_VERIFY_SEC: &[u8] = include_bytes!("../../tests/keys/dsa2048-verify.sec.gpg");

pub(super) const DSA_VERIFY_PUB: &[u8] = include_bytes!("../../tests/keys/dsa2048-verify.pub.gpg");

pub(super) const ECDSA_P256_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p256.sec.gpg");

pub(super) const ECDSA_P256_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p256.sec.pub.gpg");

pub(super) const ECDSA_P256_PROT_SEC: &[u8] =
    include_bytes!("../../tests/keys/ecdsa-p256-protected.sec.gpg");

pub(super) const ECDSA_P256_PROT_PUB: &[u8] =
    include_bytes!("../../tests/keys/ecdsa-p256-protected.sec.pub.gpg");

pub(super) const ECDSA_P384_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p384.sec.gpg");

pub(super) const ECDSA_P384_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p384.sec.pub.gpg");

pub(super) const ECDSA_P521_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p521.sec.gpg");

pub(super) const ECDSA_P521_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p521.sec.pub.gpg");

pub(super) const ENCRYPT_ONLY_SEC: &[u8] = include_bytes!("../../tests/keys/encrypt-only.sec.gpg");

pub(super) const ROGUE_SUBKEY_PUB: &[u8] = include_bytes!("../../tests/keys/rogue-subkey.pub.gpg");

pub(super) const ROGUE_SUBKEY_SEC: &[u8] = include_bytes!("../../tests/keys/rogue-subkey.sec.gpg");

pub(super) const FORGED_BINDING_PUB: &[u8] =
    include_bytes!("../../tests/keys/forged-binding.pub.gpg");

pub(super) const UNSIGNED_SUBKEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/unsigned-subkey.pub.gpg");

pub(super) const MISSING_BACKSIG_PUB: &[u8] =
    include_bytes!("../../tests/keys/missing-backsig.pub.gpg");

pub(super) const UNSIGNED_USERID_PUB: &[u8] =
    include_bytes!("../../tests/keys/unsigned-userid.pub.gpg");

pub(super) const INVALID_USERSIG_PUB: &[u8] =
    include_bytes!("../../tests/keys/invalid-usersig.pub.gpg");

pub(super) const THIRDPARTY_CERT_PUB: &[u8] =
    include_bytes!("../../tests/keys/thirdparty-cert.pub.gpg");

pub(super) const THIRDPARTY_CERT_SEC: &[u8] =
    include_bytes!("../../tests/keys/thirdparty-cert.sec.gpg");

pub(super) const LIFECYCLE_CONTROL_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-control.pub.gpg");

pub(super) const LIFECYCLE_CONTROL_SEC: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-control.sec.gpg");

pub(super) const LIFECYCLE_EXPIRED_KEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-key.pub.gpg");

pub(super) const LIFECYCLE_EXPIRED_KEY_SEC: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-key.sec.gpg");

pub(super) const LIFECYCLE_EXPIRED_SUBKEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-subkey.pub.gpg");

pub(super) const LIFECYCLE_EXPIRED_SUBKEY_SEC: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-subkey.sec.gpg");

pub(super) const LIFECYCLE_REVOKED_KEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-key.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_KEY_OLD_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-key-old.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_KEY_SEC: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-key.sec.gpg");

pub(super) const LIFECYCLE_REVOKED_SUBKEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_SUBKEY_OLD_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey-old.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_SUBKEY_SEC: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey.sec.gpg");

pub(super) const LIFECYCLE_REVOKED_UID_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-uid.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_UID_ONLY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-uid-only.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_UID_OLD_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-uid-old.pub.gpg");

pub(super) const LIFECYCLE_DESIGNATED_REVOKER_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-designated-revoker.pub.gpg");

pub(super) const LIFECYCLE_MULTI_UID_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-multi-uid.pub.gpg");

pub(super) const LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-primary-subkey.pub.gpg");

pub(super) const LIFECYCLE_DOUBLE_REVOKED_KEY_PUB: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-double-revoked-key.pub.gpg");

pub(super) const LIFECYCLE_CONTROL_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-control.bin");

pub(super) const LIFECYCLE_CONTROL_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-control.sig");

pub(super) const LIFECYCLE_EXPIRED_KEY_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-key.bin");

pub(super) const LIFECYCLE_EXPIRED_KEY_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-key.sig");

pub(super) const LIFECYCLE_EXPIRED_SUBKEY_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-subkey.bin");

pub(super) const LIFECYCLE_EXPIRED_SUBKEY_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-subkey.sig");

pub(super) const LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-signature.bin");

pub(super) const LIFECYCLE_EXPIRED_SIGNATURE_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-expired-signature.sig");

pub(super) const LIFECYCLE_REVOKED_KEY_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-key.bin");

pub(super) const LIFECYCLE_REVOKED_KEY_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-key.sig");

pub(super) const LIFECYCLE_REVOKED_SUBKEY_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey.bin");

pub(super) const LIFECYCLE_REVOKED_SUBKEY_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey.sig");

pub(super) const LIFECYCLE_REVOKED_UID_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-uid.bin");

pub(super) const LIFECYCLE_REVOKED_UID_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-revoked-uid.sig");

pub(super) const LIFECYCLE_DESIGNATED_REVOKER_MESSAGE: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-designated-revoker.bin");

pub(super) const LIFECYCLE_DESIGNATED_REVOKER_SIG: &[u8] =
    include_bytes!("../../tests/keys/lifecycle-designated-revoker.sig");

pub(super) const LIFECYCLE_T0: i64 = 1_735_689_600;

pub(super) const LIFECYCLE_SIGNED_AT: i64 = LIFECYCLE_T0 + 3_600;

pub(super) const LIFECYCLE_REVOKED_AT: i64 = LIFECYCLE_T0 + 7_200;

pub(super) const LIFECYCLE_REVOKED_AT_2: i64 = LIFECYCLE_T0 + 10_800;

pub(super) const LIFECYCLE_KEY_EXPIRES: i64 = LIFECYCLE_T0 + 86_400;

pub(super) const LIFECYCLE_SIG_EXPIRES: i64 = LIFECYCLE_SIGNED_AT + 86_400;

pub(super) const V6_T0: i64 = 1_767_225_600;

pub(super) const V6_ED25519_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg");

pub(super) const V6_ED25519_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.sec.gpg");

pub(super) const V6_PROTECTED_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg");

pub(super) const V6_PROTECTED_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.sec.gpg");

pub(super) const V6_DIRECT_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.pub.gpg");

pub(super) const V6_DIRECT_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.sec.gpg");

pub(super) const V6_SIGNSUB_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.pub.gpg");

pub(super) const V6_SIGNSUB_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.sec.gpg");

pub(super) const V6_ED448_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed448-x448-v6.pub.gpg");

pub(super) const V6_ED448_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed448-x448-v6.sec.gpg");

pub(super) const V6_PROTECTED_ED448_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed448-x448-v6-protected.pub.gpg");

pub(super) const V6_PROTECTED_ED448_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed448-x448-v6-protected.sec.gpg");

pub(super) const V6_SIGNSUB_PROTECTED_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub-protected.pub.gpg");

pub(super) const V6_SIGNSUB_PROTECTED_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub-protected.sec.gpg");

pub(super) const V6_SHA384_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.pub.gpg");

pub(super) const V6_SHA384_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.sec.gpg");

pub(super) const V6_NO_SELF_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.pub.gpg");

pub(super) const V6_NO_SELF_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.sec.gpg");

pub(super) const V6_EXPIRED_KEY_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-key.pub.gpg");

pub(super) const V6_EXPIRED_KEY_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-key.sec.gpg");

pub(super) const V6_EXPIRED_SUB_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-subkey.pub.gpg");

pub(super) const V6_EXPIRED_SUB_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-subkey.sec.gpg");

pub(super) const V6_REVOKED_KEY_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-key.pub.gpg");

pub(super) const V6_REVOKED_KEY_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-key.sec.gpg");

pub(super) const V6_REVOKED_SUB_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.pub.gpg");

pub(super) const V6_REVOKED_SUB_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.sec.gpg");

pub(super) const V6_DESIGNATED_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-designated-revoker.pub.gpg");

pub(super) const V6_DESIGNATED_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-designated-revoker.sec.gpg");

pub(super) const V6_FOREIGN_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.pub.gpg");

pub(super) const V6_FOREIGN_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.sec.gpg");

pub(super) const V6_ED25519_FPR: &str =
    "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D";

pub(super) const V6_ED25519_SUB_FPR: &str =
    "EF17768708971326E369ED407B4E152E3BE01FFC7B3887A3AD6AC45B19A04228";

pub(super) const V6_PROTECTED_FPR: &str =
    "0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA";

pub(super) const V6_PROTECTED_SUB_FPR: &str =
    "0B45E404BFD180F03C81262D6EEFB841273B9ED758F7504BDCBFF12E4548D18E";

pub(super) const V6_DIRECT_FPR: &str =
    "6DF312145CD8E95BEACDABE00149446FDF2610386A8CB8EC804EDC8134ABCBC2";

pub(super) const V6_DIRECT_SUB_FPR: &str =
    "D5CD6C179D09AF6C801FAB37C8C36D8F89AED8235716E7117277EA657A5E95DC";

pub(super) const V6_SIGNSUB_FPR: &str =
    "10ED9CF07AA2650D273E1D8FE2636AB02434FC3A348A593E72D98EBA0B58600F";

pub(super) const V6_SIGNSUB_SIGN_FPR: &str =
    "C83127AEEB89B8DCFF52A79CA45803BA8C0E446D9E0A980705AEF7E685E6E90A";

pub(super) const V6_SIGNSUB_ENC_FPR: &str =
    "46AE2BD6DD45F46E938F7C93619AA08B432061019F86415B1FE69F61996F64AC";

pub(super) const V6_ED448_FPR: &str =
    "7E28DE22CCEABE90999CF636A93E9D2DE2E4E62ADDA7B58B1F4E670A2B2CC314";

pub(super) const V6_ED448_SUB_FPR: &str =
    "14679FF4B0E95EFCAC65B1110A042DD230B1410AAFC5FF9C288B814DD5D5059E";

pub(super) const V6_PROTECTED_ED448_FPR: &str =
    "59193EC14644E434B33E62D7F1CAB128B0191354CE24B6E965D0C8BE5AB15E9A";

pub(super) const V6_SIGNSUB_PROTECTED_FPR: &str =
    "BE09CFBA4AFFDD1CBE0BC6D0C370C2DCFB9A7418E32078AEEA7CA0D32ECF981C";

pub(super) const V6_SIGNSUB_PROTECTED_SIGN_FPR: &str =
    "AB86ED6330E7C7D81CDB2F07C6B7DDAB3D08323672FBD3A697FCB5C6468BB00E";

pub(super) const V6_RFC_A3_FPR: &str =
    "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9";

pub(super) const V6_RFC_A3_SUB_FPR: &str =
    "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885";

pub(super) const V6_SHA384_FPR: &str =
    "3226530229192AD975F914AE6F615BEB53302960EA0CC3027FC05812D4EF9FBE";

pub(super) const V6_SHA384_SUB_FPR: &str =
    "FBCE3482A635EAFF1B19AEAD7D7101A7507D4972654F8825A3E124B328A8EF77";

pub(super) const V6_NO_SELF_FPR: &str =
    "62996DEC1061DC67C95A0909E815B621B32BFA553468B53476F504BC2EF9DC78";

pub(super) const V6_NO_SELF_SUB_FPR: &str =
    "8E7929A0CC016429740BF8A8306F56B77AC65905692F11E968606085C2775898";

pub(super) const V6_EXPIRED_KEY_FPR: &str =
    "2DFFA7891D79B1F4D31B967EB6F8E0A9736375104ABB56D6EFB0FC0EBE7B7535";

pub(super) const V6_EXPIRED_KEY_SUB_FPR: &str =
    "B2E7B0C3AB92B06BB6C2B29F99E3CBD4C7CE9F6482BC26B576C5AA86E1CA820E";

pub(super) const V6_EXPIRED_SUB_FPR: &str =
    "D943283C8787786B10D1CDA9215ABDC01852B449E476218834E34D14E901121D";

pub(super) const V6_EXPIRED_ENC_SUB_FPR: &str =
    "840A56FAA0ECCA6DAAAF1026E602026DAA0C5E9E55F19565D7A7C00221FDEBC1";

pub(super) const V6_REVOKED_KEY_FPR: &str =
    "3B67B42645EAD141DD5A679A75A0730A5E3DF03026D0FD7D7BE511904FD6A1FA";

pub(super) const V6_REVOKED_KEY_SUB_FPR: &str =
    "66A0D17092F2E34E930124EDFD3E364AF0832ECA3BABD589302F06634A811209";

pub(super) const V6_REVOKED_SUB_FPR: &str =
    "B4AD3D7C11E02A89A444AA851D32A8D3E305C651D044DFA1A2E1209C5435D433";

pub(super) const V6_REVOKED_ENC_SUB_FPR: &str =
    "02BF6FCF5671BAC8CFBA11457C92984820B1E5FC03B58351025422846330F658";

pub(super) const V6_DESIGNATED_FPR: &str =
    "0486A7A04D93AB2F5F30DEB5EB79017CC6361C1F531FE11877FE80BD561B8496";

pub(super) const V6_DESIGNATED_SUB_FPR: &str =
    "D36D37F2A11E919ADFEACE09B61BB5BDB54E9E9E26333F264763E16495B935B5";

pub(super) const V6_FOREIGN_FPR: &str =
    "F33AFC40A871BB617193F4E389367E9FCA83131218E86360C67F086758EB9F61";

pub(super) const V6_FOREIGN_SUB_FPR: &str =
    "FD88A33EF74C0308FCA942F6809AB36A65C9EECB3F6C8F96E3DE59FB1493F1D5";

pub(super) const V6_EXPIRES_AT: i64 = V6_T0 + 86_400;

pub(super) const V6_REVOKED_AT: i64 = V6_T0 + 7_200;

pub(super) const V6_DETACHED_PAYLOAD: &[u8] = b"pgcrypto RFC 9580 v6 fixture\n";

pub(super) const V6_DETACHED_SHA384: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-sha384-v6.sig");

pub(super) const V6_DETACHED_SHA3_256: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-sha3-256-v6.sig");

pub(super) const V6_DETACHED_SHA3_512: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-sha3-512-v6.sig");

pub(super) const V6_DETACHED_DIRECT: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-direct-v6.sig");

pub(super) const V6_DETACHED_NOSIGN: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-nosign-v6.sig");

pub(super) const V6_DETACHED_KEYID: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-keyid-v6.sig");

pub(super) const V6_DETACHED_FUTURE: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-future-v6.sig");

pub(super) const V6_DETACHED_EXPIRING: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-expiring-v6.sig");

pub(super) const V6_DETACHED_NO_SELF: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-no-self-v6.sig");

pub(super) const V6_DETACHED_EXPIRED_KEY: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-expired-key-v6.sig");

pub(super) const V6_DETACHED_REVOKED_KEY: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-revoked-key-v6.sig");

pub(super) const V6_DETACHED_REVOKED_SUBKEY: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-revoked-subkey-v6.sig");

pub(super) const V6_DETACHED_DESIGNATED: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-designated-v6.sig");

pub(super) const V6_DETACHED_FOREIGN: &[u8] =
    include_bytes!("../../tests/v6/generated/detached-ed25519-foreign-v6.sig");

pub(super) const V6_SIGNED_ED25519: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-v6.msg");

pub(super) const V6_SIGNED_SIGNSUB: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-signsub-v6.msg");

pub(super) const V6_SIGNED_ED448: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed448-v6.msg");

pub(super) const V6_SIGNED_SHA384: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-sha384-v6.msg");

pub(super) const V6_SIGNED_SHA3_256: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-sha3-256-v6.msg");

pub(super) const V6_SIGNED_FUTURE: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-future-v6.msg");

pub(super) const V6_SIGNED_EXPIRING: &[u8] =
    include_bytes!("../../tests/v6/generated/signed-ed25519-expiring-v6.msg");

pub(super) const V6_RFC_A7: &str =
    include_str!("../../tests/v6/rfc9580/rfc9580-a7-inline-signed.asc");

pub(super) const V6_RFC_A7_PAYLOAD: &[u8] =
    b"What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n";

pub(super) const CONTROL_FPR: &str = "295F44C997A36054D83CEF79F0834C7C7C189CF7";

pub(super) const EXPIRED_KEY_FPR: &str = "0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F";

pub(super) const EXPIRED_SUBKEY_PRIMARY_FPR: &str = "80ACFEC86E57B39DBAB7E394AC52E43A8B28ECDA";

pub(super) const EXPIRED_SUBKEY_FPR: &str = "8C71B8B51A20A89CB6E5E090D6282482197548FA";

pub(super) const REVOKED_KEY_FPR: &str = "B49C6F436E9826130826C762101ADF9F6C0004E7";

pub(super) const REVOKED_SUBKEY_PRIMARY_FPR: &str = "F7B5EC41968E875CE4D045A71E727920291496AB";

pub(super) const REVOKED_UID_FPR: &str = "F84C21A75F84A9C89CAF816E884ED17A870CB4F0";

pub(super) const DESIGNATED_REVOKER_FPR: &str = "7DE4679358958404FDF72A529D4BAD522C9B79C9";

pub(super) const MULTI_UID_FPR: &str = "E70C79F7337FAC3202E0580CDC8C1EF6EA4584FD";

pub(super) const MULTI_UID_SUBKEY_FPR: &str = "BEDB80229D2DCD2D46192A93EEA79F38B534E466";

pub(super) const REVOKED_PRIMARY_SUBKEY_FPR: &str = "0B74A29F0F462574FA3E99A321AAEB6748300DFF";

pub(super) const REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR: &str =
    "14DF3365FAE61BFEC9C9C585CDAF288CE2D0D1D6";

pub(super) const DOUBLE_REVOKED_KEY_FPR: &str = "233C1BE7BA910703A01D7E541501C01DAAAFFE37";

pub(super) const ED25519_MULTISUB_SEC: &[u8] =
    include_bytes!("../../tests/keys/ed25519-multisub.sec.gpg");

pub(super) const ED25519_PRIMARY_SUB_SEC: &[u8] =
    include_bytes!("../../tests/keys/ed25519-primary-sub.sec.gpg");

pub(super) const ED25519_PRIMARY_SUB_PUB: &[u8] =
    include_bytes!("../../tests/keys/ed25519-primary-sub.pub.gpg");

pub(super) const GPG_ED25519_PRIMARY: &[u8] =
    include_bytes!("../../tests/signed/gpg-ed25519-primary.bin");

pub(super) const GPG_ED25519_PROTECTED: &[u8] =
    include_bytes!("../../tests/signed/gpg-ed25519-protected.bin");

pub(super) const GPG_ED25519_SUBKEY: &[u8] =
    include_bytes!("../../tests/signed/gpg-ed25519-subkey.bin");

pub(super) const GPG_RSA2048: &[u8] = include_bytes!("../../tests/signed/gpg-rsa2048.bin");

pub(super) const GPG_RSA2048_SHA1: &[u8] =
    include_bytes!("../../tests/signed/gpg-rsa2048-sha1.bin");

pub(super) const GPG_RSA2048_PROTECTED: &[u8] =
    include_bytes!("../../tests/signed/gpg-rsa2048-protected.bin");

pub(super) const GPG_RSA3072: &[u8] = include_bytes!("../../tests/signed/gpg-rsa3072.bin");

pub(super) const GPG_RSA4096: &[u8] = include_bytes!("../../tests/signed/gpg-rsa4096.bin");

pub(super) const GPG_ECDSA_P256: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p256.bin");

pub(super) const GPG_ECDSA_P384: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p384.bin");

pub(super) const GPG_ECDSA_P521: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p521.bin");

pub(super) const GPG_DSA2048: &[u8] = include_bytes!("../../tests/signed/gpg-dsa2048.bin");

pub(super) const GPG_DETACHED_ED25519_PRIMARY: &[u8] =
    include_bytes!("../../tests/detached/gpg-ed25519-primary.sig");

pub(super) const GPG_DETACHED_ED25519_PROTECTED: &[u8] =
    include_bytes!("../../tests/detached/gpg-ed25519-protected.sig");

pub(super) const GPG_DETACHED_ED25519_SUBKEY: &[u8] =
    include_bytes!("../../tests/detached/gpg-ed25519-subkey.sig");

pub(super) const GPG_DETACHED_ED25519_TEXTMODE: &[u8] =
    include_bytes!("../../tests/detached/gpg-ed25519-textmode.sig");

pub(super) const GPG_DETACHED_RSA2048: &[u8] =
    include_bytes!("../../tests/detached/gpg-rsa2048.sig");

pub(super) const GPG_DETACHED_RSA2048_SHA1: &[u8] =
    include_bytes!("../../tests/detached/gpg-rsa2048-sha1.sig");

pub(super) const GPG_DETACHED_RSA2048_PROTECTED: &[u8] =
    include_bytes!("../../tests/detached/gpg-rsa2048-protected.sig");

pub(super) const GPG_DETACHED_RSA3072: &[u8] =
    include_bytes!("../../tests/detached/gpg-rsa3072.sig");

pub(super) const GPG_DETACHED_RSA4096: &[u8] =
    include_bytes!("../../tests/detached/gpg-rsa4096.sig");

pub(super) const GPG_DETACHED_ECDSA_P256: &[u8] =
    include_bytes!("../../tests/detached/gpg-ecdsa-p256.sig");

pub(super) const GPG_DETACHED_ECDSA_P384: &[u8] =
    include_bytes!("../../tests/detached/gpg-ecdsa-p384.sig");

pub(super) const GPG_DETACHED_ECDSA_P521: &[u8] =
    include_bytes!("../../tests/detached/gpg-ecdsa-p521.sig");

pub(super) const GPG_DETACHED_DSA2048: &[u8] =
    include_bytes!("../../tests/detached/gpg-dsa2048.sig");
