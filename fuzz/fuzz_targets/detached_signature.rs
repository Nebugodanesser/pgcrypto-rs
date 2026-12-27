#![no_main]

use libfuzzer_sys::fuzz_target;

const ED25519_PUB: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");
const ED25519_FPR: &str = "05E72A622FAE00E42C47F38737DBADC7A5CB9205";
const V4_DATA: &[u8] = b"fuzz detached signature payload\n";
// Created after every V4 fixture; none of those signing keys expires.
const V4_AT_TIME: i64 = 2_000_000_000;

const V6_PUB: &[u8] = include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg");
const V6_FPR: &str = "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D";
const V6_DATA: &[u8] = include_bytes!("../../tests/v6/generated/message.txt");
const V6_AT_TIME: i64 = 1_767_225_600;

fuzz_target!(|signature: &[u8]| {
    let _ = pgcrypto::fuzz::parse_detached_signature(signature);
    pgcrypto::fuzz::verify_detached(V4_DATA, signature, ED25519_PUB);

    // SQL 2.4+ unified verification over V4 and V6 keys.
    pgcrypto::fuzz::verify_detached_unified_at(
        V4_DATA,
        signature,
        ED25519_PUB,
        V4_AT_TIME,
        &[Some(ED25519_FPR)],
    );
    pgcrypto::fuzz::verify_detached_unified_at(
        V6_DATA,
        signature,
        V6_PUB,
        V6_AT_TIME,
        &[Some(V6_FPR)],
    );
});
