#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const V6_ED25519_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.sec.gpg");
const V6_ED448_SEC: &[u8] = include_bytes!("../../tests/v6/generated/ed448-x448-v6.sec.gpg");
const V6_DIRECT_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.sec.gpg");
const V6_SIGNSUB_SEC: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.sec.gpg");
const RFC_A4_ARMORED: &[u8] =
    include_bytes!("../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc");

static RFC_A4_SEC: LazyLock<Vec<u8>> = LazyLock::new(|| {
    pgcrypto::fuzz::armor_decode(RFC_A4_ARMORED).expect("RFC 9580 A.4 armor")
});

// Protected V6 keys are intentionally absent: unlocking them runs Argon2, so
// the fuzzer always uses unprotected keys and stays responsive.
fn key(index: usize) -> &'static [u8] {
    match index % 5 {
        0 => V6_ED25519_SEC,
        1 => V6_ED448_SEC,
        2 => V6_DIRECT_SEC,
        3 => V6_SIGNSUB_SEC,
        _ => RFC_A4_SEC.as_slice(),
    }
}

fuzz_target!(|input: &[u8]| {
    let (selector, data) = match input.split_first() {
        Some((selector, data)) => (*selector, data),
        None => (0, &[][..]),
    };
    let text_mode = selector & 0x10 != 0;
    let options = if selector & 0x20 != 0 {
        Some(&b"debug=1"[..])
    } else {
        None
    };
    pgcrypto::fuzz::pub_decrypt_unified(
        data,
        key(usize::from(selector)),
        None,
        options,
        text_mode,
    );
});
