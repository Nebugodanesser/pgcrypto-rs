#![no_main]

use libfuzzer_sys::fuzz_target;

const ED25519_PUB: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");

fuzz_target!(|message: &[u8]| {
    pgcrypto::fuzz::verify_message(message, ED25519_PUB);
});
