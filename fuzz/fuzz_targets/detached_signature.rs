#![no_main]

use libfuzzer_sys::fuzz_target;

const ED25519_PUB: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");
const DATA: &[u8] = b"fuzz detached signature payload\n";

fuzz_target!(|signature: &[u8]| {
    let _ = pgcrypto::fuzz::parse_detached_signature(signature);
    pgcrypto::fuzz::verify_detached(DATA, signature, ED25519_PUB);
});
