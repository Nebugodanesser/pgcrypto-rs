#![no_main]

use libfuzzer_sys::fuzz_target;

const V6_ED25519_PUB: &[u8] =
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg");
const PAYLOAD: &[u8] = b"fuzz v6 public-key encryption payload\n";

fuzz_target!(|input: &[u8]| {
    let (selector, rest) = match input.split_first() {
        Some((selector, rest)) => (*selector, rest),
        None => (0, &[][..]),
    };
    match selector % 4 {
        // Fuzz key parsing, lifecycle selection and V6 recipient validation.
        0 => pgcrypto::fuzz::pub_encrypt_unified(PAYLOAD, rest, None, false),
        // Fuzz the shared option parser against a fixed V6 recipient.
        1 => pgcrypto::fuzz::pub_encrypt_unified(PAYLOAD, V6_ED25519_PUB, Some(rest), false),
        // Fuzz payload handling (binary and text/compression paths).
        2 => pgcrypto::fuzz::pub_encrypt_unified(rest, V6_ED25519_PUB, None, false),
        _ => pgcrypto::fuzz::pub_encrypt_unified(
            rest,
            V6_ED25519_PUB,
            Some(b"compress-algo=1"),
            true,
        ),
    }
});
