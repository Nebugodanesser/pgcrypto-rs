#![no_main]

use libfuzzer_sys::fuzz_target;

const V6_KEYS: &[&[u8]] = &[
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed448-x448-v6.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-key.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-subkey.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-key.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-designated-revoker.pub.gpg"),
    include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.pub.gpg"),
];

fuzz_target!(|input: &[u8]| {
    // Sweep valid v6 fixtures across a range around the fixture timestamps
    // (creation, future self-signature, revocation and expiry boundaries).
    let first = input.first().copied().unwrap_or(0);
    let second = input.get(1).copied().unwrap_or(0);
    let at_time = 1_767_225_600i64
        + i64::from(first as i8) * 3_600
        + i64::from(second) * 60;
    for key in V6_KEYS {
        let _ = pgcrypto::fuzz::key_status_v6(key, at_time);
    }

    // Also fuzz the v6 parser and arbitrary signed at_time values directly.
    let (raw_at, key) = if input.len() >= 8 {
        (
            i64::from_le_bytes(input[..8].try_into().expect("eight bytes")),
            &input[8..],
        )
    } else {
        (at_time, input)
    };
    let _ = pgcrypto::fuzz::key_status_v6(key, raw_at);
});
