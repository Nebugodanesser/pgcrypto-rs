#![no_main]

use libfuzzer_sys::fuzz_target;

const LIFECYCLE_KEYS: &[&[u8]] = &[
    include_bytes!("../../tests/keys/lifecycle-control.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-expired-key.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-expired-subkey.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-revoked-key.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-revoked-subkey.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-revoked-uid-only.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-designated-revoker.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-multi-uid.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-revoked-primary-subkey.pub.gpg"),
    include_bytes!("../../tests/keys/lifecycle-double-revoked-key.pub.gpg"),
];

fuzz_target!(|input: &[u8]| {
    // Sweep valid lifecycle fixtures across a range around the fixture
    // timestamps (creation, signing, revocation and expiry boundaries).
    let first = input.first().copied().unwrap_or(0);
    let second = input.get(1).copied().unwrap_or(0);
    let at_time = 1_735_689_600i64
        + i64::from(first as i8) * 3_600
        + i64::from(second) * 60;
    for key in LIFECYCLE_KEYS {
        let _ = pgcrypto::fuzz::key_status(key, at_time);
    }

    // Also fuzz the key parser and arbitrary signed at_time values directly.
    let (raw_at, key) = if input.len() >= 8 {
        (
            i64::from_le_bytes(input[..8].try_into().expect("eight bytes")),
            &input[8..],
        )
    } else {
        (at_time, input)
    };
    let _ = pgcrypto::fuzz::key_status(key, raw_at);
});
