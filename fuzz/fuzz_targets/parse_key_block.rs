#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|key: &[u8]| {
    let _ = pgcrypto::fuzz::parse_key_block(key);
});
