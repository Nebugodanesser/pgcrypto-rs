#![no_main]

use libfuzzer_sys::fuzz_target;

const PASSPHRASE: &[u8] = b"secret";

fuzz_target!(|input: &[u8]| {
    // Default bytea decryption and the text/debug path. The corpus contains
    // fixtures produced with this passphrase.
    pgcrypto::fuzz::sym_decrypt(input, PASSPHRASE, None, false);
    pgcrypto::fuzz::sym_decrypt(input, PASSPHRASE, Some(b"debug=1"), true);

    // Fuzz the comma-separated option parser separately; the empty message
    // fails immediately after the options are parsed.
    pgcrypto::fuzz::sym_decrypt(&[], PASSPHRASE, Some(input), false);
});
