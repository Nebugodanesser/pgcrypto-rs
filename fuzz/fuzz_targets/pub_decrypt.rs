#![no_main]

use libfuzzer_sys::fuzz_target;

const RSA_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048.sec.gpg");
const RSA_PROTECTED_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048-protected.sec.gpg");
const ELGAMAL_SEC: &[u8] = include_bytes!("../../tests/keys/elgamal2048.sec.gpg");
const CV25519_SEC: &[u8] = include_bytes!("../../tests/keys/cv25519.sec.gpg");
const NISTP256_SEC: &[u8] = include_bytes!("../../tests/keys/ecdh-nistp256.sec.gpg");
const PASSWORD: &[u8] = b"secret";

fuzz_target!(|input: &[u8]| {
    // The first byte selects one key/path combination so each execution does
    // one expensive decryption; the remaining bytes are the OpenPGP message.
    // Mutating the selector lets the corpus exercise every key while keeping
    // a valid ciphertext underneath.
    let (selector, data) = match input.split_first() {
        Some((selector, data)) => (*selector, data),
        None => (0, &[][..]),
    };
    match selector % 6 {
        0 => pgcrypto::fuzz::pub_decrypt(data, RSA_SEC, None, None, false),
        1 => pgcrypto::fuzz::pub_decrypt(data, RSA_SEC, None, Some(b"debug=1"), true),
        2 => pgcrypto::fuzz::pub_decrypt(data, ELGAMAL_SEC, None, None, false),
        3 => pgcrypto::fuzz::pub_decrypt(data, CV25519_SEC, None, None, false),
        4 => pgcrypto::fuzz::pub_decrypt(data, NISTP256_SEC, None, None, false),
        _ => pgcrypto::fuzz::pub_decrypt(
            data,
            RSA_PROTECTED_SEC,
            Some(PASSWORD),
            None,
            false,
        ),
    }
});
