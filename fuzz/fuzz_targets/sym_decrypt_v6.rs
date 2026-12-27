#![no_main]

use libfuzzer_sys::fuzz_target;

// RFC 9580 Appendix A.9-A.11 use "password".
const PASSPHRASE: &[u8] = b"password";

fuzz_target!(|input: &[u8]| {
    // Unified SQL 2.4 path: v6 SKESK/SEIPDv2, v4 Argon2 SKESK and the frozen
    // V4 fallback. The fuzzing helper caps Argon2 memory so mutated headers
    // cannot allocate gigabytes.
    pgcrypto::fuzz::sym_decrypt_unified(input, PASSPHRASE, None, false);
    pgcrypto::fuzz::sym_decrypt_unified(input, PASSPHRASE, Some(b"debug=1"), true);
    pgcrypto::fuzz::sym_decrypt_unified(
        input,
        PASSPHRASE,
        Some(
            b"expect-cipher-algo=aes128,expect-s2k-mode=3,\
              expect-s2k-digest-algo=sha256,expect-sess-key=1",
        ),
        false,
    );
});
