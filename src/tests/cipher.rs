// SQL-level tests (cipher). Included into `mod tests` in src/lib.rs.

    // -- encrypt() / decrypt() ------------------------------------------------

    /// Ciphertexts produced by contrib pgcrypto 1.4 on PostgreSQL 19 with the
    /// OpenSSL legacy provider enabled (needed for Blowfish, DES, 3DES and
    /// CAST5). Each row is `(type, key, iv, data, ciphertext)`; an empty IV
    /// means the `encrypt()`/`decrypt()` variant, which uses an all-zero IV.
    ///
    /// The table pins AES-128/192/256 selection, key truncation and
    /// zero-padding, the Blowfish and CAST5 short-key schedules, DES and 3DES
    /// key padding, IV padding/truncation, CFB output lengths (padding is
    /// ignored) and alias resolution.
    const CIPHER_VECTORS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a5968778695a4b3c2d1e0f",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "8f864889ae5dbf9c53a74d526acca02bc469afd945b3bc12ff15ecf9fa6cd6a2bb0bb681fdcc4e475f169643ec0e66b3",
        ),
        (
            "aes-ecb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3698dc29f6db0d5eda4eec682b3393abb021cf4d15412037af882263fd186b880",
        ),
        (
            "aes-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "aes-cfb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "92c95e17f6fa32e1046fe310cebfb6590c2ffa76c3c46734aedb0c5c13e77c34897abc38898a48bb46197b",
        ),
        (
            "aes-cfb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566",
            "c6b01904c3da3d",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1b552b0889c43585651a0457afa907f0afed136a15d30d3984cd6ad447591426601340ee429a0a2cf304add4ca280fa4",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "bce46469e2f7ab6b7ea767bd3252529a843ba24e890e567ef600c4a6e1051ffc2012305e362438463838fad4043c22a6",
        ),
        (
            "aes-cbc/pad:none",
            "",
            "",
            "00112233445566778899aabbccddeeff",
            "c8a331ff8edd3db175e1545dbefb760b",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f00000000",
            "",
            "00112233445566778899aabbccddeeff",
            "4482362b134eed2b6b05addc995ed2e2",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000000000000",
            "",
            "00112233445566778899aabbccddeeff",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "010203",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "11f552455b4f9008bc2098cb460a847912a32da001a79e71e6718899337ae9aceb6d4b8fc9b9313f5b66e126d36a466a",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a5968778695a4b3c2d1e0faabbccdd",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "8f864889ae5dbf9c53a74d526acca02bc469afd945b3bc12ff15ecf9fa6cd6a2bb0bb681fdcc4e475f169643ec0e66b3",
        ),
        (
            "bf-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "acf3f188c68cd2d49d7279728b278baff5cc4f1277db3dffdb268c3232e259d9e8c65a7d71f6de80045b51a6d29790b7",
        ),
        (
            "bf-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "0263249aa34d999e8bce146874920c4b",
        ),
        (
            "bf-cfb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "edfd976dae9d12930b7add10fefbc5511d4d5def15926a3fbf75227b87a349bb9249ec405b958c5a34d440",
        ),
        (
            "bf-cbc/pad:none",
            "4b",
            "",
            "00112233445566778899aabbccddeeff",
            "d5b4bd22da2b75a31eae7b95f18333cb",
        ),
        (
            "bf-cbc/pad:none",
            "4b4c4d",
            "",
            "00112233445566778899aabbccddeeff",
            "e5ecab0a5575578df137f9497c2d6635",
        ),
        (
            "bf-cbc/pad:none",
            "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b",
            "",
            "00112233445566778899aabbccddeeff",
            "d5b4bd22da2b75a31eae7b95f18333cb",
        ),
        (
            "bf-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "eb36e8bae0f6bcd9ebc01ad19c5fa5b50a3409b3ea895d6ff40ea7f80a7ad7ed02eed02101db988966bae0b2239186ae",
        ),
        (
            "des-cbc/pad:pkcs",
            "0001020304050607",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "d88dc4d2332877c734fd7e0b114a5e6835c45a58a80eab4e4500c326481b50dda4ea26a5fcade8cd17f0dc1baf21df20",
        ),
        (
            "des-ecb/pad:none",
            "0001020304050607",
            "",
            "00112233445566778899aabbccddeeff",
            "3ef0a891cf8ed9908652cf6b1c7babb4",
        ),
        (
            "des-cbc/pad:none",
            "4b4c4d",
            "",
            "00112233445566778899aabbccddeeff",
            "f2c51464487aa3425b476b2653a51422",
        ),
        (
            "des-cbc/pad:pkcs",
            "0001020304050607",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "4661e8b2c74b00b533584a8139f19961750dcc416d227f080500f258d4f844819d6c1a1decfff1520fabfa99039a6b94",
        ),
        (
            "des3-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1769dcad83ebde9314a87ed7d37f4f6733e3fba8933ec9688313326dbec610cf2d62771edb85141ab56ab81ed9284cb6",
        ),
        (
            "des3-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "00112233445566778899aabbccddeeff",
            "97a25ba82b564f4c6142886a2ca8d53b",
        ),
        (
            "des3-cbc/pad:none",
            "0001020304050607",
            "",
            "00112233445566778899aabbccddeeff",
            "3ef0a891cf8ed990c477eb0902f0c54a",
        ),
        (
            "des3-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "85c481366566f4594e5af66d960998592cf3bff6ed58d8aa20447a7c96296ac249d5ee17317d3d137449e67d746829fe",
        ),
        (
            "cast5-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "a030082e441f27a76f0b214a68a32b6083db30825286a1f7f91daa799d6165b801fc12b77a3c49ce7db5338114fe1054",
        ),
        (
            "cast5-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "df7f1dd20217842a408499677faac03e",
        ),
        (
            "cast5-cbc/pad:none",
            "4b",
            "",
            "00112233445566778899aabbccddeeff",
            "afb191901973ae0be63df9334ad581ec",
        ),
        (
            "cast5-cbc/pad:none",
            "4b4c4d4e",
            "",
            "00112233445566778899aabbccddeeff",
            "f3b20c3280653e202c223c167b767e1e",
        ),
        (
            "cast5-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "ee8e3a7638faea34f59608ff2d78e9d5dd01bde7075774d1b7fa5a06196f069cb9047fcc4a1c4a7433f79e494ba1758f",
        ),
        (
            "AES-CBC",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "rijndael",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "blowfish",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "acf3f188c68cd2d49d7279728b278baff5cc4f1277db3dffdb268c3232e259d9e8c65a7d71f6de80045b51a6d29790b7",
        ),
        (
            "3des",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1769dcad83ebde9314a87ed7d37f4f6733e3fba8933ec9688313326dbec610cf2d62771edb85141ab56ab81ed9284cb6",
        ),
        (
            "des",
            "0001020304050607",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "d88dc4d2332877c734fd7e0b114a5e6835c45a58a80eab4e4500c326481b50dda4ea26a5fcade8cd17f0dc1baf21df20",
        ),
        (
            "cast5",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "a030082e441f27a76f0b214a68a32b6083db30825286a1f7f91daa799d6165b801fc12b77a3c49ce7db5338114fe1054",
        ),
        (
            "aes-cbc//pad:pkcs/",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
    ];

    #[pg_test]
    fn cipher_known_answers_match_contrib() {
        for &(spec, key, iv, data, expected) in CIPHER_VECTORS {
            let (call, undo) = if iv.is_empty() {
                (
                    format!("encrypt(decode('{data}','hex'), decode('{key}','hex'), '{spec}')"),
                    format!("decrypt(decode('{expected}','hex'), decode('{key}','hex'), '{spec}')"),
                )
            } else {
                (
                    format!(
                        "encrypt_iv(decode('{data}','hex'), decode('{key}','hex'), \
                         decode('{iv}','hex'), '{spec}')"
                    ),
                    format!(
                        "decrypt_iv(decode('{expected}','hex'), decode('{key}','hex'), \
                         decode('{iv}','hex'), '{spec}')"
                    ),
                )
            };
            assert_eq!(
                query_text(&format!("SELECT encode({call}, 'hex')")),
                expected,
                "{spec} key={key} iv={iv}"
            );
            assert_eq!(
                query_text(&format!("SELECT encode({undo}, 'hex')")),
                data,
                "{spec} does not decrypt its own ciphertext"
            );
        }
    }

    #[pg_test]
    fn cipher_round_trips_for_every_spec() {
        const SPECS: &[&str] = &[
            "aes-cbc",
            "aes-ecb",
            "aes-cfb",
            "bf-cbc",
            "bf-ecb",
            "bf-cfb",
            "des-cbc",
            "des-ecb",
            "des3-cbc",
            "des3-ecb",
            "cast5-cbc",
            "cast5-ecb",
        ];
        // 56 bytes: the maximum Blowfish key, so every cipher takes its own
        // maximum or a truncation of it.
        let key = "4b".repeat(56);
        let iv = "f0e1d2c3b4a5968778695a4b3c2d1e0f";

        for spec in SPECS {
            let block_size = if spec.starts_with("aes") { 16 } else { 8 };
            let cfb = spec.ends_with("-cfb");
            for pad in ["pkcs", "none"] {
                for len in [0usize, 1, 7, 8, 15, 16, 17, 32, 63, 64, 65, 100] {
                    if pad == "none" && !cfb && len % block_size != 0 {
                        continue;
                    }
                    let data = "41".repeat(len);
                    for with_iv in [false, true] {
                        let call = if with_iv {
                            format!(
                                "decrypt_iv(encrypt_iv(decode('{data}','hex'), \
                                 decode('{key}','hex'), decode('{iv}','hex'), \
                                 '{spec}/pad:{pad}'), decode('{key}','hex'), \
                                 decode('{iv}','hex'), '{spec}/pad:{pad}')"
                            )
                        } else {
                            format!(
                                "decrypt(encrypt(decode('{data}','hex'), \
                                 decode('{key}','hex'), '{spec}/pad:{pad}'), \
                                 decode('{key}','hex'), '{spec}/pad:{pad}')"
                            )
                        };
                        assert_eq!(
                            query_text(&format!("SELECT encode({call}, 'hex')")),
                            data,
                            "{spec}/pad:{pad} len={len} with_iv={with_iv}"
                        );
                    }
                }
            }
        }
    }

    /// `combo_init()` truncates or zero-pads key and IV material before the
    /// cipher sees it. These pairs must therefore be indistinguishable.
    #[pg_test]
    fn cipher_normalizes_keys_and_ivs() {
        let data = "00112233445566778899aabbccddeeff";
        let zeros16 = "00000000000000000000000000000000";
        let pairs = [
            ("aes-cbc/pad:none", "", zeros16),
            ("des-cbc/pad:none", "4b4c4d", "4b4c4d0000000000"),
            (
                "des3-cbc/pad:none",
                "4b4c4d",
                "4b4c4d000000000000000000000000000000000000000000000000",
            ),
            ("bf-cbc/pad:none", "4b", "4b4b4b4b"),
            ("bf-cbc/pad:none", "4b4c4d", "4b4c4d4b4c4d"),
            ("bf-cbc/pad:none", "", "00000000"),
            ("cast5-cbc/pad:none", "4b", "4b0000000000"),
            ("cast5-cbc/pad:none", "4b4c4d4e", "4b4c4d4e00"),
        ];
        for (spec, short_key, long_key) in pairs {
            let encrypt = |key: &str| {
                query_text(&format!(
                    "SELECT encode(encrypt(decode('{data}','hex'), \
                     decode('{key}','hex'), '{spec}'), 'hex')"
                ))
            };
            assert_eq!(
                encrypt(short_key),
                encrypt(long_key),
                "{spec} key={short_key}"
            );
        }

        // A short IV is zero-padded and a long one truncated to the block size.
        let iv = "f0e1d2c3b4a5968778695a4b3c2d1e0f";
        let encrypt_iv = |iv_hex: &str| {
            query_text(&format!(
                "SELECT encode(encrypt_iv(decode('{data}','hex'), \
                 decode('{zeros16}','hex'), decode('{iv_hex}','hex'), \
                 'aes-cbc/pad:none'), 'hex')"
            ))
        };
        assert_eq!(
            encrypt_iv("010203"),
            encrypt_iv("01020300000000000000000000000000")
        );
        assert_eq!(encrypt_iv(&format!("{iv}aabbccdd")), encrypt_iv(iv));
        assert_eq!(
            encrypt_iv(&"00".repeat(16)),
            query_text(&format!(
                "SELECT encode(encrypt(decode('{data}','hex'), \
                 decode('{zeros16}','hex'), 'aes-cbc/pad:none'), 'hex')"
            ))
        );
    }

    #[pg_test]
    fn cipher_cfb_ignores_padding() {
        assert_eq!(
            query_text(
                "SELECT octet_length(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:pkcs'))::text"
            ),
            "3"
        );
        assert_eq!(
            query_text(
                "SELECT encode(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:pkcs'), 'hex')"
            ),
            query_text(
                "SELECT encode(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:none'), 'hex')"
            )
        );
        assert_eq!(
            query_text(
                "SELECT encode(decrypt('abc'::bytea, 'K'::bytea, 'bf-cfb/pad:pkcs'), 'hex')"
            ),
            query_text(
                "SELECT encode(decrypt('abc'::bytea, 'K'::bytea, 'bf-cfb/pad:none'), 'hex')"
            )
        );
    }

    #[pg_test]
    fn cipher_accepts_uppercase_options() {
        let data = "decode(repeat('41', 16), 'hex')";
        assert_eq!(
            query_text(&format!(
                "SELECT encode(encrypt({data}, 'K'::bytea, 'AES-CBC/PAD:NONE'), 'hex')"
            )),
            query_text(&format!(
                "SELECT encode(encrypt({data}, 'K'::bytea, 'aes-cbc/pad:none'), 'hex')"
            ))
        );
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"rot13\": No such cipher algorithm")]
    fn cipher_rejects_unknown_algorithm() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'rot13')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/pad:foo\": No such cipher algorithm")]
    fn cipher_rejects_unknown_padding() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/pad:foo')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/mode:foo\": Unknown option")]
    fn cipher_rejects_unknown_option() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/mode:foo')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/x\": Badly formatted type")]
    fn cipher_rejects_malformed_option() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/x')");
    }

    #[pg_test]
    #[should_panic(expected = "encrypt error: Encryption failed")]
    fn cipher_rejects_partial_block_without_padding() {
        let _ = query_text("SELECT encrypt(decode('00', 'hex'), 'key', 'aes-cbc/pad:none')");
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_partial_block_on_decrypt() {
        let _ = query_text("SELECT decrypt(decode('00', 'hex'), 'key', 'aes-cbc/pad:none')");
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_bad_padding() {
        let _ = query_text(
            "SELECT decrypt(decode(repeat('00', 16), 'hex'), 'key', 'aes-cbc/pad:pkcs')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_empty_padded_ciphertext() {
        let _ = query_text("SELECT decrypt(''::bytea, 'key', 'aes-cbc/pad:pkcs')");
    }

    #[pg_test]
    fn cipher_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || ':' || provolatile::text || ':' || \
                 proisstrict::text || ':' || proparallel::text || ':' || \
                 coalesce(proargnames::text, '-'), ',' ORDER BY proname) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('encrypt','decrypt','encrypt_iv','decrypt_iv')"
            ),
            "decrypt:i:true:s:-,decrypt_iv:i:true:s:-,encrypt:i:true:s:-,encrypt_iv:i:true:s:-"
        );
    }
