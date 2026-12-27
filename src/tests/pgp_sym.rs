// SQL-level tests (pgp sym). Included into `mod tests` in src/lib.rs.

    /// The CVE-2026-14663 regression sample from contrib's `pgp-decrypt`
    /// test: a Blowfish message written by an OpenSSL build that did not
    /// actually have Blowfish.  This implementation always has Blowfish, so
    /// both the default and `ignore-cipher-failure=1` paths must reject it.
    const CVE_2026_14663: &str = "\
-----BEGIN PGP MESSAGE-----

ww0EBAMC8wIKbtvzJtxi0jABUleCwFJWGCkYKcsNdABqdtXaU2VjcmV0LtMUlnPH3A2QBmZrcucm
1GPb/s2Bkdg=
=6aqD
-----END PGP MESSAGE-----
";

    /// The `debug=1` NOTICEs contrib's decrypt path emits, captured through
    /// the module's notice sink. Ciphertexts are dearmored from contrib's
    /// `sql/pgp-decrypt.sql`; the first two use the wrong passphrase, the last
    /// is a real BZip2 message.
    #[test]
    fn pgp_debug_notices_match_contrib() {
        use crate::pgp;

        fn decode(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect()
        }

        fn decrypt(hex: &str, password: &[u8], text: bool) -> (pgp::Error, Vec<String>) {
            let mut notices = Vec::new();
            let mut notice = |message: &str| notices.push(message.to_string());
            let err = pgp::sym_decrypt(&decode(hex), password, Some(b"debug=1"), text, &mut notice)
                .expect_err("decryption must fail");
            (err, notices)
        }

        let (err, notices) = decrypt(
            "c30d04070302c5ff0f4eb401989765d23701eb2da3a04ec648b291bfbb6b6cdb05e5\
             9f28bb934848b520df5965547fd2d01db09786efcd98d556cc71a8b48fccd2c0788b\
             29264e46",
            b"wrong-key",
            true,
        );
        assert_eq!(err, pgp::Error::CorruptData);
        assert_eq!(
            notices,
            [
                "dbg: prefix_init: corrupt prefix",
                "dbg: parse_literal_data: data type=b",
                "dbg: mdcbuf_finish: bad MDC pkt hdr",
            ]
        );

        let (err, notices) = decrypt(
            "c30d04070302f6b2bf74c905e5996dd23701973010d66418daa61b2986f0f21dc467\
             9264d0ad88898f7647cd934615b304817ff1c9970cfb4f197b1deb9a18259a772a1c\
             f4a9fca7",
            b"wrong-key",
            true,
        );
        assert_eq!(err, pgp::Error::CorruptData);
        assert_eq!(
            notices,
            [
                "dbg: prefix_init: corrupt prefix",
                "dbg: parse_compressed_data: bzip2 unsupported",
                "dbg: mdcbuf_finish: bad MDC pkt hdr",
            ]
        );

        let (err, notices) = decrypt(
            "8c0d0407030246116b00a35c2d5260d263012c91b5702012364ff1ff776dd7327ed9\
             ea3b8c77e3820dcdeb0a41dd721e402c24589c25046e69cdb3b982eef1b8f40df936\
             cf27b690dac2f1ddb00786d61bd22def57d44ed741b0fbec94c9de11502000c36251\
             2084adb511cc7c3a43b99269bd8a",
            b"key",
            true,
        );
        assert_eq!(err, pgp::Error::UnsupportedCompression);
        assert_eq!(notices, ["dbg: parse_compressed_data: bzip2 unsupported"]);
    }

    // -- pgp_sym_encrypt() / pgp_sym_decrypt() ---------------------------------

    fn pgp_round_trip(data_hex: &str, opts: &str) -> String {
        query_text(&format!(
            "SELECT encode(pgp_sym_decrypt_bytea(\
             pgp_sym_encrypt_bytea(decode('{data_hex}', 'hex'), 'pw', '{opts}'), \
             'pw', '{opts}'), 'hex')"
        ))
    }

    #[pg_test]
    fn pgp_sym_round_trips_every_cipher_and_s2k_mode() {
        let data = "00112233445566778899aabbccddeeff";
        for cipher in ["aes128", "aes192", "aes256", "3des", "cast5", "bf"] {
            for mode in [0, 1, 3] {
                let opts = format!("cipher-algo={cipher},s2k-mode={mode}");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }

        // Payload sizes that straddle the 16-byte block, the 16 KiB chunk and
        // a multi-chunk message.
        for len in [0usize, 1, 15, 16, 17, 255, 4096, 100_000] {
            let payload = "41".repeat(len);
            assert_eq!(
                pgp_round_trip(&payload, "cipher-algo=aes128"),
                payload,
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_every_s2k_digest() {
        let data = "00112233445566778899aabbccddeeff";
        for digest in ["md5", "sha1", "ripemd160", "sha256", "sha384", "sha512"] {
            for mode in [0, 1, 3] {
                let opts = format!("s2k-mode={mode},s2k-digest-algo={digest}");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_compression() {
        let data = "616263".repeat(2000);
        for algo in [1, 2] {
            for level in [0, 1, 6, 9] {
                for cipher in ["aes128", "bf", "cast5"] {
                    let opts =
                        format!("compress-algo={algo},compress-level={level},cipher-algo={cipher}");
                    assert_eq!(pgp_round_trip(&data, &opts), data, "{opts}");
                }
            }
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_session_keys() {
        let data = "deadbeef";
        for s2k_cipher in ["aes128", "aes192", "aes256", "3des", "cast5", "bf"] {
            for cipher in ["aes128", "aes256", "3des", "bf"] {
                let opts = format!("cipher-algo={cipher},s2k-cipher-algo={s2k_cipher},sess-key=1");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }

        // The old pre-MDC packet (tag 9) is only reachable with `disable-mdc`.
        let opts = "cipher-algo=aes256,disable-mdc=1";
        assert_eq!(pgp_round_trip(data, opts), data);
        assert_eq!(
            pgp_round_trip(data, "cipher-algo=3des,disable-mdc=1,sess-key=1"),
            data
        );
    }

    #[pg_test]
    fn pgp_sym_round_trips_text_mode() {
        let text = "Съешь же ещё этих мягких французских булок, да выпей чаю.\n";
        for opts in [
            "unicode-mode=1",
            "convert-crlf=1",
            "unicode-mode=1,convert-crlf=1",
        ] {
            let got = query_text(&format!(
                "SELECT pgp_sym_decrypt(pgp_sym_encrypt('{text}', 'pw', '{opts}'), \
                 'pw', '{opts}')"
            ));
            assert_eq!(got, text, "{opts}");
        }
    }

    /// A packet encrypted as binary data must not be accepted by the text
    /// decrypter.
    #[pg_test]
    #[should_panic(expected = "Not text data")]
    fn pgp_sym_text_rejects_binary_packet() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt(\
             pgp_sym_encrypt_bytea(decode('00ff00ff', 'hex'), 'pw'), 'pw')",
        );
    }

    /// Packets produced by contrib itself; the plaintext must come back even
    /// though the random salt and iteration count are different every time.
    #[pg_test]
    fn pgp_sym_decrypts_contrib_known_answers() {
        let cases: &[(&str, &str)] = &[
            (
                "c30d04070302a1a9d7b3d6ac34c671d23401d5365a88c5592052b8d8c62e833e7ce06\
                 49b77492629bba6a5ca64ddbc963718159222ef4730c3c1efd8989cf029ec2425b2ef",
                "0001ff",
            ),
            (
                "c30d040703027b936479988c0c937ed23101f3bffdeb520065b8b43250b30b79b5f75c\
                 3b1ebe93098631c7781272dfd58e62d16d91b023b6b2781c469158934be2a1",
                "",
            ),
        ];
        for (message, plain) in cases {
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'pw'), 'hex')"
                )),
                *plain
            );
        }
    }

    /// `expect-*` options only produce NOTICEs, never errors; a matching set
    /// must be silent and a mismatching one must still return the plaintext.
    #[pg_test]
    fn pgp_sym_expect_options_report_metadata() {
        let data = "00112233";
        let encrypt = format!("pgp_sym_encrypt_bytea(decode('{data}', 'hex'), 'pw', '')");
        for opts in [
            "expect-cipher-algo=aes128,expect-s2k-mode=3,expect-s2k-digest-algo=sha1",
            "expect-cipher-algo=aes256",
            "expect-s2k-mode=0",
            "expect-s2k-digest-algo=sha512",
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea({encrypt}, 'pw', '{opts}'), 'hex')"
                )),
                data,
                "{opts}"
            );
        }
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_wrong_passphrase() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             pgp_sym_encrypt_bytea(decode('41', 'hex'), 'right'), 'wrong')",
        );
    }

    /// CVE-2026-14663: an OpenSSL build without Blowfish used to "encrypt"
    /// with an uninitialised cipher, producing a cleartext wrapper that even
    /// the wrong key could peel off.  This implementation never negotiates a
    /// cipher at run time and must reject the sample as corrupt data.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_cve_2026_14663_sample() {
        let _ = query_text(&format!(
            "SELECT pgp_sym_decrypt(dearmor($armor${CVE_2026_14663}$armor$), 'wrong key')"
        ));
    }

    /// `ignore-cipher-failure` exists in contrib only to recover messages from
    /// the CVE-2026-14663 fallback.  It must not make the same sample decrypt
    /// here, because the cipher is always available.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_ignore_cipher_failure_does_not_recover_cleartext() {
        let _ = query_text(&format!(
            "SELECT pgp_sym_decrypt(dearmor($armor${CVE_2026_14663}$armor$), \
             'wrong key', 'ignore-cipher-failure=1')"
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_corrupt_packet() {
        let _ = query_text("SELECT pgp_sym_decrypt_bytea(decode('deadbeef', 'hex'), 'pw')");
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_truncated_packet() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             substr(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw'), 1, 10), 'pw')",
        );
    }

    /// contrib validates the S2K digest code while parsing the packet and
    /// reports corrupt data, unlike the option parser which reports an
    /// unsupported digest.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_unknown_packet_digest_is_corrupt_data() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             set_byte(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', ''), 5, 7), 'pw', '')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported digest algorithm")]
    fn pgp_sym_rejects_unknown_s2k_digest_option() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 's2k-digest-algo=sha224')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported cipher algorithm")]
    fn pgp_sym_rejects_twofish() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'cipher-algo=twofish')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported compression algorithm")]
    fn pgp_sym_rejects_bzip2() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'compress-algo=3')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Illegal argument to function")]
    fn pgp_sym_rejects_empty_passphrase() {
        let _ = query_text("SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), '')");
    }

    #[pg_test]
    #[should_panic(expected = "Illegal argument to function")]
    fn pgp_sym_rejects_unknown_option() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'nosuch-option=1')",
        );
    }

    #[pg_test]
    fn pgp_sym_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || proretset::text || ':' || coalesce(proargnames::text, '-') || ':' || \
                 coalesce(proargmodes::text, '-'), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('pgp_sym_encrypt', 'pgp_sym_encrypt_bytea', \
                                 'pgp_sym_decrypt', 'pgp_sym_decrypt_bytea')"
            ),
            "pgp_sym_decrypt(bytea, text):false:-:-,pgp_sym_decrypt(bytea, text, text):false:-:-,\
             pgp_sym_decrypt_bytea(bytea, text):false:-:-,\
             pgp_sym_decrypt_bytea(bytea, text, text):false:-:-,\
             pgp_sym_encrypt(text, text):false:-:-,pgp_sym_encrypt(text, text, text):false:-:-,\
             pgp_sym_encrypt_bytea(bytea, text):false:-:-,\
             pgp_sym_encrypt_bytea(bytea, text, text):false:-:-"
        );
    }
