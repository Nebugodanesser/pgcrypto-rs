// SQL-level tests (pgp id pub). Included into `mod tests` in src/lib.rs.

    // -- pgp_key_id() --------------------------------------------------------

    fn key_id_of(bytes: &[u8]) -> String {
        let hex = hex(bytes);
        query_text(&format!("SELECT pgp_key_id(decode('{hex}', 'hex'))"))
    }

    #[pg_test]
    fn pgp_key_id_reads_rsa_public_and_secret_keys() {
        assert_eq!(
            key_id_of(include_bytes!("../../tests/keys/rsa2048.pub.gpg")),
            "80D0F0E1A2F8AC9D"
        );
        assert_eq!(
            key_id_of(include_bytes!("../../tests/keys/rsa2048.sec.gpg")),
            "80D0F0E1A2F8AC9D"
        );
    }

    #[pg_test]
    fn pgp_key_id_reads_elgamal_and_curve_keys() {
        assert_eq!(
            key_id_of(include_bytes!("../../tests/keys/elgamal2048.pub.gpg")),
            "E9D3524EF5206793"
        );
        assert_eq!(
            key_id_of(include_bytes!("../../tests/keys/cv25519.pub.gpg")),
            "E7F7E51628CCC51C"
        );
    }

    #[pg_test]
    fn pgp_key_id_reports_symkey_for_symmetric_messages() {
        assert_eq!(
            query_text("SELECT pgp_key_id(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw'))"),
            "SYMKEY"
        );
    }

    #[pg_test]
    fn pgp_key_id_reports_anykey_for_wildcard_pkesk() {
        // Tag 1, body: version 3, all-zero key ID, RSA algorithm.
        assert_eq!(
            query_text("SELECT pgp_key_id(decode('c10a03000000000000000001', 'hex'))"),
            "ANYKEY"
        );
    }

    #[pg_test]
    #[should_panic(expected = "No encryption key found")]
    fn pgp_key_id_rejects_keys_without_encryption_subkey() {
        let _ = key_id_of(include_bytes!("../../tests/keys/signonly.pub.gpg"));
    }

    #[pg_test]
    #[should_panic(expected = "Only V4 key packets are supported")]
    fn pgp_key_id_rejects_v3_key_packets() {
        let _ = query_text("SELECT pgp_key_id(decode('ce0103', 'hex'))");
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_key_id_rejects_unknown_public_algorithms() {
        let _ = query_text("SELECT pgp_key_id(decode('ce06040000000063', 'hex'))");
    }

    #[pg_test]
    #[should_panic(expected = "Several keys given - pgcrypto does not handle keyring")]
    fn pgp_key_id_rejects_keyrings() {
        let mut two = include_bytes!("../../tests/keys/rsa2048.pub.gpg").to_vec();
        two.extend_from_slice(include_bytes!("../../tests/keys/rsa2048.pub.gpg"));
        let _ = key_id_of(&two);
    }

    #[pg_test]
    fn pgp_key_id_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || '):' || \
                 provolatile::text || ':' || proisstrict::text || ':' || proparallel::text \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
            ),
            "pgp_key_id(bytea):i:true:s"
        );
    }

    /// Encrypt and decrypt with the given key pair, in text or bytea mode, and
    /// require the payload to come back unchanged.
    fn pub_round_trip(
        pub_key: &[u8],
        sec_key: &[u8],
        password: &str,
        payload: &[u8],
        opts: &str,
    ) -> bool {
        query_bool(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'), '{}'), \
                 decode('{}', 'hex'), '{}', '{}') = decode('{}', 'hex')",
            hex(payload),
            hex(pub_key),
            opts,
            hex(sec_key),
            password,
            opts,
            hex(payload),
        ))
    }

    fn pub_round_trip_default(pub_key: &[u8], sec_key: &[u8], payload: &[u8]) -> bool {
        query_bool(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex')) = decode('{}', 'hex')",
            hex(payload),
            hex(pub_key),
            hex(sec_key),
            hex(payload),
        ))
    }

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[pg_test]
    fn pgp_pub_rsa_round_trips() {
        for payload in [
            &[][..],
            &[0x00][..],
            &[0x41, 0x42][..],
            &patterned(4096)[..],
        ] {
            assert!(pub_round_trip_default(RSA_PUB, RSA_SEC, payload));
        }
        for opts in [
            "cipher-algo=aes128",
            "cipher-algo=aes192",
            "cipher-algo=aes256",
            "cipher-algo=3des",
            "cipher-algo=cast5",
            "cipher-algo=bf",
            "compress-algo=1",
            "compress-algo=2,compress-level=9",
            "disable-mdc=1",
        ] {
            assert!(
                pub_round_trip(RSA_PUB, RSA_SEC, "", &patterned(1024), opts),
                "rsa round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_elgamal_round_trips() {
        for payload in [&[][..], &[0x00][..], &patterned(4096)[..]] {
            assert!(pub_round_trip_default(ELGAMAL_PUB, ELGAMAL_SEC, payload));
        }
        for opts in ["cipher-algo=aes256", "compress-algo=2", "disable-mdc=1"] {
            assert!(
                pub_round_trip(ELGAMAL_PUB, ELGAMAL_SEC, "", &patterned(1024), opts),
                "elgamal round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_protected_keys_round_trip() {
        for (pub_key, sec_key) in [
            (RSA_PROT_PUB, RSA_PROT_SEC),
            (ELGAMAL_PROT_PUB, ELGAMAL_PROT_SEC),
        ] {
            assert!(pub_round_trip(pub_key, sec_key, "secret", b"payload", ""));
            assert!(pub_round_trip(
                pub_key,
                sec_key,
                "secret",
                &patterned(2048),
                "cipher-algo=aes256,compress-algo=2"
            ));
        }
    }

    #[pg_test]
    fn pgp_pub_cv25519_round_trips() {
        // Curve25519 ECDH is an extension over contrib's RSA/ElGamal support.
        for opts in ["", "cipher-algo=aes256", "compress-algo=2", "disable-mdc=1"] {
            assert!(
                pub_round_trip(CV25519_PUB, CV25519_SEC, "", &patterned(1024), opts),
                "cv25519 round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_nist_curves_round_trip() {
        for (curve, pub_key, sec_key) in [
            ("nistp256", NISTP256_PUB, NISTP256_SEC),
            ("nistp384", NISTP384_PUB, NISTP384_SEC),
            ("nistp521", NISTP521_PUB, NISTP521_SEC),
        ] {
            for opts in ["", "cipher-algo=aes256,compress-algo=2"] {
                assert!(
                    pub_round_trip(pub_key, sec_key, "", &patterned(512), opts),
                    "{curve} round trip failed for {opts}"
                );
            }
        }
    }

    #[pg_test]
    fn pgp_armor_decodes_a_real_public_key() {
        assert!(query_bool(&format!(
            "SELECT dearmor(convert_from(decode('{}', 'hex'), 'UTF8')) = \
             decode('{}', 'hex')",
            hex(include_bytes!("../../tests/keys/rsa2048.pub.asc")),
            hex(RSA_PUB),
        )));
    }

    #[pg_test]
    fn pgp_pub_text_mode_converts_encoding_and_line_ends() {
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt( \
                 pgp_pub_encrypt('привет, мир', decode('{}', 'hex'), \
                                 'unicode-mode=1,convert-crlf=1,compress-algo=1'), \
                 decode('{}', 'hex'), '', \
                 'unicode-mode=1,convert-crlf=1,compress-algo=1') = E'привет, мир'",
            hex(RSA_PUB),
            hex(RSA_SEC),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Refusing to encrypt with secret key")]
    fn pgp_pub_encrypt_rejects_secret_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot decrypt with public key")]
    fn pgp_pub_decrypt_rejects_public_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(RSA_PUB)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key")]
    fn pgp_pub_decrypt_rejects_the_wrong_key() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(ELGAMAL_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_pub_decrypt_needs_the_secret_key_password() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PROT_PUB),
            hex(RSA_PROT_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_pub_decrypt_rejects_a_wrong_password() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'), 'bad')",
            hex(RSA_PROT_PUB),
            hex(RSA_PROT_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No encryption key found")]
    fn pgp_pub_encrypt_rejects_signing_only_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(SIGNONLY_PUB)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several keys given - pgcrypto does not handle keyring")]
    fn pgp_pub_encrypt_rejects_keyrings() {
        let mut two = RSA_PUB.to_vec();
        two.extend_from_slice(RSA_PUB);
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(&two)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_pub_decrypt_rejects_rsa_sign_pkesk() {
        // contrib only accepts RSA encrypt/encrypt+sign in a PKESK, not RSA
        // sign, even though the latter is a valid key algorithm.
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 overlay(pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')) \
                         placing '\\x03'::bytea from 13 for 1), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_pub_decrypt_rejects_pkesk_trailing_bytes() {
        // An RSA-2048 PKESK has a 268-byte body; 269 encodes as c0 4d.
        let _ = query_text(&format!(
            "WITH c AS ( \
                 SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')) AS ct) \
             SELECT pgp_pub_decrypt_bytea( \
                 '\\xc1c04d'::bytea || substring(ct from 4 for 268) \
                 || '\\x00'::bytea || substring(ct from 272), \
                 decode('{}', 'hex')) \
             FROM c",
            hex(RSA_PUB),
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Only V4 key packets are supported")]
    fn pgp_pub_encrypt_rejects_v3_keys() {
        let _ = query_text(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('ce06030000000001', 'hex'))",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_pub_encrypt_rejects_unknown_algorithms() {
        let _ = query_text(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('ce06040000000063', 'hex'))",
        );
    }

    #[pg_test]
    fn pgp_pub_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname LIKE 'pgp\\_pub%'"
            ),
            "pgp_pub_decrypt(bytea, bytea):i:true:s:text,\
             pgp_pub_decrypt(bytea, bytea, text):i:true:s:text,\
             pgp_pub_decrypt(bytea, bytea, text, text):i:true:s:text,\
             pgp_pub_decrypt_bytea(bytea, bytea):i:true:s:bytea,\
             pgp_pub_decrypt_bytea(bytea, bytea, text):i:true:s:bytea,\
             pgp_pub_decrypt_bytea(bytea, bytea, text, text):i:true:s:bytea,\
             pgp_pub_encrypt(text, bytea):v:true:s:bytea,\
             pgp_pub_encrypt(text, bytea, text):v:true:s:bytea,\
             pgp_pub_encrypt_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_pub_encrypt_bytea(bytea, bytea, text):v:true:s:bytea"
        );
    }
