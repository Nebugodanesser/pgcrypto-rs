// SQL-level tests (signing). Included into `mod tests` in src/lib.rs.

    #[pg_test]
    fn pgp_sign_catalog_matches_api() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND \
                       (proname LIKE 'pgp\\_sign%' OR proname LIKE 'pgp\\_verify%')"
            ),
            "pgp_sign(text, bytea):v:true:s:bytea,\
             pgp_sign(text, bytea, text):v:true:s:bytea,\
             pgp_sign(text, bytea, text, text):v:true:s:bytea,\
             pgp_sign(text, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text, text):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_detached(text, bytea):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text, text):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text, text):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_verify(bytea, bytea):i:true:s:text,\
             pgp_verify(bytea, bytea, timestamp with time zone, text[]):i:true:s:text,\
             pgp_verify_bytea(bytea, bytea):i:true:s:bytea,\
             pgp_verify_bytea(bytea, bytea, timestamp with time zone, text[]):i:true:s:bytea,\
             pgp_verify_detached(text, bytea, bytea):i:true:s:boolean,\
             pgp_verify_detached(text, bytea, bytea, timestamp with time zone, text[]):i:true:s:boolean,\
             pgp_verify_detached_bytea(bytea, bytea, bytea):i:true:s:boolean,\
             pgp_verify_detached_bytea(bytea, bytea, bytea, timestamp with time zone, text[]):i:true:s:boolean"
        );
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL) FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND \
                   (proname LIKE 'pgp\\_sign%' OR proname LIKE 'pgp\\_verify%')"
        ));
    }

    #[pg_test]
    fn pgp_sign_text_and_bytea_round_trip() {
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('привет, мир'::text, decode('{}', 'hex')), \
                 decode('{}', 'hex')) = 'привет, мир'::text",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea(decode('00410d0a', 'hex'), \
                                decode('{}', 'hex'), ''), \
                 decode('{}', 'hex')) = decode('00410d0a', 'hex')",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), NULL::text) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify(NULL::bytea, decode('{}', 'hex')) IS NULL",
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_protected_key_and_options() {
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('protected'::text, decode('{}', 'hex'), 'secret'), \
                 decode('{}', 'hex')) = 'protected'::text",
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('options'::text, decode('{}', 'hex'), 'secret', \
                          'digest-algo=sha256'), \
                 decode('{}', 'hex')) = 'options'::text",
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_rsa_and_ecdsa_round_trip() {
        for (secret, public, password, options, label) in [
            (RSA_SEC, RSA_PUB, "", "digest-algo=sha512", "rsa2048"),
            (RSA_PROT_SEC, RSA_PROT_PUB, "secret", "", "rsa2048-prot"),
            (RSA3072_SEC, RSA3072_PUB, "", "", "rsa3072"),
            (
                RSA3072_PROT_SEC,
                RSA3072_PROT_PUB,
                "secret",
                "digest-algo=sha384",
                "rsa3072-prot",
            ),
            (
                RSA4096_SEC,
                RSA4096_PUB,
                "",
                "digest-algo=sha512",
                "rsa4096",
            ),
            (
                RSA4096_PROT_SEC,
                RSA4096_PROT_PUB,
                "secret",
                "",
                "rsa4096-prot",
            ),
            (
                ECDSA_P256_SEC,
                ECDSA_P256_PUB,
                "",
                "digest-algo=sha384",
                "p256",
            ),
            (
                ECDSA_P256_PROT_SEC,
                ECDSA_P256_PROT_PUB,
                "secret",
                "",
                "p256-prot",
            ),
            (
                ECDSA_P384_SEC,
                ECDSA_P384_PUB,
                "",
                "digest-algo=sha512",
                "p384",
            ),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, "", "", "p521"),
            (
                ED25519_PRIMARY_SUB_SEC,
                ED25519_PRIMARY_SUB_PUB,
                "",
                "",
                "ed25519-primary-sub",
            ),
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify( \
                         pgp_sign('{label}'::text, decode('{}', 'hex'), '{password}', '{options}'), \
                         decode('{}', 'hex')) = '{label}'::text",
                    hex(secret),
                    hex(public),
                )),
                "round trip failed for {label}"
            );
        }

        // Verification accepts a keyring when exactly one key matches the issuer.
        let keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(RSA_PUB));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea(decode('6b657972696e67', 'hex'), \
                                decode('{}', 'hex')), \
                 decode('{}', 'hex')) = decode('6b657972696e67', 'hex')",
            hex(RSA_SEC),
            keyring,
        )));
    }

    #[pg_test]
    fn pgp_verify_gpg_rsa_ecdsa_and_dsa_fixtures() {
        let cases = [
            (GPG_RSA2048, RSA_PUB, hex(b"GnuPG RSA2048\n"), "rsa2048"),
            (
                GPG_RSA2048_SHA1,
                RSA_PUB,
                hex(b"GnuPG RSA2048 SHA1\n"),
                "rsa2048-sha1",
            ),
            (
                GPG_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                hex(b"GnuPG RSA2048 protected\n"),
                "rsa2048-protected",
            ),
            (
                GPG_RSA2048_PROTECTED,
                RSA_PROT_SEC,
                hex(b"GnuPG RSA2048 protected\n"),
                "rsa2048-protected-secret",
            ),
            (GPG_RSA3072, RSA3072_PUB, hex(b"GnuPG RSA3072\n"), "rsa3072"),
            (GPG_RSA4096, RSA4096_PUB, hex(b"GnuPG RSA4096\n"), "rsa4096"),
            (
                GPG_ECDSA_P256,
                ECDSA_P256_PUB,
                hex(b"GnuPG ECDSA P-256\n"),
                "ecdsa-p256",
            ),
            (
                GPG_ECDSA_P384,
                ECDSA_P384_PUB,
                hex(b"GnuPG ECDSA P-384\n"),
                "ecdsa-p384",
            ),
            (
                GPG_ECDSA_P521,
                ECDSA_P521_PUB,
                hex(b"GnuPG ECDSA P-521\n"),
                "ecdsa-p521",
            ),
            (
                GPG_DSA2048,
                include_bytes!("../../tests/keys/dsa2048-verify.pub.gpg"),
                hex(b"GnuPG DSA verify\n"),
                "dsa2048-verify-only",
            ),
        ];
        for (message, key, expected, label) in cases {
            assert!(
                query_bool(&format!(
                    "SELECT encode(pgp_verify_bytea(decode('{}', 'hex'), \
                                                 decode('{}', 'hex')), 'hex') = '{}'",
                    hex(message),
                    hex(key),
                    expected,
                )),
                "GnuPG fixture did not verify: {label}"
            );
        }
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_verify_rejects_forged_subkey_block() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea( \
               pgp_sign_bytea(decode('78', 'hex'), decode('{}', 'hex')), \
               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ROGUE_SUBKEY_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_verify_rejects_unsigned_subkey_block() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea( \
               pgp_sign_bytea(decode('78', 'hex'), decode('{}', 'hex')), \
               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(UNSIGNED_SUBKEY_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_sign_rejects_forged_subkey_secret_block() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ROGUE_SUBKEY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No signing key found")]
    fn pgp_sign_rejects_encryption_only_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ENCRYPT_ONLY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several signing keys found")]
    fn pgp_sign_rejects_ambiguous_signing_subkeys() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_MULTISUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported signing algorithm")]
    fn pgp_sign_rejects_dsa_secret_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(DSA_VERIFY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Digest algorithm \"sha256\" is too weak for NIST P-384")]
    fn pgp_sign_rejects_weak_ecdsa_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha256')",
            hex(ECDSA_P384_SEC),
        ));
    }

    #[pg_test]
    fn pgp_verify_gpg_ed25519_fixtures() {
        let expected_primary = hex(b"GnuPG Ed25519 primary\n");
        let expected_protected = hex("GnuPG Ed25519 protected: привет\n".as_bytes());
        let expected_subkey = hex(b"GnuPG Ed25519 subkey\n");
        for (message, key, expected) in [
            (
                GPG_ED25519_PRIMARY,
                ED25519_PRIMARY_PUB,
                expected_primary.as_str(),
            ),
            (
                GPG_ED25519_PROTECTED,
                ED25519_PROT_PUB,
                expected_protected.as_str(),
            ),
            (
                GPG_ED25519_PROTECTED,
                ED25519_PROT_SEC,
                expected_protected.as_str(),
            ),
            (
                GPG_ED25519_SUBKEY,
                ED25519_SUB_PUB,
                expected_subkey.as_str(),
            ),
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT encode(pgp_verify_bytea(decode('{}', 'hex'), \
                                                decode('{}', 'hex')), 'hex') = '{}'",
                    hex(message),
                    hex(key),
                    expected,
                )),
                "GnuPG fixture did not verify"
            );
        }
        assert!(query_bool(&format!(
            "SELECT pgp_verify(decode('{}', 'hex'), decode('{}', 'hex')) = \
                    'GnuPG Ed25519 protected: привет' || chr(10)",
            hex(GPG_ED25519_PROTECTED),
            hex(ED25519_PROT_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_text_and_bytea_round_trip() {
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(
                 'привет, мир'::text,
                 pgp_sign_detached('привет, мир'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 convert_to('привет, мир'::text, 'UTF8'),
                 pgp_sign_detached('привет, мир'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 decode('00410d0a', 'hex'),
                 pgp_sign_detached_bytea(decode('00410d0a', 'hex'),
                                         decode('{}', 'hex'), ''),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        // Detached signatures are binary; line endings are not canonicalised.
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached_bytea(
                 decode('000a', 'hex'),
                 pgp_sign_detached_bytea(decode('000d0a', 'hex'),
                                         decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 decode('ff00', 'hex'),
                 pgp_sign_detached_bytea(decode('ff00', 'hex'),
                                         decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_protected_keys_options_and_null() {
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('protected'::text,
                 pgp_sign_detached('protected'::text, decode('{}', 'hex'), 'secret'),
                 decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('options'::text,
                 pgp_sign_detached('options'::text, decode('{}', 'hex'), 'secret',
                                   'digest-algo=sha256'),
                 decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), NULL::text) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign_detached(NULL::text, decode('{}', 'hex')) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(NULL::text,
                 pgp_sign_detached('x'::text, decode('{}', 'hex')),
                 decode('{}', 'hex')) IS NULL"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_rsa_and_ecdsa_round_trip() {
        for (secret, public, password, options, label) in [
            (RSA_SEC, RSA_PUB, "", "digest-algo=sha512", "rsa2048"),
            (RSA_PROT_SEC, RSA_PROT_PUB, "secret", "", "rsa2048-prot"),
            (RSA3072_SEC, RSA3072_PUB, "", "", "rsa3072"),
            (
                RSA3072_PROT_SEC,
                RSA3072_PROT_PUB,
                "secret",
                "digest-algo=sha384",
                "rsa3072-prot",
            ),
            (
                RSA4096_SEC,
                RSA4096_PUB,
                "",
                "digest-algo=sha512",
                "rsa4096",
            ),
            (
                RSA4096_PROT_SEC,
                RSA4096_PROT_PUB,
                "secret",
                "",
                "rsa4096-prot",
            ),
            (
                ECDSA_P256_SEC,
                ECDSA_P256_PUB,
                "",
                "digest-algo=sha384",
                "p256",
            ),
            (
                ECDSA_P256_PROT_SEC,
                ECDSA_P256_PROT_PUB,
                "secret",
                "",
                "p256-prot",
            ),
            (
                ECDSA_P384_SEC,
                ECDSA_P384_PUB,
                "",
                "digest-algo=sha512",
                "p384",
            ),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, "", "", "p521"),
            (
                ED25519_PRIMARY_SUB_SEC,
                ED25519_PRIMARY_SUB_PUB,
                "",
                "",
                "ed25519-primary-sub",
            ),
        ] {
            assert!(
                query_bool(&format!(
                    r#"SELECT pgp_verify_detached('{label}'::text,
                         pgp_sign_detached('{label}'::text, decode('{}', 'hex'),
                                           '{password}', '{options}'),
                         decode('{}', 'hex'))"#,
                    hex(secret),
                    hex(public),
                )),
                "detached round trip failed for {label}"
            );
        }
    }

    #[pg_test]
    fn pgp_verify_detached_false_for_wrong_data_or_key() {
        let sig = format!(
            "pgp_sign_detached('detached payload'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
        );
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('other payload'::text, {sig},
                                             decode('{}', 'hex'))"#,
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('detached payload'::text, {sig},
                                             decode('{}', 'hex'))"#,
            hex(ED25519_PROT_PUB),
        )));

        // A keyring verifies via the unique issuer match; an unrelated key
        // returns false, and duplicate matching keys are ambiguous.
        let keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(ED25519_SUB_PUB));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{keyring}', 'hex'))"#
        )));
        let wrong_keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(RSA_PUB));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('detached payload'::text, {sig},
                                             decode('{wrong_keyring}', 'hex'))"#
        )));

        // Verification accepts a secret key block without its password.
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
        )));
        let protected_sig = format!(
            "pgp_sign_detached('protected block'::text, decode('{}', 'hex'), 'secret')",
            hex(ED25519_PROT_SEC),
        );
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('protected block'::text, {protected_sig},
                                         decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Several key blocks given")]
    fn pgp_verify_detached_rejects_duplicate_matching_keys() {
        let sig = format!(
            "pgp_sign_detached('detached payload'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
        );
        let duplicate = format!("{0}{0}", hex(ED25519_SUB_PUB));
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{duplicate}', 'hex'))"#
        ));
    }

    #[pg_test]
    fn pgp_verify_detached_gpg_fixtures() {
        let cases: &[(&[u8], &[u8], &str, &str)] = &[
            (
                GPG_DETACHED_ED25519_PRIMARY,
                ED25519_PRIMARY_PUB,
                "GnuPG Ed25519 primary\n",
                "ed25519-primary",
            ),
            (
                GPG_DETACHED_ED25519_PROTECTED,
                ED25519_PROT_PUB,
                "GnuPG Ed25519 protected: привет\n",
                "ed25519-protected",
            ),
            (
                GPG_DETACHED_ED25519_SUBKEY,
                ED25519_SUB_PUB,
                "GnuPG Ed25519 subkey\n",
                "ed25519-subkey",
            ),
            (GPG_DETACHED_RSA2048, RSA_PUB, "GnuPG RSA2048\n", "rsa2048"),
            (
                GPG_DETACHED_RSA2048_SHA1,
                RSA_PUB,
                "GnuPG RSA2048 SHA1\n",
                "rsa2048-sha1",
            ),
            (
                GPG_DETACHED_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                "GnuPG RSA2048 protected\n",
                "rsa2048-protected",
            ),
            (
                GPG_DETACHED_RSA3072,
                RSA3072_PUB,
                "GnuPG RSA3072\n",
                "rsa3072",
            ),
            (
                GPG_DETACHED_RSA4096,
                RSA4096_PUB,
                "GnuPG RSA4096\n",
                "rsa4096",
            ),
            (
                GPG_DETACHED_ECDSA_P256,
                ECDSA_P256_PUB,
                "GnuPG ECDSA P-256\n",
                "ecdsa-p256",
            ),
            (
                GPG_DETACHED_ECDSA_P384,
                ECDSA_P384_PUB,
                "GnuPG ECDSA P-384\n",
                "ecdsa-p384",
            ),
            (
                GPG_DETACHED_ECDSA_P521,
                ECDSA_P521_PUB,
                "GnuPG ECDSA P-521\n",
                "ecdsa-p521",
            ),
            (
                GPG_DETACHED_DSA2048,
                include_bytes!("../../tests/keys/dsa2048-verify.pub.gpg"),
                "GnuPG DSA verify\n",
                "dsa2048-verify-only",
            ),
        ];
        for (signature, key, payload, label) in cases {
            assert!(
                query_bool(&format!(
                    r#"SELECT pgp_verify_detached_bytea(decode('{}', 'hex'),
                         decode('{}', 'hex'), decode('{}', 'hex'))"#,
                    hex(payload.as_bytes()),
                    hex(signature),
                    hex(key),
                )),
                "GnuPG detached fixture did not verify: {label}"
            );
            assert!(
                query_bool(&format!(
                    r#"SELECT NOT pgp_verify_detached_bytea(
                         decode('77726f6e67', 'hex'),
                         decode('{}', 'hex'), decode('{}', 'hex'))"#,
                    hex(signature),
                    hex(key),
                )),
                "GnuPG detached fixture verified wrong payload: {label}"
            );
        }

        // GnuPG --textmode signatures canonicalise LF and CRLF, and verify as
        // text and bytea.
        let lf_hex = hex(b"GnuPG Ed25519 text\n");
        let crlf_hex = hex(b"GnuPG Ed25519 text\r\n");
        for payload in [&lf_hex, &crlf_hex] {
            assert!(query_bool(&format!(
                r#"SELECT pgp_verify_detached_bytea(decode('{payload}', 'hex'),
                     decode('{}', 'hex'), decode('{}', 'hex'))"#,
                hex(GPG_DETACHED_ED25519_TEXTMODE),
                hex(ED25519_PRIMARY_PUB),
            )));
        }
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(E'GnuPG Ed25519 text\n',
                 decode('{}', 'hex'), decode('{}', 'hex'))"#,
            hex(GPG_DETACHED_ED25519_TEXTMODE),
            hex(ED25519_PRIMARY_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached_bytea(
                 decode('{}', 'hex'), decode('{}', 'hex'),
                 decode('{}', 'hex'))"#,
            hex(b"GnuPG Ed25519 text"),
            hex(GPG_DETACHED_ED25519_TEXTMODE),
            hex(ED25519_PRIMARY_PUB),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_detached_rejects_malformed_signature() {
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('x'::text, decode('00', 'hex'),
                                         decode('{}', 'hex'))"#,
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several signatures found")]
    fn pgp_verify_detached_rejects_multiple_signatures() {
        let _ = query_text(&format!(
            r#"WITH s AS (SELECT pgp_sign_detached('x'::text, decode('{}', 'hex')) AS sig)
               SELECT pgp_verify_detached('x'::text, sig || sig,
                                          decode('{}', 'hex')) FROM s"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_detached_rejects_signed_message_input() {
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('x'::text,
                 pgp_sign('x'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot sign with public key")]
    fn pgp_sign_detached_rejects_public_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_detached_rejects_missing_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported signing algorithm")]
    fn pgp_sign_detached_rejects_dsa_secret_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(DSA_VERIFY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Digest algorithm \"sha256\" is too weak for NIST P-384")]
    fn pgp_sign_detached_rejects_weak_ecdsa_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha256')",
            hex(ECDSA_P384_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown signing option \"text-mode\"")]
    fn pgp_sign_detached_rejects_unknown_option() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), '', 'text-mode=1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Signature verification failed")]
    fn pgp_verify_rejects_tampered_payload() {
        let sql = format!(
            "WITH s AS (SELECT pgp_sign('tampered payload'::text, \
                                      decode('{}', 'hex'), 'secret') AS m), \
             p AS (SELECT m, position(decode('{}', 'hex') IN m) AS pos FROM s) \
             SELECT pgp_verify_bytea( \
                 set_byte(m, pos - 1, get_byte(m, pos - 1) # 1), \
                 decode('{}', 'hex')) FROM p",
            hex(ED25519_PROT_SEC),
            hex(b"tampered payload"),
            hex(ED25519_PROT_PUB),
        );
        let _ = query_text(&sql);
    }

    #[pg_test]
    #[should_panic(expected = "Signature verification failed")]
    fn pgp_verify_rejects_tampered_signature() {
        let sql = format!(
            "WITH s AS (SELECT pgp_sign('tamper signature'::text, \
                                      decode('{}', 'hex')) AS m) \
             SELECT pgp_verify_bytea( \
                 set_byte(m, octet_length(m) - 1, \
                          get_byte(m, octet_length(m) - 1) # 1), \
                 decode('{}', 'hex')) FROM s",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        );
        let _ = query_text(&sql);
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_rejects_missing_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_rejects_empty_password_for_protected_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '')",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No signing key found")]
    fn pgp_sign_rejects_key_without_signing_capability() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_CERTONLY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported digest algorithm \"sha1\"")]
    fn pgp_sign_rejects_unsupported_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signing options")]
    fn pgp_sign_rejects_malformed_options() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_rejects_malformed_message() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea(decode('00', 'hex'), decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Message is not signed")]
    fn pgp_verify_rejects_unsigned_message() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea(\
                 decode('cb086200000000006869', 'hex'), \
                 decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "invalid byte sequence")]
    fn pgp_verify_text_rejects_non_utf8_payload() {
        let _ = query_text(&format!(
            "SELECT pgp_verify( \
                 pgp_sign_bytea(decode('ff', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong password for secret key")]
    fn pgp_sign_rejects_wrong_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), 'wrong')",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot sign with public key")]
    fn pgp_sign_rejects_public_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown signing option \"text-mode\"")]
    fn pgp_sign_rejects_unknown_option() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'text-mode=1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key")]
    fn pgp_verify_rejects_wrong_key() {
        let _ = query_text(&format!(
            "SELECT pgp_verify(pgp_sign('x'::text, decode('{}', 'hex')), \
                               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ED25519_PROT_PUB),
        ));
    }

    // -- pgp_sign() / pgp_verify() lifecycle overloads (SQL 2.2) ------------

    fn timeline_verify_bytea(message: &[u8], key: &[u8], at: &str, anchors: &str) -> String {
        format!(
            "SELECT pgp_verify_bytea(decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(message),
            hex(key),
        )
    }

    fn timeline_verify_text(message: &[u8], key: &[u8], at: &str, anchors: &str) -> String {
        format!(
            "SELECT pgp_verify(decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(message),
            hex(key),
        )
    }

    fn timeline_verify_detached(
        data: &[u8],
        signature: &[u8],
        key: &[u8],
        at: &str,
        anchors: &str,
    ) -> String {
        format!(
            "SELECT pgp_verify_detached_bytea(decode('{}', 'hex'), decode('{}', 'hex'), \
             decode('{}', 'hex'), {at}, {anchors})",
            hex(data),
            hex(signature),
            hex(key),
        )
    }

    fn timeline_verify_detached_text(
        data: &[u8],
        signature: &[u8],
        key: &[u8],
        at: &str,
        anchors: &str,
    ) -> String {
        format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(data),
            hex(signature),
            hex(key),
        )
    }

    fn negate_select(statement: String) -> String {
        let expression = statement.strip_prefix("SELECT ").expect("SELECT statement");
        format!("SELECT NOT ({expression})")
    }

    #[pg_test]
    fn pgp_lifecycle_control_verifies_with_explicit_time_and_anchor() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let good = format!("ARRAY['{CONTROL_FPR}']");
        let lower_padded = format!("ARRAY['  {}  ']", CONTROL_FPR.to_ascii_lowercase());
        let payload_hex = hex(payload);

        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &good,
            )
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &lower_padded,
            )
        )));
        assert!(query_bool(&timeline_verify_detached(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &good,
        )));
        assert!(query_bool(&timeline_verify_detached_text(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &lower_padded,
        )));

        // The 2.2 signing overloads validate the key at the explicit time but
        // sign with the current wall clock; verify the produced signatures at
        // a later time under the explicit anchor.
        let later = "now() + interval '1 minute'";
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea('signed at explicit time'::bytea, \
                   decode('{}', 'hex'), ''::text, ''::text, {}), \
                 decode('{}', 'hex'), {later}, {good}) = 'signed at explicit time'::bytea",
            hex(LIFECYCLE_CONTROL_SEC),
            LIFECYCLE_SIGNED_AT,
            hex(LIFECYCLE_CONTROL_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached( \
                 'detached signed at explicit time'::text, \
                 pgp_sign_detached('detached signed at explicit time'::text, \
                   decode('{}', 'hex'), ''::text, ''::text, {}), \
                 decode('{}', 'hex'), {later}, {good})",
            hex(LIFECYCLE_CONTROL_SEC),
            LIFECYCLE_SIGNED_AT,
            hex(LIFECYCLE_CONTROL_PUB),
        )));
    }

    #[pg_test]
    fn pgp_lifecycle_control_enforces_time_and_trust_policy() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let untrusted = "ARRAY[]::text[]";
        // A signature is not valid before its creation time.
        expect_sql_error(
            &timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{CONTROL_FPR}']"),
            ),
            "39000",
            "Signature is not yet valid",
        );
        expect_sql_error(
            &timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{CONTROL_FPR}']"),
            ),
            "39000",
            "Signature is not yet valid",
        );
        // Owner trust is caller-supplied policy: an empty list, another key's
        // fingerprint or a malformed entry never grants trust.
        for anchors in [untrusted.to_owned(), format!("ARRAY['{EXPIRED_KEY_FPR}']")] {
            expect_sql_error(
                &timeline_verify_detached(
                    payload,
                    LIFECYCLE_CONTROL_SIG,
                    LIFECYCLE_CONTROL_PUB,
                    LIFECYCLE_SIGNED_AT,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
            expect_sql_error(
                &timeline_verify_bytea(
                    LIFECYCLE_CONTROL_MESSAGE,
                    LIFECYCLE_CONTROL_PUB,
                    LIFECYCLE_SIGNED_AT,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
        }
        let statement = timeline_verify_detached(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            "ARRAY['not-a-fingerprint']",
        );
        expect_sql_error(
            &statement,
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );
        for (anchors, message) in [
            ("ARRAY['  ']", "Malformed trust anchor \"  \""),
            ("ARRAY[NULL]::text[]", "Malformed trust anchor \"\""),
        ] {
            let statement = timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                anchors,
            );
            expect_sql_error(&statement, "22023", message);
        }
        for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
            let statement = timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                at_time,
                &format!("ARRAY['{CONTROL_FPR}']"),
            );
            expect_sql_error(&statement, "22023", "Invalid lifecycle time");
        }
    }

    #[pg_test]
    fn pgp_lifecycle_expired_key_subkey_and_signature() {
        let expired_key_payload = b"lifecycle payload lifecycle-expired-key\n";
        let expired_subkey_payload = b"lifecycle payload lifecycle-expired-subkey\n";
        let expired_sig_payload = b"lifecycle payload expired-signature\n";
        let key_anchor = format!("ARRAY['{EXPIRED_KEY_FPR}']");
        let subkey_anchor = format!("ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}']");
        let control_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let last_valid = "timestamptz '2025-01-01 23:59:59+00'";

        // Expired primary key: valid up to one second before expiry, then
        // rejected for both signed messages and detached signatures.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_KEY_MESSAGE,
                LIFECYCLE_EXPIRED_KEY_PUB,
                last_valid,
                &key_anchor,
            ),
            hex(expired_key_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_key_payload,
            LIFECYCLE_EXPIRED_KEY_SIG,
            LIFECYCLE_EXPIRED_KEY_PUB,
            last_valid,
            &key_anchor,
        )));
        for at_time in [
            LIFECYCLE_KEY_EXPIRES,
            "timestamptz '2025-01-02 00:00:01+00'",
        ] {
            for statement in [
                timeline_verify_detached(
                    expired_key_payload,
                    LIFECYCLE_EXPIRED_KEY_SIG,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &key_anchor,
                ),
                timeline_verify_text(
                    LIFECYCLE_EXPIRED_KEY_MESSAGE,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &key_anchor,
                ),
            ] {
                expect_sql_error(&statement, "39000", "Key has expired");
            }
        }
        // The frozen 2.1 API remains lifecycle-blind.
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(expired_key_payload),
            hex(LIFECYCLE_EXPIRED_KEY_SIG),
            hex(LIFECYCLE_EXPIRED_KEY_PUB),
        )));

        // Signing at explicit times enforces the same key lifecycle.
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_EXPIRED_KEY_SEC),
                LIFECYCLE_KEY_EXPIRES,
            ),
            "39000",
            "Key has expired",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_sign('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, timestamptz '2024-12-31 23:59:59+00')",
                hex(LIFECYCLE_EXPIRED_KEY_SEC),
            ),
            "39000",
            "Key is not yet valid",
        );

        // Expired signing subkey has its own binding expiry.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                last_valid,
                &subkey_anchor,
            ),
            hex(expired_subkey_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_subkey_payload,
            LIFECYCLE_EXPIRED_SUBKEY_SIG,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            last_valid,
            &subkey_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                expired_subkey_payload,
                LIFECYCLE_EXPIRED_SUBKEY_SIG,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES,
                &subkey_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES,
                &subkey_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has expired");
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_sign('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_EXPIRED_SUBKEY_SEC),
                LIFECYCLE_KEY_EXPIRES,
            ),
            "39000",
            "Key has expired",
        );

        // Signature expiration is enforced at the signature's own expiry.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2025-01-02 00:59:59+00'",
                &control_anchor,
            ),
            hex(expired_sig_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_sig_payload,
            LIFECYCLE_EXPIRED_SIGNATURE_SIG,
            LIFECYCLE_CONTROL_PUB,
            "timestamptz '2025-01-02 00:59:59+00'",
            &control_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                expired_sig_payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES,
                &control_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES,
                &control_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Signature has expired");
        }
    }

    #[pg_test]
    fn pgp_lifecycle_revocation_and_old_key_block_caveat() {
        let revoked_key_payload = b"lifecycle payload lifecycle-revoked-key\n";
        let revoked_subkey_payload = b"lifecycle payload lifecycle-revoked-subkey\n";
        let revoked_uid_payload = b"lifecycle payload lifecycle-revoked-uid\n";
        let designated_payload = b"lifecycle payload lifecycle-designated-revoker\n";
        let key_anchor = format!("ARRAY['{REVOKED_KEY_FPR}']");
        let subkey_anchor = format!("ARRAY['{REVOKED_SUBKEY_PRIMARY_FPR}']");
        let uid_anchor = format!("ARRAY['{REVOKED_UID_FPR}']");
        let designated_anchor = format!("ARRAY['{DESIGNATED_REVOKER_FPR}']");
        let before_revocation = "timestamptz '2025-01-01 01:59:59+00'";
        let after_revocation = "timestamptz '2025-01-01 03:00:00+00'";

        // Revoked primary key.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_PUB,
                before_revocation,
                &key_anchor,
            ),
            hex(revoked_key_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            revoked_key_payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_PUB,
            before_revocation,
            &key_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                revoked_key_payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &key_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &key_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_REVOKED_KEY_SEC),
                LIFECYCLE_REVOKED_AT,
            ),
            "39000",
            "Key has been revoked",
        );
        // An old exported key block has no revocation packet and still
        // verifies; callers must supply an updated key block.
        assert!(query_bool(&timeline_verify_detached(
            revoked_key_payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_OLD_PUB,
            after_revocation,
            &key_anchor,
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(revoked_key_payload),
            hex(LIFECYCLE_REVOKED_KEY_SIG),
            hex(LIFECYCLE_REVOKED_KEY_PUB),
        )));

        // Revoked signing subkey.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                before_revocation,
                &subkey_anchor,
            ),
            hex(revoked_subkey_payload),
        )));
        for statement in [
            timeline_verify_detached(
                revoked_subkey_payload,
                LIFECYCLE_REVOKED_SUBKEY_SIG,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &subkey_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &subkey_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        assert!(query_bool(&timeline_verify_detached(
            revoked_subkey_payload,
            LIFECYCLE_REVOKED_SUBKEY_SIG,
            LIFECYCLE_REVOKED_SUBKEY_OLD_PUB,
            after_revocation,
            &subkey_anchor,
        )));
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_REVOKED_SUBKEY_SEC),
                LIFECYCLE_REVOKED_AT,
            ),
            "39000",
            "Key has been revoked",
        );

        // Revoking a non-primary user ID leaves the key usable; a block whose
        // only user ID is revoked fails at and after the revocation time.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
            hex(revoked_uid_payload),
        )));
        assert!(query_bool(&timeline_verify_detached_text(
            revoked_uid_payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            before_revocation,
            &uid_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                revoked_uid_payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        assert!(query_bool(&timeline_verify_detached(
            revoked_uid_payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_OLD_PUB,
            after_revocation,
            &uid_anchor,
        )));

        // Designated revokers fail closed in 2.2; the frozen 2.1 API keeps its
        // lifecycle-blind behavior.
        for statement in [
            timeline_verify_detached(
                designated_payload,
                LIFECYCLE_DESIGNATED_REVOKER_SIG,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &designated_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_DESIGNATED_REVOKER_MESSAGE,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &designated_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Unsupported revocation mechanism");
        }
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(designated_payload),
            hex(LIFECYCLE_DESIGNATED_REVOKER_SIG),
            hex(LIFECYCLE_DESIGNATED_REVOKER_PUB),
        )));
    }
