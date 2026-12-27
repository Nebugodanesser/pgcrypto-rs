// SQL-level tests (encryption v6). Included into `mod tests` in src/lib.rs.

    // -- pgp_*encrypt/decrypt() unified V4/V6 overloads (SQL 2.4) ----------

    #[pg_test]
    fn pgp_encryption_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_sym_decrypt",
                "bytea, text",
                "pgp_sym_decrypt_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt",
                "bytea, text, text",
                "pgp_sym_decrypt_options_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt_bytea",
                "bytea, text",
                "pgp_sym_decrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt_bytea",
                "bytea, text, text",
                "pgp_sym_decrypt_bytea_options_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt",
                "text, bytea",
                "pgp_pub_encrypt_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt",
                "text, bytea, text",
                "pgp_pub_encrypt_options_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt_bytea",
                "bytea, bytea",
                "pgp_pub_encrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt_bytea",
                "bytea, bytea, text",
                "pgp_pub_encrypt_bytea_options_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea",
                "pgp_pub_decrypt_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea, text",
                "pgp_pub_decrypt_password_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea, text, text",
                "pgp_pub_decrypt_options_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea",
                "pgp_pub_decrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea, text",
                "pgp_pub_decrypt_bytea_password_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea, text, text",
                "pgp_pub_decrypt_bytea_options_unified_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must bind the unified V4/V6 wrapper"
            );
        }

        // Symmetric encryption stays on the frozen V4 wrappers; only
        // decryption gained V6/Argon2 parsing in SQL 2.4.
        for (proname, arguments, expected) in [
            ("pgp_sym_encrypt", "text, text", "pgp_sym_encrypt_wrapper"),
            (
                "pgp_sym_encrypt",
                "text, text, text",
                "pgp_sym_encrypt_options_wrapper",
            ),
            (
                "pgp_sym_encrypt_bytea",
                "bytea, text",
                "pgp_sym_encrypt_bytea_wrapper",
            ),
            (
                "pgp_sym_encrypt_bytea",
                "bytea, text, text",
                "pgp_sym_encrypt_bytea_options_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must stay V4-only"
            );
        }

        assert!(query_bool(
            "SELECT count(*) = 14 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_encrypt', 'pgp_pub_encrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 24 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname LIKE 'pgp\\_%v6%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL) FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_encrypt', 'pgp_pub_encrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(provolatile = 'i' AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(provolatile = 'v' AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_pub_encrypt', 'pgp_pub_encrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
    }

    #[pg_test]
    fn pgp_encryption_unified_rfc9580_vectors() {
        let hello = hex(b"Hello, world!");
        let a4 = hex(&v6_dearmor(V6_RFC_A4));
        let a5 = hex(&v6_dearmor(V6_RFC_A5));
        let a8 = hex(&v6_dearmor(V6_RFC_A8));

        // RFC 9580 A.8: hidden-recipient X25519 + SEIPDv2 AES-128-OCB.
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a4}', 'hex')), 'hex')"
            )),
            hello
        );
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a4}', 'hex'), '', ''), 'hex')"
            )),
            hello
        );
        // A.5 is the same key locked with Argon2 + AEAD.
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a5}', 'hex'), 'correct horse battery staple'), 'hex')"
            )),
            hello
        );
        for (call, message) in [
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), decode('{a5}', 'hex'))"
                ),
                "Need password for secret key",
            ),
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                     decode('{a5}', 'hex'), '')"
                ),
                "Need password for secret key",
            ),
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                     decode('{a5}', 'hex'), 'wrong')"
                ),
                "Wrong password for secret key",
            ),
        ] {
            expect_sql_error(&call, "39000", message);
        }
        expect_sql_error(
            &format!("SELECT pgp_pub_decrypt(decode('{a8}', 'hex'), decode('{a4}', 'hex'))"),
            "39000",
            "Not text data",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key",
        );

        // RFC 9580 A.9-A.11: v6 SKESK + SEIPDv2 with EAX, OCB and GCM.
        for (name, armor, cipher) in [
            ("A.9", V6_RFC_A9, "aes128"),
            ("A.10", V6_RFC_A10, "aes128"),
            ("A.11", V6_RFC_A11, "aes128"),
        ] {
            let message = hex(&v6_dearmor(armor));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password'), 'hex')"
                )),
                hello,
                "{name}"
            );
            // expect-* is diagnostic only: matching and mismatching sets both
            // return the plaintext.
            for options in [
                format!(
                    "expect-cipher-algo={cipher},expect-s2k-mode=3,\
                     expect-s2k-digest-algo=sha256,expect-sess-key=1,\
                     expect-s2k-cipher-algo={cipher},expect-disable-mdc=0"
                ),
                "expect-cipher-algo=aes256,expect-s2k-mode=1".to_owned(),
            ] {
                assert_eq!(
                    query_text(&format!(
                        "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                         'password', '{options}'), 'hex')"
                    )),
                    hello,
                    "{name}: {options}"
                );
            }
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'wrong')"),
                "39000",
                "Wrong key or corrupt data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), '')"),
                "39000",
                "Illegal argument to function",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt(decode('{message}', 'hex'), 'password')"),
                "39000",
                "Not text data",
            );
        }

        // RFC 9580 A.12.1-A.12.3: v4 SKESK with Argon2 + v1 SEIPD.
        for (name, armor, cipher) in [
            ("A.12.1", V6_RFC_A12_1, "aes128"),
            ("A.12.2", V6_RFC_A12_2, "aes192"),
            ("A.12.3", V6_RFC_A12_3, "aes256"),
        ] {
            let message = hex(&v6_dearmor(armor));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password'), 'hex')"
                )),
                hello,
                "{name}"
            );
            let options = format!(
                "expect-cipher-algo={cipher},expect-s2k-mode=4,expect-s2k-count=0,\
                 expect-sess-key=1,expect-s2k-cipher-algo={cipher},expect-disable-mdc=0"
            );
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password', '{options}'), 'hex')"
                )),
                hello,
                "{name}: {options}"
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'wrong')"),
                "39000",
                "Wrong key or corrupt data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt(decode('{message}', 'hex'), 'password')"),
                "39000",
                "Not text data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), '')"),
                "39000",
                "Illegal argument to function",
            );
        }
    }

    #[pg_test]
    #[allow(clippy::type_complexity)]
    fn pgp_encryption_unified_v6_pub_fixtures_and_round_trips() {
        let binary_cases: &[(&[u8], &[u8], &str, &[u8], &str)] = &[
            (
                V6_ENCRYPTED_ED25519,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 encrypted fixture\n",
                "ed25519-aes256",
            ),
            (
                V6_ENCRYPTED_ED25519_AES128,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 AES-128 fixture\n",
                "ed25519-aes128",
            ),
            (
                V6_ENCRYPTED_ED25519_AES192,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 AES-192 fixture\n",
                "ed25519-aes192",
            ),
            (
                V6_ENCRYPTED_PROTECTED,
                V6_PROTECTED_SEC,
                "secret",
                b"pgcrypto RFC 9580 v6 protected-key fixture\n",
                "ed25519-protected",
            ),
            (
                V6_ENCRYPTED_ED448,
                V6_ED448_SEC,
                "",
                b"pgcrypto RFC 9580 v6 Ed448+X448 fixture\n",
                "ed448-x448",
            ),
        ];
        for (message, key, password, expected, label) in binary_cases {
            let message = hex(message);
            let key = hex(key);
            let expected = hex(expected);
            let short = if password.is_empty() {
                format!("pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'))")
            } else {
                format!(
                    "pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                     '{password}')"
                )
            };
            assert_eq!(
                query_text(&format!("SELECT encode({short}, 'hex')")),
                expected,
                "{label} 2/3-arg"
            );
            let full = format!(
                "pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 '{password}', '')"
            );
            assert_eq!(
                query_text(&format!("SELECT encode({full}, 'hex')")),
                expected,
                "{label} 4-arg"
            );
        }

        // Text literal fixture decrypts through the text overload.
        let text_message = hex(V6_ENCRYPTED_TEXT);
        let text_key = hex(V6_ED25519_SEC);
        assert_eq!(
            query_text(&format!(
                "SELECT pgp_pub_decrypt(decode('{text_message}', 'hex'), \
                 decode('{text_key}', 'hex'))"
            )),
            "Hello, world!\n"
        );

        // Encrypt/decrypt round trips across key shapes, ciphers and
        // compression, including protected-key passwords.
        let payload = b"v6 round trip payload\x00binary";
        let payload_hex = hex(payload);
        let key_cases: &[(&[u8], &[u8], &str, &str)] = &[
            (V6_ED25519_PUB, V6_ED25519_SEC, "", "ed25519"),
            (V6_ED448_PUB, V6_ED448_SEC, "", "ed448"),
            (V6_DIRECT_PUB, V6_DIRECT_SEC, "", "direct"),
            (V6_SIGNSUB_PUB, V6_SIGNSUB_SEC, "", "signsub"),
            (V6_PROTECTED_PUB, V6_PROTECTED_SEC, "secret", "protected"),
        ];
        for (public, secret, password, label) in key_cases {
            let public = hex(public);
            let secret = hex(secret);
            let decrypt = if password.is_empty() {
                format!(
                    "pgp_pub_decrypt_bytea(pgp_pub_encrypt_bytea(\
                     decode('{payload_hex}', 'hex'), decode('{public}', 'hex'), '{{options}}'), \
                     decode('{secret}', 'hex'))"
                )
            } else {
                format!(
                    "pgp_pub_decrypt_bytea(pgp_pub_encrypt_bytea(\
                     decode('{payload_hex}', 'hex'), decode('{public}', 'hex'), '{{options}}'), \
                     decode('{secret}', 'hex'), '{password}')"
                )
            };
            for options in [
                "",
                "cipher-algo=aes128",
                "cipher-algo=aes192",
                "cipher-algo=aes256",
                "compress-algo=1",
                "compress-algo=2,compress-level=9",
            ] {
                let call = decrypt.replace("{options}", options);
                assert!(
                    query_bool(&format!("SELECT {call} = decode('{payload_hex}', 'hex')")),
                    "{label} options {options}"
                );
            }
        }

        // Text mode, Unicode and CRLF conversion on the V6 path.
        let public = hex(V6_ED25519_PUB);
        let secret = hex(V6_ED25519_SEC);
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt('hello'::text, \
             decode('{public}', 'hex'), ''), decode('{secret}', 'hex')) = 'hello'::text"
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt('привет, мир'::text, \
             decode('{public}', 'hex'), 'unicode-mode=1'), \
             decode('{secret}', 'hex')) = 'привет, мир'::text"
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt(E'line1\\nline2'::text, \
             decode('{public}', 'hex'), 'convert-crlf=1'), decode('{secret}', 'hex'), \
             '', 'convert-crlf=1') = E'line1\\nline2'::text"
        )));

        // Protected-key password failures and wrong key/public-key errors.
        let protected_message = hex(V6_ENCRYPTED_PROTECTED);
        let protected_key = hex(V6_PROTECTED_SEC);
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{protected_key}', 'hex'))"
            ),
            "39000",
            "Need password for secret key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{protected_key}', 'hex'), 'wrong')"
            ),
            "39000",
            "Wrong password for secret key",
        );

        // Tampered protected-key headers fail before password checks and KDF
        // work for both protected fixtures. The encryption subkey (tag 7) is
        // the packet selected for PKESK decryption.
        let protected_fixtures = [
            (
                "ed25519",
                V6_PROTECTED_PUB,
                V6_PROTECTED_SEC,
                hex(V6_ENCRYPTED_PROTECTED),
            ),
            (
                "ed448",
                V6_PROTECTED_ED448_PUB,
                V6_PROTECTED_ED448_SEC,
                query_text(&format!(
                    "SELECT encode(pgp_pub_encrypt_bytea(decode('41', 'hex'), \
                     decode('{}', 'hex')), 'hex')",
                    hex(V6_PROTECTED_ED448_PUB)
                )),
            ),
        ];
        for (_fixture, _public, secret, message) in protected_fixtures {
            let header_cases = [
                (
                    "usage",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len], 0xfd);
                        body[public_len] = 0xff;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "cipher",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 2], 9);
                        body[public_len + 2] = 6;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "aead",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 3], 2);
                        body[public_len + 3] = 99;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "outer-length",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 1] -= 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-length",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 4] += 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-type",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 5], 4);
                        body[public_len + 5] = 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-t",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 22] = 0;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-p",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 23] = 33;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-m",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 24] = 22;
                    }),
                    "Corrupt key packet",
                ),
            ];
            for (_label, key, expected) in header_cases {
                let key = hex(&key);
                for password in [None, Some(""), Some("wrong"), Some("secret")] {
                    let statement = match password {
                        None => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'))"
                        ),
                        Some(password) => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'), '{password}')"
                        ),
                    };
                    expect_sql_error(&statement, "39000", expected);
                }
            }

            for (_label, key) in [
                (
                    "nonce",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 25] ^= 1;
                    }),
                ),
                (
                    "secret-ciphertext",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 40] ^= 1;
                    }),
                ),
            ] {
                let key = hex(&key);
                for password in [None, Some(""), Some("wrong"), Some("secret")] {
                    let expected = match password {
                        None | Some("") => "Need password for secret key",
                        Some(_) => "Wrong password for secret key",
                    };
                    let statement = match password {
                        None => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'))"
                        ),
                        Some(password) => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'), '{password}')"
                        ),
                    };
                    expect_sql_error(&statement, "39000", expected);
                }
            }
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_ENCRYPTED_ED25519),
                hex(V6_ED448_SEC)
            ),
            "39000",
            "Wrong key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(V6_PROTECTED_PUB)
            ),
            "39000",
            "Cannot decrypt with public key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Refusing to encrypt with secret key",
        );

        // Tampered V6 ciphertext is authenticated and rejected.
        let mut tampered = V6_ENCRYPTED_ED25519.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(&tampered),
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key or corrupt data",
        );
    }

    #[pg_test]
    fn pgp_encryption_unified_v5_mixed_and_bad_options() {
        let v5 = hex(&minimal_v6_key(5, 27, &[0u8; 32]));
        let v6_message = hex(V6_ENCRYPTED_ED25519);
        let v6_public = hex(V6_ED25519_PUB);
        let v6_secret = hex(V6_ED25519_SEC);

        for statement in [
            format!("SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{v5}', 'hex'))"),
            format!("SELECT pgp_pub_encrypt('x'::text, decode('{v5}', 'hex'))"),
            format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{v5}', 'hex'))"
            ),
            format!("SELECT pgp_pub_decrypt(decode('{v6_message}', 'hex'), decode('{v5}', 'hex'))"),
        ] {
            expect_sql_error(
                &statement,
                "39000",
                "Only V4 and V6 key packets are supported",
            );
        }

        let mut mixed_public = RSA_PUB.to_vec();
        mixed_public.extend_from_slice(V6_ED25519_PUB);
        let mut mixed_secret = RSA_SEC.to_vec();
        mixed_secret.extend_from_slice(V6_ED25519_SEC);
        for statement in [
            format!(
                "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
                hex(&mixed_public)
            ),
            format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(&mixed_secret)
            ),
        ] {
            expect_sql_error(
                &statement,
                "39000",
                "Cannot mix V4 and V6 keys in one keyring",
            );
        }

        // V6 encryption is AES-only and rejects invalid option strings.
        for (options, message) in [
            ("cipher-algo=3des", "Unsupported cipher algorithm"),
            ("cipher-algo=cast5", "Unsupported cipher algorithm"),
            ("cipher-algo=twofish", "Unsupported cipher algorithm"),
            ("bogus=1", "Illegal argument to function"),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), \
                     decode('{v6_public}', 'hex'), '{options}')"
                ),
                "39000",
                message,
            );
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{v6_secret}', 'hex'), '', 'bogus=1')"
            ),
            "39000",
            "Illegal argument to function",
        );

        let a9 = hex(&v6_dearmor(V6_RFC_A9));
        expect_sql_error(
            &format!("SELECT pgp_sym_decrypt_bytea(decode('{a9}', 'hex'), 'password', 'bogus=1')"),
            "39000",
            "Illegal argument to function",
        );

        // A v5 SKESK packet is rejected explicitly instead of falling back to
        // the frozen V4 parser.
        let mut v5_skesk = v6_dearmor(V6_RFC_A9);
        v5_skesk[2] = 5;
        expect_sql_error(
            &format!(
                "SELECT pgp_sym_decrypt_bytea(decode('{}', 'hex'), 'password')",
                hex(&v5_skesk)
            ),
            "39000",
            "Only V4 and V6 key packets are supported",
        );
    }
