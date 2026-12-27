// SQL-level tests (sign v6). Included into `mod tests` in src/lib.rs.

    // -- pgp_sign() unified V4/V6 overloads (SQL 2.4) -----------------------

    #[pg_test]
    fn pgp_sign_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_sign",
                "text, bytea, text, text, timestamp with time zone",
                "pgp_sign_unified_at_wrapper",
            ),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text, text, timestamp with time zone",
                "pgp_sign_bytea_unified_at_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text, text, timestamp with time zone",
                "pgp_sign_detached_unified_at_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text, text, timestamp with time zone",
                "pgp_sign_detached_bytea_unified_at_wrapper",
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
        // The lifecycle-blind SQL 2.1 signing functions stay V4-only; there
        // is no lifecycle-blind V6 signing API and no parallel _v6 family.
        for (proname, arguments, expected) in [
            ("pgp_sign", "text, bytea", "pgp_sign_wrapper"),
            ("pgp_sign", "text, bytea, text", "pgp_sign_password_wrapper"),
            (
                "pgp_sign",
                "text, bytea, text, text",
                "pgp_sign_options_wrapper",
            ),
            ("pgp_sign_bytea", "bytea, bytea", "pgp_sign_bytea_wrapper"),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text",
                "pgp_sign_bytea_password_wrapper",
            ),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text, text",
                "pgp_sign_bytea_options_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea",
                "pgp_sign_detached_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text",
                "pgp_sign_detached_password_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text, text",
                "pgp_sign_detached_options_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea",
                "pgp_sign_detached_bytea_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text",
                "pgp_sign_detached_bytea_password_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text, text",
                "pgp_sign_detached_bytea_options_wrapper",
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
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname LIKE 'pgp\\_sign%' \
               AND (prosrc LIKE '%unified%' OR prosrc LIKE '%_v6%') \
               AND proname NOT IN ('pgp_sign', 'pgp_sign_bytea', \
                                   'pgp_sign_detached', 'pgp_sign_detached_bytea')"
        ));
        assert!(query_bool(
            "SELECT count(*) = 4 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sign', 'pgp_sign_bytea', \
                               'pgp_sign_detached', 'pgp_sign_detached_bytea') \
               AND prosrc LIKE '%_unified_at_wrapper'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL AND provolatile = 'v' \
                             AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sign', 'pgp_sign_bytea', \
                               'pgp_sign_detached', 'pgp_sign_detached_bytea')"
        ));
    }

    #[pg_test]
    fn pgp_sign_unified_v6_inline_and_detached_round_trips() {
        let payload = "v6 unified signing payload";
        let payload_hex = hex(payload.as_bytes());
        let verify_at = "(now() + interval '1 hour')";
        type Case<'a> = (&'a str, &'a [u8], &'a [u8], &'a str, &'a str, &'a str);
        let cases: &[Case<'_>] = &[
            (
                "ed25519",
                V6_ED25519_SEC,
                V6_ED25519_PUB,
                "",
                "",
                V6_ED25519_FPR,
            ),
            (
                "protected-ed25519",
                V6_PROTECTED_SEC,
                V6_PROTECTED_PUB,
                "secret",
                "",
                V6_PROTECTED_FPR,
            ),
            (
                "direct",
                V6_DIRECT_SEC,
                V6_DIRECT_PUB,
                "",
                "",
                V6_DIRECT_FPR,
            ),
            (
                "signsub",
                V6_SIGNSUB_SEC,
                V6_SIGNSUB_PUB,
                "",
                "",
                V6_SIGNSUB_FPR,
            ),
            ("ed448", V6_ED448_SEC, V6_ED448_PUB, "", "", V6_ED448_FPR),
            (
                "protected-ed448",
                V6_PROTECTED_ED448_SEC,
                V6_PROTECTED_ED448_PUB,
                "secret",
                "",
                V6_PROTECTED_ED448_FPR,
            ),
            (
                "protected-signsub",
                V6_SIGNSUB_PROTECTED_SEC,
                V6_SIGNSUB_PROTECTED_PUB,
                "secret",
                "",
                V6_SIGNSUB_PROTECTED_FPR,
            ),
        ];

        for (label, secret, public, password, options, anchor) in cases {
            let key = hex(secret);
            let pub_key = hex(public);
            let anchors = format!("ARRAY['{anchor}']");

            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                       '{password}', '{options}', {V6_T0}), decode('{pub_key}', 'hex'), \
                       {verify_at}, {anchors}) = '{payload}'::text"
                )),
                "{label}: inline text signing/verification failed"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_bytea(pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                       decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}), \
                       decode('{pub_key}', 'hex'), {verify_at}, {anchors}) = \
                       decode('{payload_hex}', 'hex')"
                )),
                "{label}: inline bytea signing/verification failed"
            );

            // V6 signatures are salted and therefore non-deterministic; both
            // fresh signatures must verify independently.
            assert!(
                query_bool(&format!(
                    "WITH s AS ( \
                       SELECT pgp_sign_detached('{payload}'::text, decode('{key}', 'hex'), \
                                '{password}', '{options}', {V6_T0}) AS a, \
                              pgp_sign_detached('{payload}'::text, decode('{key}', 'hex'), \
                                '{password}', '{options}', {V6_T0}) AS b) \
                     SELECT a <> b \
                        AND pgp_verify_detached('{payload}'::text, a, decode('{pub_key}', 'hex'), \
                              {verify_at}, {anchors}) \
                        AND pgp_verify_detached('{payload}'::text, b, decode('{pub_key}', 'hex'), \
                              {verify_at}, {anchors}) FROM s"
                )),
                "{label}: detached text signing/verification failed"
            );
            assert!(
                query_bool(&format!(
                    "WITH s AS ( \
                       SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                                decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}) AS a, \
                              pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                                decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}) AS b) \
                     SELECT a <> b \
                        AND pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), a, \
                              decode('{pub_key}', 'hex'), {verify_at}, {anchors}) \
                        AND pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), b, \
                              decode('{pub_key}', 'hex'), {verify_at}, {anchors}) FROM s"
                )),
                "{label}: detached bytea signing/verification failed"
            );
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_options_and_ed448_digests() {
        let payload = "v6 digest selection";
        let payload_hex = hex(payload.as_bytes());
        let verify_at = "(now() + interval '1 hour')";
        let ed25519_key = hex(V6_ED25519_SEC);
        let ed25519_pub = hex(V6_ED25519_PUB);
        let ed448_key = hex(V6_ED448_SEC);
        let ed448_pub = hex(V6_ED448_PUB);
        let ed25519_anchors = format!("ARRAY['{V6_ED25519_FPR}']");
        let ed448_anchors = format!("ARRAY['{V6_ED448_FPR}']");

        for options in [
            "digest-algo=sha256",
            "digest-algo=sha384",
            "digest-algo=sha512",
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{ed25519_key}', 'hex'), \
                       '', '{options}', {V6_T0}), decode('{ed25519_pub}', 'hex'), \
                       {verify_at}, {ed25519_anchors}) = '{payload}'::text"
                )),
                "inline {options}"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), \
                       pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                         decode('{ed25519_key}', 'hex'), '', '{options}', {V6_T0}), \
                       decode('{ed25519_pub}', 'hex'), {verify_at}, {ed25519_anchors})"
                )),
                "detached {options}"
            );
        }

        for options in ["", "digest-algo=sha512"] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{ed448_key}', 'hex'), \
                       '', '{options}', {V6_T0}), decode('{ed448_pub}', 'hex'), \
                       {verify_at}, {ed448_anchors}) = '{payload}'::text"
                )),
                "Ed448 inline options '{options}'"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_detached('{payload}'::text, \
                       pgp_sign_detached('{payload}'::text, \
                         decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0}), \
                       decode('{ed448_pub}', 'hex'), {verify_at}, {ed448_anchors})"
                )),
                "Ed448 detached options '{options}'"
            );
        }

        for digest in ["sha256", "sha384"] {
            let options = format!("digest-algo={digest}");
            let message = format!("Digest algorithm \"{digest}\" is too weak for Ed448");
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{ed448_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{ed448_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "22023", &message);
            }
        }

        for (options, code, message) in [
            (
                "text-mode=1",
                "22023",
                "Unknown signing option \"text-mode\"",
            ),
            (
                "digest-algo=sha1",
                "22023",
                "Unsupported digest algorithm \"sha1\"",
            ),
            ("digest-algo", "22023", "Malformed signing options"),
        ] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{ed25519_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed25519_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, code, message);
            }
        }

        for statement in [
            format!(
                "SELECT pgp_sign('x'::text, decode('{ed25519_key}', 'hex'), '', '', \
                 timestamptz 'infinity')"
            ),
            format!(
                "SELECT pgp_sign_detached('x'::text, decode('{ed25519_key}', 'hex'), '', '', \
                 timestamptz 'infinity')"
            ),
        ] {
            expect_sql_error(&statement, "22023", "Invalid lifecycle time");
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_lifecycle_and_version_errors() {
        let payload = "v6 lifecycle signing";
        let payload_hex = hex(payload.as_bytes());
        let key = hex(V6_ED25519_SEC);
        let expired_key = hex(V6_EXPIRED_KEY_SEC);
        let revoked_key = hex(V6_REVOKED_KEY_SEC);
        let no_self_key = hex(V6_NO_SELF_SEC);
        let designated_key = hex(V6_DESIGNATED_SEC);
        let foreign_key = hex(V6_FOREIGN_SEC);

        // Creation time itself is valid; one second before is not.
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), '', '', \
             {V6_T0}) IS NOT NULL"
        )));
        for at in [
            format!("{V6_T0} - interval '1 second'"),
            "timestamptz '2025-12-31 23:59:59+00'".to_owned(),
        ] {
            for statement in [
                format!("SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), '', '', {at})"),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{key}', 'hex'), '', '', {at})"
                ),
            ] {
                expect_sql_error(&statement, "39000", "Key is not yet valid");
            }
        }

        // Expiry and revocation take effect at their exact boundary.
        let before_expiry = format!("{V6_T0} + interval '1 hour'");
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{expired_key}', 'hex'), '', '', \
             {before_expiry}) IS NOT NULL"
        )));
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{expired_key}', 'hex'), '', '', \
                 {V6_KEY_EXPIRES})"
            ),
            format!(
                "SELECT pgp_sign_detached('{payload}'::text, decode('{expired_key}', 'hex'), \
                 '', '', {V6_KEY_EXPIRES})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has expired");
        }

        let before_revocation = format!("{V6_REVOKED_AT} - interval '1 second'");
        assert!(query_bool(&format!(
            "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), decode('{revoked_key}', 'hex'), \
             '', '', {before_revocation}) IS NOT NULL"
        )));
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{revoked_key}', 'hex'), \
                 '', '', {V6_REVOKED_AT})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{revoked_key}', 'hex'), '', '', {V6_REVOKED_AT})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }

        // No active self-signature and unsupported revocations fail closed.
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{no_self_key}', 'hex'), \
                 '', '', {V6_T0})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{no_self_key}', 'hex'), '', '', {V6_T0})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has no valid self-signature");
        }
        for key_hex in [&designated_key, &foreign_key] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{key_hex}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{key_hex}', 'hex'), \
                     '', '', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "39000", "Unsupported revocation mechanism");
            }
        }

        // V5 keys and mixed V4/V6 keyrings are rejected explicitly.
        let v5 = hex(&minimal_v6_key(5, 27, &[0u8; 32]));
        let mut mixed = ED25519_SUB_SEC.to_vec();
        mixed.extend_from_slice(V6_ED25519_SEC);
        let mixed = hex(&mixed);
        for (bad_key, message) in [
            (&v5, "Only V4 and V6 key packets are supported"),
            (&mixed, "Cannot mix V4 and V6 keys in one keyring"),
        ] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{bad_key}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{bad_key}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{bad_key}', 'hex'), '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{bad_key}', 'hex'), '', '', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "39000", message);
            }
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_passwords_protection_and_v4_only_bindings() {
        let payload = "v6 protected signing";
        let payload_hex = hex(payload.as_bytes());
        let protected = [
            (
                "protected-ed25519",
                hex(V6_PROTECTED_SEC),
                hex(V6_PROTECTED_PUB),
            ),
            (
                "protected-ed448",
                hex(V6_PROTECTED_ED448_SEC),
                hex(V6_PROTECTED_ED448_PUB),
            ),
            (
                "protected-signsub",
                hex(V6_SIGNSUB_PROTECTED_SEC),
                hex(V6_SIGNSUB_PROTECTED_PUB),
            ),
        ];

        for (label, key, public) in &protected {
            for password in ["", "wrong-password"] {
                for (statement, message) in [
                    (
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        if password.is_empty() {
                            "Need password for secret key"
                        } else {
                            "Wrong password for secret key"
                        },
                    ),
                    (
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                        if password.is_empty() {
                            "Need password for secret key"
                        } else {
                            "Wrong password for secret key"
                        },
                    ),
                ] {
                    expect_sql_error(&statement, "39000", message);
                }
            }
            // Correct password signs; the unprotected path ignores unrelated
            // password text and an unrelated password on public keys is moot.
            assert!(query_bool(&format!(
                "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 'secret', '', {V6_T0}), decode('{public}', 'hex'), \
                 (now() + interval '1 hour'), ARRAY['{}']) = '{payload}'::text",
                match *label {
                    "protected-ed25519" => V6_PROTECTED_FPR,
                    "protected-ed448" => V6_PROTECTED_ED448_FPR,
                    _ => V6_SIGNSUB_PROTECTED_FPR,
                }
            )));
        }

        // An unprotected V6 key ignores supplied password text.
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{}', 'hex'), 'unused', '', \
             {V6_T0}) IS NOT NULL",
            hex(V6_ED25519_SEC)
        )));

        // Public keys, multiple key blocks and malformed protection headers.
        let public = hex(V6_ED25519_PUB);
        for (statement, code, message) in [
            (
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{public}', 'hex'), '', '', \
                     {V6_T0})"
                ),
                "39000",
                "Cannot sign with public key",
            ),
            (
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{public}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                "39000",
                "Cannot sign with public key",
            ),
        ] {
            expect_sql_error(&statement, code, message);
        }
        let mut multiple = V6_ED25519_SEC.to_vec();
        multiple.extend_from_slice(V6_PROTECTED_SEC);
        let multiple = hex(&multiple);
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{multiple}', 'hex'), \
                 'secret', '', {V6_T0})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{multiple}', 'hex'), 'secret', '', {V6_T0})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Several key blocks given");
        }

        for (_fixture, secret) in [
            ("ed25519", V6_PROTECTED_SEC),
            ("ed448", V6_PROTECTED_ED448_SEC),
        ] {
            let tampered = [
                (
                    "usage",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len], 0xfd);
                        body[public_len] = 0xff;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "cipher",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 2], 9);
                        body[public_len + 2] = 6;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "aead",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 3], 2);
                        body[public_len + 3] = 99;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "outer-length",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 1] -= 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-length",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 4] += 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-type",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 5], 4);
                        body[public_len + 5] = 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-t",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 22] = 0;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-p",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 23] = 33;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-m",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 24] = 22;
                    }),
                    "Corrupt key packet",
                ),
            ];
            for (_label, key, message) in tampered {
                let key = hex(&key);
                for password in ["", "wrong", "secret"] {
                    for statement in [
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                    ] {
                        expect_sql_error(&statement, "39000", message);
                    }
                }
            }

            // Corrupting the AEAD nonce or ciphertext reaches unlock checks:
            // empty passwords report the missing-password error and any
            // supplied wrong password reports WrongPassword.
            for key in [
                rewrite_first_v6_secret_packet(secret, |body, public_len| {
                    body[public_len + 25] ^= 1;
                }),
                rewrite_first_v6_secret_packet(secret, |body, public_len| {
                    body[public_len + 40] ^= 1;
                }),
            ] {
                let key = hex(&key);
                for password in ["", "wrong", "secret"] {
                    let message = if password.is_empty() {
                        "Need password for secret key"
                    } else {
                        "Wrong password for secret key"
                    };
                    for statement in [
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                    ] {
                        expect_sql_error(&statement, "39000", message);
                    }
                }
            }
        }

        // The lifecycle-blind SQL 2.1 signing functions remain V4-only and
        // reject V6 keys even in the default 2.4 installation.
        let v6_key = hex(V6_ED25519_SEC);
        let frozen_calls = [
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'))"),
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '')"),
            format!(
                "pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), \
                 '', '')"
            ),
        ];
        for call in frozen_calls {
            expect_sql_error(&format!("SELECT {call}"), "39000", "Corrupt key packet");
        }

        // STRICT: NULL in any argument yields NULL through the unified
        // lifecycle-aware signing overloads.
        let key = hex(V6_ED25519_SEC);
        let payload_hex = hex(payload.as_bytes());
        for statement in [
            format!("SELECT pgp_sign(NULL::text, decode('{key}', 'hex'), '', '', {V6_T0}) IS NULL"),
            format!("SELECT pgp_sign('{payload}'::text, NULL::bytea, '', '', {V6_T0}) IS NULL"),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 NULL::text, '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 '', NULL::text, {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 '', '', NULL::timestamptz) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_bytea(NULL::bytea, decode('{key}', 'hex'), \
                 '', '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_detached(NULL::text, decode('{key}', 'hex'), \
                 '', '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{key}', 'hex'), '', '', {V6_T0}) IS NOT NULL"
            ),
        ] {
            assert!(query_bool(&statement), "{statement}");
        }
    }

    #[pg_test]
    fn pgp_sign_error_sqlstates() {
        for options in ["text-mode=1", "digest-algo=sha1", "digest-algo"] {
            for function in ["pgp_sign", "pgp_sign_detached"] {
                let option_error = format!(
                    "DO $do$ BEGIN \
                       PERFORM {function}('x'::text, decode('{}', 'hex'), '', '{}'); \
                       RAISE EXCEPTION 'expected an invalid-parameter error'; \
                     EXCEPTION WHEN invalid_parameter_value THEN NULL; END $do$",
                    hex(ED25519_SUB_SEC),
                    options,
                );
                Spi::run(&option_error).unwrap_or_else(|err| {
                    panic!("{function} option error {options} has SQLSTATE 22023: {err}")
                });
            }
        }

        let operational = [
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ED25519_CERTONLY_SEC),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(DSA_VERIFY_SEC),
            ),
            format!(
                "PERFORM pgp_verify_bytea(decode('00', 'hex'), decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ROGUE_SUBKEY_SEC),
            ),
            format!(
                "PERFORM pgp_sign_detached('x'::text, decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_verify_detached('x'::text, decode('00', 'hex'), \
                                             decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
        ];
        for statement in operational {
            let key_error = format!(
                "DO $do$ BEGIN \
                   {statement} \
                   RAISE EXCEPTION 'expected an operational error'; \
                 EXCEPTION WHEN external_routine_invocation_exception THEN NULL; END $do$"
            );
            Spi::run(&key_error)
                .unwrap_or_else(|err| panic!("key error has SQLSTATE 39000: {err}"));
        }
    }
