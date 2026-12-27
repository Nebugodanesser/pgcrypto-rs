// SQL-level tests (verify v6). Included into `mod tests` in src/lib.rs.

    // -- pgp_verify() unified V4/V6 overloads (SQL 2.4) ---------------------

    #[pg_test]
    fn pgp_verify_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_verify",
                "bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_unified_at_wrapper",
            ),
            (
                "pgp_verify_bytea",
                "bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_bytea_unified_at_wrapper",
            ),
            (
                "pgp_verify_detached",
                "text, bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_detached_unified_at_wrapper",
            ),
            (
                "pgp_verify_detached_bytea",
                "bytea, bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_detached_bytea_unified_at_wrapper",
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
        // The lifecycle-blind SQL 2.1 verification functions stay V4-only;
        // there is no lifecycle-blind V6 API and no parallel _v6 family.
        for (proname, arguments, expected) in [
            ("pgp_verify", "bytea, bytea", "pgp_verify_wrapper"),
            (
                "pgp_verify_bytea",
                "bytea, bytea",
                "pgp_verify_bytea_wrapper",
            ),
            (
                "pgp_verify_detached",
                "text, bytea, bytea",
                "pgp_verify_detached_wrapper",
            ),
            (
                "pgp_verify_detached_bytea",
                "bytea, bytea, bytea",
                "pgp_verify_detached_bytea_wrapper",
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
               AND proname LIKE 'pgp\\_verify%' \
               AND (prosrc LIKE '%unified%' OR prosrc LIKE '%_v6%') \
               AND proname NOT IN ('pgp_verify', 'pgp_verify_bytea', \
                                   'pgp_verify_detached', 'pgp_verify_detached_bytea')"
        ));
        assert!(query_bool(
            "SELECT count(*) = 4 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_verify', 'pgp_verify_bytea', \
                               'pgp_verify_detached', 'pgp_verify_detached_bytea') \
               AND prosrc LIKE '%_unified_at_wrapper'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL AND provolatile = 'i' \
                             AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_verify', 'pgp_verify_bytea', \
                               'pgp_verify_detached', 'pgp_verify_detached_bytea')"
        ));
    }

    #[pg_test]
    fn pgp_verify_unified_v6_signed_messages_fixtures() {
        let payload_hex = hex(V6_PAYLOAD);
        for (message, key, anchor) in [
            (V6_SIGNED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_SIGNED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
            (V6_SIGNED_ED448, V6_ED448_PUB, V6_ED448_FPR),
            (V6_SIGNED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
            (V6_SIGNED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
        ] {
            let anchors = format!("ARRAY['{anchor}']");
            assert!(query_bool(&format!(
                "{} = decode('{payload_hex}', 'hex')",
                timeline_verify_bytea(message, key, V6_T0, &anchors)
            )));
            assert!(query_bool(&format!(
                "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
                timeline_verify_text(message, key, V6_T0, &anchors)
            )));
        }

        // RFC 9580 Appendix A.7 inline-signed message with the A.3
        // certificate and its 64-hex primary fingerprint.
        let a3 = v6_dearmor(V6_RFC_A3);
        let a7 = v6_dearmor(V6_RFC_A7);
        let rfc_anchors = format!("ARRAY['{V6_RFC_A3_FPR}']");
        let rfc_payload_hex = hex(V6_RFC_A7_PAYLOAD);
        let at = "to_timestamp(1700000000)";
        assert!(query_bool(&format!(
            "{} = decode('{rfc_payload_hex}', 'hex')",
            timeline_verify_bytea(&a7, &a3, at, &rfc_anchors)
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{rfc_payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(&a7, &a3, at, &rfc_anchors)
        )));
        expect_sql_error(
            &timeline_verify_bytea(&a7, &a3, at, &format!("ARRAY['{V6_RFC_A3_SUB_FPR}']")),
            "39000",
            "Key is not trusted",
        );

        // Whitespace and letter case in 64-hex anchors are ignored.
        let padded = format!("ARRAY['  {}  ']", V6_ED25519_FPR.to_ascii_lowercase());
        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(V6_SIGNED_ED25519, V6_ED25519_PUB, V6_T0, &padded)
        )));

        // Tampering with the inline payload is rejected.
        let mut tampered = V6_SIGNED_ED25519.to_vec();
        let pos = tampered
            .windows(V6_PAYLOAD.len())
            .position(|window| window == V6_PAYLOAD)
            .expect("v6 payload in message");
        tampered[pos] ^= 1;
        expect_sql_error(
            &timeline_verify_bytea(
                &tampered,
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Signature verification failed",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_detached_fixtures() {
        for (signature, key, anchor) in [
            (V6_DETACHED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
            (V6_DETACHED_ED448, V6_ED448_PUB, V6_ED448_FPR),
            (V6_DETACHED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
            (V6_DETACHED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_SHA3_512, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_DIRECT, V6_DIRECT_PUB, V6_DIRECT_FPR),
            (V6_DETACHED_KEYID, V6_ED25519_PUB, V6_ED25519_FPR),
        ] {
            let anchors = format!("ARRAY['{anchor}']");
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD, signature, key, V6_T0, &anchors,
            )));
            assert!(query_bool(&timeline_verify_detached_text(
                V6_PAYLOAD, signature, key, V6_T0, &anchors,
            )));
            assert!(query_bool(&negate_select(timeline_verify_detached(
                b"different payload\n",
                signature,
                key,
                V6_T0,
                &anchors,
            ))));
            assert!(query_bool(&negate_select(timeline_verify_detached_text(
                b"different payload\n",
                signature,
                key,
                V6_T0,
                &anchors,
            ))));
        }

        // A trust anchor only trusts keys in its keyring: an unrelated V6
        // primary yields false for a detached signature.
        assert!(query_bool(&negate_select(timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_ED25519,
            V6_DIRECT_PUB,
            V6_T0,
            &format!("ARRAY['{V6_DIRECT_FPR}']"),
        ))));
        // A certify-only primary signature fails the signing capability check.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_NOSIGN,
                V6_SIGNSUB_PUB,
                V6_T0,
                &format!("ARRAY['{V6_SIGNSUB_FPR}']"),
            ),
            "39000",
            "Key is not valid for signing",
        );
        // Malformed signatures and messages surface as malformed errors once
        // version-matched anchors are valid.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                b"not a signature",
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Malformed signed message",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                b"not a message",
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Malformed signed message",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_lifecycle_and_trust_policy() {
        let ed25519 = format!("ARRAY['{V6_ED25519_FPR}']");
        let sha384 = format!("ARRAY['{V6_SHA384_FPR}']");

        // Signature creation and expiration boundaries.
        for at in [V6_T0, "timestamptz '2026-01-01 00:59:59+00'"] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    V6_DETACHED_FUTURE,
                    V6_ED25519_PUB,
                    at,
                    &ed25519,
                ),
                "39000",
                "Signature is not yet valid",
            );
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                at,
                &ed25519,
            )));
            expect_sql_error(
                &timeline_verify_bytea(V6_SIGNED_FUTURE, V6_ED25519_PUB, at, &ed25519),
                "39000",
                "Signature is not yet valid",
            );
            assert!(query_bool(&format!(
                "{} = decode('{}', 'hex')",
                timeline_verify_bytea(V6_SIGNED_EXPIRING, V6_ED25519_PUB, at, &ed25519,),
                hex(V6_PAYLOAD),
            )));
        }
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_FUTURE,
            V6_ED25519_PUB,
            V6_SIGNED_AT,
            &ed25519,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                V6_SIGNED_AT,
                &ed25519,
            ),
            "39000",
            "Signature has expired",
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_EXPIRING, V6_ED25519_PUB, V6_SIGNED_AT, &ed25519),
            "39000",
            "Signature has expired",
        );

        // Future direct-key self-signature: key invalid at T0, valid later.
        let no_self = format!("ARRAY['{V6_NO_SELF_FPR}']");
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_NO_SELF,
                V6_NO_SELF_PUB,
                V6_T0,
                &no_self,
            ),
            "39000",
            "Key has no valid self-signature",
        );
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_NO_SELF,
            V6_NO_SELF_PUB,
            V6_SIGNED_AT,
            &no_self,
        )));

        // Expired and revoked primary keys fail closed at the boundary.
        let expired = format!("ARRAY['{V6_EXPIRED_KEY_FPR}']");
        let before_expiry = format!("{V6_KEY_EXPIRES} - interval '1 second'");
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_EXPIRED_KEY,
            V6_EXPIRED_KEY_PUB,
            &before_expiry,
            &expired,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRED_KEY,
                V6_EXPIRED_KEY_PUB,
                V6_KEY_EXPIRES,
                &expired,
            ),
            "39000",
            "Key has expired",
        );

        let revoked = format!("ARRAY['{V6_REVOKED_KEY_FPR}']");
        let before_revocation = format!("{V6_REVOKED_AT} - interval '1 second'");
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_REVOKED_KEY,
            V6_REVOKED_KEY_PUB,
            &before_revocation,
            &revoked,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_REVOKED_KEY,
                V6_REVOKED_KEY_PUB,
                V6_REVOKED_AT,
                &revoked,
            ),
            "39000",
            "Key has been revoked",
        );

        // A revoked subkey does not invalidate a signature by the primary.
        let revoked_sub = format!("ARRAY['{V6_REVOKED_SUB_FPR}']");
        for at in [V6_T0, V6_REVOKED_AT] {
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_REVOKED_SUBKEY,
                V6_REVOKED_SUB_PUB,
                at,
                &revoked_sub,
            )));
        }

        // Unsupported V6 revocation mechanisms fail closed when trusted;
        // untrusted keys still report trust first (2.2 policy ordering).
        for (signature, key, primary) in [
            (V6_DETACHED_DESIGNATED, V6_DESIGNATED_PUB, V6_DESIGNATED_FPR),
            (V6_DETACHED_FOREIGN, V6_FOREIGN_PUB, V6_FOREIGN_FPR),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    signature,
                    key,
                    V6_T0,
                    &format!("ARRAY['{primary}']"),
                ),
                "39000",
                "Unsupported revocation mechanism",
            );
            expect_sql_error(
                &timeline_verify_detached(V6_PAYLOAD, signature, key, V6_T0, "ARRAY[]::text[]"),
                "39000",
                "Key is not trusted",
            );
        }

        // Empty or subkey anchors never establish primary-key trust.
        for anchors in [
            "ARRAY[]::text[]".to_owned(),
            format!("ARRAY['{V6_ED25519_SUB_FPR}']"),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    V6_DETACHED_ED25519,
                    V6_ED25519_PUB,
                    V6_T0,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
        }

        // SHA-384 fixture has no signature expiration.
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_SHA384,
            V6_SHA384_PUB,
            "timestamptz '2026-01-02 00:00:00+00'",
            &sha384,
        )));

        // Non-finite lifecycle time is rejected as an invalid parameter.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                V6_ED25519_PUB,
                "timestamptz 'infinity'",
                &ed25519,
            ),
            "22023",
            "Invalid lifecycle time",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_anchor_widths_and_error_precedence() {
        let v6_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let v4_payload = b"lifecycle payload lifecycle-control\n";

        // Anchor width follows the detected key version.
        let v4_message_statement = timeline_verify_bytea(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v6_anchor,
        );
        let v4_detached_statement = timeline_verify_detached(
            v4_payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v6_anchor,
        );
        expect_sql_error(
            &v4_message_statement,
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &v4_detached_statement,
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_ED25519, V6_ED25519_PUB, V6_T0, &v4_anchor),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                V6_ED25519_PUB,
                V6_T0,
                &v4_anchor,
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );

        // Malformed anchors are reported before corrupt-key/message/signature
        // errors for both V6 and V4/unknown inputs.
        for (anchor, displayed) in [
            ("ARRAY['not-a-fingerprint']", "not-a-fingerprint"),
            ("ARRAY['']", ""),
            ("ARRAY[NULL::text]", ""),
        ] {
            for key in [V6_ED25519_PUB, LIFECYCLE_CONTROL_PUB, &b"not a key"[..]] {
                expect_sql_error(
                    &timeline_verify_detached(b"not data", b"not a signature", key, V6_T0, anchor),
                    "22023",
                    &format!("Malformed trust anchor \"{displayed}\""),
                );
                expect_sql_error(
                    &timeline_verify_bytea(b"not a message", key, V6_T0, anchor),
                    "22023",
                    &format!("Malformed trust anchor \"{displayed}\""),
                );
            }
        }

        // Valid anchors then surface key, message and signature errors.
        // Unknown key input keeps the strict 40-hex V4 anchor width.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                b"not a key",
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Corrupt key packet",
        );
        // A truncated V6 key no longer parses as V6, so its profile is unknown
        // and the strict 40-hex V4 anchor width applies before the key error.
        expect_sql_error(
            &timeline_verify_bytea(
                V6_SIGNED_ED25519,
                &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1],
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                V6_SIGNED_ED25519,
                &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1],
                V6_T0,
                &v6_anchor,
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );

        // V5 keys and mixed V4/V6 keyrings validate anchor syntax first, then
        // reject the key version explicitly.
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        let mut mixed = LIFECYCLE_CONTROL_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        for (key, message) in [
            (&v5, "Only V4 and V6 key packets are supported"),
            (&mixed, "Cannot mix V4 and V6 keys in one keyring"),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    b"not data",
                    b"not a signature",
                    key,
                    V6_T0,
                    "ARRAY['bad']",
                ),
                "22023",
                "Malformed trust anchor \"bad\"",
            );
            expect_sql_error(
                &timeline_verify_bytea(b"not a message", key, V6_T0, "ARRAY['bad']"),
                "22023",
                "Malformed trust anchor \"bad\"",
            );
            for anchors in [&v4_anchor, &v6_anchor] {
                expect_sql_error(
                    &timeline_verify_detached(b"not data", b"not a signature", key, V6_T0, anchors),
                    "39000",
                    message,
                );
                expect_sql_error(
                    &timeline_verify_bytea(b"not a message", key, V6_T0, anchors),
                    "39000",
                    message,
                );
            }
        }
    }

    #[pg_test]
    fn pgp_verify_unified_version_matching_and_v4_parity() {
        let v6_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let v4_payload = b"lifecycle payload lifecycle-control\n";

        // A V6 signature cannot verify against a V4 key and vice versa.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                LIFECYCLE_CONTROL_PUB,
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_ED25519, LIFECYCLE_CONTROL_PUB, V6_T0, &v4_anchor),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                V6_ED25519_PUB,
                LIFECYCLE_SIGNED_AT,
                &v6_anchor,
            ),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                V6_ED25519_PUB,
                LIFECYCLE_SIGNED_AT,
                &v6_anchor,
            ),
            "39000",
            "Unsupported signature",
        );

        // Unified dispatch preserves V4 verification and lifecycle policy.
        let payload_hex = hex(v4_payload);
        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &v4_anchor,
            )
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &v4_anchor,
            )
        )));
        assert!(query_bool(&timeline_verify_detached(
            v4_payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v4_anchor,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &v4_anchor,
            ),
            "39000",
            "Signature is not yet valid",
        );
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                "ARRAY[]::text[]",
            ),
            "39000",
            "Key is not trusted",
        );

        // The lifecycle-blind SQL 2.1 verification functions remain V4-only.
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_SIGNED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_detached_bytea(decode('{}', 'hex'), \
                 decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_PAYLOAD),
                hex(V6_DETACHED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
                 decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_PAYLOAD),
                hex(V6_DETACHED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_keyrings_duplicates_and_strict_nulls() {
        let ed25519 = format!("ARRAY['{V6_ED25519_FPR}']");
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_ED25519,
            &keyring,
            V6_T0,
            &ed25519,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                &keyring,
                V6_T0,
                "ARRAY[]::text[]",
            ),
            "39000",
            "Key is not trusted",
        );

        let mut duplicate = V6_ED25519_PUB.to_vec();
        duplicate.extend_from_slice(V6_ED25519_PUB);
        expect_sql_error(
            &timeline_verify_detached(V6_PAYLOAD, V6_DETACHED_ED25519, &duplicate, V6_T0, &ed25519),
            "39000",
            "Several key blocks given",
        );

        // STRICT: NULL in any argument yields NULL through the unified
        // lifecycle-aware verification overloads.
        let message = hex(V6_SIGNED_ED25519);
        let signature = hex(V6_DETACHED_ED25519);
        let key = hex(V6_ED25519_PUB);
        let payload = hex(V6_PAYLOAD);
        for statement in [
            format!(
                "SELECT pgp_verify(NULL::bytea, decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), NULL::bytea, {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 NULL::timestamptz, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 {V6_T0}, NULL::text[]) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_bytea(NULL::bytea, decode('{key}', 'hex'), \
                 {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_detached(NULL::text, decode('{signature}', 'hex'), \
                 decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_detached_bytea(decode('{payload}', 'hex'), \
                 NULL::bytea, decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
        ] {
            assert!(query_bool(&statement), "{statement}");
        }
    }
