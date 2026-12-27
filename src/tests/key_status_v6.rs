// SQL-level tests (key status v6). Included into `mod tests` in src/lib.rs.

    #[pg_test]
    fn pgp_key_id_unified_catalog_and_v6_fixtures() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || '):' || \
                 provolatile::text || ':' || proisstrict::text || ':' || proparallel::text \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
            ),
            "pgp_key_id(bytea):i:true:s"
        );
        assert!(query_bool(
            "SELECT proargnames IS NULL AND prosrc = 'pgp_key_id_unified_wrapper' \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id_v6'"
        ));

        for (key, expected) in [
            (V6_ED25519_PUB, "EF17768708971326"),
            (V6_ED25519_SEC, "EF17768708971326"),
            (V6_PROTECTED_PUB, "0B45E404BFD180F0"),
            (V6_DIRECT_SEC, "D5CD6C179D09AF6C"),
            (V6_SIGNSUB_PUB, "46AE2BD6DD45F46E"),
            (V6_ED448_SEC, "14679FF4B0E95EFC"),
            (V6_SHA384_PUB, "FBCE3482A635EAFF"),
        ] {
            assert_eq!(key_id_v6_of(key), expected);
        }
        for armored in [V6_RFC_A3, V6_RFC_A4, V6_RFC_A5] {
            assert_eq!(key_id_v6_of(&v6_dearmor(armored)), "12C83F1E706F6308");
        }

        let expect_id_error = |key: &[u8], sqlstate: &str, message: &str| {
            expect_sql_error(
                &format!("SELECT pgp_key_id(decode('{}', 'hex'))", hex(key)),
                sqlstate,
                message,
            )
        };
        // Unified dispatch keeps V4 key-ID behavior and rejects V5 and mixed
        // V4/V6 keyrings explicitly.
        assert_eq!(key_id_v6_of(RSA_PUB), "80D0F0E1A2F8AC9D");
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        expect_id_error(&v5, "39000", "Only V4 and V6 key packets are supported");
        let mut mixed_versions = RSA_PUB.to_vec();
        mixed_versions.extend_from_slice(V6_ED25519_PUB);
        expect_id_error(
            &mixed_versions,
            "39000",
            "Cannot mix V4 and V6 keys in one keyring",
        );
        mixed_versions.clear();
        mixed_versions.extend_from_slice(V6_ED25519_PUB);
        mixed_versions.extend_from_slice(RSA_PUB);
        expect_id_error(
            &mixed_versions,
            "39000",
            "Cannot mix V4 and V6 keys in one keyring",
        );
        expect_id_error(
            &minimal_v6_key(6, 27, &[0u8; 32]),
            "39000",
            "No encryption key found",
        );
        expect_id_error(
            &minimal_v6_key(6, 99, &[0u8; 32]),
            "39000",
            "Unknown public-key encryption algorithm",
        );
        let mut keyring = V6_ED25519_PUB.to_vec();
        keyring.extend_from_slice(V6_DIRECT_PUB);
        expect_id_error(
            &keyring,
            "39000",
            "Several keys given - pgcrypto does not handle keyring",
        );
        expect_id_error(&[0xc1, 2, 3, 0], "39000", "Wrong key or corrupt data");
        expect_id_error(&[0xfc, 1, 0], "39000", "Wrong key or corrupt data");
        assert!(query_bool("SELECT pgp_key_id(NULL) IS NULL"));
    }

    #[pg_test]
    fn pgp_key_status_unified_catalog_matches_api() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
            ),
            "pgp_key_status(bytea, timestamp with time zone, text[]):i:true:s:\
             TABLE(fingerprint text, key_id text, primary_fingerprint text, \
             is_subkey boolean, can_certify boolean, can_sign boolean, \
             can_encrypt boolean, can_authenticate boolean, \
             created_at timestamp with time zone, expires_at timestamp with time zone, \
             revoked_at timestamp with time zone, trusted boolean, valid boolean, \
             status text, reason text)"
        );
        assert!(query_bool(
            "SELECT proargnames IS NOT NULL AND proargmodes = \
                    ARRAY['i','i','i','t','t','t','t','t','t','t','t','t','t','t','t','t','t','t']::\"char\"[] \
                    AND proargnames[1:3] = ARRAY['','','']::text[] \
                    AND proargnames[4:18] = ARRAY[ \
                        'fingerprint','key_id','primary_fingerprint','is_subkey', \
                        'can_certify','can_sign','can_encrypt','can_authenticate', \
                        'created_at','expires_at','revoked_at','trusted','valid', \
                        'status','reason']::text[] \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
        assert!(query_bool(
            "SELECT prosrc = 'pgp_key_status_unified_wrapper' FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status_v6'"
        ));
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_rows_capabilities_and_trust() {
        for (pub_key, sec_key, primary, primary_id, sub, sub_id) in [
            (
                V6_ED25519_PUB,
                V6_ED25519_SEC,
                V6_ED25519_FPR,
                "D5DE8F51FE9FFD82",
                V6_ED25519_SUB_FPR,
                "EF17768708971326",
            ),
            (
                V6_PROTECTED_PUB,
                V6_PROTECTED_SEC,
                V6_PROTECTED_FPR,
                "0A9448FBC447D9FA",
                V6_PROTECTED_SUB_FPR,
                "0B45E404BFD180F0",
            ),
            (
                V6_DIRECT_PUB,
                V6_DIRECT_SEC,
                V6_DIRECT_FPR,
                "6DF312145CD8E95B",
                V6_DIRECT_SUB_FPR,
                "D5CD6C179D09AF6C",
            ),
            (
                V6_ED448_PUB,
                V6_ED448_SEC,
                V6_ED448_FPR,
                "7E28DE22CCEABE90",
                V6_ED448_SUB_FPR,
                "14679FF4B0E95EFC",
            ),
            (
                V6_SHA384_PUB,
                V6_SHA384_SEC,
                V6_SHA384_FPR,
                "3226530229192AD9",
                V6_SHA384_SUB_FPR,
                "FBCE3482A635EAFF",
            ),
        ] {
            let anchor = format!("ARRAY['{primary}']");
            let expected = format!(
                "{primary}|{primary_id}|{primary}|\
                 false|true|true|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
                 {sub}|{sub_id}|{primary}|\
                 true|false|false|true|false|1767225600|NULL|NULL|true|true|valid|NULL"
            );
            assert_eq!(status_rows_v6(pub_key, V6_T0, &anchor), expected);
            assert_eq!(status_rows_v6(sec_key, V6_T0, &anchor), expected);
        }

        // Signing subkey first, then the encryption subkey, in packet order.
        let signsub_anchor = format!("ARRAY['{V6_SIGNSUB_FPR}']");
        let expected_signsub = format!(
            "{V6_SIGNSUB_FPR}|10ED9CF07AA2650D|{V6_SIGNSUB_FPR}|\
             false|true|false|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
             {V6_SIGNSUB_SIGN_FPR}|C83127AEEB89B8DC|{V6_SIGNSUB_FPR}|\
             true|false|true|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
             {V6_SIGNSUB_ENC_FPR}|46AE2BD6DD45F46E|{V6_SIGNSUB_FPR}|\
             true|false|false|true|false|1767225600|NULL|NULL|true|true|valid|NULL"
        );
        assert_eq!(
            status_rows_v6(V6_SIGNSUB_PUB, V6_T0, &signsub_anchor),
            expected_signsub
        );
        assert_eq!(
            status_rows_v6(V6_SIGNSUB_SEC, V6_T0, &signsub_anchor),
            expected_signsub
        );

        // RFC 9580 Appendix A.3 certificate, A.4 secret key and A.5 locked
        // secret key all yield the same lifecycle rows.
        let rfc_anchor = format!("ARRAY['{V6_RFC_A3_FPR}']");
        let expected_rfc = format!(
            "{V6_RFC_A3_FPR}|CB186C4F0609A697|{V6_RFC_A3_FPR}|\
             false|true|true|false|false|1669824483|NULL|NULL|true|true|valid|NULL\n\
             {V6_RFC_A3_SUB_FPR}|12C83F1E706F6308|{V6_RFC_A3_FPR}|\
             true|false|false|true|false|1669824483|NULL|NULL|true|true|valid|NULL"
        );
        for armored in [V6_RFC_A3, V6_RFC_A4, V6_RFC_A5] {
            let key = v6_dearmor(armored);
            assert_eq!(status_rows_v6(&key, V6_T0, &rfc_anchor), expected_rfc);
        }

        // Anchors are whitespace-trimmed, case-insensitive and deduplicated;
        // trust never changes lifecycle validity and subkeys never trust the
        // primary key.
        let anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let direct = status_rows_v6(V6_ED25519_PUB, V6_T0, &anchor);
        let padded = format!(
            "ARRAY['  {}  ', '{}']",
            V6_ED25519_FPR.to_ascii_lowercase(),
            V6_ED25519_FPR
        );
        assert_eq!(status_rows_v6(V6_ED25519_PUB, V6_T0, &padded), direct);
        let untrusted = status_rows_v6(V6_ED25519_PUB, V6_T0, "ARRAY[]::text[]");
        assert!(untrusted.contains("|false|true|valid|NULL"));
        assert!(!untrusted.contains("|true|true|valid|NULL"));
        assert_eq!(
            status_rows_v6(
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_SUB_FPR}']")
            ),
            untrusted
        );
        assert!(
            status_rows_v6(
                V6_ED25519_PUB,
                "timestamptz '2025-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert_eq!(
            status_rows_v6(
                V6_ED25519_PUB,
                "timestamptz '2026-01-01 00:00:00.000000+00'",
                &anchor
            ),
            direct
        );
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_lifecycle_expiry_and_revocation() {
        // A future direct-key self-signature does not count yet.
        let no_self = status_rows_v6(V6_NO_SELF_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            no_self,
            format!(
                "{V6_NO_SELF_FPR}|62996DEC1061DC67|{V6_NO_SELF_FPR}|\
                 false|false|false|false|false|1767225600|NULL|NULL|\
                 false|false|no_valid_self_signature|Key has no valid self-signature\n\
                 {V6_NO_SELF_SUB_FPR}|8E7929A0CC016429|{V6_NO_SELF_FPR}|\
                 true|false|false|true|false|1767225600|NULL|NULL|\
                 false|false|no_valid_self_signature|Key has no valid self-signature"
            )
        );
        assert_eq!(
            status_rows_v6(V6_NO_SELF_SEC, V6_T0, "ARRAY[]::text[]"),
            no_self
        );
        let no_self_later = status_rows_v6(V6_NO_SELF_PUB, V6_SIGNED_AT, "ARRAY[]::text[]");
        assert_eq!(no_self_later.lines().count(), 2);
        assert!(
            no_self_later
                .lines()
                .all(|line| line.contains("|false|true|valid|NULL"))
        );

        // Expired primary: both rows carry the primary expiry boundary and
        // fail closed once it is reached.
        let expired_before = status_rows_v6(V6_EXPIRED_KEY_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            expired_before,
            format!(
                "{V6_EXPIRED_KEY_FPR}|2DFFA7891D79B1F4|{V6_EXPIRED_KEY_FPR}|\
                 false|true|true|false|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL\n\
                 {V6_EXPIRED_KEY_SUB_FPR}|B2E7B0C3AB92B06B|{V6_EXPIRED_KEY_FPR}|\
                 true|false|false|true|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_EXPIRED_KEY_SEC, V6_T0, "ARRAY[]::text[]"),
            expired_before
        );
        let expired = status_rows_v6(V6_EXPIRED_KEY_PUB, V6_KEY_EXPIRES, "ARRAY[]::text[]");
        assert!(expired.contains(&format!(
            "{V6_EXPIRED_KEY_FPR}|2DFFA7891D79B1F4|{V6_EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));
        assert!(expired.contains(&format!(
            "{V6_EXPIRED_KEY_SUB_FPR}|B2E7B0C3AB92B06B|{V6_EXPIRED_KEY_FPR}|\
             true|false|false|true|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Expired subkey leaves the primary valid.
        let sub_before = status_rows_v6(V6_EXPIRED_SUB_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            sub_before,
            format!(
                "{V6_EXPIRED_SUB_FPR}|D943283C8787786B|{V6_EXPIRED_SUB_FPR}|\
                 false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL\n\
                 {V6_EXPIRED_ENC_SUB_FPR}|840A56FAA0ECCA6D|{V6_EXPIRED_SUB_FPR}|\
                 true|false|false|true|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_EXPIRED_SUB_SEC, V6_T0, "ARRAY[]::text[]"),
            sub_before
        );
        let sub_expired = status_rows_v6(V6_EXPIRED_SUB_PUB, V6_KEY_EXPIRES, "ARRAY[]::text[]");
        assert!(sub_expired.contains(&format!(
            "{V6_EXPIRED_SUB_FPR}|D943283C8787786B|{V6_EXPIRED_SUB_FPR}|\
             false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(sub_expired.contains(&format!(
            "{V6_EXPIRED_ENC_SUB_FPR}|840A56FAA0ECCA6D|{V6_EXPIRED_SUB_FPR}|\
             true|false|false|true|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Primary revocation is visible before it takes effect and cascades
        // to all subkey rows at its timestamp.
        let revoked_before = status_rows_v6(V6_REVOKED_KEY_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            revoked_before,
            format!(
                "{V6_REVOKED_KEY_FPR}|3B67B42645EAD141|{V6_REVOKED_KEY_FPR}|\
                 false|true|true|false|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL\n\
                 {V6_REVOKED_KEY_SUB_FPR}|66A0D17092F2E34E|{V6_REVOKED_KEY_FPR}|\
                 true|false|false|true|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_REVOKED_KEY_SEC, V6_T0, "ARRAY[]::text[]"),
            revoked_before
        );
        let revoked = status_rows_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT, "ARRAY[]::text[]");
        assert!(revoked.contains(&format!(
            "{V6_REVOKED_KEY_FPR}|3B67B42645EAD141|{V6_REVOKED_KEY_FPR}|\
             false|true|true|false|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));
        assert!(revoked.contains(&format!(
            "{V6_REVOKED_KEY_SUB_FPR}|66A0D17092F2E34E|{V6_REVOKED_KEY_FPR}|\
             true|false|false|true|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));

        // Revoking a subkey leaves the primary valid.
        let revoked_sub_before = status_rows_v6(V6_REVOKED_SUB_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            revoked_sub_before,
            format!(
                "{V6_REVOKED_SUB_FPR}|B4AD3D7C11E02A89|{V6_REVOKED_SUB_FPR}|\
                 false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL\n\
                 {V6_REVOKED_ENC_SUB_FPR}|02BF6FCF5671BAC8|{V6_REVOKED_SUB_FPR}|\
                 true|false|false|true|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_REVOKED_SUB_SEC, V6_T0, "ARRAY[]::text[]"),
            revoked_sub_before
        );
        let revoked_sub = status_rows_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT, "ARRAY[]::text[]");
        assert!(revoked_sub.contains(&format!(
            "{V6_REVOKED_SUB_FPR}|B4AD3D7C11E02A89|{V6_REVOKED_SUB_FPR}|\
             false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(revoked_sub.contains(&format!(
            "{V6_REVOKED_ENC_SUB_FPR}|02BF6FCF5671BAC8|{V6_REVOKED_SUB_FPR}|\
             true|false|false|true|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_unsupported_revocation_fails_closed() {
        for (pub_key, sec_key, primary, sub) in [
            (
                V6_DESIGNATED_PUB,
                V6_DESIGNATED_SEC,
                V6_DESIGNATED_FPR,
                V6_DESIGNATED_SUB_FPR,
            ),
            (
                V6_FOREIGN_PUB,
                V6_FOREIGN_SEC,
                V6_FOREIGN_FPR,
                V6_FOREIGN_SUB_FPR,
            ),
        ] {
            let anchor = format!("ARRAY['{primary}']");
            for (key, trusted) in [(pub_key, true), (sec_key, true)] {
                let rows = status_rows_v6(key, V6_T0, &anchor);
                let expected = format!(
                    "{primary}|{}|{primary}|\
                     false|false|false|false|false|1767225600|NULL|NULL|\
                     true|false|unsupported_revocation|Unsupported revocation mechanism\n\
                     {sub}|{}|{primary}|\
                     true|false|false|false|false|1767225600|NULL|NULL|\
                     true|false|unsupported_revocation|Unsupported revocation mechanism",
                    &primary[..16],
                    &sub[..16],
                );
                assert_eq!(rows, expected);
                assert!(trusted);
            }
            let untrusted = status_rows_v6(pub_key, V6_T0, "ARRAY[]::text[]");
            assert_eq!(untrusted.lines().count(), 2);
            assert!(untrusted.lines().all(|line| {
                line.contains(
                    "|false|false|unsupported_revocation|Unsupported revocation mechanism",
                )
            }));
            let later = status_rows_v6(pub_key, "timestamptz '2026-02-01 00:00:00+00'", &anchor);
            assert!(
                later
                    .lines()
                    .all(|line| line.contains("|false|unsupported_revocation|"))
            );
        }
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_keyring_and_rejects_bad_inputs() {
        // Keyring order, trust per primary block and unsupported-revocation
        // isolation.
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        keyring.extend_from_slice(V6_SIGNSUB_PUB);
        let anchors = format!("ARRAY['{V6_DIRECT_FPR}', '{V6_SIGNSUB_FPR}']");
        let rows = status_rows_v6(&keyring, V6_T0, &anchors);
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 7);
        let expected = [
            (V6_DIRECT_FPR, "6DF312145CD8E95B", true),
            (V6_DIRECT_SUB_FPR, "D5CD6C179D09AF6C", true),
            (V6_ED25519_FPR, "D5DE8F51FE9FFD82", false),
            (V6_ED25519_SUB_FPR, "EF17768708971326", false),
            (V6_SIGNSUB_FPR, "10ED9CF07AA2650D", true),
            (V6_SIGNSUB_SIGN_FPR, "C83127AEEB89B8DC", true),
            (V6_SIGNSUB_ENC_FPR, "46AE2BD6DD45F46E", true),
        ];
        for (line, (fingerprint, key_id, trusted)) in lines.iter().zip(expected) {
            assert!(line.starts_with(&format!("{fingerprint}|{key_id}|")));
            assert!(line.contains(&format!("|{trusted}|true|valid|NULL")));
        }

        let mut mixed = V6_DESIGNATED_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        let mixed_rows = status_rows_v6(
            &mixed,
            V6_T0,
            &format!("ARRAY['{V6_DESIGNATED_FPR}', '{V6_ED25519_FPR}']"),
        );
        let mixed_lines: Vec<&str> = mixed_rows.lines().collect();
        assert_eq!(mixed_lines.len(), 4);
        assert!(mixed_lines[0].starts_with(&format!("{V6_DESIGNATED_FPR}|")));
        assert!(mixed_lines[0].contains("|true|false|unsupported_revocation|"));
        assert!(mixed_lines[1].starts_with(&format!("{V6_DESIGNATED_SUB_FPR}|")));
        assert!(mixed_lines[1].contains("|true|false|unsupported_revocation|"));
        assert!(mixed_lines[2].starts_with(&format!("{V6_ED25519_FPR}|")));
        assert!(mixed_lines[2].contains("|true|true|valid|NULL"));
        assert!(mixed_lines[3].starts_with(&format!("{V6_ED25519_SUB_FPR}|")));
        assert!(mixed_lines[3].contains("|true|true|valid|NULL"));

        // Lifecycle time errors precede malformed-anchor and key errors,
        // even when the key version would be rejected.
        for (key, anchors) in [
            (V6_ED25519_PUB, format!("ARRAY['{V6_ED25519_FPR}']")),
            (V6_ED25519_PUB, "ARRAY['not-a-fingerprint']".to_owned()),
            (
                minimal_v6_key(5, 27, &[0u8; 32]).as_slice(),
                format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
        ] {
            for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
                expect_sql_error(
                    &format!(
                        "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors})",
                        hex(key)
                    ),
                    "22023",
                    "Invalid lifecycle time",
                );
            }
        }
        let good_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        for (anchors, message) in [
            (
                format!("ARRAY['{CONTROL_FPR}']"),
                format!("Malformed trust anchor \"{CONTROL_FPR}\""),
            ),
            (
                "ARRAY['not-a-fingerprint']".to_owned(),
                "Malformed trust anchor \"not-a-fingerprint\"".to_owned(),
            ),
            (
                format!("ARRAY['{}']", "0".repeat(63)),
                format!("Malformed trust anchor \"{}\"", "0".repeat(63)),
            ),
            (
                format!("ARRAY['{}']", "0".repeat(65)),
                format!("Malformed trust anchor \"{}\"", "0".repeat(65)),
            ),
            (
                format!("ARRAY['G{}']", "0".repeat(63)),
                format!("Malformed trust anchor \"G{}\"", "0".repeat(63)),
            ),
            (
                "ARRAY['  ']".to_owned(),
                "Malformed trust anchor \"  \"".to_owned(),
            ),
            (
                "ARRAY[NULL]::text[]".to_owned(),
                "Malformed trust anchor \"\"".to_owned(),
            ),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(V6_ED25519_PUB)
                ),
                "22023",
                &message,
            );
        }
        // The anchor width is selected from the detected key version: V4
        // rejects 64-hex V6 anchors and V6 rejects 40-hex V4 anchors.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, ARRAY['{V6_ED25519_FPR}'])",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(V6_ED25519_PUB)
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );

        // V5 keys are rejected explicitly, but malformed anchors still take
        // precedence over the key-version error.
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        for anchors in [
            good_anchor.clone(),
            v4_anchor.clone(),
            "ARRAY[]::text[]".to_owned(),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(&v5)
                ),
                "39000",
                "Only V4 and V6 key packets are supported",
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, ARRAY['not-a-fingerprint'])",
                hex(&v5)
            ),
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );

        // Mixed V4/V6 keyrings are rejected as a whole; anchor validation
        // still happens first.
        let mut mixed_versions = V6_ED25519_PUB.to_vec();
        mixed_versions.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        for anchors in [
            good_anchor.clone(),
            v4_anchor.clone(),
            format!("ARRAY['{V6_ED25519_FPR}', '{CONTROL_FPR}']"),
            "ARRAY[]::text[]".to_owned(),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(&mixed_versions)
                ),
                "39000",
                "Cannot mix V4 and V6 keys in one keyring",
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, ARRAY['not-a-fingerprint'])",
                hex(&mixed_versions)
            ),
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );

        let truncated = &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1];
        let mut tampered = V6_ED25519_PUB.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        // Inputs whose version cannot be detected keep the V4 anchor policy;
        // once the anchors are valid the key parser reports the corruption.
        for key in [&[][..], b"not a key".as_slice(), truncated] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                    hex(key)
                ),
                "39000",
                "Corrupt key packet",
            );
        }
        // Framing corruption leaves the version unknown, so a 64-hex anchor
        // is rejected under the V4 anchor policy before key parsing.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {good_anchor})",
                hex(truncated)
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        // A well-framed V6 key reaches the V6 parser and fails closed.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {good_anchor})",
                hex(&tampered)
            ),
            "39000",
            "Corrupt key packet",
        );
        // Anchor width is checked before the V6 key parser rejects a V4
        // anchor.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(&tampered)
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );
        let mut trailing = V6_ED25519_PUB.to_vec();
        trailing.extend_from_slice(&V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1]);
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(&trailing)
            ),
            "39000",
            "Corrupt key packet",
        );

        // STRICT: NULL in any argument yields an empty result set.
        for statement in [
            format!("SELECT count(*)::text FROM pgp_key_status(NULL, {V6_T0}, {good_anchor})"),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, {good_anchor})",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, NULL)",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, NULL)",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('00', 'hex'), {V6_T0}, NULL)"
            ),
        ] {
            assert_eq!(query_text(&statement), "0");
        }
    }
