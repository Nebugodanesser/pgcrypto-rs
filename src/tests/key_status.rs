// SQL-level tests (key status). Included into `mod tests` in src/lib.rs.

    // -- pgp_key_status() introspection (SQL 2.3) ---------------------------

    fn status_rows_sql(key: &[u8], at_time: &str, anchors: &str) -> String {
        format!(
            "SELECT coalesce(string_agg(concat_ws('|', \
                 fingerprint, key_id, primary_fingerprint, \
                 is_subkey::text, can_certify::text, can_sign::text, \
                 can_encrypt::text, can_authenticate::text, \
                 extract(epoch FROM created_at)::bigint::text, \
                 coalesce(extract(epoch FROM expires_at)::bigint::text, 'NULL'), \
                 coalesce(extract(epoch FROM revoked_at)::bigint::text, 'NULL'), \
                 trusted::text, valid::text, status, coalesce(reason, 'NULL')), \
                 E'\\n' ORDER BY fingerprint), '') \
             FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors})",
            hex(key),
        )
    }

    fn status_rows(key: &[u8], at_time: &str, anchors: &str) -> String {
        query_text(&status_rows_sql(key, at_time, anchors))
    }

    #[pg_test]
    fn pgp_key_status_catalog_matches_api() {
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
        // The public SQL signature uses positional inputs and named OUT
        // columns, like the frozen 2.0/2.1/2.2 APIs.
        assert!(query_bool(
            "SELECT proargnames IS NOT NULL AND proargmodes = \
                    ARRAY['i','i','i','t','t','t','t','t','t','t','t','t','t','t','t','t','t','t']::\"char\"[] \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
    }

    #[pg_test]
    fn pgp_key_status_rows_capabilities_and_trust() {
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor),
            format!(
                "{CONTROL_FPR}|F0834C7C7C189CF7|{CONTROL_FPR}|\
                 false|true|true|false|false|1735689600|NULL|NULL|true|true|valid|NULL"
            )
        );
        // Trust anchors are whitespace-trimmed and case-insensitive; duplicate
        // anchors are harmless. Trust never changes lifecycle validity.
        let padded = format!(
            "ARRAY['  {}  ', '{}']",
            CONTROL_FPR.to_ascii_lowercase(),
            CONTROL_FPR
        );
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &padded),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor)
        );
        assert!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, "ARRAY[]::text[]")
                .contains("|false|true|valid|NULL")
        );
        // A subkey fingerprint never makes the primary key trusted.
        assert_eq!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{EXPIRED_SUBKEY_FPR}']")
            ),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, "ARRAY[]::text[]")
        );
        // Public and secret key blocks both work; secret key material is not
        // exposed in the status rows.
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_SEC, LIFECYCLE_T0, &anchor),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor)
        );
        // Negative and fractional timestamps use floor-to-seconds semantics.
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '1969-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2024-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2025-01-01 00:00:00.000000+00'",
                &anchor
            )
            .contains("|true|true|valid|NULL")
        );
    }

    #[pg_test]
    fn pgp_key_status_expiry_revocation_and_component_rows() {
        let last_valid = "timestamptz '2025-01-01 23:59:59+00'";
        let expired_pub = status_rows(LIFECYCLE_EXPIRED_KEY_PUB, last_valid, "ARRAY[]::text[]");
        assert!(expired_pub.contains(&format!(
            "{EXPIRED_KEY_FPR}|D7ACFF02F4CA3C9F|{EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1735689600|1735776000|NULL|false|true|valid|NULL"
        )));
        let expired = status_rows(
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_KEY_EXPIRES,
            "ARRAY[]::text[]",
        );
        assert!(expired.contains(&format!(
            "{EXPIRED_KEY_FPR}|D7ACFF02F4CA3C9F|{EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1735689600|1735776000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Primary row first, then subkey row; each carries its own capability
        // set and effective expiry boundary.
        let subkeys = status_rows(LIFECYCLE_EXPIRED_SUBKEY_PUB, last_valid, "ARRAY[]::text[]");
        assert_eq!(
            subkeys,
            format!(
                "{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
                 false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL\n\
                 {EXPIRED_SUBKEY_FPR}|D6282482197548FA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
                 true|false|true|false|false|1735689600|1735776000|NULL|false|true|valid|NULL"
            )
        );
        let subkey_expired = status_rows(
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_KEY_EXPIRES,
            "ARRAY[]::text[]",
        );
        assert!(subkey_expired.contains(&format!(
            "{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(subkey_expired.contains(&format!(
            "{EXPIRED_SUBKEY_FPR}|D6282482197548FA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
             true|false|true|false|false|1735689600|1735776000|NULL|\
             false|false|expired|Key has expired"
        )));

        // A future verified revocation is reported in revoked_at, but becomes
        // effective only at the revocation timestamp.
        let revoked_before = status_rows(
            LIFECYCLE_REVOKED_KEY_PUB,
            "timestamptz '2025-01-01 01:59:59+00'",
            "ARRAY[]::text[]",
        );
        assert!(revoked_before.contains(&format!(
            "{REVOKED_KEY_FPR}|101ADF9F6C0004E7|{REVOKED_KEY_FPR}|"
        )));
        assert!(revoked_before.contains("|1735696800|false|true|valid|NULL"));
        let revoked = status_rows(
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(revoked.contains("|1735696800|false|false|revoked|Key has been revoked"));
        assert!(
            status_rows(
                LIFECYCLE_REVOKED_KEY_OLD_PUB,
                LIFECYCLE_REVOKED_AT,
                "ARRAY[]::text[]"
            )
            .contains("|false|true|valid|NULL")
        );

        // Revoking a subkey leaves the primary valid; revoking the primary
        // fails closed for every subkey row and carries the primary boundary.
        let revoked_subkey = status_rows(
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(revoked_subkey.contains(&format!(
            "{REVOKED_SUBKEY_PRIMARY_FPR}|1E727920291496AB|{REVOKED_SUBKEY_PRIMARY_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(revoked_subkey.contains(&format!(
            "{REVOKED_SUBKEY_SUBKEY_FPR}|C49ABE29FF41032A|{REVOKED_SUBKEY_PRIMARY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));

        let cascade_before = status_rows(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            "timestamptz '2025-01-01 01:59:59+00'",
            "ARRAY[]::text[]",
        );
        assert!(cascade_before.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_FPR}|21AAEB6748300DFF|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             false|true|false|false|false|1735689600|NULL|1735696800|\
             false|true|valid|NULL"
        )));
        assert!(cascade_before.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR}|CDAF288CE2D0D1D6|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|true|valid|NULL"
        )));
        let cascade = status_rows(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(cascade.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_FPR}|21AAEB6748300DFF|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             false|true|false|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));
        assert!(cascade.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR}|CDAF288CE2D0D1D6|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));

        // Multiple verified revocations report the earliest timestamp.
        let double = status_rows(
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(double.starts_with(&format!("{DOUBLE_REVOKED_KEY_FPR}|")));
        assert!(double.contains("|1735696800|false|false|revoked|Key has been revoked"));
    }

    #[pg_test]
    fn pgp_key_status_future_uid_unsupported_and_keyring() {
        // A future secondary UID does not hide active primary self-signatures.
        let multi = status_rows(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0, "ARRAY[]::text[]");
        assert!(multi.contains(&format!(
            "{MULTI_UID_FPR}|DC8C1EF6EA4584FD|{MULTI_UID_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(multi.contains(&format!(
            "{MULTI_UID_SUBKEY_FPR}|EEA79F38B534E466|{MULTI_UID_FPR}|\
             true|false|true|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));

        // Revoking a non-primary UID leaves the key valid; a block whose only
        // UID is revoked becomes revoked at the revocation timestamp.
        let uid = status_rows(
            LIFECYCLE_REVOKED_UID_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(uid.contains("|false|true|valid|NULL"));
        let uid_only = status_rows(
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(uid_only.contains("|1735696800|false|false|revoked|Key has been revoked"));

        // Designated revokers fail closed, even when trusted and while the
        // primary key would otherwise be valid.
        let designated = status_rows(
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_SIGNED_AT,
            &format!("ARRAY['{DESIGNATED_REVOKER_FPR}']"),
        );
        assert!(designated.contains(&format!(
            "{DESIGNATED_REVOKER_FPR}|9D4BAD522C9B79C9|{DESIGNATED_REVOKER_FPR}|\
             false|false|false|false|false|1735689600|NULL|NULL|\
             true|false|unsupported_revocation|Unsupported revocation mechanism"
        )));

        // Keyring order is preserved per block, and trust is per primary key.
        let mut keyring = LIFECYCLE_CONTROL_PUB.to_vec();
        keyring.extend_from_slice(LIFECYCLE_EXPIRED_SUBKEY_PUB);
        let ordered = query_text(&format!(
            "SELECT string_agg(fingerprint, ',' ORDER BY rn) FROM (                SELECT fingerprint, row_number() OVER () AS rn                FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_KEY_EXPIRES}, ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}'])              ) rows",
            hex(&keyring),
        ));
        assert_eq!(
            ordered,
            format!("{CONTROL_FPR},{EXPIRED_SUBKEY_PRIMARY_FPR},{EXPIRED_SUBKEY_FPR}")
        );
        let rows = status_rows(
            &keyring,
            LIFECYCLE_KEY_EXPIRES,
            &format!("ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}']"),
        );
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with(&format!("{CONTROL_FPR}|F0834C7C7C189CF7|")));
        assert!(lines[0].contains("|false|true|valid|NULL"));
        assert!(lines[1].starts_with(&format!("{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|")));
        assert!(lines[1].contains("|true|true|valid|NULL"));
        assert!(lines[2].starts_with(&format!("{EXPIRED_SUBKEY_FPR}|D6282482197548FA|")));
        assert!(lines[2].contains("|true|false|expired|Key has expired"));
    }

    #[pg_test]
    fn pgp_key_status_rejects_bad_inputs_and_is_strict() {
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchor})",
                    hex(LIFECYCLE_CONTROL_PUB)
                ),
                "22023",
                "Invalid lifecycle time",
            );
        }
        for (anchors, message) in [
            (
                "ARRAY['not-a-fingerprint']",
                "Malformed trust anchor \"not-a-fingerprint\"",
            ),
            ("ARRAY['  ']", "Malformed trust anchor \"  \""),
            ("ARRAY[NULL]::text[]", "Malformed trust anchor \"\""),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, {anchors})",
                    hex(LIFECYCLE_CONTROL_PUB)
                ),
                "22023",
                message,
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('00', 'hex'), {LIFECYCLE_T0}, {anchor})"
            ),
            "39000",
            "Corrupt key packet",
        );
        // STRICT: NULL in any argument yields an empty result set.
        for statement in [
            format!("SELECT count(*)::text FROM pgp_key_status(NULL, {LIFECYCLE_T0}, {anchor})"),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, {anchor})",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, NULL)",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, NULL)",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
        ] {
            assert_eq!(query_text(&statement), "0");
        }
    }

    #[pg_test]
    fn pgp_key_status_keyring_boundary_soak() {
        const REPEATS: usize = 8;
        let mut keyring = Vec::new();
        for _ in 0..REPEATS {
            keyring.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        }
        for key in [
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_MULTI_UID_PUB,
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        ] {
            keyring.extend_from_slice(key);
        }
        let blob = hex(&keyring);
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        let summary = |at_time: &str| {
            query_text(&format!(
                "SELECT concat_ws('|', \
                     count(*)::text, \
                     count(*) FILTER (WHERE trusted)::text, \
                     count(*) FILTER (WHERE status = 'valid')::text, \
                     count(*) FILTER (WHERE status = 'expired')::text, \
                     count(*) FILTER (WHERE status = 'revoked')::text, \
                     count(*) FILTER (WHERE status = 'unsupported_revocation')::text, \
                     count(*) FILTER (WHERE is_subkey)::text) \
                 FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchor})",
                blob,
            ))
        };
        assert_eq!(summary(LIFECYCLE_T0), "21|8|20|0|0|1|4");
        assert_eq!(summary(LIFECYCLE_KEY_EXPIRES), "21|8|12|2|6|1|4");
        // A trailing malformed block rejects the whole keyring.
        let mut corrupt = LIFECYCLE_CONTROL_PUB.to_vec();
        corrupt
            .extend_from_slice(&LIFECYCLE_EXPIRED_KEY_PUB[..LIFECYCLE_EXPIRED_KEY_PUB.len() - 1]);
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, {anchor})",
                hex(&corrupt)
            ),
            "39000",
            "Corrupt key packet",
        );
    }
