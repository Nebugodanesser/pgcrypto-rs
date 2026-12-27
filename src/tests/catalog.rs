// SQL-level tests (catalog). Included into `mod tests` in src/lib.rs.

    /// `scripts/gen-legacy-sql.py` derives the 1.3/1.4 install scripts from the
    /// `contrib_catalog_parity` block; this fails if either side has drifted.
    #[test]
    fn sql_scripts_match_the_catalog_parity_block() {
        fn statements(sql: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut current: Option<String> = None;
            for line in sql.lines() {
                if line.starts_with("CREATE ") {
                    current = Some(String::new());
                }
                if let Some(buf) = current.as_mut() {
                    buf.push_str(line);
                    buf.push('\n');
                    if line.trim_end().ends_with(';') {
                        out.push(
                            buf.split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                                .replace("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION"),
                        );
                        current = None;
                    }
                }
            }
            out
        }

        let manifest = env!("CARGO_MANIFEST_DIR");
        let lib_rs = std::fs::read_to_string(format!("{manifest}/src/lib.rs")).unwrap();
        let source_block = |name: &str| {
            let marker = lib_rs
                .find(&format!("name = \"{name}\""))
                .unwrap_or_else(|| panic!("{name} block"));
            let start = lib_rs[..marker].rfind("r#\"").expect("raw string") + 3;
            let end = lib_rs[..marker].rfind("\"#,").expect("\"#,");
            statements(&lib_rs[start..end])
        };
        let block = source_block("contrib_catalog_parity");
        // Frozen 1.3/1.4 are strict V4 and bind all fifteen existing
        // encryption/decryption/key-inspection functions to the old wrappers;
        // only SQL 2.4 uses the unified V4/V6 wrappers.
        let unified_to_legacy = [
            ("'pgp_key_id_unified_wrapper'", "'pgp_key_id_wrapper'"),
            (
                "'pgp_sym_decrypt_unified_wrapper'",
                "'pgp_sym_decrypt_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_options_unified_wrapper'",
                "'pgp_sym_decrypt_options_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_bytea_unified_wrapper'",
                "'pgp_sym_decrypt_bytea_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_bytea_options_unified_wrapper'",
                "'pgp_sym_decrypt_bytea_options_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_unified_wrapper'",
                "'pgp_pub_encrypt_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_options_unified_wrapper'",
                "'pgp_pub_encrypt_options_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_bytea_unified_wrapper'",
                "'pgp_pub_encrypt_bytea_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_bytea_options_unified_wrapper'",
                "'pgp_pub_encrypt_bytea_options_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_unified_wrapper'",
                "'pgp_pub_decrypt_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_password_unified_wrapper'",
                "'pgp_pub_decrypt_password_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_options_unified_wrapper'",
                "'pgp_pub_decrypt_options_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_password_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_password_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_options_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_options_wrapper'",
            ),
        ];
        let frozen_block = block
            .iter()
            .map(|stmt| {
                unified_to_legacy
                    .iter()
                    .fold(stmt.clone(), |acc, (from, to)| acc.replace(from, to))
            })
            .collect::<Vec<_>>();
        assert!(
            frozen_block
                .iter()
                .all(|stmt| !stmt.contains("_unified_wrapper")),
            "frozen 1.3/1.4 scripts must bind only the V4-only wrappers"
        );
        let signing = source_block("signing_api");

        let script = |name: &str| {
            statements(&std::fs::read_to_string(format!("{manifest}/sql/{name}")).unwrap())
        };
        let v13 = script("pgcrypto--1.3.sql");
        let v14 = script("pgcrypto--1.4.sql");

        assert_eq!(v14, frozen_block, "sql/pgcrypto--1.4.sql is stale");
        assert_eq!(
            v13,
            frozen_block
                .iter()
                .filter(|stmt| !stmt.starts_with("CREATE FUNCTION fips_mode()"))
                .cloned()
                .collect::<Vec<_>>(),
            "sql/pgcrypto--1.3.sql is stale"
        );
        assert!(
            block
                .iter()
                .any(|stmt| stmt.starts_with("CREATE FUNCTION fips_mode()")),
            "the 1.3--1.4 upgrade script needs fips_mode()"
        );
        assert!(
            script("pgcrypto--1.3--1.4.sql").len() == 1,
            "sql/pgcrypto--1.3--1.4.sql should only add fips_mode()"
        );
        assert!(
            script("pgcrypto--1.4--2.0.sql").is_empty(),
            "sql/pgcrypto--1.4--2.0.sql should not create anything"
        );
        assert_eq!(
            script("pgcrypto--2.0--2.1.sql"),
            signing,
            "sql/pgcrypto--2.0--2.1.sql is stale"
        );
        assert_eq!(
            signing.len(),
            16,
            "SQL 2.1 adds sixteen signing API functions"
        );
        let lifecycle = source_block("lifecycle_api");
        assert_eq!(
            script("pgcrypto--2.1--2.2.sql"),
            lifecycle,
            "sql/pgcrypto--2.1--2.2.sql is stale"
        );
        assert_eq!(
            lifecycle.len(),
            8,
            "SQL 2.2 adds eight lifecycle-aware overloads"
        );
        let v21 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.1.sql"))
            .expect("frozen 2.1 script");
        assert!(
            v21.contains("pgp_sign(text, bytea)") && !v21.contains("timestamptz"),
            "sql/pgcrypto--2.1.sql must be the frozen 2.1 script"
        );
        let key_status = source_block("key_status_api");
        assert_eq!(
            script("pgcrypto--2.2--2.3.sql"),
            key_status,
            "sql/pgcrypto--2.2--2.3.sql is stale"
        );
        assert_eq!(
            key_status.len(),
            1,
            "SQL 2.3 adds exactly one key-status helper"
        );
        assert!(
            key_status[0].starts_with("CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])"),
            "SQL 2.3 key-status helper has the expected signature"
        );
        let v22 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.2.sql"))
            .expect("frozen 2.2 script");
        assert!(
            v22.contains("pgp_verify_detached(bytea, bytea, bytea, timestamptz, text[])")
                && v22.contains("pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)")
                && !v22.contains("pgp_key_status")
                && !v22.contains("FUNCTION tests."),
            "sql/pgcrypto--2.2.sql must be the clean frozen 2.2 script"
        );
        let v23 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.3.sql"))
            .expect("frozen 2.3 script");
        assert!(
            v23.contains("CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])")
                && v23.contains("'pgp_key_id_wrapper'")
                && v23.contains("'pgp_key_status_wrapper'")
                && !v23.contains("_v6")
                && !v23.contains("_unified_wrapper")
                && !v23.contains("FUNCTION tests."),
            "sql/pgcrypto--2.3.sql must be the clean frozen V4-only 2.3 script"
        );
        let v23_final_functions = v23
            .lines()
            .filter(|line| {
                line.starts_with("CREATE FUNCTION ")
                    || line.starts_with("CREATE OR REPLACE FUNCTION ")
            })
            .count();
        assert_eq!(
            v23_final_functions, 62,
            "sql/pgcrypto--2.3.sql must contain exactly the 62-function 2.3 catalogue"
        );
        let key_inspection_24 = source_block("key_inspection_api_24");
        assert_eq!(
            key_inspection_24.len(),
            2,
            "SQL 2.4 rebinds exactly pgp_key_id and pgp_key_status for key inspection"
        );
        assert!(
            key_inspection_24[0].starts_with("CREATE FUNCTION pgp_key_id(bytea)")
                && key_inspection_24[0].contains("'pgp_key_id_unified_wrapper'"),
            "SQL 2.4 pgp_key_id must bind the unified wrapper"
        );
        assert!(
            key_inspection_24[1].starts_with(
                "CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[]) RETURNS TABLE ("
            ) && key_inspection_24[1].contains("'pgp_key_status_unified_wrapper'")
                && key_inspection_24[1].contains("LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE"),
            "SQL 2.4 pgp_key_status must bind the unified wrapper with the 2.3 signature"
        );
        let key_verification_24 = source_block("key_verification_api_24");
        assert_eq!(
            key_verification_24.len(),
            4,
            "SQL 2.4 rebinds exactly the four lifecycle-aware verification functions"
        );
        assert!(
            key_verification_24[0]
                .starts_with("CREATE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[])")
                && key_verification_24[0].contains("'pgp_verify_unified_at_wrapper'")
                && key_verification_24[1]
                    .starts_with("CREATE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[])")
                && key_verification_24[1].contains("'pgp_verify_bytea_unified_at_wrapper'")
                && key_verification_24[2].starts_with(
                    "CREATE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[])"
                )
                && key_verification_24[2]
                    .contains("'pgp_verify_detached_unified_at_wrapper'")
                && key_verification_24[3].starts_with(
                    "CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[])"
                )
                && key_verification_24[3]
                    .contains("'pgp_verify_detached_bytea_unified_at_wrapper'"),
            "SQL 2.4 verification functions must bind the unified V4/V6 wrappers"
        );
        let key_signing_24 = source_block("key_signing_api_24");
        assert_eq!(
            key_signing_24.len(),
            4,
            "SQL 2.4 rebinds exactly the four lifecycle-aware signing functions"
        );
        assert!(
            key_signing_24[0]
                .starts_with("CREATE FUNCTION pgp_sign(text, bytea, text, text, timestamptz)")
                && key_signing_24[0].contains("'pgp_sign_unified_at_wrapper'")
                && key_signing_24[1].starts_with(
                    "CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && key_signing_24[1].contains("'pgp_sign_bytea_unified_at_wrapper'")
                && key_signing_24[2].starts_with(
                    "CREATE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz)"
                )
                && key_signing_24[2].contains("'pgp_sign_detached_unified_at_wrapper'")
                && key_signing_24[3].starts_with(
                    "CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && key_signing_24[3].contains("'pgp_sign_detached_bytea_unified_at_wrapper'"),
            "SQL 2.4 signing functions must bind the unified V4/V6 wrappers"
        );
        let key_encryption_24 = source_block("key_encryption_api_24");
        assert_eq!(
            key_encryption_24.len(),
            14,
            "SQL 2.4 rebinds the four symmetric-decryption and ten public-key encryption/decryption overloads"
        );
        for (idx, (prefix, wrapper)) in [
            (
                "CREATE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text",
                "'pgp_sym_decrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text",
                "'pgp_sym_decrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea",
                "'pgp_sym_decrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea",
                "'pgp_sym_decrypt_bytea_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea",
                "'pgp_pub_encrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea",
                "'pgp_pub_encrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea",
                "'pgp_pub_encrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea",
                "'pgp_pub_encrypt_bytea_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text",
                "'pgp_pub_decrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text",
                "'pgp_pub_decrypt_password_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text",
                "'pgp_pub_decrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_password_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_options_unified_wrapper'",
            ),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                key_encryption_24[idx].starts_with(prefix)
                    && key_encryption_24[idx].contains(wrapper),
                "SQL 2.4 encryption/decryption overload {idx} must bind {wrapper}"
            );
        }
        let mut unified_24 = key_inspection_24.clone();
        unified_24.extend(key_verification_24);
        unified_24.extend(key_signing_24);
        unified_24.extend(key_encryption_24);
        assert_eq!(
            script("pgcrypto--2.3--2.4.sql"),
            unified_24,
            "sql/pgcrypto--2.3--2.4.sql is stale"
        );
        assert_eq!(
            unified_24.len(),
            24,
            "SQL 2.4 rebinds the two key-inspection, four verification, four signing and fourteen encryption/decryption functions"
        );
        let v24_upgrade = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.3--2.4.sql"))
            .expect("2.3--2.4 upgrade script");
        assert_eq!(
            v24_upgrade.matches("CREATE OR REPLACE FUNCTION").count(),
            24,
            "2.3--2.4 must rebind all twenty-four functions in place"
        );
        assert!(
            v24_upgrade.contains("CREATE OR REPLACE FUNCTION pgp_key_id(bytea)")
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_key_status(bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sign(text, bytea, text, text, timestamptz)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text)"
                )
                && !v24_upgrade.contains("_v6")
                && !v24_upgrade.contains("'pgp_verify_at_wrapper'")
                && !v24_upgrade.contains("'pgp_sign_at_wrapper'")
                && !v24_upgrade.contains("'pgp_pub_encrypt_wrapper'")
                && !v24_upgrade.contains("'pgp_pub_decrypt_wrapper'")
                && !v24_upgrade.contains("'pgp_sym_decrypt_wrapper'"),
            "2.3--2.4 must only rebind the unified key-inspection, verification, signing and encryption/decryption functions"
        );
        assert_eq!(
            v23_final_functions, 62,
            "SQL 2.4 keeps the 62-function catalogue by rebinding existing functions"
        );
        assert!(
            !std::path::Path::new(&format!("{manifest}/sql/pgcrypto--2.4--2.5.sql")).exists()
                && !std::path::Path::new(&format!("{manifest}/sql/pgcrypto--2.5--2.6.sql"))
                    .exists(),
            "consolidated SQL 2.4 must not ship 2.5 or 2.6 upgrade scripts"
        );
        let v20 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.0.sql"))
            .expect("frozen 2.0 script");
        assert!(
            !v20.contains("FUNCTION tests.") && v20.contains("gen_random_uuid"),
            "sql/pgcrypto--2.0.sql must be the clean frozen 2.0 script"
        );
        let v20_functions = v20
            .lines()
            .filter(|line| {
                line.starts_with("CREATE FUNCTION ")
                    || line.starts_with("CREATE OR REPLACE FUNCTION ")
            })
            .count();
        assert_eq!(
            v20_functions,
            block.len(),
            "sql/pgcrypto--2.0.sql must contain exactly the contrib catalogue"
        );
        assert_eq!(block.len(), 37, "the contrib catalogue is 37 functions");
    }
