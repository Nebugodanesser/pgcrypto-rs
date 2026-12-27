// SQL-level tests (armor). Included into `mod tests` in src/lib.rs.

    // -- armor() / dearmor() --------------------------------------------------

    const ARMOR_BEGIN: &str = "-----BEGIN PGP MESSAGE-----\n\n";
    const ARMOR_END: &str = "-----END PGP MESSAGE-----\n";

    #[pg_test]
    fn armor_known_answers_match_contrib() {
        let cases: &[(&str, &str)] = &[
            (
                "",
                "-----BEGIN PGP MESSAGE-----\n\n=twTO\n-----END PGP MESSAGE-----\n",
            ),
            (
                "616263",
                "-----BEGIN PGP MESSAGE-----\n\nYWJj\n=uhx7\n-----END PGP MESSAGE-----\n",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "-----BEGIN PGP MESSAGE-----\n\nAAECAwQFBgcICQoLDA0ODw==\n=H6Ay\n-----END PGP MESSAGE-----\n",
            ),
        ];
        for (data, expected) in cases {
            assert_eq!(
                query_text(&format!("SELECT armor(decode('{data}', 'hex'))")),
                *expected,
                "data={data}"
            );
        }

        // The Base64 payload is wrapped at 76 columns. Fifty-seven bytes fill
        // a line exactly; 56 and 58 exercise the padded and wrapped cases.
        let cases = [
            (
                56usize,
                format!("{ARMOR_BEGIN}{}=\n=AeJP\n{ARMOR_END}", "A".repeat(75)),
            ),
            (
                57,
                format!("{ARMOR_BEGIN}{}\n=ZAP7\n{ARMOR_END}", "A".repeat(76)),
            ),
            (
                58,
                format!("{ARMOR_BEGIN}{}\nAA==\n=hW/a\n{ARMOR_END}", "A".repeat(76)),
            ),
        ];
        for (len, expected) in cases {
            assert_eq!(
                query_text(&format!("SELECT armor(decode(repeat('00', {len}), 'hex'))")),
                expected,
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn armor_with_headers_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT armor('abc'::bytea, ARRAY['Comment', 'Version']::text[], \
                 ARRAY['hello', '1.0']::text[])"
            ),
            "-----BEGIN PGP MESSAGE-----\nComment: hello\nVersion: 1.0\n\n\
             YWJj\n=uhx7\n-----END PGP MESSAGE-----\n"
        );
        assert_eq!(
            query_text("SELECT armor('abc'::bytea, '{}'::text[], '{}'::text[])"),
            "-----BEGIN PGP MESSAGE-----\n\nYWJj\n=uhx7\n-----END PGP MESSAGE-----\n"
        );
    }

    #[pg_test]
    fn armor_round_trips_for_many_lengths() {
        for len in 0..=160usize {
            let armored = query_text(&format!("SELECT armor(decode(repeat('a5', {len}), 'hex'))"));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(dearmor($armor${armored}$armor$), 'hex')"
                )),
                "a5".repeat(len),
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn armor_headers_round_trip() {
        let armored = query_text(
            "SELECT armor('abc'::bytea, ARRAY['Comment', 'Version']::text[], \
             ARRAY['hello', '1.0']::text[])",
        );
        assert_eq!(
            query_text(&format!(
                "SELECT string_agg(key || '=' || value, ';' ORDER BY key) \
                 FROM pgp_armor_headers($armor${armored}$armor$)"
            )),
            "Comment=hello;Version=1.0"
        );

        let empty = query_text("SELECT armor('abc'::bytea)");
        assert_eq!(
            query_text(&format!(
                "SELECT count(*)::text FROM pgp_armor_headers($armor${empty}$armor$)"
            )),
            "0"
        );

        // A value may itself contain ": "; only the first one separates it
        // from the key, exactly as contrib's `strstr()` does.
        let armored =
            query_text("SELECT replace(armor('abc'::bytea), E'\\n\\n', E'\\nA: B: C\\n\\n')");
        assert_eq!(
            query_text(&format!(
                "SELECT key || '=' || value FROM pgp_armor_headers($armor${armored}$armor$)"
            )),
            "A=B: C"
        );
    }

    #[pg_test]
    fn dearmor_accepts_crlf_and_surrounding_text() {
        let armored = query_text("SELECT armor('abc'::bytea)");
        let crlf = armored.replace('\n', "\r\n");
        assert_eq!(
            query_text(&format!(
                "SELECT encode(dearmor($armor$junk\n{crlf}junk$armor$), 'hex')"
            )),
            "616263"
        );
    }

    /// PostgreSQL commit `7f81519ec3` rejects data after Base64 padding, but
    /// that fix was not backpatched; contrib 15–19 still decodes this block to
    /// `61 00`, and the CRC line covers those bytes.  Keep the old behaviour
    /// for drop-in compatibility (see `armor::base64_decode`).
    #[pg_test]
    fn dearmor_accepts_data_after_padding_like_contrib() {
        let armored = "-----BEGIN PGP MESSAGE-----\n\
                       \n\
                       YQ==\n\
                       AAAA\n\
                       =Pr0b\n\
                       -----END PGP MESSAGE-----\n";
        assert_eq!(
            query_text(&format!(
                "SELECT encode(dearmor($armor${armored}$armor$), 'hex')"
            )),
            "6100"
        );
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn dearmor_rejects_junk() {
        let _ = query_text("SELECT dearmor('junk')");
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn dearmor_rejects_bad_crc() {
        let _ = query_text("SELECT dearmor(replace(armor('abc'::bytea), 'uhx7', 'uhx8'))");
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn armor_headers_reject_missing_separator() {
        let _ = query_text(
            "SELECT * FROM pgp_armor_headers(\
             replace(armor('abc'::bytea), E'\\n\\n', E'\\nBogus\\n\\n'))",
        );
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain non-ASCII characters")]
    fn armor_rejects_non_ascii_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY['ke' || chr(233)], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "null value not allowed for header key")]
    fn armor_rejects_null_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY[NULL]::text[], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain \": \"")]
    fn armor_rejects_colon_in_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY['a: b'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain newlines")]
    fn armor_rejects_newline_in_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY[E'a\\nb'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header value must not contain newlines")]
    fn armor_rejects_newline_in_header_value() {
        let _ = query_text("SELECT armor('abc', ARRAY['a'], ARRAY[E'v\\nw'])");
    }

    #[pg_test]
    #[should_panic(expected = "mismatched array dimensions")]
    fn armor_rejects_mismatched_header_arrays() {
        let _ = query_text("SELECT armor('abc', ARRAY['a', 'b'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "wrong number of array subscripts")]
    fn armor_rejects_multidimensional_header_arrays() {
        let _ = query_text("SELECT armor('abc', ARRAY[['a', 'b']], ARRAY[['v', 'w']])");
    }

    #[pg_test]
    fn armor_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || proretset::text || ':' || coalesce(proargnames::text, '-') || ':' || \
                 coalesce(proargmodes::text, '-'), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('armor', 'dearmor', 'pgp_armor_headers')"
            ),
            "armor(bytea):false:-:-,armor(bytea, text[], text[]):false:-:-,\
             dearmor(text):false:-:-,pgp_armor_headers(text, OUT key text, OUT value text):true:{\"\",key,value}:{i,o,o}"
        );
    }
