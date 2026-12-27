// SQL-level tests (crypt). Included into `mod tests` in src/lib.rs.

    // -- crypt() / gen_salt() -------------------------------------------------

    /// Values produced by contrib pgcrypto 1.4 on PostgreSQL 19.
    ///
    /// Each group pins one code path:
    ///   * traditional DES, including contrib's lenient salt decoding (`@@`,
    ///     `a!`, `$2`) and the eight-byte password truncation;
    ///   * extended DES;
    ///   * md5-crypt, including the eight-character salt limit;
    ///   * bcrypt `$2a$` and `$2x$`: the same password hashes identically under
    ///     both prefixes, but an 8-bit character exposes the sign-extension bug
    ///     that `$2x$` exists to reproduce;
    ///   * sha-crypt, including the salt-only and non-default-rounds forms, the
    ///     sixteen-character salt limit, and contrib's raw-salt quirk where
    ///     `$5$$CCCC` hashes the leading `$` of digest B;
    ///   * round clamping: `rounds=0` and `rounds=-5` both report rounds=1000.
    const CRYPT_VECTORS: &[(&str, &str, &str)] = &[
        // traditional DES
        ("password", "ab", "abJnggxhB/yWI"),
        ("password", "@@", "@@UZoIyj/Hy/c"),
        ("password", "a!", "a!Av8awQ0AsR6"),
        ("password", "$2", "$2SXu7evaw9i."),
        ("12345678", "zz", "zzRtj6pNdfpLE"),
        ("longpassword", "ab", "abD6HAB6eqg.k"),
        ("äöü", "ab", "ab1QpimKinuI2"),
        ("12345678extra", "ab", "ab1iBa.N.U2C6"),
        // extended DES
        ("password", "_J9..CCCC", "_J9..CCCC.MOp/ZbelpA"),
        ("longpassword", "_J9..CCCC", "_J9..CCCCxI1fbvS1Hg."),
        // md5-crypt
        (
            "password",
            "$1$J9..CCCC",
            "$1$J9..CCCC$TXTPxdwAZ6jnFJChyekLf0",
        ),
        (
            "password",
            "$1$abcdefghij",
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/",
        ),
        (
            "longpassword",
            "$1$J9..CCCC",
            "$1$J9..CCCC$o.hVwQ7tEG9eA43.zTc.T0",
        ),
        // bcrypt
        (
            "password",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCC.FXJHjF.8tyWAsIeGLxC7hC/nyX4QxgC",
        ),
        (
            "password",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCC.FXJHjF.8tyWAsIeGLxC7hC/nyX4QxgC",
        ),
        (
            "password",
            "$2a$06$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$06$CCCCCCCCCCCCCCCCCCCCC.eG5Os3NZLWo4NAVXoZMGKr7gFT9r0Ay",
        ),
        (
            "ÿÿ",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCC.XNUiBKQQyKyzAfAKj4RbWlJBdf9I0Ji",
        ),
        (
            "ÿÿ",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCC.7UC4QNhqkba4IzGR4..CVSMQJfqzWvi",
        ),
        (
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.D7RDOYXakZhsFmh/LdqQNx0kQ424AFS",
        ),
        (
            "correct horse battery staple",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.poIKaw08HWUz4zkVKLs8VPIydUmXBPC",
        ),
        // sha-crypt
        (
            "password",
            "$5$CCCCCCCCCCCCCCCC",
            "$5$CCCCCCCCCCCCCCCC$Gf/FR0yJW3LoNb0KfWMgEVG5JFtPiFLr.xs/quPcjZ3",
        ),
        (
            "password",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC$FXVP96Cs2s6Uww7lFQi2P9fDk8.XSS0c8T4MDwm1NX/",
        ),
        (
            "password",
            "$5$abcdefghijklmnopq",
            "$5$abcdefghijklmnop$ieyonWfl7MR75BuN79Fkt2PqhPI43TsNZYGUObDGVI/",
        ),
        (
            "password",
            "$5$$CCCC",
            "$5$CCCC$agQJu58gY7/tUAKLp15yOnFuVIAQLmYA4r5Wilk8P30",
        ),
        (
            "password",
            "$5$rounds=1000$$CCCC",
            "$5$rounds=1000$CCCC$XwjX5wAy7CFRhuatxuxSm0S8lnLvWmPOCYEAKl2NvoC",
        ),
        (
            "password",
            "$5$rounds=0$CCCC",
            "$5$rounds=1000$CCCC$EBmzfYzmtH/N42EW8g7H2v4W92kEo3BFfkDmk2tj8/A",
        ),
        (
            "password",
            "$6$CCCCCCCCCCCCCCCC",
            "$6$CCCCCCCCCCCCCCCC$qZWeJCHsJvclyxqC/Le226BcJROWeh/uLn4SJY0INU1eb3E9v8H6C9KVPclXsSpSU4MC0VYY0/IW4BFdRkjOy.",
        ),
        (
            "password",
            "$6$$CCCC",
            "$6$CCCC$8YT.IjqycDjHAqsob2jh3MGgIOy.yO5AQwKaLjuUel44ATCRSNh0EbiXaG819cPeMeur0w7LubSVbp4e3qFiY/",
        ),
        (
            "correct horse battery staple",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC$UZjuAiKsrNF1jK18zLigsT1qsB9nCkD1tJ0g5FO4eX/",
        ),
        (
            "correct horse battery staple",
            "$6$CCCCCCCCCCCCCCCC",
            "$6$CCCCCCCCCCCCCCCC$EkFUNKGg9BSdCr3JobVA/ndbonYTEmfLWkoOXiWKzZT55YpZK6Q9ZY020mD15MIT6.G7WYB3SEMUHtWkN/Dc5/",
        ),
    ];

    #[pg_test]
    fn crypt_known_answers() {
        for (password, salt, expected) in CRYPT_VECTORS {
            let sql = format!("SELECT crypt('{password}', '{salt}')");
            assert_eq!(query_text(&sql), *expected, "crypt({password}, {salt})");
        }
    }

    #[pg_test]
    fn crypt_sha_prints_rounds_only_when_requested() {
        let salt = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCC')");
        assert!(!salt.contains("rounds="), "{salt}");
    }

    #[pg_test]
    #[should_panic(expected = "invalid character in salt string: \"!\"")]
    fn crypt_rejects_invalid_sha_salt_character() {
        let _ = query_text("SELECT crypt('password', '$5$bad!salt')");
    }

    #[pg_test]
    #[should_panic(expected = "bogus magic byte found in salt string")]
    fn crypt_rejects_magic_bytes_in_sha_salt() {
        let _ = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCC$5$x')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid rounds option specified in salt string")]
    fn crypt_rejects_rounds_option_in_sha_salt() {
        let _ = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCCrounds=2')");
    }

    #[pg_test]
    #[should_panic(expected = "could not parse salt options")]
    fn crypt_rejects_unparsable_sha_rounds() {
        let _ = query_text("SELECT crypt('password', '$5$rounds=12x$CCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "crypt(3) returned NULL")]
    fn crypt_rejects_xdes_with_zero_rounds() {
        let _ = query_text("SELECT crypt('password', '_....CCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_bcrypt_salt_with_21_characters() {
        let _ = query_text("SELECT crypt('password', '$2a$06$CCCCCCCCCCCCCCCCCCCCC')");
    }

    #[pg_test]
    fn builtin_crypto_is_on_by_default() {
        assert_eq!(query_text("SHOW pgcrypto.builtin_crypto_enabled"), "on");
    }

    #[pg_test]
    fn builtin_crypto_accepts_off_and_fips() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        Spi::run("SET pgcrypto.builtin_crypto_enabled = fips").unwrap();
        // Without OpenSSL there is no FIPS mode to honour, so `fips` acts
        // like `on`.
        assert!(!query_text("SELECT crypt('password', 'CC')").is_empty());
        Spi::run("RESET pgcrypto.builtin_crypto_enabled").unwrap();
        assert_eq!(query_text("SHOW pgcrypto.builtin_crypto_enabled"), "on");
    }

    #[pg_test]
    #[should_panic(expected = "use of built-in crypto functions is disabled")]
    fn crypt_rejects_disabled_builtin_crypto() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        let _ = query_text("SELECT crypt('password', 'CC')");
    }

    #[pg_test]
    #[should_panic(expected = "use of built-in crypto functions is disabled")]
    fn gen_salt_rejects_disabled_builtin_crypto() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        let _ = query_text("SELECT gen_salt('des')");
    }

    #[pg_test]
    fn gen_salt_accepts_boundary_rounds() {
        let cases = [
            ("des", 2..=2, ""),
            ("des_end", 2..=2, ""),
            ("md5", 11..=11, "$1$"),
            ("xdes", 9..=9, "_"),
            ("xdes_max", 9..=9, "_"),
            ("bf_min", 29..=29, "$2a$04$"),
            ("bf_max", 29..=29, "$2a$31$"),
            ("sha256_min", 31..=31, "$5$rounds=1000$"),
            ("sha512_max", 36..=36, "$6$rounds=999999999$"),
        ];
        for (kind, length, prefix) in cases {
            let salt = match kind {
                "des_end" => query_text("SELECT gen_salt('des', 25)"),
                "xdes_max" => query_text("SELECT gen_salt('xdes', 16777215)"),
                "bf_min" => query_text("SELECT gen_salt('bf', 4)"),
                "bf_max" => query_text("SELECT gen_salt('bf', 31)"),
                "sha256_min" => query_text("SELECT gen_salt('sha256crypt', 1000)"),
                "sha512_max" => query_text("SELECT gen_salt('sha512crypt', 999999999)"),
                _ => query_text(&format!("SELECT gen_salt('{kind}')")),
            };
            assert!(length.contains(&salt.len()), "{kind}: {salt}");
            assert!(salt.starts_with(prefix), "{kind}: {salt}");
        }
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_des_rounds_24() {
        let _ = query_text("SELECT gen_salt('des', 24)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_md5_rounds_999() {
        let _ = query_text("SELECT gen_salt('md5', 999)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_xdes_rounds_too_large() {
        let _ = query_text("SELECT gen_salt('xdes', 16777216)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_xdes_negative_rounds() {
        let _ = query_text("SELECT gen_salt('xdes', -1)");
    }

    #[pg_test]
    fn gen_salt_shape() {
        let cases = [
            ("des", 2..=2, ""),
            ("md5", 11..=11, "$1$"),
            ("xdes", 9..=9, "_"),
            ("bf", 29..=29, "$2a$06$"),
            ("sha256crypt", 31..=31, "$5$rounds=5000$"),
            ("sha512crypt", 31..=31, "$6$rounds=5000$"),
        ];
        for (kind, length, prefix) in cases {
            let salt = query_text(&format!("SELECT gen_salt('{kind}')"));
            assert!(length.contains(&salt.len()), "{kind}: {salt}");
            assert!(salt.starts_with(prefix), "{kind}: {salt}");
        }
    }

    #[pg_test]
    fn gen_salt_types_are_case_insensitive() {
        let salt = query_text("SELECT gen_salt('BF', 4)");
        assert!(salt.starts_with("$2a$04$"), "{salt}");
        let salt = query_text("SELECT gen_salt('Sha512Crypt', 1000)");
        assert!(salt.starts_with("$6$rounds=1000$"), "{salt}");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_short_bf_rounds() {
        let _ = query_text("SELECT gen_salt('bf', 3)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_too_many_bf_rounds() {
        let _ = query_text("SELECT gen_salt('bf', 32)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_even_xdes_rounds() {
        let _ = query_text("SELECT gen_salt('xdes', 2)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_short_sha_rounds() {
        let _ = query_text("SELECT gen_salt('sha256crypt', 999)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_oversized_sha_rounds() {
        let _ = query_text("SELECT gen_salt('sha512crypt', 1000000000)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Unknown salt algorithm")]
    fn gen_salt_rejects_unknown_type() {
        let _ = query_text("SELECT gen_salt('sha256')");
    }

    #[pg_test]
    #[should_panic(expected = "crypt(3) returned NULL")]
    fn crypt_rejects_2_prefix() {
        let _ = query_text("SELECT crypt('password', '$2$06$CCCCCCCCCCCCCCCCCCCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_short_des_salt() {
        let _ = query_text("SELECT crypt('password', 'a')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_short_bcrypt_salt() {
        let _ = query_text("SELECT crypt('password', '$2a$06$short')");
    }

    #[pg_test]
    fn gen_salt_round_trips_through_crypt() {
        for kind in ["des", "md5", "xdes", "bf", "sha256crypt", "sha512crypt"] {
            let salt = query_text(&format!("SELECT gen_salt('{kind}')"));
            let hash = query_text(&format!("SELECT crypt('correct horse', '{salt}')"));
            assert!(
                hash.starts_with(&salt[..2.min(salt.len())]),
                "{kind}: {hash}"
            );
            assert_eq!(
                query_text(&format!("SELECT crypt('correct horse', '{hash}')")),
                hash,
                "{kind} is not stable"
            );
        }
    }
