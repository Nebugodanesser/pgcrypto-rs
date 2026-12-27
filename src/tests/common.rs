// SQL-level tests (common). Included into `mod tests` in src/lib.rs.

    fn query_text(sql: &str) -> String {
        Spi::get_one::<String>(sql)
            .expect("SPI query failed")
            .expect("query returned NULL")
    }

    fn query_bool(sql: &str) -> bool {
        Spi::get_one::<bool>(sql)
            .expect("SPI query failed")
            .expect("query returned NULL")
    }

    /// Run a statement and require it to fail with exactly `sqlstate` and
    /// `message`. The statement is evaluated inside a PL/pgSQL exception block
    /// so the surrounding test can continue.
    fn expect_sql_error(statement: &str, sqlstate: &str, message: &str) {
        let statement = statement
            .strip_prefix("SELECT ")
            .map(|rest| format!("PERFORM {rest}"))
            .unwrap_or_else(|| statement.to_owned());
        let sql = format!(
            "DO $do$ DECLARE msg text; state text; BEGIN \
               BEGIN {statement}; RAISE EXCEPTION 'expected an error'; \
               EXCEPTION WHEN OTHERS THEN \
                 GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE; \
                 IF state <> '{sqlstate}' OR msg <> '{}' THEN \
                   RAISE EXCEPTION 'unexpected error %: %', state, msg; \
                 END IF; \
               END; \
             END $do$",
            message.replace('\'', "''"),
        );
        Spi::run(&sql).unwrap_or_else(|err| {
            panic!("expected {sqlstate} \"{message}\" for {statement}: {err}")
        });
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
