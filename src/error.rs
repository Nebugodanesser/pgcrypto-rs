use pgrx::prelude::*;

// Error messages and SQLSTATEs mirrored from contrib `pgcrypto`.

/// `find_provider()` in contrib replaces the digest name with its lowercased,
/// truncated form and reports `ERRCODE_INVALID_PARAMETER_VALUE`.
pub(crate) fn unknown_digest(name: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("Cannot use \"{name}\": No such hash algorithm")
    );
}

/// `pg_random_bytes()` uses `ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION`.
pub(crate) fn invalid_random_length() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        "Length not in range"
    );
}

/// `px_THROW_ERROR(PXE_NO_RANDOM)` reports `ERRCODE_INTERNAL_ERROR`.
pub(crate) fn random_failure() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
        "could not generate a random number"
    );
}
