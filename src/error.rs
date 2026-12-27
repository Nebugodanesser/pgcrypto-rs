//! Error messages and SQLSTATEs mirrored from contrib `pgcrypto`.

use pgrx::prelude::*;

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
#[cfg(not(any(test, feature = "fuzzing")))]
pub(crate) fn random_failure() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
        "could not generate a random number"
    );
}

// -- encrypt() / decrypt() --------------------------------------------------

/// `find_provider()` for an unknown cipher name or an unknown `/pad:` value.
pub(crate) fn unknown_cipher(spec: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("Cannot use \"{spec}\": No such cipher algorithm")
    );
}

/// `parse_cipher_name()` rejected an option other than `pad`.
pub(crate) fn cipher_bad_option(spec: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("Cannot use \"{spec}\": Unknown option")
    );
}

/// `parse_cipher_name()` found an option without a colon.
pub(crate) fn cipher_bad_format(spec: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("Cannot use \"{spec}\": Badly formatted type")
    );
}

/// `px_encrypt()` reports `PXE_ENCRYPT_FAILED`: the data length is not a
/// multiple of the block size and padding is disabled. The `encrypt_iv()`
/// variant uses its own message prefix.
pub(crate) fn encrypt_failed(iv: bool) -> ! {
    let function = if iv { "encrypt_iv" } else { "encrypt" };
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        format!("{function} error: Encryption failed")
    );
}

/// `px_decrypt()` reports `PXE_DECRYPT_FAILED`: a partial block or invalid
/// PKCS#7 padding.
pub(crate) fn decrypt_failed(iv: bool) -> ! {
    let function = if iv { "decrypt_iv" } else { "decrypt" };
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        format!("{function} error: Decryption failed")
    );
}

// -- armor / dearmor --------------------------------------------------------

/// `px_THROW_ERROR(PXE_PGP_CORRUPT_ARMOR)`.
pub(crate) fn corrupt_armor() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        "Corrupt ascii-armor"
    );
}

/// `parse_key_value_arrays()` rejects multidimensional or mismatched arrays.
pub(crate) fn array_subscripts(message: &'static str) -> ! {
    ereport!(ERROR, PgSqlErrorCode::ERRCODE_ARRAY_ELEMENT_ERROR, message);
}

pub(crate) fn header_null(what: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_NULL_VALUE_NOT_ALLOWED,
        format!("null value not allowed for header {what}")
    );
}

pub(crate) fn header_non_ascii(what: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("header {what} must not contain non-ASCII characters")
    );
}

pub(crate) fn header_contains(what: &str, needle: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("header {what} must not contain \"{needle}\"")
    );
}

pub(crate) fn header_newlines(what: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("header {what} must not contain newlines")
    );
}

// -- OpenPGP ----------------------------------------------------------------

/// `px_THROW_ERROR()` for the PGP error codes contrib reports with SQLSTATE
/// `39000` (`ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION`), except the
/// dedicated random-number failure, which is raised by `random::strong_random`.
pub(crate) fn pgp(err: crate::pgp::Error) -> ! {
    use crate::pgp::Error;
    let message = match err {
        Error::CorruptData => "Wrong key or corrupt data",
        Error::UnsupportedCipher => "Unsupported cipher algorithm",
        Error::UnsupportedDigest => "Unsupported digest algorithm",
        Error::UnsupportedCompression => "Unsupported compression algorithm",
        Error::CompressionFailed => "Compression error",
        Error::NotText => "Not text data",
        Error::BadS2kMode => "Bad S2K mode",
        Error::Argument => "Illegal argument to function",
        Error::KeyTooBig => "Key was too big",
        Error::NotV4Key => "Only V4 key packets are supported",
        Error::NotV6Key => "Only V6 key packets are supported",
        Error::UnsupportedKeyVersion => "Only V4 and V6 key packets are supported",
        Error::MixedKeyVersions => "Cannot mix V4 and V6 keys in one keyring",
        Error::UnknownPubAlgo => "Unknown public-key encryption algorithm",
        Error::MultipleKeys => "Several keys given - pgcrypto does not handle keyring",
        Error::NoUsableKey => "No encryption key found",
        Error::MultipleSubkeys => "Several subkeys not supported",
        Error::UnexpectedPacket => "Unexpected packet in key data",
        Error::WrongKey => "Wrong key",
        Error::ExpectPublicKey => "Refusing to encrypt with secret key",
        Error::ExpectSecretKey => "Cannot decrypt with public key",
        Error::CorruptKey => "Corrupt key packet",
        Error::NeedSecretPassword => "Need password for secret key",
        Error::WrongPassword => "Wrong password for secret key",
        Error::PgpKeyTooBig => "Session key too big",
    };
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        message
    );
}

/// Errors from the extension-only SQL 2.1 signing and verification API.
///
/// Malformed options and digest/curve mismatches are invalid-parameter errors
/// (`22023`); key, password, parsing and verification errors use the same
/// external-routine SQLSTATE (`39000`) as the contrib-compatible PGP paths.
pub(crate) fn signing(err: crate::pgp::SignError) -> ! {
    use crate::pgp::SignError;
    let (code, message) = match err {
        SignError::MalformedOptions => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            "Malformed signing options".to_owned(),
        ),
        SignError::UnknownOption(name) => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("Unknown signing option \"{name}\""),
        ),
        SignError::UnsupportedDigest(name) => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("Unsupported digest algorithm \"{name}\""),
        ),
        SignError::DigestTooWeak { digest, curve } => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("Digest algorithm \"{digest}\" is too weak for {curve}"),
        ),
        SignError::MultipleKeys => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Several key blocks given".to_owned(),
        ),
        SignError::ExpectSecretKey => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Cannot sign with public key".to_owned(),
        ),
        SignError::NoSigningKey => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "No signing key found".to_owned(),
        ),
        SignError::MultipleSigningKeys => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Several signing keys found".to_owned(),
        ),
        SignError::UnsupportedSigningAlgorithm => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Unsupported signing algorithm".to_owned(),
        ),
        SignError::NeedSecretPassword => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Need password for secret key".to_owned(),
        ),
        SignError::WrongPassword => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Wrong password for secret key".to_owned(),
        ),
        SignError::UnsupportedCipher => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Unsupported cipher algorithm".to_owned(),
        ),
        SignError::CorruptKey => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Corrupt key packet".to_owned(),
        ),
        SignError::UnsupportedKeyVersion => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Only V4 and V6 key packets are supported".to_owned(),
        ),
        SignError::MixedKeyVersions => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Cannot mix V4 and V6 keys in one keyring".to_owned(),
        ),
        SignError::MalformedMessage => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Malformed signed message".to_owned(),
        ),
        SignError::UnsignedMessage => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Message is not signed".to_owned(),
        ),
        SignError::UnsupportedSignature => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Unsupported signature".to_owned(),
        ),
        SignError::MultipleSignatures => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Several signatures found".to_owned(),
        ),
        SignError::WrongKey => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Wrong key".to_owned(),
        ),
        SignError::SignatureMismatch => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Signature verification failed".to_owned(),
        ),
        SignError::SigningFailed => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Signing failed".to_owned(),
        ),
        SignError::InvalidTime => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            "Invalid lifecycle time".to_owned(),
        ),
        SignError::InvalidTrustAnchor(value) => (
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("Malformed trust anchor \"{value}\""),
        ),
        SignError::UntrustedKey => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key is not trusted".to_owned(),
        ),
        SignError::KeyNotYetValid => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key is not yet valid".to_owned(),
        ),
        SignError::KeyNotValid => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key has no valid self-signature".to_owned(),
        ),
        SignError::KeyNotSigning => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key is not valid for signing".to_owned(),
        ),
        SignError::KeyExpired => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key has expired".to_owned(),
        ),
        SignError::KeyRevoked => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Key has been revoked".to_owned(),
        ),
        SignError::UnsupportedRevocation => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Unsupported revocation mechanism".to_owned(),
        ),
        SignError::SignatureMissingCreationTime => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Signature has no creation time".to_owned(),
        ),
        SignError::SignatureNotYetValid => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Signature is not yet valid".to_owned(),
        ),
        SignError::SignatureExpired => (
            PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
            "Signature has expired".to_owned(),
        ),
    };
    ereport!(ERROR, code, message);
}

// -- crypt() / gen_salt() ---------------------------------------------------

/// `crypt(3) returned NULL`: the salt prefix was recognized but the specific
/// algorithm rejected it (currently only the bare `$2$` prefix).
pub(crate) fn crypt_null() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_INVOCATION_EXCEPTION,
        "crypt(3) returned NULL"
    );
}

/// Raised by the DES, bcrypt and sha-crypt paths when the salt is malformed.
pub(crate) fn invalid_salt() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        "invalid salt"
    );
}

/// sha-crypt magic bytes must be `$5$` or `$6$`.
pub(crate) fn invalid_salt_format() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        "invalid format of salt"
    );
}

/// sha-crypt only accepts characters from the crypt base64 alphabet.
pub(crate) fn invalid_salt_character(ch: &str) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        format!("invalid character in salt string: \"{ch}\"")
    );
}

pub(crate) fn could_not_parse_salt_options() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_SYNTAX_ERROR,
        "could not parse salt options"
    );
}

/// `elog(ERROR, ...)` in contrib, i.e. an internal error.
pub(crate) fn bogus_magic_in_salt() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
        "bogus magic byte found in salt string"
    );
}

pub(crate) fn rounds_option_in_salt() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
        "invalid rounds option specified in salt string"
    );
}

pub(crate) fn unknown_crypt_identifier(ident: char) -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
        format!("unknown crypt identifier \"{ident}\"")
    );
}

pub(crate) fn gen_salt_unknown_algorithm() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        "gen_salt: Unknown salt algorithm"
    );
}

pub(crate) fn gen_salt_bad_rounds() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        "gen_salt: Incorrect number of rounds"
    );
}

#[cfg(not(any(test, feature = "fuzzing")))]
pub(crate) fn gen_salt_random_failure() -> ! {
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
        "gen_salt: Failed to generate strong random bits"
    );
}

/// `rounds=N` outside the supported range. contrib uses `strtoint()`, which
/// saturates at `INT_MIN`/`INT_MAX` without diagnostics, and then compares the
/// saturated value against the supported bounds, so `rounds=3000000000`
/// reports `rounds=2147483647 exceeds ...`.
pub(crate) fn rounds_clamped(got: i64, used: u32, too_high: bool) {
    let message = if too_high {
        format!("rounds={got} exceeds maximum supported value ({used}), using {used} instead")
    } else {
        format!("rounds={got} is below supported value ({used}), using {used} instead")
    };
    ereport!(
        NOTICE,
        PgSqlErrorCode::ERRCODE_NUMERIC_VALUE_OUT_OF_RANGE,
        message
    )
}
