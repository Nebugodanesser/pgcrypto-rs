//! The `pgcrypto.builtin_crypto_enabled` GUC.
//!
//! contrib installs the variable from `pgcrypto`'s `_PG_init()` and consults it
//! from `px_crypt()`/`px_gen_salt()`, before any salt or password is parsed.
//! The `fips` setting only matters for an OpenSSL build: this extension never
//! hands data to OpenSSL, `fips_mode()` is always false, and therefore `fips`
//! behaves exactly like `on` here.

use std::ffi::CStr;

use pgrx::ereport;
use pgrx::guc::{GucContext, GucFlags, GucRegistry, GucSetting, PostgresGucEnum};
use pgrx::prelude::*;

#[derive(PostgresGucEnum, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BuiltinCrypto {
    #[name = c"on"]
    On,
    #[name = c"off"]
    Off,
    #[name = c"fips"]
    Fips,
}

const NAME: &CStr = c"pgcrypto.builtin_crypto_enabled";

static BUILTIN_CRYPTO: GucSetting<BuiltinCrypto> =
    GucSetting::<BuiltinCrypto>::new(BuiltinCrypto::On);

/// `_PG_init()`: define the variable and reserve the `pgcrypto.` prefix, so
/// any other `pgcrypto.*` setting is rejected like contrib rejects it.
///
/// The differential tests load contrib's library into the same backend under
/// the `pgcrypto_contrib` name, and its `_PG_init()` defines the same
/// variable.  In that case keep contrib's definition rather than raising
/// `attempt to redefine parameter`; both libraries then read the same value.
/// A value set with `SET` before this library was loaded is still a
/// placeholder, which the definition has to replace.
pub(crate) fn init() {
    let existing =
        unsafe { pg_sys::GetConfigOptionByName(NAME.as_ptr(), std::ptr::null_mut(), true) };
    let placeholder = unsafe { pg_sys::GetConfigOptionFlags(NAME.as_ptr(), true) }
        & pg_sys::GUC_CUSTOM_PLACEHOLDER as i32
        != 0;
    if existing.is_null() || placeholder {
        GucRegistry::define_enum_guc(
            NAME,
            c"Sets if builtin crypto functions are enabled.",
            c"\"on\" enables builtin crypto, \"off\" unconditionally disables and \"fips\" \
              will disable builtin crypto if OpenSSL is in FIPS mode",
            &BUILTIN_CRYPTO,
            GucContext::Suset,
            GucFlags::default(),
        );
    }
    unsafe { pg_sys::MarkGUCPrefixReserved(c"pgcrypto".as_ptr()) };
}

/// `CheckBuiltinCryptoMode()`: `crypt()` and `gen_salt()` refuse to run while
/// the setting is `off`.
pub(crate) fn check_builtin_crypto() {
    // Read the setting by name so a definition installed by contrib's
    // `_PG_init()` works just as well as our own.
    let value = unsafe { pg_sys::GetConfigOptionByName(NAME.as_ptr(), std::ptr::null_mut(), true) };
    if value.is_null() {
        return;
    }
    if unsafe { CStr::from_ptr(value) }
        .to_bytes()
        .eq_ignore_ascii_case(b"off")
    {
        ereport!(
            ERROR,
            PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
            "use of built-in crypto functions is disabled"
        );
    }
}
