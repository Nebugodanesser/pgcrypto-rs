//! Compatibility entry points for databases created by contrib's SQL 1.3/1.4
//! scripts.
//!
//! contrib's install scripts bind their SQL functions to C symbols such as
//! `pg_digest` and `pgp_sym_encrypt_text`.  Installing this package replaces
//! `pgcrypto.so` and the extension scripts, but PostgreSQL does not rewrite
//! the `prosrc` values already stored in `pg_proc`.  Until those databases run
//! `ALTER EXTENSION pgcrypto UPDATE`, and for any frozen 1.3/1.4 catalogue row
//! left untouched by an upgrade, calls still look up the contrib symbol names.
//!
//! Export aliases with contrib's names that dispatch to the pgrx-generated
//! wrappers.  The SQL signatures in the frozen install/upgrade scripts stay
//! unchanged; only the shared library gains the old symbol names.

#![allow(clippy::missing_safety_doc)]

use pgrx::pg_guard;
use pgrx::pg_sys::{Datum, FunctionCallInfo, Pg_finfo_record};

static FINFO_V1: Pg_finfo_record = Pg_finfo_record { api_version: 1 };

macro_rules! export_contrib_finfo {
    ($($name:ident),* $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            #[doc(hidden)]
            pub extern "C" fn $name() -> &'static Pg_finfo_record {
                &FINFO_V1
            }
        )*
    };
}

export_contrib_finfo!(
    pg_finfo_pg_armor,
    pg_finfo_pg_check_fipsmode,
    pg_finfo_pg_crypt,
    pg_finfo_pg_dearmor,
    pg_finfo_pg_decrypt,
    pg_finfo_pg_decrypt_iv,
    pg_finfo_pg_digest,
    pg_finfo_pg_encrypt,
    pg_finfo_pg_encrypt_iv,
    pg_finfo_pg_gen_salt,
    pg_finfo_pg_gen_salt_rounds,
    pg_finfo_pg_hmac,
    pg_finfo_pg_random_bytes,
    pg_finfo_pg_random_uuid,
    pg_finfo_pgp_armor_headers,
    pg_finfo_pgp_key_id_w,
    pg_finfo_pgp_pub_decrypt_bytea,
    pg_finfo_pgp_pub_decrypt_text,
    pg_finfo_pgp_pub_encrypt_bytea,
    pg_finfo_pgp_pub_encrypt_text,
    pg_finfo_pgp_sym_decrypt_bytea,
    pg_finfo_pgp_sym_decrypt_text,
    pg_finfo_pgp_sym_encrypt_bytea,
    pg_finfo_pgp_sym_encrypt_text,
);

macro_rules! forward_contrib {
    ($name:ident => $wrapper:path) => {
        #[pg_guard]
        #[unsafe(no_mangle)]
        #[doc(hidden)]
        pub unsafe extern "C-unwind" fn $name(fcinfo: FunctionCallInfo) -> Datum {
            unsafe { $wrapper(fcinfo) }
        }
    };
}

macro_rules! forward_contrib_by_nargs {
    ($name:ident => { $($nargs:literal => $wrapper:path),+ $(,)? }) => {
        #[pg_guard]
        #[unsafe(no_mangle)]
        #[doc(hidden)]
        pub unsafe extern "C-unwind" fn $name(fcinfo: FunctionCallInfo) -> Datum {
            let nargs = unsafe { (*fcinfo).nargs };
            match nargs {
                $($nargs => unsafe { $wrapper(fcinfo) },)+
                _ => unreachable!("unexpected number of arguments: {nargs}"),
            }
        }
    };
}

// The text and bytea variants of digest()/hmac() have the same varlena
// payload layout.  Using the bytea wrappers for both preserves contrib's raw
// byte hashing even in non-UTF-8 databases.
forward_contrib!(pg_digest => crate::api::digest::digest_bytea_wrapper);
forward_contrib!(pg_hmac => crate::api::digest::hmac_bytea_wrapper);
forward_contrib!(pg_crypt => crate::api::crypt::crypt_wrapper);
forward_contrib!(pg_gen_salt => crate::api::crypt::gen_salt_wrapper);
forward_contrib!(pg_gen_salt_rounds => crate::api::crypt::gen_salt_rounds_wrapper);
forward_contrib!(pg_encrypt => crate::api::cipher::encrypt_wrapper);
forward_contrib!(pg_decrypt => crate::api::cipher::decrypt_wrapper);
forward_contrib!(pg_encrypt_iv => crate::api::cipher::encrypt_iv_wrapper);
forward_contrib!(pg_decrypt_iv => crate::api::cipher::decrypt_iv_wrapper);
forward_contrib!(pg_dearmor => crate::api::armor::dearmor_wrapper);
forward_contrib!(pgp_armor_headers => crate::api::armor::pgp_armor_headers_wrapper);
forward_contrib!(pgp_key_id_w => crate::api::key::pgp_key_id_wrapper);
forward_contrib!(pg_random_bytes => crate::random::gen_random_bytes_wrapper);
forward_contrib!(pg_random_uuid => crate::random::gen_random_uuid_wrapper);
forward_contrib!(pg_check_fipsmode => crate::random::fips_mode_wrapper);

forward_contrib_by_nargs!(pg_armor => {
    1 => crate::api::armor::armor_wrapper,
    3 => crate::api::armor::armor_with_headers_wrapper,
});
forward_contrib_by_nargs!(pgp_sym_encrypt_text => {
    2 => crate::api::pgp_sym::pgp_sym_encrypt_wrapper,
    3 => crate::api::pgp_sym::pgp_sym_encrypt_options_wrapper,
});
forward_contrib_by_nargs!(pgp_sym_encrypt_bytea => {
    2 => crate::api::pgp_sym::pgp_sym_encrypt_bytea_wrapper,
    3 => crate::api::pgp_sym::pgp_sym_encrypt_bytea_options_wrapper,
});
forward_contrib_by_nargs!(pgp_sym_decrypt_text => {
    2 => crate::api::pgp_sym::pgp_sym_decrypt_wrapper,
    3 => crate::api::pgp_sym::pgp_sym_decrypt_options_wrapper,
});
forward_contrib_by_nargs!(pgp_sym_decrypt_bytea => {
    2 => crate::api::pgp_sym::pgp_sym_decrypt_bytea_wrapper,
    3 => crate::api::pgp_sym::pgp_sym_decrypt_bytea_options_wrapper,
});
forward_contrib_by_nargs!(pgp_pub_encrypt_text => {
    2 => crate::api::pgp_pub::pgp_pub_encrypt_wrapper,
    3 => crate::api::pgp_pub::pgp_pub_encrypt_options_wrapper,
});
forward_contrib_by_nargs!(pgp_pub_encrypt_bytea => {
    2 => crate::api::pgp_pub::pgp_pub_encrypt_bytea_wrapper,
    3 => crate::api::pgp_pub::pgp_pub_encrypt_bytea_options_wrapper,
});
forward_contrib_by_nargs!(pgp_pub_decrypt_text => {
    2 => crate::api::pgp_pub::pgp_pub_decrypt_wrapper,
    3 => crate::api::pgp_pub::pgp_pub_decrypt_password_wrapper,
    4 => crate::api::pgp_pub::pgp_pub_decrypt_options_wrapper,
});
forward_contrib_by_nargs!(pgp_pub_decrypt_bytea => {
    2 => crate::api::pgp_pub::pgp_pub_decrypt_bytea_wrapper,
    3 => crate::api::pgp_pub::pgp_pub_decrypt_bytea_password_wrapper,
    4 => crate::api::pgp_pub::pgp_pub_decrypt_bytea_options_wrapper,
});
