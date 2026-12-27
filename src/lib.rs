//! `pgcrypto` extension for PostgreSQL: contrib-compatible hashing, HMAC,
//! password hashing, raw ciphers, ASCII armor and OpenPGP operations, plus
//! the extension-only SQL 2.1–2.4 signing/lifecycle/V6 APIs.
//!
//! SQL wiring lives in `api`; the OpenPGP and crypto implementations live in
//! the sibling modules. The inline `extension_sql!` blocks at the bottom of
//! this file define the frozen and upgrade SQL catalog.

use pgrx::prelude::*;

::pgrx::pg_module_magic!(name, version);

/// `_PG_init()`: contrib defines `pgcrypto.builtin_crypto_enabled` when the
/// library is loaded, before any SQL function can consult it.
#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    guc::init();
}

mod armor;
mod compat;
mod crypt;
mod digest;
mod error;
mod guc;
mod mac;
mod name;
mod pgp;
mod random;
mod symmetric;

pub(crate) mod api;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzz;

// Catalog parity with contrib.
//
// pgrx emits named arguments (`"data" text`), while contrib declares none
// (`digest(text, text)`). Argument names are visible in `pg_proc.proargnames`
// and `\df`, so recreate the functions with the exact contrib shape. The
// bodies still point at the pgrx-generated wrappers.
//
// `gen_random_uuid()` needs `CREATE OR REPLACE` rather than `DROP`/`CREATE`:
// an unqualified `DROP FUNCTION gen_random_uuid()` resolves to the built-in
// `pg_catalog.gen_random_uuid()`. `CREATE OR REPLACE` looks the function up
// in the creation namespace instead, and also drops the `STRICT` marker that
// pgrx infers for zero-argument functions (contrib has none there).
::pgrx::extension_sql!(
    r#"
DROP FUNCTION digest(text, text);
CREATE FUNCTION digest(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION digest(bytea, text);
CREATE FUNCTION digest(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION hmac(text, text, text);
CREATE FUNCTION hmac(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION hmac(bytea, bytea, text);
CREATE FUNCTION hmac(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION crypt(text, text);
CREATE FUNCTION crypt(text, text) RETURNS text
AS 'MODULE_PATHNAME', 'crypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION gen_salt(text);
CREATE FUNCTION gen_salt(text) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION gen_salt(text, integer);
CREATE FUNCTION gen_salt(text, integer) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_rounds_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION encrypt(bytea, bytea, text);
CREATE FUNCTION encrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION decrypt(bytea, bytea, text);
CREATE FUNCTION decrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION encrypt_iv(bytea, bytea, bytea, text);
CREATE FUNCTION encrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION decrypt_iv(bytea, bytea, bytea, text);
CREATE FUNCTION decrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

-- Encryption functions are volatile because of the random session key, salt,
-- IV and prefix; decryption is immutable.
DROP FUNCTION pgp_sym_encrypt(bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt(bytea, bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt_bytea(bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION armor(bytea);
CREATE FUNCTION armor(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'armor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION armor(bytea, text[], text[]);
CREATE FUNCTION armor(bytea, text[], text[]) RETURNS text
AS 'MODULE_PATHNAME', 'armor_with_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION dearmor(text);
CREATE FUNCTION dearmor(text) RETURNS bytea
AS 'MODULE_PATHNAME', 'dearmor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

-- The input argument is deliberately unnamed, and `key`/`value` are OUT
-- parameters, matching contrib's `proargnames` of {"",key,value}.
DROP FUNCTION pgp_armor_headers(text);
CREATE FUNCTION pgp_armor_headers(text, OUT key text, OUT value text)
RETURNS SETOF record
AS 'MODULE_PATHNAME', 'pgp_armor_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_key_id(bytea);
CREATE FUNCTION pgp_key_id(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION gen_random_bytes(integer);
CREATE FUNCTION gen_random_bytes(integer) RETURNS bytea
AS 'MODULE_PATHNAME', 'gen_random_bytes_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION fips_mode();
CREATE FUNCTION fips_mode() RETURNS boolean
AS 'MODULE_PATHNAME', 'fips_mode_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION gen_random_uuid()
RETURNS uuid
AS 'MODULE_PATHNAME', 'gen_random_uuid_wrapper'
LANGUAGE c /* Rust */
VOLATILE PARALLEL SAFE;
"#,
    name = "contrib_catalog_parity",
    finalize
);

// Extension-only SQL 2.1 signing and verification API.
//
// pgrx emits named, bytea-typed overloads for the wrappers; recreate the
// public signatures with unnamed arguments and `text` where the API exposes
// text. The 2.0 catalogue above stays untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION pgp_sign(bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify(bytea, bytea);
CREATE FUNCTION pgp_verify(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_bytea(bytea, bytea);
CREATE FUNCTION pgp_verify_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached(bytea, bytea, bytea);
CREATE FUNCTION pgp_verify_detached(text, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "signing_api",
    requires = [
        pgp_sign,
        pgp_sign_password,
        pgp_sign_options,
        pgp_sign_bytea,
        pgp_sign_bytea_password,
        pgp_sign_bytea_options,
        pgp_verify,
        pgp_verify_bytea,
        pgp_sign_detached,
        pgp_sign_detached_password,
        pgp_sign_detached_options,
        pgp_sign_detached_bytea,
        pgp_sign_detached_bytea_password,
        pgp_sign_detached_bytea_options,
        pgp_verify_detached,
        pgp_verify_detached_bytea
    ]
);

// Extension-only SQL 2.2 lifecycle-aware signing and verification API.
//
// Same reshaping as 2.1: pgrx emits named wrappers; recreate the public
// signatures with unnamed arguments and text where the API exposes text.
// The frozen 2.1 functions above stay untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION pgp_sign(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached(bytea, bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "lifecycle_api",
    requires = [
        pgp_sign_at,
        pgp_sign_bytea_at,
        pgp_sign_detached_at,
        pgp_sign_detached_bytea_at,
        pgp_verify_at,
        pgp_verify_bytea_at,
        pgp_verify_detached_at,
        pgp_verify_detached_bytea_at
    ]
);

// Extension-only SQL 2.3 key-status introspection API.
//
// pgrx emits named arguments for the wrapper; recreate the public signature
// with unnamed input arguments and named OUT columns, matching the style of
// the frozen 2.0/2.1/2.2 APIs. The frozen earlier functions stay untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION IF EXISTS pgp_key_status(bytea, timestamptz, text[]);
CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])
RETURNS TABLE (
    fingerprint text,
    key_id text,
    primary_fingerprint text,
    is_subkey boolean,
    can_certify boolean,
    can_sign boolean,
    can_encrypt boolean,
    can_authenticate boolean,
    created_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    trusted boolean,
    valid boolean,
    status text,
    reason text
)
AS 'MODULE_PATHNAME', 'pgp_key_status_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_status_api",
    requires = [pgp_key_status]
);

// Extension-only SQL 2.4 unified key inspection API.
//
// The two existing public functions are rebound in place to the unified
// V4/V6 wrappers via CREATE OR REPLACE, preserving user dependencies while
// leaving the 2.4 catalogue at 62 functions. Frozen 2.0-2.3 scripts keep
// binding to the V4-only wrappers. pgrx emits named arguments for wrappers,
// so recreate the public signatures with unnamed inputs and the exact 2.3
// OUT columns.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_key_id(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_key_status(bytea, timestamptz, text[])
RETURNS TABLE (
    fingerprint text,
    key_id text,
    primary_fingerprint text,
    is_subkey boolean,
    can_certify boolean,
    can_sign boolean,
    can_encrypt boolean,
    can_authenticate boolean,
    created_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    trusted boolean,
    valid boolean,
    status text,
    reason text
)
AS 'MODULE_PATHNAME', 'pgp_key_status_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_inspection_api_24",
    requires = ["key_status_api"]
);

// Extension-only SQL 2.4 unified signature verification API.
//
// The four lifecycle-aware verification overloads added in SQL 2.2 are
// rebound in place to V4/V6 wrappers via CREATE OR REPLACE. The 62-function
// catalogue stays unchanged, frozen 2.1-2.3 scripts keep binding to the
// V4-only wrappers, and the lifecycle-blind SQL 2.1 verification functions
// remain V4-only.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_verification_api_24",
    requires = ["lifecycle_api"]
);

// Extension-only SQL 2.4 unified signature generation API.
//
// The four lifecycle-aware signing overloads added in SQL 2.2 are rebound in
// place to V4/V6 wrappers via CREATE OR REPLACE. The 62-function catalogue
// stays unchanged, frozen 2.1-2.3 scripts keep binding to the V4-only signing
// wrappers, and the lifecycle-blind SQL 2.1 signing functions remain V4-only.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_sign(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;
"#,
    name = "key_signing_api_24",
    requires = ["lifecycle_api"]
);

// Extension-only SQL 2.4 unified public-key and symmetric encryption /
// decryption API.
//
// The fourteen existing encryption/decryption overloads are rebound in place
// to V4/V6 unified wrappers via CREATE OR REPLACE. The 62-function catalogue
// stays unchanged, and frozen 2.0-2.3 scripts keep binding to the V4-only
// wrappers. Symmetric encryption stays frozen V4; symmetric decryption adds
// v6 SKESK/SEIPDv2 and Argon2 v4 SKESK handling.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_encryption_api_24",
    requires = ["contrib_catalog_parity"]
);

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    // `#[pg_schema]` requires an inline module and pgrx expects `#[pg_test]`
    // functions to stay in this module's `tests` schema, so the domain files
    // under `src/tests/` are included here rather than declared as submodules.
    include!("tests/common.rs");
    include!("tests/catalog.rs");
    include!("tests/fixtures.rs");
    include!("tests/v6_support.rs");
    include!("tests/digest.rs");
    include!("tests/crypt.rs");
    include!("tests/cipher.rs");
    include!("tests/armor.rs");
    include!("tests/pgp_sym.rs");
    include!("tests/pgp_id_pub.rs");
    include!("tests/signing.rs");
    include!("tests/key_status.rs");
    include!("tests/key_status_v6.rs");
    include!("tests/verify_v6.rs");
    include!("tests/sign_v6.rs");
    include!("tests/encryption_v6.rs");
}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}

    #[must_use]
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec![]
    }
}
