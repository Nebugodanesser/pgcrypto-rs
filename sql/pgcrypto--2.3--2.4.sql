/* pgcrypto--2.3--2.4.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.4'" to load this file. \quit

-- Version 2.4 rebinds pgp_key_id() and pgp_key_status(), the four
-- lifecycle-aware verification and four lifecycle-aware signing overloads,
-- and the four symmetric-decryption and ten public-key encryption/decryption
-- overloads to the unified V4/V6 wrappers. Frozen 2.0-2.3 bindings remain
-- V4-only when installed directly; 2.4 keeps the same 62-function catalogue.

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
