/* pgcrypto--1.4.sql */

-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION pgcrypto" to load this file. \quit

CREATE FUNCTION digest(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION digest(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION hmac(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION hmac(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION crypt(text, text) RETURNS text
AS 'MODULE_PATHNAME', 'crypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION gen_salt(text) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION gen_salt(text, integer) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_rounds_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION encrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION decrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION encrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION decrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_encrypt(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_encrypt(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_options_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_options_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION armor(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'armor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION armor(bytea, text[], text[]) RETURNS text
AS 'MODULE_PATHNAME', 'armor_with_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION dearmor(text) RETURNS bytea
AS 'MODULE_PATHNAME', 'dearmor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_armor_headers(text, OUT key text, OUT value text)
RETURNS SETOF record
AS 'MODULE_PATHNAME', 'pgp_armor_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_key_id(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_password_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_options_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_password_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_options_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION gen_random_bytes(integer) RETURNS bytea
AS 'MODULE_PATHNAME', 'gen_random_bytes_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION fips_mode() RETURNS boolean
AS 'MODULE_PATHNAME', 'fips_mode_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION gen_random_uuid()
RETURNS uuid
AS 'MODULE_PATHNAME', 'gen_random_uuid_wrapper'
LANGUAGE c /* Rust */
VOLATILE PARALLEL SAFE;
