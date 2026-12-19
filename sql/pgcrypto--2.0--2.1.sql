/* pgcrypto--2.0--2.1.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.1'" to load this file. \quit

-- Version 2.1 adds the extension-only OpenPGP signing and verification API.
-- The frozen 2.0 contrib catalogue stays unchanged.

CREATE FUNCTION pgp_sign(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_detached(text, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
