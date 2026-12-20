/* pgcrypto--2.1--2.2.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.2'" to load this file. \quit

-- Version 2.2 adds lifecycle-aware, explicit-time and explicit-trust-anchor
-- overloads for OpenPGP signing and verification. The frozen 2.0 and 2.1
-- functions stay unchanged.

CREATE FUNCTION pgp_sign(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
