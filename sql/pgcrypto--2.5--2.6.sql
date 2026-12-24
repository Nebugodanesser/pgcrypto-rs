/* pgcrypto--2.5--2.6.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.6'" to load this file. \quit

-- Version 2.6 rebinds the four lifecycle-aware signing overloads to the
-- unified V4/V6 wrappers. Frozen 2.0-2.5 bindings remain V4-only; 2.6 keeps
-- the same 62-function catalogue.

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
