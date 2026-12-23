/* pgcrypto--2.4--2.5.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.5'" to load this file. \quit

-- Version 2.5 rebinds the four lifecycle-aware verification overloads to the
-- unified V4/V6 wrappers. Frozen 2.0-2.4 bindings remain V4-only; 2.5 keeps
-- the same 62-function catalogue.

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
