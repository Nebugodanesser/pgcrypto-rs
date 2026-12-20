/* pgcrypto--2.2--2.3.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.3'" to load this file. \quit

-- Version 2.3 adds the additive pgp_key_status() introspection helper.
-- The frozen 2.0, 2.1 and 2.2 functions stay unchanged.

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
