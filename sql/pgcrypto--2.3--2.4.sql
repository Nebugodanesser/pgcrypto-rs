/* pgcrypto--2.3--2.4.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.4'" to load this file. \quit

-- Version 2.4 adds the read-only RFC 9580 v6 key inspection functions.
-- They reject V4/V5 key blocks and accept only 64-hex v6 trust anchors.
-- The frozen 2.0, 2.1, 2.2 and 2.3 functions stay unchanged.

CREATE FUNCTION pgp_key_id_v6(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_v6_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE FUNCTION pgp_key_status_v6(bytea, timestamptz, text[])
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
AS 'MODULE_PATHNAME', 'pgp_key_status_v6_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
