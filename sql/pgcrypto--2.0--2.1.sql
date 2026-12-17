/* pgcrypto--2.0--2.1.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.1'" to load this file. \quit

-- Version 2.1 is reserved for the extension-only OpenPGP signing and
-- verification API.  No signing functions are added yet, so this upgrade only
-- records the version change; the 2.0 catalogue stays frozen and unchanged.
