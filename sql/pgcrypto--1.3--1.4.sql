/* pgcrypto--1.3--1.4.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '1.4'" to load this file. \quit

-- Version 1.4 only adds fips_mode(), mirroring contrib's 1.3--1.4 script.

CREATE FUNCTION fips_mode() RETURNS boolean
AS 'MODULE_PATHNAME', 'fips_mode_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;
