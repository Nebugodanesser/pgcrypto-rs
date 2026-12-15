/* pgcrypto--1.4--2.0.sql */

-- complain if script is sourced in psql, rather than via ALTER EXTENSION
\echo Use "ALTER EXTENSION pgcrypto UPDATE TO '2.0'" to load this file. \quit

-- Version 2.0 is the Rust implementation.  Its SQL catalogue is identical to
-- contrib 1.4's, so upgrading only records the version change: the additional
-- curves and algorithms are selected at run time, not through new SQL
-- functions.
