/* contrib/zap_tam/zap_tam--1.0.sql */

-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION zap_tam" to load this file. \quit

CREATE FUNCTION zap_tam_handler(internal)
RETURNS table_am_handler
AS 'MODULE_PATHNAME', 'zap_tam_handler'
LANGUAGE C STRICT;

CREATE ACCESS METHOD zapdb TYPE TABLE HANDLER zap_tam_handler;

COMMENT ON ACCESS METHOD zapdb IS
  'Hanzo SQL native ZapDB Table Access Method (portable LE ZPT2 tuples, zero TOAST)';
