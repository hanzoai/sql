#!/usr/bin/env bash
# One on-disk format on every architecture.
#
#   portable.sh write <bin> <dir>   make a cluster, back it up, run a workload with WAL archived
#   portable.sh check <bin> <dir>   replay that backup and WAL here, prove it, and write to it
#
# CI writes on each architecture and checks on the other.
set -euo pipefail
[ $# = 3 ] || { sed -n 2,8p "$0"; exit 2; }
verb=$1 B=$2 W=$(realpath -m "$3")
sock=$(mktemp -d) # a unix socket path must be short
CTL="$B/sql_ctl"; [ -x "$CTL" ] || CTL="$B/pg_ctl"
SQLCLI="$B/sql"; [ -x "$SQLCLI" ] || SQLCLI="$B/psql"
INITDB="$B/sql_initdb"; [ -x "$INITDB" ] || INITDB="$B/initdb"
BASEBACKUP="$B/sql_basebackup"; [ -x "$BASEBACKUP" ] || BASEBACKUP="$B/pg_basebackup"
CHECKSUMS="$B/sql_checksums"; [ -x "$CHECKSUMS" ] || CHECKSUMS="$B/pg_checksums"
run() { "$CTL" -D "$1" -l "$W/log" -w -t 300 -o "-k $sock -c listen_addresses=" "$2"; }
sql() { "$SQLCLI" -X -v ON_ERROR_STOP=1 -h "$sock" -d postgres -Atq "$@"; }
live=
finish() {
  status=$?
  [ "$status" = 0 ] || tail -n 40 "$W/log" 2>/dev/null
  [ -z "$live" ] || "$CTL" -D "$live" -m immediate stop >/dev/null 2>&1 || :
  rm -rf "$sock"
}
trap finish EXIT

case $verb in
write)
  mkdir -p "$W/wal"
  "$INITDB" -D "$W/live" --encoding=UTF8 --locale-provider=builtin --builtin-locale=C.UTF-8 \
    --locale=C.UTF-8 --data-checksums --auth=trust >/dev/null
  cat >>"$W/live/postgresql.conf" <<EOF
wal_level = replica
archive_mode = on
archive_command = 'test ! -f $W/wal/%f && cp %p $W/wal/%f'
max_parallel_maintenance_workers = 0
autovacuum = off
EOF
  live=$W/live; run "$live" start
  "$BASEBACKUP" -h "$sock" -D "$W/base" -c fast -X none --no-manifest
  sql <<'SQL'
CREATE EXTENSION pageinspect;
CREATE EXTENSION amcheck;
CREATE EXTENSION pg_trgm;

-- Every byte of a relation but each page's LSN, checksum, and the standard
-- free-space hole [pd_lower, pd_upper) omitted by REGBUF_STANDARD WAL images
-- and zeroed on replay (cf. bufmask.c:mask_unused_space; non-standard pages
-- with pd_lower <= 24 such as BRIN revmap are hashed in full past checksum).
CREATE FUNCTION pages(r text) RETURNS text LANGUAGE sql AS $$
  SELECT md5(string_agg(
    md5(CASE
          WHEN h.lower > 24 AND h.lower < h.upper
          THEN substr(p, 11, h.lower - 10) || substr(p, h.upper + 1)
          ELSE substr(p, 11)
        END),
    '' ORDER BY b))
  FROM generate_series(0, pg_relation_size(r::regclass) / current_setting('block_size')::int - 1) b,
       LATERAL get_raw_page(r, b::int) p,
       LATERAL page_header(p) h $$;

CREATE TABLE still (id bigint PRIMARY KEY, t text, f float8, r real, d timestamptz, j jsonb, p point);
INSERT INTO still
SELECT i, chr(161 + i * 79 % 700) || chr(33 + i * 47 % 90) || chr(161 + i * 31 % 700) || i,
       (i * 1.1::float8) * (i * 0.3::float8) + i / 7.0::float8, sqrt(i::float8)::real,
       'epoch'::timestamptz + i * interval '37 minutes',
       jsonb_build_object('n', i % 97, 'k' || i % 13, chr(200 + i % 300)),
       point(i / 3.0::float8, -i / 7.0::float8)
FROM generate_series(1, 40000) i;
ANALYZE still;

CREATE TABLE churn (LIKE still INCLUDING ALL);
CREATE INDEX ON churn (t);
CREATE INDEX ON churn USING gin (j);
CREATE INDEX ON churn USING gist (p);
CREATE INDEX ON churn USING spgist (t);
CREATE INDEX ON churn USING hash (t);
CREATE INDEX ON churn USING gin (t gin_trgm_ops);

-- Every value in both tables.
CREATE FUNCTION rows() RETURNS text LANGUAGE sql AS $$
  SELECT md5(coalesce((SELECT string_agg(s::text, '|' ORDER BY id) FROM still s), '') ||
             coalesce((SELECT string_agg(c::text, '|' ORDER BY id) FROM churn c), '')) $$;

INSERT INTO churn SELECT * FROM still;
UPDATE churn SET t = reverse(t), f = f * r + id WHERE id % 3 = 0;
DELETE FROM churn WHERE id % 5 = 0;
VACUUM churn;
INSERT INTO churn SELECT id + 100000, t, f, r, d, j, p FROM still WHERE id % 2 = 0;

CREATE TABLE built (name text PRIMARY KEY, def text, sum text);
INSERT INTO built (name, def) VALUES
  ('s_text',  'btree (t)'),
  ('s_float', 'btree ((f * r + id), f)'),
  ('s_point', 'btree ((p <-> point(1, 2)))'),
  ('s_hash',  'hash (t)'),
  ('s_floathash', 'hash (f)'),
  ('s_json',  'gin (j)'),
  ('s_trgm',  'gin (t gin_trgm_ops)'),
  ('s_brin',  'brin (d)');
SELECT format('CREATE INDEX %I ON still USING %s', name, def) FROM built ORDER BY name \gexec
UPDATE built SET sum = pages(name);
CREATE TABLE said AS SELECT rows() AS rows;
SELECT pg_switch_wal();
SQL
  run "$live" stop; live=
  rm -rf "$W/live"
  ;;
check)
  live=$W/base
  chmod 700 "$live"
  cat >>"$live/postgresql.conf" <<EOF
archive_mode = off
restore_command = 'cp $W/wal/%f %p'
EOF
  touch "$live/recovery.signal"
  run "$live" start
  until [ "$(sql -c 'SELECT pg_is_in_recovery()')" = f ]; do sleep 1; done
  sql <<'SQL'
\set VERBOSITY terse
DO $$
DECLARE i record; bad text;
BEGIN
  IF (SELECT rows FROM said) <> rows() THEN RAISE 'rows differ after replay'; END IF;
  SELECT string_agg(name, ', ') INTO bad FROM built WHERE sum <> pages(name);
  IF bad IS NOT NULL THEN RAISE 'index pages differ after replay: %', bad; END IF;
  SELECT string_agg(v::text, '; ') INTO bad FROM pg_class c, verify_heapam(c.oid::regclass) v
   WHERE c.relname IN ('still', 'churn');
  IF bad IS NOT NULL THEN RAISE 'heap damaged: %', left(bad, 500); END IF;
  FOR i IN SELECT c.oid::regclass AS r, a.amname FROM pg_class c JOIN pg_am a ON a.oid = c.relam
           WHERE a.amname IN ('btree', 'gin') AND c.relpersistence = 'p' LOOP
    IF i.amname = 'btree' THEN PERFORM bt_index_parent_check(i.r, true, true);
    ELSE PERFORM gin_index_check(i.r); END IF;
  END LOOP;
END $$;

-- The same index built here is the same bytes.
SELECT format('CREATE INDEX %I ON still USING %s', name || '_here', def) FROM built ORDER BY name \gexec
DO $$
DECLARE bad text;
BEGIN
  SELECT string_agg(name, ', ') INTO bad FROM built WHERE sum <> pages(name || '_here');
  IF bad IS NOT NULL THEN RAISE 'index built here differs: %', bad; END IF;
END $$;

-- This host takes over as the writer.
INSERT INTO churn SELECT id + 200000, t, f, r, d, j, p FROM still WHERE id % 7 = 0;
UPDATE churn SET t = t || id WHERE id % 11 = 0;
VACUUM churn;
SELECT bt_index_parent_check(indexrelid::regclass, true, true) FROM pg_index i JOIN pg_class c ON c.oid = indexrelid
  JOIN pg_am a ON a.oid = c.relam WHERE indrelid = 'churn'::regclass AND a.amname = 'btree';
SELECT count(*) || ' heap faults' FROM verify_heapam('churn');
SQL
  run "$live" stop; live=
  "$CHECKSUMS" --check -D "$W/base"
  echo "portable: replayed, identical and writable on $(uname -m)"
  ;;
*) sed -n 2,8p "$0"; exit 2 ;;
esac
