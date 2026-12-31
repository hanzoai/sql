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
run() { "$B/sql_ctl" -D "$1" -l "$W/log" -w -t 300 -o "-k $sock -c listen_addresses=" "$2"; }
sql() { "$B/sql" -X -v ON_ERROR_STOP=1 -h "$sock" -d postgres -Atq "$@"; }
live=
finish() {
  status=$?
  [ "$status" = 0 ] || tail -n 40 "$W/log" 2>/dev/null
  [ -z "$live" ] || "$B/sql_ctl" -D "$live" -m immediate stop >/dev/null 2>&1 || :
  rm -rf "$sock"
}
trap finish EXIT

case $verb in
write)
  mkdir -p "$W/wal"
  "$B/sql_initdb" -D "$W/live" --encoding=UTF8 --locale-provider=builtin --builtin-locale=C.UTF-8 \
    --locale=C.UTF-8 --data-checksums --auth=trust >/dev/null
  cat >>"$W/live/postgresql.conf" <<EOF
wal_level = replica
archive_mode = on
archive_command = 'test ! -f $W/wal/%f && cp %p $W/wal/%f'
max_parallel_maintenance_workers = 0
autovacuum = off
EOF
  live=$W/live; run "$live" start
  # Keep out-of-line values in both the base copy and the subsequent WAL.
  sql <<'SQL'
CREATE TABLE chunks (id integer PRIMARY KEY, payload text NOT NULL);
ALTER TABLE chunks ALTER COLUMN payload SET STORAGE EXTERNAL;
INSERT INTO chunks SELECT i, repeat(md5(i::text), 512) FROM generate_series(1, 64) i;
SQL
  "$B/sql_basebackup" -h "$sock" -D "$W/base" -c fast -X none --manifest-checksums=SHA256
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

UPDATE chunks SET payload = reverse(payload) WHERE id % 3 = 0;
DELETE FROM chunks WHERE id % 5 = 0;
INSERT INTO chunks SELECT i, repeat(md5(i::text), 512) FROM generate_series(65, 96) i;
VACUUM (FREEZE, DISABLE_PAGE_SKIPPING) chunks;

CREATE FUNCTION check_heaps() RETURNS void LANGUAGE plpgsql AS $$
DECLARE fault text;
BEGIN
  SELECT format('%s: %s', t.rel, v.msg) INTO fault
  FROM unnest(ARRAY['still'::regclass, 'churn'::regclass, 'chunks'::regclass]) AS t(rel)
  CROSS JOIN LATERAL verify_heapam(t.rel, on_error_stop => true, check_toast => true) v
  LIMIT 1;
  IF FOUND THEN RAISE 'heap damaged: %', fault; END IF;
END $$;

-- Include every out-of-line byte in the comparison.
CREATE FUNCTION rows() RETURNS text LANGUAGE sql AS $$
  SELECT md5(coalesce((SELECT string_agg(s::text, '|' ORDER BY id) FROM still s), '') ||
             coalesce((SELECT string_agg(c::text, '|' ORDER BY id) FROM churn c), '') ||
             coalesce((SELECT string_agg(x::text, '|' ORDER BY id) FROM chunks x), '')) $$;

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
SELECT check_heaps();
CREATE TABLE said AS SELECT rows() AS rows;
CHECKPOINT;
SQL
  sql -c 'SELECT pg_current_wal_flush_lsn()' >"$W/replay"
  sql -c 'SELECT pg_switch_wal()'
  run "$live" stop; live=
  rm -rf "$W/live"
  ;;
check)
  # A manifest without the required WAL must fail before the server starts.
  if "$B/sql_verifybackup" --quiet --wal-path="$sock" "$W/base" 2>"$W/missing-wal.log"; then
    echo 'accepted a base backup without its required WAL' >&2
    exit 1
  fi
  "$B/sql_verifybackup" --quiet --wal-path="$W/wal" "$W/base"
  live=$W/base
  chmod 700 "$live"
  cat >>"$live/postgresql.conf" <<EOF
archive_mode = off
restore_command = 'cp $W/wal/%f %p'
EOF
  touch "$live/standby.signal"
  run "$live" start
  sql -v replay="$(<"$W/replay")" <<'SQL'
\set VERBOSITY terse
WAIT FOR LSN :'replay' WITH (MODE 'standby_replay', TIMEOUT '120s');
DO $$
DECLARE bad text;
BEGIN
  IF NOT pg_is_in_recovery() THEN RAISE 'expected a read-only standby'; END IF;
  IF (SELECT rows FROM said) IS DISTINCT FROM rows() THEN RAISE 'rows differ after replay'; END IF;
  SELECT string_agg(name, ', ') INTO bad FROM built WHERE sum IS NULL OR sum IS DISTINCT FROM pages(name);
  IF bad IS NOT NULL THEN RAISE 'index pages differ after replay: %', bad; END IF;
  PERFORM check_heaps();
END $$;

SELECT pg_promote(true, 60);
DO $$
DECLARE i record;
BEGIN
  IF pg_is_in_recovery() THEN RAISE 'standby did not promote'; END IF;
  IF (SELECT rows FROM said) IS DISTINCT FROM rows() THEN RAISE 'rows differ after promotion'; END IF;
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
  SELECT string_agg(name, ', ') INTO bad FROM built WHERE sum IS DISTINCT FROM pages(name || '_here');
  IF bad IS NOT NULL THEN RAISE 'index built here differs: %', bad; END IF;
END $$;

-- This host takes over as the writer.
INSERT INTO churn SELECT id + 200000, t, f, r, d, j, p FROM still WHERE id % 7 = 0;
UPDATE churn SET t = t || id WHERE id % 11 = 0;
VACUUM churn;
SELECT bt_index_parent_check(indexrelid::regclass, true, true) FROM pg_index i JOIN pg_class c ON c.oid = indexrelid
  JOIN pg_am a ON a.oid = c.relam WHERE indrelid = 'churn'::regclass AND a.amname = 'btree';
UPDATE chunks SET payload = payload || id WHERE id % 2 = 0;
VACUUM (FREEZE, DISABLE_PAGE_SKIPPING) chunks, churn;
SELECT check_heaps();
SQL
  run "$live" stop; live=
  "$B/sql_checksums" --check -D "$W/base"
  echo "portable: replayed, identical and writable on $(uname -m)"
  ;;
*) sed -n 2,8p "$0"; exit 2 ;;
esac
