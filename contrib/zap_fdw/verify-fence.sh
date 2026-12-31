#!/bin/sh
# verify-fence.sh — a server hanzod has fenced acknowledges no ZAP write,
# whatever a ZAP client has SET, inside a transaction or out.
#
# Run as an unprivileged user with zap_fdw installed:  verify-fence.sh <sql bin dir> [library dir]
set -eu
B=$1 L=${2:-}
CTL="$B/sql_ctl"; [ -x "$CTL" ] || CTL="$B/pg_ctl"
INITDB="$B/sql_initdb"; [ -x "$INITDB" ] || INITDB="$B/initdb"
SQLCLI="$B/sql"; [ -x "$SQLCLI" ] || SQLCLI="$B/psql"
BACKUP="$B/sql_basebackup"; [ -x "$BACKUP" ] || BACKUP="$B/pg_basebackup"
w=$(mktemp -d)
cd "$w"
cleanup() {
  status=$?
  [ "$status" = 0 ] || { tail -n 15 log 2>/dev/null || :; tail -n 15 standby.log 2>/dev/null || :; }
  "$CTL" -D standby -m immediate stop >/dev/null 2>&1 || :
  "$CTL" -D data -m immediate stop >/dev/null 2>&1 || :
  rm -rf "$w"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
Z=27541
"$INITDB" --no-sync -D data >/dev/null
cat >>data/postgresql.conf <<EOF
port = 27540
listen_addresses = ''
unix_socket_directories = '$w'
fsync = off
shared_preload_libraries = 'zap_fdw'
zap.enabled = on
zap.allow_legacy_json = on
zap.listen_address = '127.0.0.1'
zap.port = $Z
zap.database = 'postgres'
zap.workers = 1
zap.tx_workers = 1
EOF
[ -z "$L" ] || echo "dynamic_library_path = '$L:\$libdir'" >>data/postgresql.conf
"$CTL" -D data -l log -w start >/dev/null
sql() { "$SQLCLI" -X -v ON_ERROR_STOP=1 -h "$w" -p 27540 -d postgres -Atq "$@"; }
sql -c 'CREATE TABLE t (i int)'

# what hanzod's fence sets (daemon/src/ha/hooks/pg.rs)
cat >fence.sh <<EOF
"$SQLCLI" -X -h "$w" -p 27540 -d postgres -Atq \
  -c "ALTER SYSTEM SET default_transaction_read_only = 'on'" \
  -c "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (hanzo_fenced)'" \
  -c "SELECT pg_reload_conf()" >/dev/null
sh until.sh "SELECT current_setting('synchronous_standby_names') = 'FIRST 1 (hanzo_fenced)'"
EOF
cat >lift.sh <<EOF
"$SQLCLI" -X -h "$w" -p 27540 -d postgres -Atq \
  -c "ALTER SYSTEM RESET default_transaction_read_only" \
  -c "ALTER SYSTEM RESET synchronous_standby_names" \
  -c "SELECT pg_reload_conf()" >/dev/null
sh until.sh "SELECT current_setting('default_transaction_read_only') = 'off' AND current_setting('synchronous_standby_names') = ''"
EOF
# A new session sees a setting only after the workers were signalled.
cat >until.sh <<EOF
for i in \$(seq 1 600); do
  [ "\$("$SQLCLI" -X -h "$w" -p 27540 -d postgres -Atqc "\$1")" = t ] && exit 0
  sleep 0.1
done
echo "verify-fence: timed out: \$1" >&2
exit 1
EOF

# zap step... : each step is "path sql" or "!script", all on one connection.
# Prints "status body" per request.
zap() {
  perl -MIO::Socket::INET -e '
    my $port = shift;
    my $s;
    for my $try (1 .. 30) {
      $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port) and last;
      sleep 1;
    }
    die "connect: $!" unless $s;
    for (@ARGV) {
      if (/^!(.*)/) { system("sh", $1) == 0 or die "step $1"; next }
      my ($path, $sql) = split / /, $_, 2;
      my $op_id = "POST $path";
      my $body = defined $sql ? qq({"sql":"$sql"}) : "{}";
      my ($head, $tail) = ("\0" x 64, "");
      for ([16, $op_id], [56, $body]) {
        my ($off, $v) = @$_;
        substr($head, $off, 8) = pack("VV", 64 + length($tail) - $off, length $v);
        $tail .= $v;
      }
      my $size = 80 + length $tail;
      print $s pack("N", $size), "ZAP\0", pack("vvVV", 2, 0x82 << 8, 16, $size), $head, $tail;
      $s->flush;
      local $SIG{ALRM} = sub { print "000 no reply\n"; exit };
      alarm 30;
      read($s, my $len, 4) == 4 or do { print "000 closed\n"; exit };
      read($s, my $f, unpack("N", $len));
      alarm 0;
      substr($f, 0, 4) eq "ZAP\0" && (unpack("v", substr($f, 6, 2)) >> 8) == 0x83
        or die "bad native ZAP OpResponse frame";
      my ($rel, $n) = unpack("VV", substr($f, 32, 8));
      my $out = $n ? substr($f, 32 + $rel, $n) : "";
      print unpack("V", substr($f, 16, 4)), " ", $out, "\n";
    }
  ' $Z "$@"
}
bad=0
waiting="SELECT count(*) > 0 FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
check() { echo "verify-fence: $*" >&2; bad=1; }

zap '/exec INSERT INTO t VALUES (0)' | grep -q '^200' || { echo "verify-fence: ZAP does not answer" >&2; exit 1; }

# a client turns synchronous commit off, then the server is fenced
zap '/exec SET synchronous_commit = off' >/dev/null
sh fence.sh
out=$(zap '/exec INSERT INTO t VALUES (1)')
case $out in 200*) check "a fenced server acknowledged a write: $out" ;; esac

# the same with the fence landing inside an open transaction
sh lift.sh
out=$(zap /begin '/exec SET LOCAL synchronous_commit = off' '/exec INSERT INTO t VALUES (2)' '!fence.sh' /commit | tail -1)
case $out in 200*) check "a fenced server acknowledged a commit: $out" ;; esac
[ "$(sql -c 'SELECT count(*) FROM t WHERE i > 0')" = 0 ] || check "a fenced write is visible"

# read-only alone, as cmd/sqlha demotes, landing inside an open transaction
cat >ro.sh <<EOF
"$SQLCLI" -X -h "$w" -p 27540 -d postgres -Atq \
  -c "ALTER SYSTEM SET default_transaction_read_only = 'on'" -c "SELECT pg_reload_conf()" >/dev/null
sh until.sh "SELECT current_setting('default_transaction_read_only') = 'on'"
EOF
sh lift.sh
out=$(zap /begin '/exec INSERT INTO t VALUES (6)' '!ro.sh' /commit | tail -1)
case $out in 200*) check "a demoted server acknowledged a commit: $out" ;; esac

# a deferred trigger turns sync off at commit, and the fence lands while it runs
sh lift.sh
sql -c 'CREATE TABLE d (i int)' \
  -c "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM set_config(''synchronous_commit'', ''off'', false); PERFORM pg_sleep(4); RETURN NULL; END'" \
  -c 'CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON d DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow()'
(sh until.sh "SELECT count(*) > 0 FROM pg_stat_activity WHERE wait_event = 'PgSleep'"; sh fence.sh) &
out=$(zap '/exec INSERT INTO d VALUES (1)')
wait $!
case $out in 200*) check "a deferred trigger got a write past the fence: $out" ;; esac

# a commit waiting for a standby is cancelled: it is on this disk only
sh lift.sh
sql -c 'CREATE UNLOGGED TABLE u (i int)'
sql -c "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (nobody)'" -c 'SELECT pg_reload_conf()' >/dev/null
sh until.sh "SELECT current_setting('synchronous_standby_names') = 'FIRST 1 (nobody)'"
# nothing to replicate, nothing to wait for
out=$(zap '/exec INSERT INTO u VALUES (1)')
case $out in 200*) ;; *) check "an unlogged write was not acknowledged: $out" ;; esac
(sh until.sh "$waiting"; sql -c "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE wait_event = 'SyncRep'" >/dev/null) &
out=$(zap '/exec INSERT INTO t VALUES (4)')
wait $!
case $out in "000 closed") ;; *) check "a cancelled wait was not closed without a reply: $out" ;; esac

# one client's setting does not reach the next
sh lift.sh
zap '/exec SET synchronous_commit = off' >/dev/null
zap "/query SELECT current_setting('synchronous_commit') AS s" | grep -q '"on"' ||
  check "a client's SET reached the next request"
sql -c 'CREATE ROLE other'
zap '/exec SET SESSION AUTHORIZATION other' >/dev/null
zap '/query SELECT session_user AS s' | grep -q '"other"' &&
  check "a client's identity reached the next request"
zap '/exec INSERT INTO t VALUES (3)' | grep -q '^200' || check "no write after the fence was lifted"

# a commit waiting for a standby is terminated: no reply, and the worker goes
sql -c "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (nobody)'" -c 'SELECT pg_reload_conf()' >/dev/null
sh until.sh "SELECT current_setting('synchronous_standby_names') = 'FIRST 1 (nobody)'"
(sh until.sh "$waiting"; sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE wait_event = 'SyncRep'" >/dev/null) &
out=$(zap '/exec INSERT INTO t VALUES (5)')
wait $!
case $out in "000 closed") ;; *) check "a terminated worker did not stop waiting: $out" ;; esac
sh lift.sh

# read-only startup: workers must NOT crashloop on CREATE TABLE IF NOT EXISTS _entities
sql -c "ALTER SYSTEM SET default_transaction_read_only = 'on'" >/dev/null
"$CTL" -D data -l log -w restart >/dev/null
out=$(zap '/query SELECT 1 AS ok')
case $out in 200*) ;; *) check "read-only startup failed read query: $out" ;; esac
out=$(zap '/exec INSERT INTO t VALUES (98)')
case $out in 200*) check "read-only startup acknowledged a write: $out" ;; esac
sh lift.sh
out=$(zap '/exec INSERT INTO t VALUES (99)')
case $out in 200*) ;; *) check "primary failed write after lifting read-only startup: $out" ;; esac

# hot standby: zap listener starts cleanly at consistent state, serves read-only
# queries without CREATE TABLE crashloops, rejects writes, and promotes cleanly
sql -c 'DROP TABLE IF EXISTS _entities, _zap_kv'
"$BACKUP" -h "$w" -p 27540 -D standby -R -X stream >/dev/null
ZS=27543
cat >>standby/postgresql.conf <<EOF
port = 27542
listen_addresses = ''
unix_socket_directories = '$w'
hot_standby = on
zap.port = $ZS
EOF
"$CTL" -D standby -l standby.log -w start >/dev/null
# wait until standby is serving read-only queries
for i in $(seq 1 100); do
  [ "$("$SQLCLI" -X -h "$w" -p 27542 -d postgres -Atqc 'SELECT pg_is_in_recovery()')" = t ] && break
  sleep 0.1
done
out=$(Z=$ZS; zap '/query SELECT count(*) AS n FROM t')
case $out in 200*) ;; *) check "hot standby failed read-only ZAP query: $out" ;; esac
out=$(Z=$ZS; zap '/exec INSERT INTO t VALUES (100)')
case $out in 200*) check "hot standby acknowledged a ZAP write: $out" ;; esac
[ "$("$SQLCLI" -X -h "$w" -p 27542 -d postgres -Atqc "SELECT to_regclass('_entities') IS NULL")" = t ] ||
  check "hot standby unexpectedly created _entities during recovery"
if grep -q 'cannot execute CREATE TABLE in a read-only transaction' standby.log; then
  check "hot standby attempted CREATE TABLE in read-only transaction"
fi
if grep -q 'background worker "zap listener".*exited with exit code 1' standby.log; then
  check "hot standby zap listener worker crashlooped"
fi

# promote hot standby to primary: writes and lazy _entities provisioning work cleanly
"$CTL" -D standby -w promote >/dev/null
for i in $(seq 1 100); do
  [ "$("$SQLCLI" -X -h "$w" -p 27542 -d postgres -Atqc 'SELECT pg_is_in_recovery()')" = f ] && break
  sleep 0.1
done
out=$(Z=$ZS; zap '/exec INSERT INTO t VALUES (101)')
case $out in 200*) ;; *) check "promoted standby failed ZAP write: $out" ;; esac
[ "$("$SQLCLI" -X -h "$w" -p 27542 -d postgres -Atqc "SELECT to_regclass('_entities') IS NOT NULL")" = t ] ||
  check "promoted standby did not lazily ensure _entities"

[ $bad = 0 ] && echo "verify-fence: ok"
exit $bad
