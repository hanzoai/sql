#!/bin/sh
# verify-fence.sh — a server hanzod has fenced acknowledges no ZAP write,
# whatever a ZAP client has SET, inside a transaction or out.
#
# Run as an unprivileged user with zap_fdw installed:  verify-fence.sh <sql bin dir> [library dir]
set -eu
B=$1 L=${2:-}
CTL="$B/sql-ctl"; [ -x "$CTL" ] || CTL="$B/pg_ctl"
INITDB="$B/sql-initdb"; [ -x "$INITDB" ] || INITDB="$B/initdb"
SQLCLI="$B/sql"; [ -x "$SQLCLI" ] || SQLCLI="$B/psql"
w=$(mktemp -d)
cd "$w"
cleanup() {
  status=$?
  [ "$status" = 0 ] || tail -n 15 log 2>/dev/null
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
      my $body = defined $sql ? qq({"sql":"$sql"}) : "{}";
      my ($head, $tail) = ("\0" x 48, "");
      for ([1, $path], [4, $body]) {
        my ($slot, $v) = @$_;
        substr($head, 8 * $slot, 8) = pack("VV", 48 + length($tail) - 8 * $slot, length $v);
        $tail .= $v;
      }
      my $size = 64 + length $tail;
      print $s pack("N", $size), "ZAP\0", pack("vvVV", 1, 1 << 8, 16, $size), $head, $tail;
      $s->flush;
      local $SIG{ALRM} = sub { print "000 no reply\n"; exit };
      alarm 30;
      read($s, my $len, 4) == 4 or do { print "000 closed\n"; exit };
      read($s, my $f, unpack("N", $len));
      alarm 0;
      my ($rel, $n) = unpack("VV", substr($f, 48, 8));
      print unpack("v", substr($f, 16, 2)), " ", substr($f, 48 + $rel, $n), "\n";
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

[ $bad = 0 ] && echo "verify-fence: ok"
exit $bad
