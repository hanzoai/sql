#!/bin/sh
# verify-pq-zap.sh — build-time verification that zap_fdw enforces OpenSSL 3.5+
# Pure-PQ mTLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA) fail-closed with zero plaintext
# or HTTP fallback.
#
# Usage: verify-pq-zap.sh <sql bin dir> [library dir]
set -eu
B=$1 L=${2:-}
CTL="$B/sql-ctl"; [ -x "$CTL" ] || CTL="$B/pg_ctl"
INITDB="$B/sql-initdb"; [ -x "$INITDB" ] || INITDB="$B/initdb"
SQLCLI="$B/sql"; [ -x "$SQLCLI" ] || SQLCLI="$B/psql"
w=$(mktemp -d)
cd "$w"
cleanup() {
  status=$?
  [ "$status" = 0 ] || tail -n 25 log 2>/dev/null || :
  "$CTL" -D data -m immediate stop >/dev/null 2>&1 || :
  rm -rf "$w"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# Generate a self-contained FIPS 204 ML-DSA-65 CA, server cert, and client cert.
mkdir -p tls
openssl req -x509 -newkey ML-DSA-65 -nodes -days 1 -subj "/CN=hanzo-sql-pq-ca" \
  -keyout tls/ca.key -out tls/ca.crt 2>/dev/null
openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=localhost" \
  -keyout tls/server.key -out tls/server.csr 2>/dev/null
openssl x509 -req -in tls/server.csr -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial \
  -out tls/server.crt -days 1 2>/dev/null
openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=client" \
  -keyout tls/client.key -out tls/client.csr 2>/dev/null
openssl x509 -req -in tls/client.csr -CA tls/ca.crt -CAkey tls/ca.key -CAcreateserial \
  -out tls/client.crt -days 1 2>/dev/null
chmod 600 tls/*.key

Z=27551
"$INITDB" --no-sync -D data >/dev/null
cat >>data/postgresql.conf <<EOF
port = 27550
listen_addresses = ''
unix_socket_directories = '$w'
fsync = off
shared_preload_libraries = 'zap_fdw'
zap.enabled = on
zap.listen_address = '127.0.0.1'
zap.port = $Z
zap.database = 'postgres'
zap.workers = 1
zap.tx_workers = 1
EOF
[ -z "$L" ] || echo "dynamic_library_path = '$L:\$libdir'" >>data/postgresql.conf

# A missing role must keep the PQ listener closed without blocking SQL
# recovery or provisioning. Give the negative case the same valid PKI.
export HANZO_ZAP_REQUIRE_PQ=true SQL_ZAP_TLS_CERT="$w/tls/server.crt"
export SQL_ZAP_TLS_KEY="$w/tls/server.key" SQL_ZAP_TLS_CA="$w/tls/ca.crt"
"$CTL" -D data -l log -w start >/dev/null
grep -q 'PQ listener disabled until zap.worker_role is configured' log
"$SQLCLI" -Xqw -v ON_ERROR_STOP=1 -h "$w" -p 27550 -d postgres \
  -c 'CREATE ROLE zap_test LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS'
if printf '' | openssl s_client -connect "127.0.0.1:$Z" -tls1_3 -groups MLKEM1024 \
     -CAfile tls/ca.crt -cert tls/client.crt -key tls/client.key \
     -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'; then
  echo "verify-pq-zap: PQ listener accepted traffic without a worker role" >&2
  exit 1
fi
"$CTL" -D data -m fast -w stop >/dev/null
echo "zap.worker_role = 'zap_test'" >>data/postgresql.conf

SQL_ZAP_DISABLE_JSON=true \
  "$CTL" -D data -l log -w start >/dev/null

# Wait until Pure-PQ mTLS 1.3 MLKEM1024 + ML-DSA-65 handshake succeeds.
ok=0
for i in $(seq 1 30); do
  if printf '' | openssl s_client -connect "127.0.0.1:$Z" -tls1_3 -groups MLKEM1024 \
       -CAfile tls/ca.crt -cert tls/client.crt -key tls/client.key \
       -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'; then
    ok=1
    break
  fi
  sleep 0.2
done
[ "$ok" = 1 ] || { echo "verify-pq-zap: Pure-PQ MLKEM1024 mTLS handshake failed" >&2; exit 1; }

# Classical X25519 must be rejected.
if printf '' | openssl s_client -connect "127.0.0.1:$Z" -tls1_3 -groups X25519 \
     -CAfile tls/ca.crt -cert tls/client.crt -key tls/client.key \
     -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'; then
  echo "verify-pq-zap: classical X25519 unexpectedly succeeded" >&2
  exit 1
fi

# Hybrid X25519MLKEM768 must be rejected (MLKEM1024 only).
if printf '' | openssl s_client -connect "127.0.0.1:$Z" -tls1_3 -groups X25519MLKEM768 \
     -CAfile tls/ca.crt -cert tls/client.crt -key tls/client.key \
     -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'; then
  echo "verify-pq-zap: hybrid X25519MLKEM768 unexpectedly succeeded" >&2
  exit 1
fi

# Missing client certificate must be rejected.
if printf 'POST /query HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
     openssl s_client -connect "127.0.0.1:$Z" -tls1_3 -groups MLKEM1024 \
     -CAfile tls/ca.crt -ign_eof 2>&1 | grep -q 'HTTP/1'; then
  echo "verify-pq-zap: unauthenticated HTTP unexpectedly answered" >&2
  exit 1
fi

echo "verify-pq-zap: ok"
