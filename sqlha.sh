#!/bin/sh
# sqlha — Hanzo SQL native Quasar HA supervisor entrypoint.
#
# Runs local sqld under hanzo-sql-ha, backed directly by hanzoai/ha Quasar
# consensus (hanzod Pure-PQ binary ZAP on zap+pq://127.0.0.1:9182 by default):
#   - Monotonic writer lease + hanzo_ha_fence epoch fencing
#   - Fail-closed demotion (default_transaction_read_only = on + stale writer termination)
#   - Highest-LSN deterministic standby promotion ONLY after Quasar CAS lease win
#   - Automatic rewind rejoin for demoted primaries
#
# Only canonical SQL_*, QUASAR_*, and ZAP_* environment variables are accepted.
set -eu

: "${SQL_NODE_ID:?SQL_NODE_ID is required}"
: "${SQL_ADVERTISE_ADDR:?SQL_ADVERTISE_ADDR is required}"
: "${SQL_USER:?SQL_USER is required}"
: "${SQL_DB:?SQL_DB is required}"
: "${SQL_PASSWORD:?SQL_PASSWORD is required}"
: "${SQL_REPLICATION_USER:?SQL_REPLICATION_USER is required}"
: "${SQL_REPLICATION_PASSWORD:?SQL_REPLICATION_PASSWORD is required}"

if [ ! -L /var/lib/postgresql/data ] && [ -d /var/lib/postgresql/data ]; then
  mkdir -p /var/lib/hanzo-sql
  if [ -L /var/lib/hanzo-sql/data ] || [ ! -e /var/lib/hanzo-sql/data ] || [ -z "$(ls -A /var/lib/hanzo-sql/data 2>/dev/null)" ]; then
    rm -rf /var/lib/hanzo-sql/data
    ln -sfn /var/lib/postgresql/data /var/lib/hanzo-sql/data
  fi
fi

if [ -z "${SQL_DATA:-}" ]; then
  if [ -s /var/lib/postgresql/data/pgdata/PG_VERSION ]; then
    SQL_DATA="/var/lib/postgresql/data/pgdata"
  else
    SQL_DATA="/var/lib/hanzo-sql/data"
  fi
fi
export SQL_DATA
export QUASAR_ENDPOINTS="${QUASAR_ENDPOINTS:-zap+pq://127.0.0.1:9182}"
export QUASAR_LEASE_KEY="${QUASAR_LEASE_KEY:-${HANZO_HA_LEASE_KEY:-/hanzo/ha/sql/writer}}"
export QUASAR_LEASE_TTL="${QUASAR_LEASE_TTL:-30s}"
export QUASAR_RENEW_INTERVAL="${QUASAR_RENEW_INTERVAL:-5s}"
export QUASAR_DURABILITY="${QUASAR_DURABILITY:-financial_sync_strict}"

SQL_RUN_USER="${SQL_RUN_USER:-sql}"

# Ensure socket (/run/hanzo-sql <-> /var/run/postgresql) and data directories belong to UID 999 (sql).
# Walking a populated directory on every boot is slow, so only a mismatch is repaired.
if [ ! -L /var/run/postgresql ] && [ -d /var/run/postgresql ]; then
  ln -sfn /var/run/postgresql /run/hanzo-sql
  sock_dir="/var/run/postgresql"
else
  mkdir -p /run/hanzo-sql
  ln -sfn /run/hanzo-sql /var/run/postgresql
  sock_dir="/run/hanzo-sql"
fi
mkdir -p "$SQL_DATA"
[ "$(stat -c %U "$sock_dir")" = "$SQL_RUN_USER" ] || chown "${SQL_RUN_USER}:${SQL_RUN_USER}" "$sock_dir"
chmod 2777 "$sock_dir"

parent=$(dirname "$SQL_DATA")
[ "$(stat -c %U "$parent")" = "$SQL_RUN_USER" ] || chown -R "${SQL_RUN_USER}:${SQL_RUN_USER}" "$parent"
chmod 700 "$SQL_DATA"

exec gosu "$SQL_RUN_USER" /usr/local/bin/hanzo-sql-ha "$@"
