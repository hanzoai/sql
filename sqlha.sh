#!/bin/sh
# sqlha — Hanzo SQL native Quasar HA supervisor entrypoint.
#
# Runs local sqld under hanzo-sql-ha, backed directly by hanzoai/ha Quasar
# consensus (hanzod Pure-PQ binary ZAP on 127.0.0.1:9182 by default):
#   - Monotonic writer lease + hanzo_ha_fence epoch fencing
#   - Fail-closed demotion (default_transaction_read_only = on + stale writer termination)
#   - Highest-LSN deterministic standby promotion ONLY after Quasar CAS lease win
#   - Automatic rewind rejoin for demoted primaries
#
# Only canonical SQL_* and HANZO_HA_* environment variables are accepted.
set -eu

: "${SQL_NODE_ID:?SQL_NODE_ID is required}"
: "${SQL_ADVERTISE_ADDR:?SQL_ADVERTISE_ADDR is required}"
: "${SQL_USER:?SQL_USER is required}"
: "${SQL_DB:?SQL_DB is required}"
: "${SQL_PASSWORD:?SQL_PASSWORD is required}"
: "${SQL_REPLICATION_USER:?SQL_REPLICATION_USER is required}"
: "${SQL_REPLICATION_PASSWORD:?SQL_REPLICATION_PASSWORD is required}"

export SQL_DATA="${SQL_DATA:-/var/lib/postgresql/data/pgdata}"
export HANZO_HA_ENDPOINTS="${HANZO_HA_ENDPOINTS:-127.0.0.1:9182}"
export HANZO_HA_LEASE_KEY="${HANZO_HA_LEASE_KEY:-/hanzo/ha/pg/writer}"
export HANZO_HA_LEASE_TTL="${HANZO_HA_LEASE_TTL:-30s}"
export HANZO_HA_RENEW_INTERVAL="${HANZO_HA_RENEW_INTERVAL:-5s}"
export HANZO_HA_DURABILITY="${HANZO_HA_DURABILITY:-financial_sync_strict}"

SQL_RUN_USER="${SQL_RUN_USER:-sql}"

# Ensure socket and data directories belong to the dedicated runtime user (UID 999).
# Walking a populated directory on every boot is slow, so only a mismatch is repaired.
mkdir -p /var/run/postgresql "$SQL_DATA"
[ "$(stat -c %U /var/run/postgresql)" = "$SQL_RUN_USER" ] || chown "${SQL_RUN_USER}:${SQL_RUN_USER}" /var/run/postgresql
chmod 2777 /var/run/postgresql

parent=$(dirname "$SQL_DATA")
[ "$(stat -c %U "$parent")" = "$SQL_RUN_USER" ] || chown -R "${SQL_RUN_USER}:${SQL_RUN_USER}" "$parent"
chmod 700 "$SQL_DATA"

exec gosu "$SQL_RUN_USER" /usr/local/bin/hanzo-sql-ha "$@"
