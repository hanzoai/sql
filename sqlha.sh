#!/bin/sh
# sqlha — Hanzo SQL native Quasar HA supervisor entrypoint.
#
# Runs local PostgreSQL (`sqld`) under `hanzo-sql-ha`, backed directly by
# `hanzoai/ha` Quasar consensus (`hanzod` on 127.0.0.1:2379 by default):
#   - Monotonic writer lease + `hanzo_ha_fence` epoch fencing
#   - Fail-closed demotion (`default_transaction_read_only = on` + stale writer termination)
#   - Highest-LSN deterministic standby promotion ONLY after Quasar CAS lease win
#   - Automatic `pg_rewind` rejoin for demoted primaries
#
# Zero Patroni / Raft. Only canonical SQL_* and HANZO_HA_* env vars are accepted.
set -eu

# Explicitly reject any legacy PATRONI_* environment variables.
patroni_vars=$(env | sed -n 's/^\(PATRONI_[^=]*\)=.*/\1/p')
if [ -n "$patroni_vars" ]; then
    echo "sqlha: PATRONI_* environment variables are forbidden; use canonical SQL_* and HANZO_HA_* variables (found: $(echo "$patroni_vars" | tr '\n' ' '))" >&2
    exit 1
fi

: "${SQL_NODE_ID:?SQL_NODE_ID is required}"
: "${SQL_ADVERTISE_ADDR:?SQL_ADVERTISE_ADDR is required}"
: "${SQL_USER:?SQL_USER is required}"
: "${SQL_DB:?SQL_DB is required}"
: "${SQL_PASSWORD:?SQL_PASSWORD is required}"
: "${SQL_REPLICATION_USER:?SQL_REPLICATION_USER is required}"
: "${SQL_REPLICATION_PASSWORD:?SQL_REPLICATION_PASSWORD is required}"

export SQL_DATA="${SQL_DATA:-/var/lib/postgresql/data/pgdata}"
export HANZO_HA_ENDPOINTS="${HANZO_HA_ENDPOINTS:-127.0.0.1:2379}"
export HANZO_HA_LEASE_KEY="${HANZO_HA_LEASE_KEY:-/hanzo/ha/pg/writer}"
export HANZO_HA_LEASE_TTL="${HANZO_HA_LEASE_TTL:-30s}"
export HANZO_HA_RENEW_INTERVAL="${HANZO_HA_RENEW_INTERVAL:-5s}"
export HANZO_HA_DURABILITY="${HANZO_HA_DURABILITY:-financial_sync_strict}"

# The data directory must belong to postgres and be private to it. Walking a
# populated directory on every boot is slow, so only a mismatch is repaired.
mkdir -p "$SQL_DATA"
parent=$(dirname "$SQL_DATA")
[ "$(stat -c %U "$parent")" = postgres ] || chown -R postgres:postgres "$parent"
chmod 700 "$SQL_DATA"

exec gosu postgres /usr/local/bin/hanzo-sql-ha "$@"
