# Hanzo Relational (PostgreSQL Fork)

## Overview

**Hanzo Relational** is a fork of PostgreSQL optimized for the Hanzo AI platform's transactional workloads. It provides:

- **100% Source-Built Container (`ghcr.io/hanzoai/sql:19.0.2`)** - Compiles `sqld` directly from this repository's PostgreSQL 19 C source fork into `/usr/lib/hanzo-sql` on `debian:bookworm-slim` (zero `FROM postgres:*` base image, zero `postgresql-*` apt packages), along with source-built PostGIS, pgvector, pg_cron, pg_documentdb, `contrib/zap_fdw`, and `contrib/hanzo_iam`, driven by a self-contained `entrypoint.sh` (`SQL_*` env vars only).
- **Primary OLTP Database** - Core business data
- **pgvector Extension** - Vector embeddings for AI
- **Multi-tenant Support** - Organization-scoped schemas
- **Native Hanzo HA (Quasar Consensus)** - Zero Patroni/Raft; `hanzo-sql-ha` (`cmd/sqlha/`, entrypoint `sqlha`) coordinates physical streaming replication, monotonic `hanzo_ha_fence` epochs, fail-closed demotion, highest-LSN standby promotion (Quasar CAS before `pg_ctl promote`), and `pg_rewind` rejoin via `hanzoai/ha` and local `hanzod` (`127.0.0.1:2379`).

Repository: https://github.com/hanzoai/sql

## Native Quasar HA Configuration (`sqlha` / `hanzo-sql-ha`)

Canonical environment variables (`PATRONI_*` variables are explicitly rejected):

- `SQL_NODE_ID` (required): stable node/pod ID
- `SQL_ADVERTISE_ADDR` (required): reachable `host:port` for replication/clients
- `SQL_DATA` (default `/var/lib/postgresql/data/pgdata`)
- `SQL_USER`, `SQL_DB`, `SQL_PASSWORD`, `SQL_REPLICATION_USER`, `SQL_REPLICATION_PASSWORD`
- `HANZO_HA_ENDPOINTS` (default `127.0.0.1:2379` — local `hanzod` Quasar consensus)
- `HANZO_HA_LEASE_KEY` (default `/hanzo/ha/pg/writer`)
- `HANZO_HA_LEASE_TTL` (default `30s`)
- `HANZO_HA_RENEW_INTERVAL` (default `5s`)
- `HANZO_HA_TAKEOVER` (`1` to enable highest-LSN automatic standby promotion after Quasar CAS win)
- `HANZO_HA_DURABILITY` (`financial_sync_strict` | `standard_async`, default `financial_sync_strict`)

Init script `docker-entrypoint-initdb.d/02-hanzo-ha-fence.sql` installs `hanzo_ha_fence` and `hanzo_ha_assert_writer_epoch(p_service, p_expected_epoch)` for mutation-boundary epoch checks, and `conf/postgresql.conf` enables `wal_log_hints = on`, `hot_standby = on`, `synchronous_commit = on`, `max_wal_senders = 10`, `max_replication_slots = 10`, and `wal_keep_size = '1GB'`.

## Quick Start

```bash
# Start Hanzo SQL with Hanzo config
cd hanzo
docker compose up -d

# Connect to Hanzo SQL
docker exec -it hanzo-sql psql -U hanzo -d hanzo
```

## Hanzo Extensions

Pre-configured extensions:
- `pgvector` - Vector similarity search
- `pg_stat_statements` - Query performance
- `uuid-ossp` - UUID generation
- `pg_trgm` - Trigram text search
- `btree_gin` - GIN index support

## Integration Points

### With hanzo/console (LangFuse fork)

Console uses PostgreSQL for metadata:
```env
DATABASE_URL=postgresql://hanzo:password@localhost:5432/hanzo
```

### With hanzo/iam

IAM stores user/org data. The store backend is chosen by flag, and `sql`
reaches this server over ZAP (`:9651`), not a libpq DSN:
```bash
iam --store sql   # sqlite | sql | datastore
```

### With hanzo/base

Base instances use embedded SQLite, but orchestration metadata in PostgreSQL.

## Syncing with Upstream

```bash
# Fetch upstream changes
git fetch upstream

# Merge upstream master
git merge upstream/master

# Keep hanzo/ directory
git checkout --ours hanzo/

git push origin master
```

## Performance Tuning

### Recommended Settings (16GB RAM)

```sql
-- postgresql.conf
shared_buffers = 4GB
effective_cache_size = 12GB
maintenance_work_mem = 1GB
checkpoint_completion_target = 0.9
wal_buffers = 64MB
default_statistics_target = 100
random_page_cost = 1.1
effective_io_concurrency = 200
work_mem = 52428kB
min_wal_size = 1GB
max_wal_size = 4GB
max_worker_processes = 8
max_parallel_workers_per_gather = 4
max_parallel_workers = 8
max_parallel_maintenance_workers = 4
```

## Docker Compose

See `hanzo/compose.yml` for local development with:
- `ghcr.io/hanzoai/sql:19.0.2` (source-built PostgreSQL 19 fork on `debian:bookworm-slim`, canonical `SQL_*` env vars)
- pgAdmin for management
- PostGIS, pgvector, pg_cron, pg_documentdb, `zap_fdw`, and `hanzo_iam` pre-installed

## Related Repositories

- **hanzo/console** - AI observability (uses for metadata)
- **hanzo/iam** - Identity management (users, orgs)
- **hanzo/datastore** - ClickHouse fork (OLAP)
- **hanzo/memory** - Redis fork (caching)
