PostgreSQL Database Management System
=====================================

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=deploy)

This directory contains the source code distribution of the PostgreSQL
database management system.

PostgreSQL is an advanced object-relational database management system
that supports an extended subset of the SQL standard, including
transactions, foreign keys, subqueries, triggers, user-defined types
and functions.  This distribution also contains C language bindings.

Copyright and license information can be found in the file COPYRIGHT.

General documentation about this version of PostgreSQL can be found at
<https://www.postgresql.org/docs/devel/>.  In particular, information
about building PostgreSQL from the source code can be found at
<https://www.postgresql.org/docs/devel/installation.html>.

The latest version of this software, and related software, may be
obtained at <https://www.postgresql.org/download/>.  For more information
look at our web site located at <https://www.postgresql.org/>.

## Source-Built Container Image (`ghcr.io/hanzoai/sql`)

`ghcr.io/hanzoai/sql` compiles `sqld` (`/usr/local/bin/sqld -> /usr/lib/hanzo-sql/bin/postgres`) **100% from this repository's PostgreSQL 19 C source fork** (`src/`, `contrib/`) on `debian:bookworm-slim` — with **zero upstream `FROM postgres:*` Docker Hub images** and **zero `postgresql-*` apt packages**:

- **Core server + built-in contrib**: compiled via `./configure --prefix=/usr/lib/hanzo-sql --with-icu --with-openssl --with-lz4 --with-zstd --with-libxml --with-libxslt --with-uuid=e2fs --with-libcurl --with-extra-version=" (Hanzo SQL)"` (`make world-bin && make install-world-bin`).
- **Extensions built from source against `/usr/lib/hanzo-sql/bin/pg_config`**: `contrib/zap_fdw` (ZAP binary protocol on `:9651`), `contrib/hanzo_iam` (RS256 OAuth validator), PostGIS `3.6.4`, `pgvector` `v0.8.7`, `pg_cron` `v1.6.8`, and `pg_documentdb` `v1.2-0` (`core`, `api`, `extended_rum`).
- **Self-contained entrypoint (`entrypoint.sh`)**: enforces canonical `SQL_*` environment variables (`SQL_USER`, `SQL_DB`, `SQL_PASSWORD`, `SQL_DATA`, `SQL_HOST_AUTH_METHOD`, `SQL_INITDB_ARGS`, zero `POSTGRES_*` fallback), handles fresh cluster `initdb`, runs `/docker-entrypoint-initdb.d/*`, drops privileges to UID 999 (`postgres`) for seamless PV compatibility, and delegates `sqlha` directly to `/usr/local/bin/sqlha`.

## Hanzo HA & Quasar Consensus architecture

Hanzo SQL ships 100% native Hanzo HA powered by [`hanzoai/ha`](https://github.com/hanzoai/ha) and Lux Quasar post-quantum consensus (`hanzod` on `127.0.0.1:2379`), with **zero Patroni or Raft**:

- **`hanzo-sql-ha` supervisor (`cmd/sqlha/`, invoked via `sqlha`)**: manages local PostgreSQL (`sqld`), coordinates single-writer ownership and monotonic fencing epochs via `hanzo.ai/ha` (`kine` + `lease` + `adapters`), and enforces fail-closed demotion (`ALTER SYSTEM SET default_transaction_read_only = on`, `SELECT pg_reload_conf()`, and stale non-superuser backend termination) on quorum loss or lease loss.
- **Mutation-boundary epoch fencing (`docker-entrypoint-initdb.d/02-hanzo-ha-fence.sql`)**: creates `hanzo_ha_fence` (`adapters.FenceSchemaDDL`) and `hanzo_ha_assert_writer_epoch(p_service TEXT, p_expected_epoch BIGINT) RETURNS BOOLEAN` so write transactions serialize against and assert the authoritative Quasar writer epoch.
- **Fenced standby promotion & `pg_rewind` rejoin**: standbys stream physical WAL (`wal_log_hints = on`, `hot_standby = on`, `synchronous_commit = on`), select the highest-LSN candidate deterministically via `adapters.SelectPromotionCandidate`, and MUST win Quasar CAS lease acquisition BEFORE executing `pg_ctl promote`. Demoted primaries run `pg_rewind` against the new Quasar lease holder before rejoining as standbys.
- **Canonical configuration only**: `sqlha` and `hanzo-sql-ha` accept only `SQL_*` and `HANZO_HA_*` environment variables and explicitly reject any `PATRONI_*` variable.
- **Placement & routing**: Rendezvous hashing in `hanzoai/ha` proposes advisory placement preferences only; Hanzo Ingress (`hanzoai/ingress`) pins client traffic to the active Quasar writer. See [HIP-0125](https://github.com/hanzoai/hips/blob/main/HIPs/hip-0125-consensus-plugin-placement-platform.md).
