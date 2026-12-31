Hanzo SQL (`sql` / `sqld`)
==========================

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=deploy)

Hanzo SQL 19.0 (`sqld`, `sql`, `sql_*`) is Hanzo AI's high-performance relational,
vector, and spatial SQL engine with native OpenSSL 3.5+ Pure-PQ TLS 1.3
(`MLKEM1024` + FIPS 204 `ML-DSA-65`), native binary ZAP (`:9651`), and native
Quasar HA consensus (`hanzo-sql-ha`).

- **Product**: [hanzo.ai/sql](https://hanzo.ai/sql)
- **Documentation**: [docs.hanzo.ai/docs/sql](https://docs.hanzo.ai/docs/sql)
- **Platform Console**: [platform.hanzo.ai](https://platform.hanzo.ai)

Copyright and license information can be found in `COPYRIGHT`, `LICENSE`, and `NOTICE`.

## Source-Built Container Image (`ghcr.io/hanzoai/sql`)

`ghcr.io/hanzoai/sql` compiles `sqld`, `sql`, and the full `sql_*` CLI suite
100% from this repository's C source tree (`src/`, `contrib/`) on Ubuntu 26.04 LTS —
with **zero third-party base database images** and **zero upstream database apt packages**:

- **Core server + CLI + built-in contrib**: compiled from `AC_INIT([Hanzo SQL], [19.0], [security@hanzo.ai], [hanzo-sql], [https://hanzo.ai/sql])` into `/usr/lib/hanzo-sql` and linked into `/usr/local/bin` (`sqld`, `sql`, `sql_ctl`, `sql_initdb`, `sql_rewind`, `sql_dump`, `sql_dumpall`, `sql_restore`, `sql_basebackup`, `sql_config`, `sql_controldata`, `sql_checksums`, `sql_resetwal`, `sql_upgrade`, `sql_receivewal`, `sql_verifybackup`, `sql_bench`, `sql_isready`, etc.), while preserving standard C wire and extension ABI compatibility (`server_version = 19.0`, `server_version_num = 190000`, `libpq.so.5`).
- **Canonical `SQL_*` client & server environment**: `libpq` resolves `SQL_HOST`, `SQL_HOSTADDR`, `SQL_PORT`, `SQL_DB`, `SQL_USER`, `SQL_PASSWORD`, `SQL_PASSFILE`, `SQL_SSLMODE`, `SQL_SSLROOTCERT`, `SQL_SSLCERT`, `SQL_SSLKEY`, `SQL_APPNAME`, and `sql://` URIs natively.
- **Extensions built from source against `/usr/lib/hanzo-sql/bin/sql_config`**: `contrib/zap_fdw` (Pure-PQ mTLS 1.3 binary ZAP on `:9651`), `contrib/hanzo_iam` (OAuth validator for Hanzo IAM), spatial/GIS (`3.7.1`), vector similarity indexing (`v1.0.0`), and scheduled SQL jobs (`v1.6.8`).
- **Self-contained entrypoint (`entrypoint.sh`)**: enforces canonical `SQL_*` environment variables, initializes `/var/lib/hanzo-sql/data` and `/run/hanzo-sql` (with legacy data and socket mount path compatibility), runs `/docker-entrypoint-initdb.d/*`, drops privileges to UID 999 (`sql`), and delegates `sqlha` to `/usr/local/bin/sqlha`.

## Zero-Trust Fabric & Pure-PQ Connection

All internal cluster and service connections traverse the `.zt` Zero-Trust fabric with fail-closed Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA-65`) and native binary ZAP:

```bash
# Verified Pure-PQ TLS 1.3 SQL client connection over the .zt fabric
sql "sql://sql.zt:5432/hanzo?sslmode=verify-full&sslrootcert=/etc/hanzo/pki/ca.crt"

# Native binary ZAP transport (Pure-PQ mTLS 1.3)
# zap+pq://sql.zt:9651
```

## Hanzo HA & Quasar Consensus Architecture

Hanzo SQL ships native Hanzo HA powered by [`hanzoai/ha`](https://github.com/hanzoai/ha) and Lux Quasar post-quantum consensus (`hanzod` Pure-PQ binary ZAP on `127.0.0.1:9182`), with **zero Patroni or Raft**:

- **`hanzo-sql-ha` supervisor (`cmd/sqlha/`, invoked via `sqlha`)**: supervises local `sqld`, coordinates single-writer ownership under `/hanzo/ha/sql/writer` (honoring `QUASAR_LEASE_KEY` / `HANZO_HA_LEASE_KEY` overrides) and monotonic fencing epochs, and enforces fail-closed demotion (`ALTER SYSTEM SET default_transaction_read_only = on`, live config reload, and stale writer backend termination) on quorum or lease loss.
- **Mutation-boundary epoch fencing (`docker-entrypoint-initdb.d/02-hanzo-ha-fence.sql`)**: creates `hanzo_ha_fence` and `hanzo_ha_assert_writer_epoch(p_service TEXT, p_expected_epoch BIGINT) RETURNS BOOLEAN`.
- **Fenced standby promotion & `sql_rewind` rejoin**: standbys stream physical WAL, select the highest-LSN candidate deterministically, and win Quasar CAS lease acquisition BEFORE executing `sql_ctl promote`. Demoted primaries run `sql_rewind` against the authoritative Quasar lease holder before rejoining as standbys.
