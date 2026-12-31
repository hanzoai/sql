# `zap_tam` — Hanzo SQL Native ZapDB Table Access Method (`USING zapdb`)

`zap_tam` implements Stage 2 of Hanzo SQL 19's native ZapDB storage layer as a first-class Table Access Method (`CREATE TABLE ... USING zapdb`).

## Architecture

- **Shared Node Storage Plane (`zap_tam.endpoint`):**
  Plugs into the node's single shared ZapDB storage plane (`hanzod` / `zood`), sharing one group-commit NVMe queue and one Quasar replication stream with KV and Datastore:
  - `unix:///run/hanzo/zapdb.sock` (node-local UDS speaking native `"ZAP\0"` / `ZAP1` binary protocol with 64-row batched `306 SCAN`, default when socket is present)
  - `zap+pq://127.0.0.1:9182` (Pure-PQ ZAP network transport via `-DHAVE_LIBZAPDB`)
  - `<local-dir>` or empty string (defaults to `<DataDir>/pg_zapdb` for standalone/regression runs)
- **Multi-Mode Compilation & Dispatch (CI-Safe):**
  - Native UDS `ZAP\0` / `ZAP1` client (`301 GET`, `302 PUT`, `303 DELETE`, `304 BATCH`, `305 COMMIT`, `306 SCAN` with `ZAP_TAM_SCAN_BATCH = 64`) works directly over `/run/hanzo/zapdb.sock` with zero external libraries.
  - With `USE_LIBZAPDB=1` (`-DHAVE_LIBZAPDB -lzapdb`): links ZapDB's `zapdb.h` C-ABI (`zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP)`, `zapdb_put`, `zapdb_get`, `zapdb_delete`, `zapdb_iter_range`, `zapdb_batch_commit`, `zapdb_notify_commit`).
  - Portable local fallback (`zap_store_local.c`): self-contained embedded `"ZPT2"` store with `O(log N)` binary-search range open, 64-row batch scans, and Quasar commit log for standalone/CI runs.
- **Cross-Architecture Portable Tuple Format (`"ZPT2"` v2):**
  Byte-identical between ARM64 and x86_64:
  - 25-byte sort-preserving big-endian `SqlTupleKey`: `0x02 || db_oid_be32 || rel_oid_be32 || tid_be64 || inv_xid_be64` (newest version sorts first per TID).
  - 32-byte little-endian `"ZPT2"` v2 header: `magic[4] = "ZPT2"`, `version(u16 LE) = 2`, `natts(u16 LE)`, `xmin_xid(u64 LE)`, `xmax_xid(u64 LE)`, `infomask(u32 LE)` (deleted/updated/frozen/speculative + commit/abort hint bits), `tuple_len(u32 LE)`, `null_bitmap[(natts + 7) / 8]`, followed by canonical LE scalars (`byval` 1/2/4/8B) and inline varlena payloads (`u32 LE len || raw bytes`). Legacy v1 `"ZPT2"` tuples remain transparently readable.
- **Full PG19 MVCC Snapshot Visibility:**
  `zap_tuple_satisfies_snapshot()` enforces exact PostgreSQL 19 MVCC visibility (`TransactionIdIsInProgress`, `XidInMVCCSnapshot`, `TransactionIdDidCommit`, `TransactionIdIsCurrentTransactionId`, intra-transaction CommandId Halloween guard, subtransaction `SAVEPOINT` rollback cleanup) across sequential scans, secondary index fetches, `tuple_fetch_row_version`, atomic `UPDATE` (single batch setting `xmax_xid` + inserting new version), and atomic `DELETE` (`xmax_xid`).
- **64-Row Batched Scan Prefetch (`ZAP_TAM_SCAN_BATCH = 64`):**
  `scan_getnextslot`, `scan_analyze_next_tuple`, and `relation_vacuum` prefetch 64 tuples per `zap_store_scan_batch()` (`ZAP1` `306 SCAN`) roundtrip with exact `SCROLL CURSOR` direction reversal via `zap_store_iter_unconsume()`.
- **Secondary Index Point Fetch (`B-tree` / `GIN` / `BRIN`):**
  `index_fetch_begin` / `index_fetch_reset` / `index_fetch_end` / `index_fetch_tuple` resolve `ItemPointer` (`tid`) to 25-byte `SqlTupleKey` point lookups in keyspace `0x02` with full MVCC visibility and `all_dead` feedback.
- **Zero TOAST Tables:**
  `relation_needs_toast_table()` unconditionally returns `false` (`pg_class.reltoastrelid = 0`). Multi-MiB `text` / `bytea` / `jsonb` / `vector` columns are stored inline in `"ZPT2"` tuples.
- **Quasar ZAP Replication Hook:**
  `zap_wal_notify_commit()` fires on transaction commit via `RegisterXactCallback` (controlled by `zap_tam.quasar_replication`, default `on`).

## Usage

```sql
CREATE EXTENSION zap_tam;

-- Optional: point at node-local shared ZapDB UDS or Pure-PQ ZAP endpoint
-- SET zap_tam.endpoint = 'unix:///run/hanzo/zapdb.sock';
-- SET zap_tam.endpoint = 'zap+pq://127.0.0.1:9182';

CREATE TABLE events (
    id bigint,
    kind text,
    payload text
) USING zapdb;

CREATE INDEX events_id_idx ON events (id);

-- Confirm zero TOAST table
SELECT relname, reltoastrelid = 0 AS zero_toast
FROM pg_class WHERE relname = 'events';
```

## Build Modes

```bash
# Default (native UDS ZAP1 client + portable embedded "ZPT2" fallback, zero external deps)
make -C contrib/zap_tam install

# Linked against ZapDB C-ABI
make -C contrib/zap_tam USE_LIBZAPDB=1 install
```
