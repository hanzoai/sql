# `zap_tam` — Hanzo SQL Native ZapDB Table Access Method (`USING zapdb`)

`zap_tam` implements Stage 1 of Hanzo SQL 19's native ZapDB storage layer as a first-class Table Access Method (`CREATE TABLE ... USING zapdb`).

## Architecture

- **Shared Node Storage Plane (`zap_tam.endpoint`):**
  Plugs into the node's single shared ZapDB storage plane (`hanzod` / `luxd` / `zood`), sharing one group-commit NVMe queue and one Quasar replication stream with KV and Datastore:
  - `unix:///run/hanzo/zapdb.sock` (node-local UDS, default when compiled with `-DHAVE_LIBZAPDB` and socket is present)
  - `zap+pq://127.0.0.1:9182` (Pure-PQ ZAP network transport)
  - `<local-dir>` or empty string (defaults to `<DataDir>/pg_zapdb` for standalone/regression runs)
- **Dual-Mode Compilation (CI-Safe):**
  - With `USE_LIBZAPDB=1` (`-DHAVE_LIBZAPDB -lzapdb`): calls `lux-rs/zapdb`'s `zapdb.h` C-ABI (`zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP)`, `zapdb_put`, `zapdb_get`, `zapdb_delete`, `zapdb_iter_range`, `zapdb_batch_commit`, `zapdb_notify_commit`).
  - Default (without `HAVE_LIBZAPDB`): uses `zap_store_local.c`, a self-contained portable embedded `"ZPT2"` file-backed store using identical 25-byte keys and little-endian tuple payloads with zero external dependencies.
- **Cross-Architecture Portable Tuple Format (`"ZPT2"`):**
  Byte-identical between ARM64 and x86_64:
  - 25-byte sort-preserving big-endian `SqlTupleKey`: `0x02 || db_oid_be32 || rel_oid_be32 || tid_be64 || inv_xid_be64` (matches `lux-rs/zapdb` byte-for-byte; newest version sorts first per TID).
  - Little-endian `"ZPT2"` tuple payload: `magic[4] = "ZPT2"`, `version(u16 LE) = 1`, `flags(u16 LE)`, `xmin(u64 LE)`, `xmax(u64 LE)`, `natts(u16 LE)`, `reserved(u16 LE)`, `null_bitmap[(natts + 7) / 8]`, followed by canonical LE scalars (`byval` 1/2/4/8B) and inline varlena payloads (`u32 LE len || raw bytes`).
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

-- Confirm zero TOAST table
SELECT relname, reltoastrelid = 0 AS zero_toast
FROM pg_class WHERE relname = 'events';
```

## Build Modes

```bash
# Default (portable embedded "ZPT2" store, zero external deps)
make -C contrib/zap_tam install

# Linked against lux-rs/zapdb C-ABI
make -C contrib/zap_tam USE_LIBZAPDB=1 install
```
