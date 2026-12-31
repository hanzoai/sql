/*-------------------------------------------------------------------------
 *
 * zap_store.h
 *	  Multi-mode ZapDB storage engine interface for Hanzo SQL zap_tam.
 *
 *    Supports three seamlessly dispatched backends sharing one canonical
 *    25-byte big-endian SqlTupleKey + little-endian "ZPT2" tuple format:
 *
 *    1. -DHAVE_LIBZAPDB (-lzapdb): links directly to ZapDB's zapdb.h C-ABI
 *       (zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP), zapdb_put,
 *       zapdb_get, zapdb_iter_range, zapdb_batch_commit, zapdb_notify_commit).
 *    2. Native UDS ZAP1 binary client over /run/hanzo/zapdb.sock ("ZAP\0" /
 *       ZAP1 opcodes including 64-row batched 306 SCAN) — zero external deps.
 *    3. Portable embedded "ZPT2" local file store (zap_store_local.c) with
 *       O(log N) binary-search range open, 64-row batch scans, and Quasar
 *       commit log for standalone and CI regression runs.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_store.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef ZAP_STORE_H
#define ZAP_STORE_H

#include "zap_tuple.h"

/* Default shared ZapDB endpoint on Hanzo nodes */
#define ZAP_DEFAULT_UDS_ENDPOINT	"unix:///run/hanzo/zapdb.sock"
#define ZAP_DEFAULT_UDS_PATH		"/run/hanzo/zapdb.sock"
#define ZAP_DEFAULT_LOCAL_SUBDIR	"pg_zapdb"

/* Stage 2: 64-row batched scan prefetch (~64x IPC reduction over UDS) */
#define ZAP_TAM_SCAN_BATCH			64

/* Bounded batch size for single-TID MVCC version lookup (index_fetch_tuple) */
#define ZAP_TID_FETCH_BATCH			8

/* Canonical ZAP\0 / ZAP1 UDS binary wire protocol constants */
#define ZAP1_WIRE_MAGIC_0			((uint8) 'Z')
#define ZAP1_WIRE_MAGIC_1			((uint8) 'A')
#define ZAP1_WIRE_MAGIC_2			((uint8) 'P')
#define ZAP1_WIRE_MAGIC_3			((uint8) '\0')
#define ZAP1_WIRE_VERSION			((uint16) 1)
#define ZAP1_WIRE_HDR_SIZE			16U
#define ZAP1_MAX_FRAME_SIZE			(64U * 1024U * 1024U)

/* ZAP1 KV/ZapDB opcodes over /run/hanzo/zapdb.sock */
#define ZAP1_OP_GET					((uint16) 301)
#define ZAP1_OP_PUT					((uint16) 302)
#define ZAP1_OP_DELETE				((uint16) 303)
#define ZAP1_OP_BATCH				((uint16) 304)
#define ZAP1_OP_COMMIT				((uint16) 305)
#define ZAP1_OP_SCAN				((uint16) 306)

/* ZAP1 306 SCAN request flags */
#define ZAP1_SCAN_FLAG_REVERSE		((uint32) 0x00000001U)
#define ZAP1_SCAN_FLAG_EXCL_START	((uint32) 0x00000002U)

typedef struct ZapStore ZapStore;
typedef struct ZapStoreIter ZapStoreIter;
typedef struct ZapLocalStore ZapLocalStore;
typedef struct ZapLocalIter ZapLocalIter;

typedef struct ZapWriteOp
{
	bool		is_delete;
	uint8		key[ZAP_TUPLE_KEY_LEN];
	Size		klen;
	const uint8 *val;			/* NULL when is_delete == true */
	Size		vlen;
} ZapWriteOp;

typedef struct ZapScanEntry
{
	const uint8 *key;
	Size		klen;
	const uint8 *val;
	Size		vlen;
} ZapScanEntry;

typedef struct ZapScanBatch
{
	ZapScanEntry items[ZAP_TAM_SCAN_BATCH];
	Size		count;
	Size		pos;
	bool		eof;
} ZapScanBatch;

/* Shared per-backend store lifecycle */
extern ZapStore *zap_store_get_shared(const char *endpoint);
extern void zap_store_close_shared(void);

/* Relation-level storage operations */
extern void zap_store_init_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_store_truncate_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_store_copy_rel(ZapStore *store,
							   Oid src_db, Oid src_rel,
							   Oid dst_db, Oid dst_rel);
extern void zap_store_compact_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_store_rel_stats(ZapStore *store, Oid db_oid, Oid rel_oid,
								uint64 *bytes_out, uint64 *entries_out,
								uint64 *next_seq_out);

/* Monotonic TID sequence allocator */
extern uint64 zap_store_alloc_tids(ZapStore *store, Oid db_oid, Oid rel_oid,
								   uint64 count);

/* Point & batch KV operations (25-byte canonical SqlTupleKey) */
extern void zap_store_put(ZapStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  const uint8 *val, Size vlen);
extern void zap_store_delete(ZapStore *store, Oid db_oid, Oid rel_oid,
							 const uint8 *key, Size klen);
extern bool zap_store_get(ZapStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  uint8 **val_out, Size *vlen_out);
extern void zap_store_batch_commit(ZapStore *store, Oid db_oid, Oid rel_oid,
								   const ZapWriteOp *ops, Size nops);

/* Ordered range scan iterator ([start_key, end_key) lexicographically) */
extern ZapStoreIter *zap_store_iter_open(ZapStore *store,
										 Oid db_oid, Oid rel_oid,
										 const uint8 *start_key, Size start_len,
										 const uint8 *end_key, Size end_len);
extern Size zap_store_scan_batch(ZapStoreIter *it,
								 bool backward,
								 ZapScanEntry *out_entries,
								 Size max_entries);
extern void zap_store_iter_unconsume(ZapStoreIter *it,
									 Size n_unused,
									 bool was_backward);
extern bool zap_store_iter_next(ZapStoreIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern bool zap_store_iter_prev(ZapStoreIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern void zap_store_iter_rewind(ZapStoreIter *it);
extern void zap_store_iter_close(ZapStoreIter *it);

/* Quasar ZAP binary replication commit notification hook */
extern void zap_wal_notify_commit(ZapStore *store,
								  uint64 full_xid, uint64 lsn,
								  bool quasar_enabled);

/* Local embedded "ZPT2" fallback backend (zap_store_local.c) */
extern ZapLocalStore *zap_local_open(const char *endpoint);
extern void zap_local_close(ZapLocalStore *store);
extern void zap_local_init_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_truncate_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_copy_rel(ZapLocalStore *store,
							   Oid src_db, Oid src_rel,
							   Oid dst_db, Oid dst_rel);
extern void zap_local_compact_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_rel_stats(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
								uint64 *bytes_out, uint64 *entries_out,
								uint64 *next_seq_out);
extern uint64 zap_local_alloc_tids(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
								   uint64 count);
extern void zap_local_put(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  const uint8 *val, Size vlen);
extern void zap_local_delete(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
							 const uint8 *key, Size klen);
extern bool zap_local_get(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  uint8 **val_out, Size *vlen_out);
extern void zap_local_batch_commit(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
								   const ZapWriteOp *ops, Size nops);
extern ZapLocalIter *zap_local_iter_open(ZapLocalStore *store,
										 Oid db_oid, Oid rel_oid,
										 const uint8 *start_key, Size start_len,
										 const uint8 *end_key, Size end_len);
extern Size zap_local_scan_batch(ZapLocalIter *it,
								 bool backward,
								 ZapScanEntry *out_entries,
								 Size max_entries);
extern void zap_local_iter_unconsume(ZapLocalIter *it,
									 Size n_unused,
									 bool was_backward);
extern bool zap_local_iter_next(ZapLocalIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern bool zap_local_iter_prev(ZapLocalIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern void zap_local_iter_rewind(ZapLocalIter *it);
extern void zap_local_iter_close(ZapLocalIter *it);
extern void zap_local_notify_commit(ZapLocalStore *store,
									uint64 full_xid, uint64 lsn,
									bool quasar_enabled);

#endif							/* ZAP_STORE_H */
