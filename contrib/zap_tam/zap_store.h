/*-------------------------------------------------------------------------
 *
 * zap_store.h
 *	  Dual-mode ZapDB storage engine interface for Hanzo SQL zap_tam.
 *
 *    - When compiled with -DHAVE_LIBZAPDB (linking -lzapdb), connects to the
 *      node's shared ZapDB storage plane via zapdb.h C-ABI
 *      (zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP), zapdb_put,
 *      zapdb_get, zapdb_iter_range, zapdb_batch_commit, zapdb_notify_commit)
 *      over UDS (unix:///run/hanzo/zapdb.sock), Pure-PQ ZAP
 *      (zap+pq://127.0.0.1:9182), or embedded path.
 *    - When compiled without HAVE_LIBZAPDB, uses the self-contained portable
 *      embedded "ZPT2" little-endian file-backed store (zap_store_local.c)
 *      with identical 25-byte SqlTupleKey ordering and Quasar commit log.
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
#define ZAP_DEFAULT_LOCAL_SUBDIR	"pg_zapdb"

typedef struct ZapStore ZapStore;
typedef struct ZapStoreIter ZapStoreIter;

typedef struct ZapWriteOp
{
	bool		is_delete;
	uint8		key[ZAP_TUPLE_KEY_LEN];
	Size		klen;
	const uint8 *val;			/* NULL when is_delete == true */
	Size		vlen;
} ZapWriteOp;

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
#ifndef HAVE_LIBZAPDB
extern ZapStore *zap_local_open(const char *endpoint);
extern void zap_local_close(ZapStore *store);
extern void zap_local_init_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_truncate_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_copy_rel(ZapStore *store,
							   Oid src_db, Oid src_rel,
							   Oid dst_db, Oid dst_rel);
extern void zap_local_compact_rel(ZapStore *store, Oid db_oid, Oid rel_oid);
extern void zap_local_rel_stats(ZapStore *store, Oid db_oid, Oid rel_oid,
								uint64 *bytes_out, uint64 *entries_out,
								uint64 *next_seq_out);
extern uint64 zap_local_alloc_tids(ZapStore *store, Oid db_oid, Oid rel_oid,
								   uint64 count);
extern void zap_local_put(ZapStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  const uint8 *val, Size vlen);
extern void zap_local_delete(ZapStore *store, Oid db_oid, Oid rel_oid,
							 const uint8 *key, Size klen);
extern bool zap_local_get(ZapStore *store, Oid db_oid, Oid rel_oid,
						  const uint8 *key, Size klen,
						  uint8 **val_out, Size *vlen_out);
extern void zap_local_batch_commit(ZapStore *store, Oid db_oid, Oid rel_oid,
								   const ZapWriteOp *ops, Size nops);
extern ZapStoreIter *zap_local_iter_open(ZapStore *store,
										 Oid db_oid, Oid rel_oid,
										 const uint8 *start_key, Size start_len,
										 const uint8 *end_key, Size end_len);
extern bool zap_local_iter_next(ZapStoreIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern bool zap_local_iter_prev(ZapStoreIter *it,
								const uint8 **key_out, Size *klen_out,
								const uint8 **val_out, Size *vlen_out);
extern void zap_local_iter_rewind(ZapStoreIter *it);
extern void zap_local_iter_close(ZapStoreIter *it);
extern void zap_local_notify_commit(ZapStore *store,
									uint64 full_xid, uint64 lsn,
									bool quasar_enabled);
#endif							/* !HAVE_LIBZAPDB */

#endif							/* ZAP_STORE_H */
