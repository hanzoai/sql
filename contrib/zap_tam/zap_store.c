/*-------------------------------------------------------------------------
 *
 * zap_store.c
 *	  Dual-mode ZapDB storage adapter for Hanzo SQL zap_tam.
 *
 *    When built with -DHAVE_LIBZAPDB (linking -lzapdb), dispatches directly
 *    to lux-rs/zapdb's zapdb.h C-ABI via zapdb_open_endpoint(endpoint,
 *    ZAPDB_PROFILE_SQL_OLTP) to share the node's single group-commit NVMe
 *    queue and Quasar replication stream with KV and Datastore.
 *
 *    When built without HAVE_LIBZAPDB, delegates to zap_store_local.c,
 *    which implements the identical 25-byte SqlTupleKey ordering and
 *    portable "ZPT2" little-endian tuple persistence with zero external
 *    dependencies.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_store.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <string.h>
#include <sys/stat.h>

#include "miscadmin.h"
#include "utils/memutils.h"

#include "zap_store.h"

#ifdef HAVE_LIBZAPDB
#include <zapdb.h>
#endif

static ZapStore *shared_store = NULL;
static char *shared_endpoint = NULL;

/*
 * Resolve the effective endpoint string from the zap_tam.endpoint GUC.
 *   - Explicit non-empty GUC value is used verbatim.
 *   - Under HAVE_LIBZAPDB, prefers unix:///run/hanzo/zapdb.sock if present,
 *     otherwise falls back to <DataDir>/pg_zapdb for standalone/regress runs.
 *   - Without HAVE_LIBZAPDB, resolves to <DataDir>/pg_zapdb.
 */
static void
zap_resolve_endpoint(const char *configured, char *out, Size out_size)
{
	if (configured != NULL && configured[0] != '\0')
	{
		strlcpy(out, configured, out_size);
		return;
	}

#ifdef HAVE_LIBZAPDB
	{
		struct stat st;

		if (stat("/run/hanzo/zapdb.sock", &st) == 0)
		{
			strlcpy(out, ZAP_DEFAULT_UDS_ENDPOINT, out_size);
			return;
		}
	}
#endif

	snprintf(out, out_size, "%s/%s", DataDir, ZAP_DEFAULT_LOCAL_SUBDIR);
}

#ifdef HAVE_LIBZAPDB

struct ZapStore
{
	zapdb_t    *db;
};

typedef struct ZapBufferedKV
{
	uint8	   *key;
	Size		klen;
	uint8	   *val;
	Size		vlen;
} ZapBufferedKV;

struct ZapStoreIter
{
	MemoryContext mcxt;
	zapdb_iter_t *iter;
	/* Optional buffer used only if caller steps backward */
	ZapBufferedKV *buf;
	Size		buf_len;
	Size		buf_cap;
	int64		buf_pos;
	bool		materialized;
	ZapStore   *store;
	uint8		start_key[ZAP_TUPLE_KEY_LEN];
	Size		start_len;
	uint8		end_key[ZAP_TUPLE_KEY_LEN];
	Size		end_len;
};

static ZapStore *
zap_lib_open(const char *endpoint)
{
	ZapStore   *store;
	zapdb_t    *db;

	db = zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP);
	if (db == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: zapdb_open_endpoint(\"%s\", ZAPDB_PROFILE_SQL_OLTP) failed",
						endpoint)));

	store = (ZapStore *) MemoryContextAllocZero(TopMemoryContext, sizeof(ZapStore));
	store->db = db;
	return store;
}

static void
zap_lib_close(ZapStore *store)
{
	if (store == NULL)
		return;
	if (store->db != NULL)
		zapdb_close(store->db);
	pfree(store);
}

static void
zap_lib_materialize_iter(ZapStoreIter *it)
{
	const uint8 *k;
	size_t		kl;
	const uint8 *v;
	size_t		vl;
	MemoryContext oldcxt;

	if (it->materialized)
		return;

	oldcxt = MemoryContextSwitchTo(it->mcxt);
	it->buf_cap = 64;
	it->buf = (ZapBufferedKV *) palloc(sizeof(ZapBufferedKV) * it->buf_cap);
	it->buf_len = 0;

	while (it->iter != NULL && zapdb_iter_next(it->iter, &k, &kl, &v, &vl) > 0)
	{
		if (it->buf_len == it->buf_cap)
		{
			it->buf_cap *= 2;
			it->buf = (ZapBufferedKV *) repalloc(it->buf,
												 sizeof(ZapBufferedKV) * it->buf_cap);
		}
		it->buf[it->buf_len].key = (uint8 *) palloc(kl);
		memcpy(it->buf[it->buf_len].key, k, kl);
		it->buf[it->buf_len].klen = (Size) kl;
		it->buf[it->buf_len].val = (uint8 *) palloc(vl);
		if (vl > 0)
			memcpy(it->buf[it->buf_len].val, v, vl);
		it->buf[it->buf_len].vlen = (Size) vl;
		it->buf_len++;
	}

	if (it->iter != NULL)
	{
		zapdb_iter_close(it->iter);
		it->iter = NULL;
	}
	it->buf_pos = (int64) it->buf_len;
	it->materialized = true;
	MemoryContextSwitchTo(oldcxt);
}

#endif							/* HAVE_LIBZAPDB */

ZapStore *
zap_store_get_shared(const char *endpoint)
{
	char		resolved[MAXPGPATH];

	zap_resolve_endpoint(endpoint, resolved, sizeof(resolved));

	if (shared_store != NULL &&
		shared_endpoint != NULL &&
		strcmp(shared_endpoint, resolved) == 0)
		return shared_store;

	zap_store_close_shared();

#ifdef HAVE_LIBZAPDB
	shared_store = zap_lib_open(resolved);
#else
	shared_store = zap_local_open(resolved);
#endif
	shared_endpoint = MemoryContextStrdup(TopMemoryContext, resolved);

	return shared_store;
}

void
zap_store_close_shared(void)
{
	if (shared_store != NULL)
	{
#ifdef HAVE_LIBZAPDB
		zap_lib_close(shared_store);
#else
		zap_local_close(shared_store);
#endif
		shared_store = NULL;
	}
	if (shared_endpoint != NULL)
	{
		pfree(shared_endpoint);
		shared_endpoint = NULL;
	}
}

void
zap_store_init_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
#ifdef HAVE_LIBZAPDB
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8		seq_buf[8];

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	zap_put_le64(seq_buf, 0);
	if (zapdb_put(store->db, meta_key, sizeof(meta_key), seq_buf, sizeof(seq_buf)) != 0)
		elog(ERROR, "zap_tam: zapdb_put failed initializing relation %u/%u",
			 db_oid, rel_oid);
#else
	zap_local_init_rel(store, db_oid, rel_oid);
#endif
}

void
zap_store_truncate_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
#ifdef HAVE_LIBZAPDB
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	zapdb_iter_t *it;
	zapdb_batch_t *batch;
	const uint8 *k;
	size_t		kl;
	const uint8 *v;
	size_t		vl;
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8		seq_buf[8];

	zap_encode_rel_prefix(start_key, db_oid, rel_oid);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zapdb_iter_range(store->db, start_key, sizeof(start_key),
						  end_key, sizeof(end_key));
	batch = zapdb_batch_new(store->db);
	if (it != NULL && batch != NULL)
	{
		while (zapdb_iter_next(it, &k, &kl, &v, &vl) > 0)
		{
			if (kl >= ZAP_REL_PREFIX_LEN &&
				memcmp(k, start_key, ZAP_REL_PREFIX_LEN) == 0)
				zapdb_batch_delete(batch, k, kl);
		}
	}
	if (it != NULL)
		zapdb_iter_close(it);

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	zap_put_le64(seq_buf, 0);
	if (batch != NULL)
	{
		zapdb_batch_put(batch, meta_key, sizeof(meta_key), seq_buf, sizeof(seq_buf));
		if (zapdb_batch_commit(batch) != 0)
		{
			zapdb_batch_free(batch);
			elog(ERROR, "zap_tam: zapdb_batch_commit failed truncating relation %u/%u",
				 db_oid, rel_oid);
		}
		zapdb_batch_free(batch);
	}
#else
	zap_local_truncate_rel(store, db_oid, rel_oid);
#endif
}

void
zap_store_copy_rel(ZapStore *store,
				   Oid src_db, Oid src_rel,
				   Oid dst_db, Oid dst_rel)
{
#ifdef HAVE_LIBZAPDB
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	zapdb_iter_t *it;
	zapdb_batch_t *batch;
	const uint8 *k;
	size_t		kl;
	const uint8 *v;
	size_t		vl;
	uint8		src_meta[ZAP_REL_PREFIX_LEN];
	uint8		dst_meta[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	size_t		meta_len = 0;

	zap_encode_rel_prefix(start_key, src_db, src_rel);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zapdb_iter_range(store->db, start_key, sizeof(start_key),
						  end_key, sizeof(end_key));
	batch = zapdb_batch_new(store->db);
	if (batch == NULL)
	{
		if (it != NULL)
			zapdb_iter_close(it);
		elog(ERROR, "zap_tam: zapdb_batch_new failed in relation_copy_data");
	}

	if (it != NULL)
	{
		while (zapdb_iter_next(it, &k, &kl, &v, &vl) > 0)
		{
			if (kl == ZAP_TUPLE_KEY_LEN &&
				memcmp(k, start_key, ZAP_REL_PREFIX_LEN) == 0)
			{
				uint8		new_key[ZAP_TUPLE_KEY_LEN];

				memcpy(new_key, k, ZAP_TUPLE_KEY_LEN);
				zap_put_be32(new_key + 1, (uint32) dst_db);
				zap_put_be32(new_key + 5, (uint32) dst_rel);
				zapdb_batch_put(batch, new_key, ZAP_TUPLE_KEY_LEN, v, vl);
			}
		}
		zapdb_iter_close(it);
	}

	zap_encode_meta_key(src_meta, src_db, src_rel);
	zap_encode_meta_key(dst_meta, dst_db, dst_rel);
	if (zapdb_get(store->db, src_meta, sizeof(src_meta), &meta_val, &meta_len) == 0 &&
		meta_val != NULL)
	{
		zapdb_batch_put(batch, dst_meta, sizeof(dst_meta), meta_val, meta_len);
		zapdb_free(meta_val);
	}
	else
	{
		uint8		zero_seq[8];

		zap_put_le64(zero_seq, 0);
		zapdb_batch_put(batch, dst_meta, sizeof(dst_meta), zero_seq, sizeof(zero_seq));
	}

	if (zapdb_batch_commit(batch) != 0)
	{
		zapdb_batch_free(batch);
		elog(ERROR, "zap_tam: zapdb_batch_commit failed copying relation %u/%u -> %u/%u",
			 src_db, src_rel, dst_db, dst_rel);
	}
	zapdb_batch_free(batch);
#else
	zap_local_copy_rel(store, src_db, src_rel, dst_db, dst_rel);
#endif
}

void
zap_store_compact_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
#ifdef HAVE_LIBZAPDB
	/* ZapDB LSM compaction runs asynchronously in the shared storage plane. */
	(void) store;
	(void) db_oid;
	(void) rel_oid;
#else
	zap_local_compact_rel(store, db_oid, rel_oid);
#endif
}

void
zap_store_rel_stats(ZapStore *store, Oid db_oid, Oid rel_oid,
					uint64 *bytes_out, uint64 *entries_out,
					uint64 *next_seq_out)
{
#ifdef HAVE_LIBZAPDB
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	size_t		meta_len = 0;
	uint64		bytes = 0;
	uint64		entries = 0;
	uint64		next_seq = 0;
	zapdb_iter_t *it;
	const uint8 *k;
	size_t		kl;
	const uint8 *v;
	size_t		vl;

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	if (zapdb_get(store->db, meta_key, sizeof(meta_key), &meta_val, &meta_len) == 0 &&
		meta_val != NULL)
	{
		if (meta_len >= 8)
			next_seq = zap_get_le64(meta_val);
		zapdb_free(meta_val);
	}

	zap_encode_rel_prefix(start_key, db_oid, rel_oid);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);
	it = zapdb_iter_range(store->db, start_key, sizeof(start_key),
						  end_key, sizeof(end_key));
	if (it != NULL)
	{
		while (zapdb_iter_next(it, &k, &kl, &v, &vl) > 0)
		{
			if (kl >= ZAP_REL_PREFIX_LEN &&
				memcmp(k, start_key, ZAP_REL_PREFIX_LEN) == 0)
			{
				entries++;
				bytes += (uint64) kl + (uint64) vl;
			}
		}
		zapdb_iter_close(it);
	}

	if (bytes_out != NULL)
		*bytes_out = bytes;
	if (entries_out != NULL)
		*entries_out = entries;
	if (next_seq_out != NULL)
		*next_seq_out = next_seq;
#else
	zap_local_rel_stats(store, db_oid, rel_oid, bytes_out, entries_out, next_seq_out);
#endif
}

uint64
zap_store_alloc_tids(ZapStore *store, Oid db_oid, Oid rel_oid, uint64 count)
{
#ifdef HAVE_LIBZAPDB
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	size_t		meta_len = 0;
	uint64		cur = 0;
	uint8		next_buf[8];

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	if (zapdb_get(store->db, meta_key, sizeof(meta_key), &meta_val, &meta_len) == 0 &&
		meta_val != NULL)
	{
		if (meta_len >= 8)
			cur = zap_get_le64(meta_val);
		zapdb_free(meta_val);
	}
	zap_put_le64(next_buf, cur + count);
	if (zapdb_put(store->db, meta_key, sizeof(meta_key), next_buf, sizeof(next_buf)) != 0)
		elog(ERROR, "zap_tam: zapdb_put failed updating TID sequence for %u/%u",
			 db_oid, rel_oid);
	return cur;
#else
	return zap_local_alloc_tids(store, db_oid, rel_oid, count);
#endif
}

void
zap_store_put(ZapStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  const uint8 *val, Size vlen)
{
#ifdef HAVE_LIBZAPDB
	(void) db_oid;
	(void) rel_oid;
	if (zapdb_put(store->db, key, (size_t) klen, val, (size_t) vlen) != 0)
		elog(ERROR, "zap_tam: zapdb_put failed");
#else
	zap_local_put(store, db_oid, rel_oid, key, klen, val, vlen);
#endif
}

void
zap_store_delete(ZapStore *store, Oid db_oid, Oid rel_oid,
				 const uint8 *key, Size klen)
{
#ifdef HAVE_LIBZAPDB
	(void) db_oid;
	(void) rel_oid;
	if (zapdb_delete(store->db, key, (size_t) klen) != 0)
		elog(ERROR, "zap_tam: zapdb_delete failed");
#else
	zap_local_delete(store, db_oid, rel_oid, key, klen);
#endif
}

bool
zap_store_get(ZapStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  uint8 **val_out, Size *vlen_out)
{
#ifdef HAVE_LIBZAPDB
	uint8	   *raw = NULL;
	size_t		raw_len = 0;
	uint8	   *copy;

	(void) db_oid;
	(void) rel_oid;
	if (zapdb_get(store->db, key, (size_t) klen, &raw, &raw_len) != 0 || raw == NULL)
		return false;

	copy = (uint8 *) palloc(raw_len > 0 ? raw_len : 1);
	if (raw_len > 0)
		memcpy(copy, raw, raw_len);
	zapdb_free(raw);

	*val_out = copy;
	*vlen_out = (Size) raw_len;
	return true;
#else
	return zap_local_get(store, db_oid, rel_oid, key, klen, val_out, vlen_out);
#endif
}

void
zap_store_batch_commit(ZapStore *store, Oid db_oid, Oid rel_oid,
					   const ZapWriteOp *ops, Size nops)
{
#ifdef HAVE_LIBZAPDB
	zapdb_batch_t *batch;
	Size		i;

	(void) db_oid;
	(void) rel_oid;
	if (nops == 0)
		return;

	batch = zapdb_batch_new(store->db);
	if (batch == NULL)
		elog(ERROR, "zap_tam: zapdb_batch_new failed");

	for (i = 0; i < nops; i++)
	{
		if (ops[i].is_delete)
			zapdb_batch_delete(batch, ops[i].key, (size_t) ops[i].klen);
		else
			zapdb_batch_put(batch, ops[i].key, (size_t) ops[i].klen,
							ops[i].val, (size_t) ops[i].vlen);
	}

	if (zapdb_batch_commit(batch) != 0)
	{
		zapdb_batch_free(batch);
		elog(ERROR, "zap_tam: zapdb_batch_commit failed");
	}
	zapdb_batch_free(batch);
#else
	zap_local_batch_commit(store, db_oid, rel_oid, ops, nops);
#endif
}

ZapStoreIter *
zap_store_iter_open(ZapStore *store, Oid db_oid, Oid rel_oid,
					const uint8 *start_key, Size start_len,
					const uint8 *end_key, Size end_len)
{
#ifdef HAVE_LIBZAPDB
	MemoryContext mcxt;
	ZapStoreIter *it;

	(void) db_oid;
	(void) rel_oid;

	mcxt = AllocSetContextCreate(CurrentMemoryContext,
								 "ZapStoreIter",
								 ALLOCSET_DEFAULT_SIZES);
	it = (ZapStoreIter *) MemoryContextAllocZero(mcxt, sizeof(ZapStoreIter));
	it->mcxt = mcxt;
	it->store = store;
	memcpy(it->start_key, start_key, start_len);
	it->start_len = start_len;
	memcpy(it->end_key, end_key, end_len);
	it->end_len = end_len;
	it->iter = zapdb_iter_range(store->db,
								it->start_key, (size_t) it->start_len,
								it->end_key, (size_t) it->end_len);
	return it;
#else
	return zap_local_iter_open(store, db_oid, rel_oid,
							   start_key, start_len,
							   end_key, end_len);
#endif
}

bool
zap_store_iter_next(ZapStoreIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
#ifdef HAVE_LIBZAPDB
	const uint8 *k;
	size_t		kl;
	const uint8 *v;
	size_t		vl;

	if (it == NULL)
		return false;

	if (it->materialized)
	{
		if (it->buf_pos + 1 >= (int64) it->buf_len)
			return false;
		it->buf_pos++;
		*key_out = it->buf[it->buf_pos].key;
		*klen_out = it->buf[it->buf_pos].klen;
		*val_out = it->buf[it->buf_pos].val;
		*vlen_out = it->buf[it->buf_pos].vlen;
		return true;
	}

	if (it->iter == NULL)
		return false;

	if (zapdb_iter_next(it->iter, &k, &kl, &v, &vl) > 0)
	{
		*key_out = k;
		*klen_out = (Size) kl;
		*val_out = v;
		*vlen_out = (Size) vl;
		return true;
	}
	return false;
#else
	return zap_local_iter_next(it, key_out, klen_out, val_out, vlen_out);
#endif
}

bool
zap_store_iter_prev(ZapStoreIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
#ifdef HAVE_LIBZAPDB
	if (it == NULL)
		return false;

	if (!it->materialized)
		zap_lib_materialize_iter(it);

	if (it->buf_pos <= 0)
		return false;

	it->buf_pos--;
	*key_out = it->buf[it->buf_pos].key;
	*klen_out = it->buf[it->buf_pos].klen;
	*val_out = it->buf[it->buf_pos].val;
	*vlen_out = it->buf[it->buf_pos].vlen;
	return true;
#else
	return zap_local_iter_prev(it, key_out, klen_out, val_out, vlen_out);
#endif
}

void
zap_store_iter_rewind(ZapStoreIter *it)
{
#ifdef HAVE_LIBZAPDB
	if (it == NULL)
		return;

	if (it->materialized)
	{
		it->buf_pos = -1;
		return;
	}

	if (it->iter != NULL)
		zapdb_iter_close(it->iter);
	it->iter = zapdb_iter_range(it->store->db,
								it->start_key, (size_t) it->start_len,
								it->end_key, (size_t) it->end_len);
#else
	zap_local_iter_rewind(it);
#endif
}

void
zap_store_iter_close(ZapStoreIter *it)
{
#ifdef HAVE_LIBZAPDB
	if (it == NULL)
		return;
	if (it->iter != NULL)
	{
		zapdb_iter_close(it->iter);
		it->iter = NULL;
	}
	MemoryContextDelete(it->mcxt);
#else
	zap_local_iter_close(it);
#endif
}

void
zap_wal_notify_commit(ZapStore *store, uint64 full_xid, uint64 lsn,
					  bool quasar_enabled)
{
	if (store == NULL || !quasar_enabled)
		return;

#ifdef HAVE_LIBZAPDB
	if (zapdb_notify_commit(store->db, full_xid, lsn) != 0)
		elog(WARNING, "zap_tam: zapdb_notify_commit(xid=%llu, lsn=%llx) returned non-zero",
			 (unsigned long long) full_xid,
			 (unsigned long long) lsn);
#else
	zap_local_notify_commit(store, full_xid, lsn, quasar_enabled);
#endif
}
