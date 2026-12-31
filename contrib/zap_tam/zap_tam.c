/*-------------------------------------------------------------------------
 *
 * zap_tam.c
 *	  Hanzo SQL native ZapDB Table Access Method (USING zapdb) — Stage 2.
 *
 *    Provides cross-architecture portable little-endian "ZPT2" v2 binary
 *    tuple storage (ARM64 <-> x86_64 byte-identical, ZERO TOAST tables,
 *    inline multi-MiB varlenas, full PG19 MVCC snapshot visibility with
 *    xmin_xid/xmax_xid/infomask/tuple_len, 64-row batched ZAP1 306 SCAN
 *    prefetch over /run/hanzo/zapdb.sock, real secondary index point fetch
 *    for B-tree/GIN/BRIN, and Quasar ZAP binary replication commit hook).
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_tam.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <string.h>

#include "access/genam.h"
#include "access/multixact.h"
#include "access/tableam.h"
#include "access/transam.h"
#include "access/tsmapi.h"
#include "access/xact.h"
#include "access/xlog.h"
#include "catalog/index.h"
#include "catalog/storage.h"
#include "executor/executor.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "nodes/lockoptions.h"
#include "nodes/tidbitmap.h"
#include "port/atomics.h"
#include "storage/lmgr.h"
#include "storage/procarray.h"
#include "storage/smgr.h"
#include "utils/guc.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include "utils/tuplesort.h"

#include "zap_tam.h"

PG_MODULE_MAGIC_EXT(
					.name = "zap_tam",
					.version = PG_VERSION
);

PG_FUNCTION_INFO_V1(zap_tam_handler);

/* ------------------------------------------------------------------------
 * GUCs
 * ------------------------------------------------------------------------
 */

/*
 * zap_tam.endpoint:
 *   Target ZapDB storage plane endpoint. Accepts:
 *     - "" (default): unix:///run/hanzo/zapdb.sock when the live UDS socket
 *       exists, else <DataDir>/pg_zapdb for standalone/regress runs.
 *     - "unix:///run/hanzo/zapdb.sock": node-local shared ZapDB over UDS
 *       speaking ZAP\0 / ZAP1 binary protocol (64-row batched 306 SCAN).
 *     - "zap+pq://127.0.0.1:9182": Pure-PQ ZAP network endpoint
 *     - "/path/to/dir": local embedded ZapDB directory
 */
static char *zap_tam_endpoint = NULL;
static bool zap_tam_quasar_replication = true;

/* ------------------------------------------------------------------------
 * Backend-local intra-transaction CommandId tracking (MVCC Halloween guard
 * and subtransaction rollback cleanup)
 *
 * cmin/cmax are only consulted within the originating transaction before
 * commit/abort. Keeping them in a backend-local table keeps the on-disk
 * "ZPT2" format 100% canonical while preserving exact PostgreSQL intra-xact
 * command visibility and SAVEPOINT rollback semantics.
 * ------------------------------------------------------------------------
 */

typedef struct ZapCidEntry
{
	Oid			db_oid;
	Oid			rel_oid;
	uint64		tid_u64;
	TransactionId xid;
	SubTransactionId subxid;
	CommandId	cmin;
	CommandId	cmax;
	bool		has_cmin;
	bool		has_cmax;
} ZapCidEntry;

static ZapCidEntry *zap_cid_entries = NULL;
static Size zap_cid_count = 0;
static Size zap_cid_cap = 0;
static bool zap_xact_dirty = false;
static uint64 zap_xact_full_xid = 0;

static ZapCidEntry *
zap_cid_find(Oid db_oid, Oid rel_oid, uint64 tid_u64, TransactionId xid)
{
	Size		i;

	for (i = 0; i < zap_cid_count; i++)
	{
		if (zap_cid_entries[i].tid_u64 == tid_u64 &&
			zap_cid_entries[i].rel_oid == rel_oid &&
			zap_cid_entries[i].db_oid == db_oid &&
			TransactionIdEquals(zap_cid_entries[i].xid, xid))
			return &zap_cid_entries[i];
	}
	return NULL;
}

static void
zap_cid_record(Oid db_oid, Oid rel_oid, uint64 tid_u64, TransactionId xid,
			   SubTransactionId subxid, CommandId cid, bool is_cmax)
{
	ZapCidEntry *entry;

	entry = zap_cid_find(db_oid, rel_oid, tid_u64, xid);
	if (entry == NULL)
	{
		if (zap_cid_count == zap_cid_cap)
		{
			Size		new_cap = (zap_cid_cap == 0) ? 32 : zap_cid_cap * 2;

			if (zap_cid_entries == NULL)
				zap_cid_entries = (ZapCidEntry *)
					MemoryContextAlloc(TopMemoryContext,
									   sizeof(ZapCidEntry) * new_cap);
			else
				zap_cid_entries = (ZapCidEntry *)
					repalloc(zap_cid_entries, sizeof(ZapCidEntry) * new_cap);
			zap_cid_cap = new_cap;
		}
		entry = &zap_cid_entries[zap_cid_count++];
		memset(entry, 0, sizeof(ZapCidEntry));
		entry->db_oid = db_oid;
		entry->rel_oid = rel_oid;
		entry->tid_u64 = tid_u64;
		entry->xid = xid;
		entry->subxid = subxid;
	}

	if (is_cmax)
	{
		entry->cmax = cid;
		entry->has_cmax = true;
	}
	else
	{
		entry->cmin = cid;
		entry->has_cmin = true;
	}
}

static void
zap_cid_reset(void)
{
	zap_cid_count = 0;
	zap_xact_dirty = false;
	zap_xact_full_xid = 0;
}

static void
zap_tam_mark_xact_dirty(uint64 full_xid)
{
	zap_xact_dirty = true;
	if (full_xid != 0)
		zap_xact_full_xid = full_xid;
}

static void
zap_tam_xact_callback(XactEvent event, void *arg)
{
	(void) arg;

	switch (event)
	{
		case XACT_EVENT_COMMIT:
		case XACT_EVENT_PARALLEL_COMMIT:
			if (zap_xact_dirty)
			{
				ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
				uint64		lsn = (uint64) GetXLogInsertRecPtr();

				zap_wal_notify_commit(store, zap_xact_full_xid, lsn,
									  zap_tam_quasar_replication);
			}
			zap_cid_reset();
			break;

		case XACT_EVENT_ABORT:
		case XACT_EVENT_PARALLEL_ABORT:
			zap_cid_reset();
			break;

		default:
			break;
	}
}

static void
zap_tam_subxact_callback(SubXactEvent event,
						 SubTransactionId mySubid,
						 SubTransactionId parentSubid,
						 void *arg)
{
	Size		i;
	Size		kept;

	(void) arg;

	switch (event)
	{
		case SUBXACT_EVENT_ABORT_SUB:
			kept = 0;
			for (i = 0; i < zap_cid_count; i++)
			{
				if (zap_cid_entries[i].subxid != mySubid)
				{
					if (kept != i)
						zap_cid_entries[kept] = zap_cid_entries[i];
					kept++;
				}
			}
			zap_cid_count = kept;
			break;

		case SUBXACT_EVENT_COMMIT_SUB:
			for (i = 0; i < zap_cid_count; i++)
			{
				if (zap_cid_entries[i].subxid == mySubid)
					zap_cid_entries[i].subxid = parentSubid;
			}
			break;

		default:
			break;
	}
}

/* ------------------------------------------------------------------------
 * Stage 2: Full PG19 MVCC Snapshot Visibility on Cross-Arch LE "ZPT2"
 * ------------------------------------------------------------------------
 */

bool
zap_tuple_satisfies_snapshot(Snapshot snapshot,
							 Oid db_oid, Oid rel_oid, uint64 tid_u64,
							 const ZapTupleHeader *hdr,
							 uint32 *hint_mask_out)
{
	TransactionId xmin;
	TransactionId xmax;
	uint32		infomask;
	bool		xmin_frozen;
	bool		xmin_committed;
	bool		xmin_aborted;
	bool		xmax_valid;
	bool		xmax_committed;

	if (hint_mask_out != NULL)
		*hint_mask_out = 0;

	if (snapshot == NULL)
		return true;

	infomask = hdr->infomask;
	xmin = (TransactionId) (hdr->xmin_xid & 0xFFFFFFFFULL);
	xmax = (TransactionId) (hdr->xmax_xid & 0xFFFFFFFFULL);

	xmin_frozen = ((infomask & ZAP_TUPLE_FLAG_FROZEN) != 0) ||
		TransactionIdEquals(xmin, FrozenTransactionId) ||
		TransactionIdEquals(xmin, BootstrapTransactionId);
	xmin_committed = xmin_frozen ||
		((infomask & ZAP_TUPLE_INFOMASK_XMIN_COMMITTED) != 0);
	xmin_aborted = ((infomask & ZAP_TUPLE_INFOMASK_XMIN_ABORTED) != 0);

	xmax_valid = TransactionIdIsValid(xmax) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_ABORTED) == 0) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY) == 0);
	xmax_committed = xmax_valid &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_COMMITTED) != 0);

	switch (snapshot->snapshot_type)
	{
		case SNAPSHOT_ANY:
			if ((infomask & ZAP_TUPLE_FLAG_SPECULATIVE) != 0 &&
				!xmin_committed)
			{
				if (xmin_aborted || !TransactionIdIsValid(xmin))
					return false;
				if (!TransactionIdIsCurrentTransactionId(xmin))
				{
					if (TransactionIdIsInProgress(xmin))
						return false;
					if (!TransactionIdDidCommit(xmin))
						return false;
				}
			}
			return true;

		case SNAPSHOT_TOAST:
			return true;

		case SNAPSHOT_MVCC:
		case SNAPSHOT_HISTORIC_MVCC:
			/* Step 1: check creator xmin */
			if (!xmin_committed)
			{
				if (xmin_aborted || !TransactionIdIsValid(xmin))
					return false;

				if (TransactionIdIsCurrentTransactionId(xmin))
				{
					ZapCidEntry *ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmin);

					if (ce != NULL && ce->has_cmin && ce->cmin >= snapshot->curcid)
						return false;	/* inserted by current or later command */

					if (!xmax_valid)
						return true;

					if (!TransactionIdIsCurrentTransactionId(xmax))
					{
						/* deleting subtransaction aborted */
						if (hint_mask_out != NULL)
							*hint_mask_out |= ZAP_TUPLE_INFOMASK_XMAX_ABORTED;
						return true;
					}

					ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmax);
					if (ce != NULL && ce->has_cmax && ce->cmax >= snapshot->curcid)
						return true;	/* deleted by current or later command */
					return false;		/* deleted by earlier command */
				}
				else if (XidInMVCCSnapshot(xmin, snapshot))
				{
					return false;
				}
				else if (TransactionIdDidCommit(xmin))
				{
					if (hint_mask_out != NULL)
						*hint_mask_out |= ZAP_TUPLE_INFOMASK_XMIN_COMMITTED;
				}
				else
				{
					/* aborted or crashed insert */
					if (hint_mask_out != NULL)
						*hint_mask_out |= ZAP_TUPLE_INFOMASK_XMIN_ABORTED;
					return false;
				}
			}
			else
			{
				/* xmin committed, but verify it committed before our snapshot */
				if (!xmin_frozen && XidInMVCCSnapshot(xmin, snapshot))
					return false;
			}

			/* Step 2: check deleter/updater xmax */
			if (!xmax_valid)
				return true;

			if (!xmax_committed)
			{
				if (TransactionIdIsCurrentTransactionId(xmax))
				{
					ZapCidEntry *ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmax);

					if (ce != NULL && ce->has_cmax && ce->cmax >= snapshot->curcid)
						return true;
					return false;
				}

				if (XidInMVCCSnapshot(xmax, snapshot))
					return true;

				if (!TransactionIdDidCommit(xmax))
				{
					if (hint_mask_out != NULL)
						*hint_mask_out |= ZAP_TUPLE_INFOMASK_XMAX_ABORTED;
					return true;
				}

				if (hint_mask_out != NULL)
					*hint_mask_out |= ZAP_TUPLE_INFOMASK_XMAX_COMMITTED;
				return false;
			}
			else
			{
				/* xmax committed, but verify it committed before our snapshot */
				if (XidInMVCCSnapshot(xmax, snapshot))
					return true;
				return false;
			}

		case SNAPSHOT_SELF:
			/*
			 * PG19 visibility rule: always check TransactionIdIsInProgress
			 * BEFORE TransactionIdDidCommit for non-MVCC snapshots.
			 */
			if (!xmin_committed)
			{
				if (xmin_aborted || !TransactionIdIsValid(xmin))
					return false;

				if (TransactionIdIsCurrentTransactionId(xmin))
				{
					if (!xmax_valid)
						return true;
					if (TransactionIdIsCurrentTransactionId(xmax))
						return false;
					return true;	/* deleting subtransaction aborted */
				}
				if (TransactionIdIsInProgress(xmin))
					return false;
				if (!TransactionIdDidCommit(xmin))
					return false;
			}

			if (!xmax_valid)
				return true;

			if (!xmax_committed)
			{
				if (TransactionIdIsCurrentTransactionId(xmax))
					return false;
				if (TransactionIdIsInProgress(xmax))
					return true;
				if (!TransactionIdDidCommit(xmax))
					return true;
			}
			return false;

		case SNAPSHOT_DIRTY:
			snapshot->xmin = InvalidTransactionId;
			snapshot->xmax = InvalidTransactionId;
			snapshot->speculativeToken = 0;

			if (!xmin_committed)
			{
				if (xmin_aborted || !TransactionIdIsValid(xmin))
					return false;

				if (TransactionIdIsCurrentTransactionId(xmin))
				{
					if (!xmax_valid)
						return true;
					if (TransactionIdIsCurrentTransactionId(xmax))
						return false;
					return true;
				}
				if (TransactionIdIsInProgress(xmin))
				{
					snapshot->xmin = xmin;
					return true;	/* in insertion by concurrent xact */
				}
				if (!TransactionIdDidCommit(xmin))
					return false;
			}

			if (!xmax_valid)
				return true;

			if (!xmax_committed)
			{
				if (TransactionIdIsCurrentTransactionId(xmax))
					return false;
				if (TransactionIdIsInProgress(xmax))
				{
					snapshot->xmax = xmax;
					return true;
				}
				if (!TransactionIdDidCommit(xmax))
					return true;
			}
			return false;

		case SNAPSHOT_NON_VACUUMABLE:
			if (!xmin_committed)
			{
				if (xmin_aborted || !TransactionIdIsValid(xmin))
					return false;
				if (!TransactionIdIsCurrentTransactionId(xmin))
				{
					if (TransactionIdIsInProgress(xmin))
						return true;
					if (!TransactionIdDidCommit(xmin))
						return false;
				}
			}

			if (!xmax_valid)
				return true;

			if (!xmax_committed)
			{
				if (TransactionIdIsCurrentTransactionId(xmax) ||
					TransactionIdIsInProgress(xmax) ||
					!TransactionIdDidCommit(xmax))
					return true;
			}

			if (snapshot->vistest != NULL &&
				GlobalVisTestIsRemovableXid(snapshot->vistest, xmax, true))
				return false;
			return true;
	}

	return false;
}

static bool
zap_tuple_is_dead_to_all(Oid db_oid, Oid rel_oid, const ZapTupleHeader *hdr,
						 GlobalVisState *vistest)
{
	TransactionId xmin = (TransactionId) (hdr->xmin_xid & 0xFFFFFFFFULL);
	TransactionId xmax = (TransactionId) (hdr->xmax_xid & 0xFFFFFFFFULL);
	uint32		infomask = hdr->infomask;
	bool		xmin_frozen = ((infomask & ZAP_TUPLE_FLAG_FROZEN) != 0) ||
		TransactionIdEquals(xmin, FrozenTransactionId) ||
		TransactionIdEquals(xmin, BootstrapTransactionId);
	bool		xmin_committed = xmin_frozen ||
		((infomask & ZAP_TUPLE_INFOMASK_XMIN_COMMITTED) != 0);
	bool		xmax_valid = TransactionIdIsValid(xmax) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_ABORTED) == 0) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY) == 0);

	(void) db_oid;
	(void) rel_oid;

	if (!xmin_committed)
	{
		if ((infomask & ZAP_TUPLE_INFOMASK_XMIN_ABORTED) != 0 ||
			!TransactionIdIsValid(xmin))
			return true;
		if (TransactionIdIsCurrentTransactionId(xmin) ||
			TransactionIdIsInProgress(xmin))
			return false;
		if (!TransactionIdDidCommit(xmin))
			return true;
	}

	if (xmax_valid)
	{
		bool		xmax_committed = ((infomask & ZAP_TUPLE_INFOMASK_XMAX_COMMITTED) != 0);

		if (!xmax_committed)
		{
			if (TransactionIdIsCurrentTransactionId(xmax) ||
				TransactionIdIsInProgress(xmax))
				return false;
			if (!TransactionIdDidCommit(xmax))
				return false;
		}
		if (vistest == NULL || GlobalVisTestIsRemovableXid(vistest, xmax, true))
			return true;
	}

	return false;
}

static bool
zap_slot_key_test(TupleTableSlot *slot, int nkeys, ScanKey keys)
{
	int			i;

	for (i = 0; i < nkeys; i++)
	{
		ScanKey		cur_key = &keys[i];
		Datum		val;
		bool		isnull;
		Datum		res;

		if (cur_key->sk_flags & SK_ISNULL)
			return false;

		val = slot_getattr(slot, cur_key->sk_attno, &isnull);
		if (isnull)
			return false;

		res = FunctionCall2Coll(&cur_key->sk_func,
								cur_key->sk_collation,
								val, cur_key->sk_argument);
		if (!DatumGetBool(res))
			return false;
	}

	return true;
}

/*
 * Point-lookup a specific TID in keyspace 0x02 (25B SqlTupleKey
 * 0x02 || db_oid || rel_oid || tid_be64 || inv_xid_be64) using a single
 * bounded batch fetch and evaluate full MVCC visibility via
 * zap_tuple_satisfies_snapshot.
 */
static bool
zap_fetch_tid_version(ZapStore *store, Oid db_oid, Oid rel_oid,
					  uint64 tid_u64, Snapshot snapshot,
					  uint8 key_out[ZAP_TUPLE_KEY_LEN],
					  uint8 **val_out, Size *vlen_out,
					  ZapTupleHeader *hdr_out,
					  bool *all_dead_out)
{
	uint8		start_key[ZAP_TID_PREFIX_LEN];
	uint8		end_key[ZAP_TID_PREFIX_LEN];
	ZapStoreIter *it;
	ZapScanEntry entries[ZAP_TID_FETCH_BATCH];
	Size		got;
	Size		i;
	bool		saw_any = false;
	bool		all_dead = true;

	zap_encode_tid_prefix(start_key, db_oid, rel_oid, tid_u64);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zap_store_iter_open(store, db_oid, rel_oid,
							 start_key, sizeof(start_key),
							 end_key, sizeof(end_key));

	while ((got = zap_store_scan_batch(it, false, entries, ZAP_TID_FETCH_BATCH)) > 0)
	{
		for (i = 0; i < got; i++)
		{
			Oid			kdb;
			Oid			krel;
			uint64		ktid;
			ZapTupleHeader hdr;

			if (!zap_decode_tuple_key(entries[i].key, entries[i].klen,
									  &kdb, &krel, &ktid, NULL))
				continue;
			if (kdb != db_oid || krel != rel_oid || ktid != tid_u64)
				goto done;
			if (!zap_tuple_read_header(entries[i].val, entries[i].vlen, &hdr))
				continue;

			saw_any = true;
			if (zap_tuple_satisfies_snapshot(snapshot, db_oid, rel_oid,
											 tid_u64, &hdr, NULL))
			{
				if (key_out != NULL)
					memcpy(key_out, entries[i].key, ZAP_TUPLE_KEY_LEN);
				if (hdr_out != NULL)
					*hdr_out = hdr;
				if (val_out != NULL)
				{
					uint8	   *copy = (uint8 *) palloc(entries[i].vlen > 0 ?
														entries[i].vlen : 1);

					if (entries[i].vlen > 0)
						memcpy(copy, entries[i].val, entries[i].vlen);
					*val_out = copy;
				}
				if (vlen_out != NULL)
					*vlen_out = entries[i].vlen;
				if (all_dead_out != NULL)
					*all_dead_out = false;

				zap_store_iter_close(it);
				return true;
			}

			if (!zap_tuple_is_dead_to_all(db_oid, rel_oid, &hdr, NULL))
				all_dead = false;
		}
	}

done:
	zap_store_iter_close(it);
	if (all_dead_out != NULL)
		*all_dead_out = saw_any ? all_dead : true;
	return false;
}

/* ------------------------------------------------------------------------
 * Slot callback
 * ------------------------------------------------------------------------
 */

static const TupleTableSlotOps *
zap_tam_slot_callbacks(Relation rel)
{
	(void) rel;
	return &TTSOpsVirtual;
}

/* ------------------------------------------------------------------------
 * Table scan callbacks (64-row batched ZAP1 306 SCAN prefetch)
 * ------------------------------------------------------------------------
 */

static inline void
zap_tam_reset_scan_batch(ZapTableScanDesc zscan)
{
	zscan->batch.count = 0;
	zscan->batch.pos = 0;
	zscan->batch.eof = false;
	zscan->batch_dir_set = false;
}

static void
zap_tam_open_rel_iter(ZapTableScanDesc zscan)
{
	Relation	rel = zscan->rs_base.rs_rd;
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	uint8		start_key[ZAP_TID_PREFIX_LEN];
	uint8		end_key[ZAP_TID_PREFIX_LEN];
	Size		start_len;
	Size		end_len;

	if (zscan->iter != NULL)
	{
		zap_store_iter_close(zscan->iter);
		zscan->iter = NULL;
	}
	zap_tam_reset_scan_batch(zscan);

	if (zscan->tidrange_active)
	{
		if (zscan->min_tid_u64 > zscan->max_tid_u64)
			return;
		zap_encode_tid_prefix(start_key, db_oid, rel_oid, zscan->min_tid_u64);
		zap_encode_tid_prefix(end_key, db_oid, rel_oid, zscan->max_tid_u64);
		if (!zap_prefix_upper_bound(end_key, ZAP_TID_PREFIX_LEN, end_key))
			zap_prefix_upper_bound(start_key, ZAP_REL_PREFIX_LEN, end_key);
		start_len = ZAP_TID_PREFIX_LEN;
		end_len = ZAP_TID_PREFIX_LEN;
	}
	else
	{
		zap_encode_rel_prefix(start_key, db_oid, rel_oid);
		zap_prefix_upper_bound(start_key, ZAP_REL_PREFIX_LEN, end_key);
		start_len = ZAP_REL_PREFIX_LEN;
		end_len = ZAP_REL_PREFIX_LEN;
	}

	zscan->iter = zap_store_iter_open(store, db_oid, rel_oid,
									  start_key, start_len,
									  end_key, end_len);
}

static TableScanDesc
zap_tam_scan_begin(Relation rel,
				   Snapshot snapshot,
				   int nkeys, ScanKeyData *key,
				   ParallelTableScanDesc pscan,
				   uint32 flags)
{
	ZapTableScanDesc zscan;

	zscan = (ZapTableScanDesc) palloc0(sizeof(ZapTableScanDescData));
	zscan->rs_base.rs_rd = rel;
	zscan->rs_base.rs_snapshot = snapshot;
	zscan->rs_base.rs_nkeys = nkeys;
	zscan->rs_base.rs_flags = flags;
	zscan->rs_base.rs_parallel = pscan;

	if (nkeys > 0 && key != NULL)
	{
		zscan->rs_base.rs_key = (ScanKey) palloc(sizeof(ScanKeyData) * (Size) nkeys);
		memcpy(zscan->rs_base.rs_key, key, sizeof(ScanKeyData) * (Size) nkeys);
	}

	if (pscan != NULL)
	{
		ZapParallelTableScanDesc zpscan = (ZapParallelTableScanDesc) pscan;

		/* First worker claims the ZapDB range scan; remaining workers yield EOF */
		if (pg_atomic_exchange_u32(&zpscan->claimed, 1) != 0)
			zscan->parallel_skip = true;
	}

	/*
	 * Defer opening iterator for TIDRANGE, BITMAP, SAMPLESCAN, and TIDSCAN;
	 * regular SEQSCAN opens immediately.
	 */
	if (!zscan->parallel_skip &&
		(flags & SO_TYPE_SEQSCAN) != 0)
		zap_tam_open_rel_iter(zscan);

	return (TableScanDesc) zscan;
}

static void
zap_tam_scan_end(TableScanDesc scan)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;

	if (zscan->iter != NULL)
	{
		zap_store_iter_close(zscan->iter);
		zscan->iter = NULL;
	}

	if (scan->rs_flags & SO_TEMP_SNAPSHOT)
		UnregisterSnapshot(scan->rs_snapshot);

	if (scan->rs_key != NULL)
		pfree(scan->rs_key);

	pfree(zscan);
}

static void
zap_tam_scan_rescan(TableScanDesc scan, ScanKeyData *key,
					bool set_params, bool allow_strat,
					bool allow_sync, bool allow_pagemode)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;

	(void) set_params;
	(void) allow_strat;
	(void) allow_sync;
	(void) allow_pagemode;

	if (key != NULL && scan->rs_nkeys > 0 && scan->rs_key != NULL)
		memcpy(scan->rs_key, key, sizeof(ScanKeyData) * (Size) scan->rs_nkeys);

	zscan->analyze_started = false;
	zscan->bm_has_block = false;
	zscan->bm_cindex = 0;
	zscan->bm_noffsets = 0;
	zscan->sample_inited = false;
	zscan->sample_cblock = InvalidBlockNumber;
	zap_tam_reset_scan_batch(zscan);

	if (!zscan->parallel_skip &&
		(scan->rs_flags & SO_TYPE_SEQSCAN) != 0)
		zap_tam_open_rel_iter(zscan);
	else if (zscan->iter != NULL)
		zap_store_iter_rewind(zscan->iter);
}

/*
 * Stage 2 sequential / TID-range scan using 64-row batched prefetch
 * (zap_store_scan_batch(..., ZAP_TAM_SCAN_BATCH)) and full MVCC visibility
 * via zap_tuple_satisfies_snapshot.
 */
static bool
zap_tam_scan_getnextslot(TableScanDesc scan,
						 ScanDirection direction,
						 TupleTableSlot *slot)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;
	Relation	rel = scan->rs_rd;
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	bool		backward = (direction == BackwardScanDirection);

	if (zscan->parallel_skip)
	{
		ExecClearTuple(slot);
		return false;
	}

	if (zscan->iter == NULL)
	{
		if (zscan->tidrange_active && zscan->min_tid_u64 > zscan->max_tid_u64)
		{
			ExecClearTuple(slot);
			return false;
		}
		zap_tam_open_rel_iter(zscan);
		if (zscan->iter == NULL)
		{
			ExecClearTuple(slot);
			return false;
		}
	}

	/* Handle SCROLL CURSOR direction reversal across buffered 64-row batches */
	if (zscan->batch_dir_set && zscan->batch_dir != direction)
	{
		Size		n_unused = (zscan->batch.pos < zscan->batch.count) ?
			(zscan->batch.count - zscan->batch.pos) : 0;

		zap_store_iter_unconsume(zscan->iter, n_unused,
								 zscan->batch_dir == BackwardScanDirection);
		zscan->batch.count = 0;
		zscan->batch.pos = 0;
		zscan->batch.eof = false;
		zscan->batch_dir = direction;
	}

	for (;;)
	{
		const ZapScanEntry *entry;
		Oid			kdb;
		Oid			krel;
		uint64		ktid;
		ZapTupleHeader hdr;
		ItemPointerData tid;

		CHECK_FOR_INTERRUPTS();

		if (zscan->batch.pos >= zscan->batch.count)
		{
			Size		got;

			if (zscan->batch.eof)
			{
				ExecClearTuple(slot);
				return false;
			}

			got = zap_store_scan_batch(zscan->iter, backward,
									   zscan->batch.items, ZAP_TAM_SCAN_BATCH);
			zscan->batch_dir = direction;
			zscan->batch_dir_set = true;

			if (got == 0)
			{
				zscan->batch.count = 0;
				zscan->batch.pos = 0;
				zscan->batch.eof = true;
				ExecClearTuple(slot);
				return false;
			}

			zscan->batch.count = got;
			zscan->batch.pos = 0;
		}

		entry = &zscan->batch.items[zscan->batch.pos++];

		if (!zap_decode_tuple_key(entry->key, entry->klen,
								  &kdb, &krel, &ktid, NULL))
			continue;
		if (kdb != db_oid || krel != rel_oid)
			continue;
		if (zscan->tidrange_active &&
			(ktid < zscan->min_tid_u64 || ktid > zscan->max_tid_u64))
			continue;
		if (!zap_tuple_read_header(entry->val, entry->vlen, &hdr))
			continue;

		if (!zap_tuple_satisfies_snapshot(scan->rs_snapshot,
										  db_oid, rel_oid, ktid,
										  &hdr, NULL))
			continue;

		zap_tuple_decode_slot(RelationGetDescr(rel),
							  entry->val, entry->vlen, slot);
		zap_u64_to_tid(ktid, &tid);
		ItemPointerCopy(&tid, &slot->tts_tid);
		slot->tts_tableOid = RelationGetRelid(rel);

		if (scan->rs_nkeys > 0 && scan->rs_key != NULL &&
			!zap_slot_key_test(slot, scan->rs_nkeys, scan->rs_key))
			continue;

		return true;
	}
}

static void
zap_tam_scan_set_tidrange(TableScanDesc scan,
						  ItemPointer mintid,
						  ItemPointer maxtid)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;

	ItemPointerCopy(mintid, &scan->st.tidrange.rs_mintid);
	ItemPointerCopy(maxtid, &scan->st.tidrange.rs_maxtid);

	zscan->tidrange_active = true;
	zscan->min_tid_u64 = ItemPointerIsValid(mintid) ? zap_tid_to_u64(mintid) : 0;
	zscan->max_tid_u64 = ItemPointerIsValid(maxtid) ? zap_tid_to_u64(maxtid) : PG_UINT64_MAX;

	if (!zscan->parallel_skip)
		zap_tam_open_rel_iter(zscan);
}

static bool
zap_tam_scan_getnextslot_tidrange(TableScanDesc scan,
								  ScanDirection direction,
								  TupleTableSlot *slot)
{
	return zap_tam_scan_getnextslot(scan, direction, slot);
}

/* ------------------------------------------------------------------------
 * Parallel table scan callbacks
 * ------------------------------------------------------------------------
 */

static Size
zap_tam_parallelscan_estimate(Relation rel)
{
	(void) rel;
	return sizeof(ZapParallelTableScanDescData);
}

static Size
zap_tam_parallelscan_initialize(Relation rel, ParallelTableScanDesc pscan)
{
	ZapParallelTableScanDesc zpscan = (ZapParallelTableScanDesc) pscan;

	zpscan->base.phs_locator = rel->rd_locator;
	zpscan->base.phs_syncscan = false;
	pg_atomic_init_u32(&zpscan->claimed, 0);

	return sizeof(ZapParallelTableScanDescData);
}

static void
zap_tam_parallelscan_reinitialize(Relation rel, ParallelTableScanDesc pscan)
{
	ZapParallelTableScanDesc zpscan = (ZapParallelTableScanDesc) pscan;

	(void) rel;
	pg_atomic_write_u32(&zpscan->claimed, 0);
}

/* ------------------------------------------------------------------------
 * Stage 2: Secondary Index Fetch Callbacks (B-tree / GIN / BRIN)
 * ------------------------------------------------------------------------
 */

static struct IndexFetchTableData *
zap_tam_index_fetch_begin(Relation rel, uint32 flags)
{
	ZapIndexFetchData *zfetch;

	zfetch = (ZapIndexFetchData *) palloc0(sizeof(ZapIndexFetchData));
	zfetch->base.rel = rel;
	zfetch->base.flags = flags;
	zfetch->store = zap_store_get_shared(zap_tam_endpoint);
	zfetch->db_oid = rel->rd_locator.dbOid;
	zfetch->rel_oid = rel->rd_locator.relNumber;
	zfetch->fetch_mcxt = AllocSetContextCreate(CurrentMemoryContext,
											   "ZapIndexFetch",
											   ALLOCSET_SMALL_SIZES);
	zfetch->fetches_total = 0;
	zfetch->hits_total = 0;

	return &zfetch->base;
}

static void
zap_tam_index_fetch_reset(struct IndexFetchTableData *data)
{
	ZapIndexFetchData *zfetch = (ZapIndexFetchData *) data;

	if (zfetch != NULL && zfetch->fetch_mcxt != NULL)
		MemoryContextReset(zfetch->fetch_mcxt);
}

static void
zap_tam_index_fetch_end(struct IndexFetchTableData *data)
{
	ZapIndexFetchData *zfetch = (ZapIndexFetchData *) data;

	if (zfetch == NULL)
		return;

	if (zfetch->fetch_mcxt != NULL)
	{
		MemoryContextDelete(zfetch->fetch_mcxt);
		zfetch->fetch_mcxt = NULL;
	}
	pfree(zfetch);
}

/*
 * Resolve ItemPointer (`tid`) -> 25B SqlTupleKey
 * (0x02 || db_oid || rel_oid || tid_be64 || inv_xid_be64) point lookup in
 * ZapDB keyspace 0x02 with full MVCC snapshot visibility check and accurate
 * `all_dead` feedback for index LP_DEAD hinting.
 */
static bool
zap_tam_index_fetch_tuple(struct IndexFetchTableData *scan,
						  ItemPointer tid,
						  Snapshot snapshot,
						  TupleTableSlot *slot,
						  bool *call_again, bool *all_dead)
{
	ZapIndexFetchData *zfetch = (ZapIndexFetchData *) scan;
	Relation	rel = scan->rel;
	uint64		tid_u64 = zap_tid_to_u64(tid);
	MemoryContext oldcxt;
	uint8	   *val = NULL;
	Size		vlen = 0;
	bool		found;

	if (call_again != NULL)
		*call_again = false;

	if (!ItemPointerIsValid(tid) || tid_u64 == 0)
	{
		if (all_dead != NULL)
			*all_dead = true;
		ExecClearTuple(slot);
		return false;
	}

	zfetch->fetches_total++;

	/* Allocate temporary fetch buffer in per-index-fetch context */
	MemoryContextReset(zfetch->fetch_mcxt);
	oldcxt = MemoryContextSwitchTo(zfetch->fetch_mcxt);
	found = zap_fetch_tid_version(zfetch->store,
								  zfetch->db_oid, zfetch->rel_oid,
								  tid_u64, snapshot,
								  NULL, &val, &vlen, NULL, all_dead);
	MemoryContextSwitchTo(oldcxt);

	if (found)
	{
		zfetch->hits_total++;
		zap_tuple_decode_slot(RelationGetDescr(rel), val, vlen, slot);
		ItemPointerCopy(tid, &slot->tts_tid);
		slot->tts_tableOid = RelationGetRelid(rel);
		MemoryContextReset(zfetch->fetch_mcxt);
		return true;
	}

	ExecClearTuple(slot);
	return false;
}

/* ------------------------------------------------------------------------
 * Non-modifying individual tuple callbacks
 * ------------------------------------------------------------------------
 */

static bool
zap_tam_tuple_fetch_row_version(Relation rel,
								ItemPointer tid,
								Snapshot snapshot,
								TupleTableSlot *slot)
{
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint64		tid_u64 = zap_tid_to_u64(tid);
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	uint8	   *val = NULL;
	Size		vlen = 0;

	if (!ItemPointerIsValid(tid) || tid_u64 == 0)
		return false;

	if (zap_fetch_tid_version(store, db_oid, rel_oid, tid_u64, snapshot,
							  NULL, &val, &vlen, NULL, NULL))
	{
		zap_tuple_decode_slot(RelationGetDescr(rel), val, vlen, slot);
		pfree(val);
		ItemPointerCopy(tid, &slot->tts_tid);
		slot->tts_tableOid = RelationGetRelid(rel);
		return true;
	}

	return false;
}

static bool
zap_tam_tuple_tid_valid(TableScanDesc scan, ItemPointer tid)
{
	OffsetNumber offnum;
	uint64		next_seq = 0;
	BlockNumber max_blk;
	ZapStore   *store;
	Relation	rel = scan->rs_rd;

	if (!ItemPointerIsValid(tid))
		return false;

	offnum = ItemPointerGetOffsetNumber(tid);
	if (offnum < FirstOffsetNumber || offnum > ZAP_TUPLES_PER_BLOCK)
		return false;

	store = zap_store_get_shared(zap_tam_endpoint);
	zap_store_rel_stats(store, rel->rd_locator.dbOid, rel->rd_locator.relNumber,
						NULL, NULL, &next_seq);
	if (next_seq == 0)
		return false;

	max_blk = (BlockNumber) ((next_seq - 1) / ZAP_TUPLES_PER_BLOCK);
	return ItemPointerGetBlockNumber(tid) <= max_blk;
}

static void
zap_tam_tuple_get_latest_tid(TableScanDesc scan, ItemPointer tid)
{
	Relation	rel = scan->rs_rd;
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	uint64		tid_u64 = zap_tid_to_u64(tid);

	if (tid_u64 == 0)
	{
		ItemPointerSetInvalid(tid);
		return;
	}

	if (!zap_fetch_tid_version(store,
							   rel->rd_locator.dbOid,
							   rel->rd_locator.relNumber,
							   tid_u64, SnapshotAny,
							   NULL, NULL, NULL, NULL, NULL))
		ItemPointerSetInvalid(tid);
}

static bool
zap_tam_tuple_satisfies_snapshot(Relation rel,
								 TupleTableSlot *slot,
								 Snapshot snapshot)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	uint64		tid_u64 = zap_tid_to_u64(&slot->tts_tid);

	if (tid_u64 == 0)
		return false;

	return zap_fetch_tid_version(store,
								 rel->rd_locator.dbOid,
								 rel->rd_locator.relNumber,
								 tid_u64, snapshot,
								 NULL, NULL, NULL, NULL, NULL);
}

static TransactionId
zap_tam_index_delete_tuples(Relation rel, TM_IndexDeleteOp *delstate)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	int			i;
	int			kept = 0;

	for (i = 0; i < delstate->ndeltids; i++)
	{
		TM_IndexDelete *item = &delstate->deltids[i];
		TM_IndexStatus *status = &delstate->status[item->id];
		bool		all_dead = false;

		if (!status->knowndeletable)
		{
			uint64		tid_u64 = zap_tid_to_u64(&item->tid);

			if (tid_u64 == 0)
				all_dead = true;
			else
			{
				(void) zap_fetch_tid_version(store, db_oid, rel_oid,
											 tid_u64, SnapshotAny,
											 NULL, NULL, NULL, NULL, &all_dead);
			}
			if (all_dead)
				status->knowndeletable = true;
		}

		if (status->knowndeletable)
		{
			if (kept != i)
				delstate->deltids[kept] = *item;
			kept++;
		}
	}

	delstate->ndeltids = kept;
	return InvalidTransactionId;
}

/* ------------------------------------------------------------------------
 * Tuple modification callbacks (INSERT, MULTI_INSERT, DELETE, UPDATE, LOCK)
 * ------------------------------------------------------------------------
 */

static void
zap_tam_insert_internal(Relation rel, TupleTableSlot *slot,
						CommandId cid, uint32 options, uint32 extra_infomask)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	FullTransactionId full_xid;
	TransactionId xid = InvalidTransactionId;
	uint64		xmin_xid;
	uint32		infomask = extra_infomask;
	uint64		seq;
	ItemPointerData tid;
	uint64		tid_u64;
	uint8		key[ZAP_TUPLE_KEY_LEN];
	uint8	   *val = NULL;
	Size		vlen = 0;

	if (options & TABLE_INSERT_FROZEN)
	{
		xmin_xid = (uint64) FrozenTransactionId;
		infomask |= ZAP_TUPLE_FLAG_FROZEN | ZAP_TUPLE_INFOMASK_XMIN_COMMITTED;
		full_xid = GetCurrentFullTransactionIdIfAny();
	}
	else
	{
		xid = GetCurrentTransactionId();
		full_xid = GetCurrentFullTransactionId();
		Assert(TransactionIdEquals(xid, XidFromFullTransactionId(full_xid)));
		xmin_xid = U64FromFullTransactionId(full_xid);
	}

	seq = zap_store_alloc_tids(store, db_oid, rel_oid, 1);
	zap_seq_to_tid(seq, &tid);
	tid_u64 = zap_tid_to_u64(&tid);

	zap_encode_tuple_key(key, db_oid, rel_oid, tid_u64, xmin_xid);
	zap_tuple_encode(RelationGetDescr(rel), slot, xmin_xid, 0, infomask,
					 &val, &vlen);

	zap_store_put(store, db_oid, rel_oid, key, sizeof(key), val, vlen);
	pfree(val);

	if ((options & TABLE_INSERT_FROZEN) == 0)
		zap_cid_record(db_oid, rel_oid, tid_u64, xid,
					   GetCurrentSubTransactionId(), cid, false);
	zap_tam_mark_xact_dirty(U64FromFullTransactionId(full_xid));

	ItemPointerCopy(&tid, &slot->tts_tid);
	slot->tts_tableOid = RelationGetRelid(rel);
}

static void
zap_tam_tuple_insert(Relation rel, TupleTableSlot *slot,
					 CommandId cid, uint32 options,
					 BulkInsertStateData *bistate)
{
	(void) bistate;
	zap_tam_insert_internal(rel, slot, cid, options, 0);
}

static void
zap_tam_tuple_insert_speculative(Relation rel,
								 TupleTableSlot *slot,
								 CommandId cid,
								 uint32 options,
								 BulkInsertStateData *bistate,
								 uint32 specToken)
{
	(void) bistate;
	(void) specToken;
	zap_tam_insert_internal(rel, slot, cid, options, ZAP_TUPLE_FLAG_SPECULATIVE);
}

static void
zap_tam_tuple_complete_speculative(Relation rel,
								   TupleTableSlot *slot,
								   uint32 specToken,
								   bool succeeded)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint64		tid_u64 = zap_tid_to_u64(&slot->tts_tid);
	uint8		key[ZAP_TUPLE_KEY_LEN];
	uint8	   *val = NULL;
	Size		vlen = 0;
	ZapTupleHeader hdr;

	(void) specToken;

	if (tid_u64 == 0)
		return;

	if (!zap_fetch_tid_version(store, db_oid, rel_oid, tid_u64, SnapshotAny,
							   key, &val, &vlen, &hdr, NULL))
		return;

	if (succeeded)
	{
		hdr.infomask &= ~ZAP_TUPLE_FLAG_SPECULATIVE;
		zap_tuple_patch_header(val, vlen, hdr.infomask, hdr.xmax_xid);
		zap_store_put(store, db_oid, rel_oid, key, sizeof(key), val, vlen);
	}
	else
	{
		zap_store_delete(store, db_oid, rel_oid, key, sizeof(key));
	}

	pfree(val);
}

static void
zap_tam_multi_insert(Relation rel, TupleTableSlot **slots, int nslots,
					 CommandId cid, uint32 options,
					 BulkInsertStateData *bistate)
{
	ZapStore   *store;
	Oid			db_oid;
	Oid			rel_oid;
	FullTransactionId full_xid;
	TransactionId xid = InvalidTransactionId;
	SubTransactionId subxid = InvalidSubTransactionId;
	uint64		xmin_xid;
	uint32		infomask = 0;
	uint64		first_seq;
	ZapWriteOp *ops;
	uint8	  **bufs;
	int			i;

	(void) bistate;

	if (nslots <= 0)
		return;

	store = zap_store_get_shared(zap_tam_endpoint);
	db_oid = rel->rd_locator.dbOid;
	rel_oid = rel->rd_locator.relNumber;

	if (options & TABLE_INSERT_FROZEN)
	{
		xmin_xid = (uint64) FrozenTransactionId;
		infomask |= ZAP_TUPLE_FLAG_FROZEN | ZAP_TUPLE_INFOMASK_XMIN_COMMITTED;
		full_xid = GetCurrentFullTransactionIdIfAny();
	}
	else
	{
		xid = GetCurrentTransactionId();
		full_xid = GetCurrentFullTransactionId();
		Assert(TransactionIdEquals(xid, XidFromFullTransactionId(full_xid)));
		subxid = GetCurrentSubTransactionId();
		xmin_xid = U64FromFullTransactionId(full_xid);
	}

	first_seq = zap_store_alloc_tids(store, db_oid, rel_oid, (uint64) nslots);
	ops = (ZapWriteOp *) palloc0(sizeof(ZapWriteOp) * (Size) nslots);
	bufs = (uint8 **) palloc0(sizeof(uint8 *) * (Size) nslots);

	for (i = 0; i < nslots; i++)
	{
		ItemPointerData tid;
		uint64		tid_u64;
		Size		vlen = 0;

		zap_seq_to_tid(first_seq + (uint64) i, &tid);
		tid_u64 = zap_tid_to_u64(&tid);

		ops[i].is_delete = false;
		ops[i].klen = ZAP_TUPLE_KEY_LEN;
		zap_encode_tuple_key(ops[i].key, db_oid, rel_oid, tid_u64, xmin_xid);
		zap_tuple_encode(RelationGetDescr(rel), slots[i], xmin_xid, 0, infomask,
						 &bufs[i], &vlen);
		ops[i].val = bufs[i];
		ops[i].vlen = vlen;

		if ((options & TABLE_INSERT_FROZEN) == 0)
			zap_cid_record(db_oid, rel_oid, tid_u64, xid, subxid, cid, false);

		ItemPointerCopy(&tid, &slots[i]->tts_tid);
		slots[i]->tts_tableOid = RelationGetRelid(rel);
	}

	zap_store_batch_commit(store, db_oid, rel_oid, ops, (Size) nslots);
	zap_tam_mark_xact_dirty(U64FromFullTransactionId(full_xid));

	for (i = 0; i < nslots; i++)
		pfree(bufs[i]);
	pfree(bufs);
	pfree(ops);
}

/*
 * Common PG19 MVCC conflict check for DELETE and UPDATE (parallels
 * HeapTupleSatisfiesUpdate). Checks creator xmin first, then checks deleter
 * xmax with TransactionIdIsInProgress / TransactionIdDidCommit and optional
 * XactLockTableWait retry.
 */
static TM_Result
zap_check_modify_conflict(Relation rel, ItemPointer tid,
						  Oid db_oid, Oid rel_oid, uint64 tid_u64,
						  const ZapTupleHeader *hdr,
						  CommandId cid,
						  bool wait, XLTW_Oper oper,
						  TM_FailureData *tmfd, bool *retry_out,
						  bool *xmin_committed_out)
{
	TransactionId xmin = (TransactionId) (hdr->xmin_xid & 0xFFFFFFFFULL);
	TransactionId xmax = (TransactionId) (hdr->xmax_xid & 0xFFFFFFFFULL);
	uint32		infomask = hdr->infomask;
	bool		xmin_frozen = ((infomask & ZAP_TUPLE_FLAG_FROZEN) != 0) ||
		TransactionIdEquals(xmin, FrozenTransactionId) ||
		TransactionIdEquals(xmin, BootstrapTransactionId);
	bool		xmin_committed = xmin_frozen ||
		((infomask & ZAP_TUPLE_INFOMASK_XMIN_COMMITTED) != 0);
	bool		xmax_valid = TransactionIdIsValid(xmax) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_ABORTED) == 0) &&
		((infomask & ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY) == 0);

	*retry_out = false;
	if (xmin_committed_out != NULL)
		*xmin_committed_out = xmin_committed;

	if (tmfd != NULL)
	{
		ItemPointerCopy(tid, &tmfd->ctid);
		tmfd->xmax = xmax;
		tmfd->cmax = InvalidCommandId;
		tmfd->traversed = false;
	}

	/* Step 1: verify creator xmin is visible for modification */
	if (!xmin_committed)
	{
		if ((infomask & ZAP_TUPLE_INFOMASK_XMIN_ABORTED) != 0 ||
			!TransactionIdIsValid(xmin))
			return TM_Invisible;

		if (TransactionIdIsCurrentTransactionId(xmin))
		{
			ZapCidEntry *ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmin);

			if (ce != NULL && ce->has_cmin && ce->cmin >= cid)
				return TM_Invisible;
		}
		else if (TransactionIdIsInProgress(xmin))
		{
			return TM_Invisible;
		}
		else if (TransactionIdDidCommit(xmin))
		{
			if (xmin_committed_out != NULL)
				*xmin_committed_out = true;
		}
		else
		{
			return TM_Invisible;
		}
	}

	/* Step 2: verify deleter/updater xmax */
	if (!xmax_valid)
		return TM_Ok;

	if ((infomask & ZAP_TUPLE_INFOMASK_XMAX_COMMITTED) != 0)
	{
		if (infomask & ZAP_TUPLE_FLAG_UPDATED)
			return TM_Updated;
		return TM_Deleted;
	}

	if (TransactionIdIsCurrentTransactionId(xmax))
	{
		ZapCidEntry *ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmax);

		if (ce != NULL && ce->has_cmax)
		{
			if (tmfd != NULL)
				tmfd->cmax = ce->cmax;
			if (ce->cmax >= cid)
				return TM_SelfModified;
			return TM_Invisible;
		}
		return TM_SelfModified;
	}

	if (TransactionIdIsInProgress(xmax))
	{
		if (!wait)
			return TM_BeingModified;
		XactLockTableWait(xmax, rel, tid, oper);
		*retry_out = true;
		return TM_BeingModified;
	}

	if (TransactionIdDidCommit(xmax))
	{
		if (infomask & ZAP_TUPLE_FLAG_UPDATED)
			return TM_Updated;
		return TM_Deleted;
	}

	/* Previous xmax aborted — tuple is live and modifiable */
	return TM_Ok;
}

static TM_Result
zap_tam_tuple_delete(Relation rel,
					 ItemPointer tid,
					 CommandId cid,
					 uint32 options,
					 Snapshot snapshot,
					 Snapshot crosscheck,
					 bool wait,
					 TM_FailureData *tmfd)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint64		tid_u64 = zap_tid_to_u64(tid);

	(void) options;

	for (;;)
	{
		uint8		key[ZAP_TUPLE_KEY_LEN];
		uint8	   *val = NULL;
		Size		vlen = 0;
		ZapTupleHeader hdr;
		bool		retry = false;
		bool		xmin_committed = false;
		TM_Result	res;
		TransactionId xid;
		FullTransactionId full_xid;
		uint64		xid_u64;

		if (!zap_fetch_tid_version(store, db_oid, rel_oid, tid_u64,
								   SnapshotAny, key, &val, &vlen, &hdr, NULL))
		{
			if (tmfd != NULL)
			{
				ItemPointerCopy(tid, &tmfd->ctid);
				tmfd->xmax = InvalidTransactionId;
				tmfd->cmax = InvalidCommandId;
				tmfd->traversed = false;
			}
			return TM_Deleted;
		}

		res = zap_check_modify_conflict(rel, tid, db_oid, rel_oid, tid_u64,
										&hdr, cid, wait, XLTW_Delete,
										tmfd, &retry, &xmin_committed);
		if (retry)
		{
			pfree(val);
			continue;
		}
		if (res != TM_Ok)
		{
			pfree(val);
			return res;
		}

		/* Ensure tuple is visible to the caller's MVCC snapshot */
		if (snapshot != InvalidSnapshot &&
			!zap_tuple_satisfies_snapshot(snapshot, db_oid, rel_oid, tid_u64,
										  &hdr, NULL))
		{
			pfree(val);
			return TM_Invisible;
		}

		/* Additional RI crosscheck snapshot check */
		if (crosscheck != InvalidSnapshot &&
			!zap_tuple_satisfies_snapshot(crosscheck, db_oid, rel_oid, tid_u64,
										  &hdr, NULL))
		{
			pfree(val);
			return TM_Updated;
		}

		xid = GetCurrentTransactionId();
		full_xid = GetCurrentFullTransactionId();
		Assert(TransactionIdEquals(xid, XidFromFullTransactionId(full_xid)));
		xid_u64 = U64FromFullTransactionId(full_xid);

		hdr.infomask &= ~ZAP_TUPLE_INFOMASK_XMAX_BITS;
		hdr.infomask |= ZAP_TUPLE_FLAG_DELETED;
		if (xmin_committed)
			hdr.infomask |= ZAP_TUPLE_INFOMASK_XMIN_COMMITTED;
		hdr.xmax_xid = xid_u64;
		zap_tuple_patch_header(val, vlen, hdr.infomask, hdr.xmax_xid);

		zap_store_put(store, db_oid, rel_oid, key, sizeof(key), val, vlen);
		pfree(val);

		zap_cid_record(db_oid, rel_oid, tid_u64, xid,
					   GetCurrentSubTransactionId(), cid, true);
		zap_tam_mark_xact_dirty(xid_u64);
		return TM_Ok;
	}
}

static TM_Result
zap_tam_tuple_update(Relation rel,
					 ItemPointer otid,
					 TupleTableSlot *slot,
					 CommandId cid,
					 uint32 options,
					 Snapshot snapshot,
					 Snapshot crosscheck,
					 bool wait,
					 TM_FailureData *tmfd,
					 LockTupleMode *lockmode,
					 TU_UpdateIndexes *update_indexes)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint64		otid_u64 = zap_tid_to_u64(otid);

	(void) options;

	*lockmode = LockTupleExclusive;
	*update_indexes = TU_None;

	for (;;)
	{
		uint8		old_key[ZAP_TUPLE_KEY_LEN];
		uint8	   *old_val = NULL;
		Size		old_vlen = 0;
		ZapTupleHeader old_hdr;
		bool		retry = false;
		bool		xmin_committed = false;
		TM_Result	res;
		TransactionId xid;
		SubTransactionId subxid;
		FullTransactionId full_xid;
		uint64		xid_u64;
		uint64		new_seq;
		ItemPointerData new_tid;
		uint64		new_tid_u64;
		uint8	   *new_val = NULL;
		Size		new_vlen = 0;
		ZapWriteOp	ops[2];

		if (!zap_fetch_tid_version(store, db_oid, rel_oid, otid_u64,
								   SnapshotAny, old_key, &old_val, &old_vlen,
								   &old_hdr, NULL))
		{
			if (tmfd != NULL)
			{
				ItemPointerCopy(otid, &tmfd->ctid);
				tmfd->xmax = InvalidTransactionId;
				tmfd->cmax = InvalidCommandId;
				tmfd->traversed = false;
			}
			return TM_Deleted;
		}

		res = zap_check_modify_conflict(rel, otid, db_oid, rel_oid, otid_u64,
										&old_hdr, cid, wait, XLTW_Update,
										tmfd, &retry, &xmin_committed);
		if (retry)
		{
			pfree(old_val);
			continue;
		}
		if (res != TM_Ok)
		{
			pfree(old_val);
			return res;
		}

		if (snapshot != InvalidSnapshot &&
			!zap_tuple_satisfies_snapshot(snapshot, db_oid, rel_oid, otid_u64,
										  &old_hdr, NULL))
		{
			pfree(old_val);
			return TM_Invisible;
		}

		if (crosscheck != InvalidSnapshot &&
			!zap_tuple_satisfies_snapshot(crosscheck, db_oid, rel_oid, otid_u64,
										  &old_hdr, NULL))
		{
			pfree(old_val);
			return TM_Updated;
		}

		xid = GetCurrentTransactionId();
		full_xid = GetCurrentFullTransactionId();
		Assert(TransactionIdEquals(xid, XidFromFullTransactionId(full_xid)));
		subxid = GetCurrentSubTransactionId();
		xid_u64 = U64FromFullTransactionId(full_xid);

		old_hdr.infomask &= ~ZAP_TUPLE_INFOMASK_XMAX_BITS;
		old_hdr.infomask |= ZAP_TUPLE_FLAG_UPDATED;
		if (xmin_committed)
			old_hdr.infomask |= ZAP_TUPLE_INFOMASK_XMIN_COMMITTED;
		old_hdr.xmax_xid = xid_u64;
		zap_tuple_patch_header(old_val, old_vlen,
							   old_hdr.infomask, old_hdr.xmax_xid);

		new_seq = zap_store_alloc_tids(store, db_oid, rel_oid, 1);
		zap_seq_to_tid(new_seq, &new_tid);
		new_tid_u64 = zap_tid_to_u64(&new_tid);

		zap_tuple_encode(RelationGetDescr(rel), slot, xid_u64, 0, 0,
						 &new_val, &new_vlen);

		/* Atomic batch: expire old version (xmax_xid) + insert new version */
		ops[0].is_delete = false;
		memcpy(ops[0].key, old_key, ZAP_TUPLE_KEY_LEN);
		ops[0].klen = ZAP_TUPLE_KEY_LEN;
		ops[0].val = old_val;
		ops[0].vlen = old_vlen;

		ops[1].is_delete = false;
		zap_encode_tuple_key(ops[1].key, db_oid, rel_oid, new_tid_u64, xid_u64);
		ops[1].klen = ZAP_TUPLE_KEY_LEN;
		ops[1].val = new_val;
		ops[1].vlen = new_vlen;

		zap_store_batch_commit(store, db_oid, rel_oid, ops, 2);
		pfree(old_val);
		pfree(new_val);

		zap_cid_record(db_oid, rel_oid, otid_u64, xid, subxid, cid, true);
		zap_cid_record(db_oid, rel_oid, new_tid_u64, xid, subxid, cid, false);
		zap_tam_mark_xact_dirty(xid_u64);

		ItemPointerCopy(&new_tid, &slot->tts_tid);
		slot->tts_tableOid = RelationGetRelid(rel);
		*update_indexes = TU_All;
		return TM_Ok;
	}
}

static TM_Result
zap_tam_tuple_lock(Relation rel,
				   ItemPointer tid,
				   Snapshot snapshot,
				   TupleTableSlot *slot,
				   CommandId cid,
				   LockTupleMode mode,
				   LockWaitPolicy wait_policy,
				   uint8 flags,
				   TM_FailureData *tmfd)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint64		tid_u64 = zap_tid_to_u64(tid);

	(void) mode;
	(void) flags;

	for (;;)
	{
		uint8	   *val = NULL;
		Size		vlen = 0;
		ZapTupleHeader hdr;
		TransactionId xmax;
		bool		xmax_valid;

		if (!zap_fetch_tid_version(store, db_oid, rel_oid, tid_u64,
								   SnapshotAny, NULL, &val, &vlen, &hdr, NULL))
		{
			ExecClearTuple(slot);
			return TM_Deleted;
		}

		xmax = (TransactionId) (hdr.xmax_xid & 0xFFFFFFFFULL);
		xmax_valid = TransactionIdIsValid(xmax) &&
			((hdr.infomask & ZAP_TUPLE_INFOMASK_XMAX_ABORTED) == 0) &&
			((hdr.infomask & ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY) == 0);

		if (tmfd != NULL)
		{
			ItemPointerCopy(tid, &tmfd->ctid);
			tmfd->xmax = xmax;
			tmfd->cmax = InvalidCommandId;
			tmfd->traversed = false;
		}

		if (xmax_valid)
		{
			if ((hdr.infomask & ZAP_TUPLE_INFOMASK_XMAX_COMMITTED) != 0)
			{
				pfree(val);
				ExecClearTuple(slot);
				return (hdr.infomask & ZAP_TUPLE_FLAG_UPDATED) ?
					TM_Updated : TM_Deleted;
			}
			if (TransactionIdIsCurrentTransactionId(xmax))
			{
				ZapCidEntry *ce = zap_cid_find(db_oid, rel_oid, tid_u64, xmax);

				if (tmfd != NULL && ce != NULL && ce->has_cmax)
					tmfd->cmax = ce->cmax;
				if (ce == NULL || !ce->has_cmax || ce->cmax < cid)
				{
					pfree(val);
					ExecClearTuple(slot);
					return TM_SelfModified;
				}
			}
			else if (TransactionIdIsInProgress(xmax))
			{
				pfree(val);
				switch (wait_policy)
				{
					case LockWaitBlock:
						XactLockTableWait(xmax, rel, tid, XLTW_Lock);
						continue;
					case LockWaitSkip:
						if (!ConditionalXactLockTableWait(xmax, false))
							return TM_WouldBlock;
						continue;
					case LockWaitError:
						if (!ConditionalXactLockTableWait(xmax, false))
							ereport(ERROR,
									(errcode(ERRCODE_LOCK_NOT_AVAILABLE),
									 errmsg("could not obtain lock on row in relation \"%s\"",
											RelationGetRelationName(rel))));
						continue;
				}
			}
			else if (TransactionIdDidCommit(xmax))
			{
				pfree(val);
				ExecClearTuple(slot);
				return (hdr.infomask & ZAP_TUPLE_FLAG_UPDATED) ?
					TM_Updated : TM_Deleted;
			}
		}

		if (snapshot != InvalidSnapshot &&
			!zap_tuple_satisfies_snapshot(snapshot, db_oid, rel_oid, tid_u64,
										  &hdr, NULL))
		{
			pfree(val);
			ExecClearTuple(slot);
			return TM_Invisible;
		}

		zap_tuple_decode_slot(RelationGetDescr(rel), val, vlen, slot);
		pfree(val);
		ItemPointerCopy(tid, &slot->tts_tid);
		slot->tts_tableOid = RelationGetRelid(rel);
		return TM_Ok;
	}
}

/* ------------------------------------------------------------------------
 * DDL, VACUUM, ANALYZE, and Index Build callbacks
 * ------------------------------------------------------------------------
 */

static void
zap_tam_relation_set_new_filelocator(Relation rel,
									 const RelFileLocator *newrlocator,
									 char persistence,
									 TransactionId *freezeXid,
									 MultiXactId *minmulti)
{
	SMgrRelation srel;
	ZapStore   *store;

	(void) rel;

	/* ZapDB tracks 64-bit FullTransactionIds natively; no wraparound freeze needed */
	*freezeXid = InvalidTransactionId;
	*minmulti = InvalidMultiXactId;

	/*
	 * Create a 0-byte smgr anchor file so core catalog drop/analyze/filepath
	 * routines observe a valid RelFileLocator alongside ZapDB storage.
	 */
	srel = RelationCreateStorage(*newrlocator, persistence, true);
	smgrclose(srel);

	store = zap_store_get_shared(zap_tam_endpoint);
	zap_store_init_rel(store, newrlocator->dbOid, newrlocator->relNumber);
}

static void
zap_tam_relation_nontransactional_truncate(Relation rel)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);

	zap_store_truncate_rel(store,
						   rel->rd_locator.dbOid,
						   rel->rd_locator.relNumber);
}

static void
zap_tam_relation_copy_data(Relation rel, const RelFileLocator *newrlocator)
{
	SMgrRelation dstrel;
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);

	dstrel = RelationCreateStorage(*newrlocator, rel->rd_rel->relpersistence, true);
	smgrclose(dstrel);

	zap_store_copy_rel(store,
					   rel->rd_locator.dbOid, rel->rd_locator.relNumber,
					   newrlocator->dbOid, newrlocator->relNumber);

	RelationDropStorage(rel);
}

static void
zap_tam_relation_copy_for_cluster(Relation OldTable,
								  Relation NewTable,
								  Relation OldIndex,
								  bool use_sort,
								  TransactionId OldestXmin,
								  Snapshot snapshot,
								  TransactionId *xid_cutoff,
								  MultiXactId *multi_cutoff,
								  double *num_tuples,
								  double *tups_vacuumed,
								  double *tups_recently_dead)
{
	TableScanDesc scan;
	TupleTableSlot *slot;
	Snapshot	use_snap = (snapshot != NULL) ? snapshot : SnapshotSelf;
	CommandId	cid = GetCurrentCommandId(true);
	double		copied = 0;

	(void) OldIndex;
	(void) use_sort;
	(void) OldestXmin;

	*xid_cutoff = InvalidTransactionId;
	*multi_cutoff = InvalidMultiXactId;
	*tups_vacuumed = 0;
	*tups_recently_dead = 0;

	scan = table_beginscan(OldTable, use_snap, 0, NULL, SO_NONE);
	slot = table_slot_create(OldTable, NULL);

	while (table_scan_getnextslot(scan, ForwardScanDirection, slot))
	{
		CHECK_FOR_INTERRUPTS();
		table_tuple_insert(NewTable, slot, cid, TABLE_INSERT_NO_LOGICAL, NULL);
		copied += 1.0;
	}

	ExecDropSingleTupleTableSlot(slot);
	table_endscan(scan);

	*num_tuples = copied;
}

static void
zap_tam_relation_vacuum(Relation rel,
						const VacuumParams *params,
						BufferAccessStrategy bstrategy)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	ZapStoreIter *it;
	ZapScanEntry batch[ZAP_TAM_SCAN_BATCH];
	GlobalVisState *vistest;
	ZapWriteOp *del_ops = NULL;
	Size		del_count = 0;
	Size		del_cap = 0;
	Size		got;
	Size		i;

	(void) params;
	(void) bstrategy;

	vistest = GlobalVisTestFor(rel);
	zap_encode_rel_prefix(start_key, db_oid, rel_oid);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zap_store_iter_open(store, db_oid, rel_oid,
							 start_key, sizeof(start_key),
							 end_key, sizeof(end_key));

	while ((got = zap_store_scan_batch(it, false, batch, ZAP_TAM_SCAN_BATCH)) > 0)
	{
		for (i = 0; i < got; i++)
		{
			ZapTupleHeader hdr;

			CHECK_FOR_INTERRUPTS();

			if (batch[i].klen != ZAP_TUPLE_KEY_LEN ||
				!zap_tuple_read_header(batch[i].val, batch[i].vlen, &hdr))
				continue;

			if (zap_tuple_is_dead_to_all(db_oid, rel_oid, &hdr, vistest))
			{
				if (del_count == del_cap)
				{
					del_cap = (del_cap == 0) ? 64 : del_cap * 2;
					if (del_ops == NULL)
						del_ops = (ZapWriteOp *) palloc(sizeof(ZapWriteOp) * del_cap);
					else
						del_ops = (ZapWriteOp *) repalloc(del_ops, sizeof(ZapWriteOp) * del_cap);
				}
				del_ops[del_count].is_delete = true;
				memcpy(del_ops[del_count].key, batch[i].key, ZAP_TUPLE_KEY_LEN);
				del_ops[del_count].klen = ZAP_TUPLE_KEY_LEN;
				del_ops[del_count].val = NULL;
				del_ops[del_count].vlen = 0;
				del_count++;
			}
		}
	}

	zap_store_iter_close(it);

	if (del_count > 0)
	{
		zap_store_batch_commit(store, db_oid, rel_oid, del_ops, del_count);
		pfree(del_ops);
	}

	zap_store_compact_rel(store, db_oid, rel_oid);
}

static bool
zap_tam_scan_analyze_next_block(TableScanDesc scan, ReadStream *stream)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;

	(void) stream;

	if (zscan->analyze_started)
		return false;

	zscan->analyze_started = true;
	zap_tam_open_rel_iter(zscan);
	return (zscan->iter != NULL);
}

static bool
zap_tam_scan_analyze_next_tuple(TableScanDesc scan,
								double *liverows,
								double *deadrows,
								TupleTableSlot *slot)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;
	Relation	rel = scan->rs_rd;
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;

	if (zscan->iter == NULL)
	{
		ExecClearTuple(slot);
		return false;
	}

	for (;;)
	{
		const ZapScanEntry *entry;
		Oid			kdb;
		Oid			krel;
		uint64		ktid;
		ZapTupleHeader hdr;
		ItemPointerData tid;

		CHECK_FOR_INTERRUPTS();

		if (zscan->batch.pos >= zscan->batch.count)
		{
			Size		got;

			if (zscan->batch.eof)
			{
				ExecClearTuple(slot);
				return false;
			}

			got = zap_store_scan_batch(zscan->iter, false,
									   zscan->batch.items, ZAP_TAM_SCAN_BATCH);
			if (got == 0)
			{
				zscan->batch.count = 0;
				zscan->batch.pos = 0;
				zscan->batch.eof = true;
				ExecClearTuple(slot);
				return false;
			}
			zscan->batch.count = got;
			zscan->batch.pos = 0;
		}

		entry = &zscan->batch.items[zscan->batch.pos++];

		if (!zap_decode_tuple_key(entry->key, entry->klen,
								  &kdb, &krel, &ktid, NULL))
			continue;
		if (kdb != db_oid || krel != rel_oid)
			continue;
		if (!zap_tuple_read_header(entry->val, entry->vlen, &hdr))
			continue;

		if (zap_tuple_satisfies_snapshot(SnapshotSelf, db_oid, rel_oid, ktid,
										 &hdr, NULL))
		{
			*liverows += 1.0;
			zap_tuple_decode_slot(RelationGetDescr(rel),
								  entry->val, entry->vlen, slot);
			zap_u64_to_tid(ktid, &tid);
			ItemPointerCopy(&tid, &slot->tts_tid);
			slot->tts_tableOid = RelationGetRelid(rel);
			return true;
		}
		else
		{
			*deadrows += 1.0;
		}
	}
}

static double
zap_tam_index_build_range_scan(Relation table_rel,
							   Relation index_rel,
							   IndexInfo *index_info,
							   bool allow_sync,
							   bool anyvisible,
							   bool progress,
							   BlockNumber start_blockno,
							   BlockNumber numblocks,
							   IndexBuildCallback callback,
							   void *callback_state,
							   TableScanDesc scan)
{
	EState	   *estate;
	ExprContext *econtext;
	ExprState  *predicate;
	TupleTableSlot *slot;
	TableScanDesc use_scan = scan;
	bool		own_scan = false;
	bool		use_tidrange = false;
	SnapshotData nonvac_snap;
	Datum		values[INDEX_MAX_KEYS];
	bool		isnull[INDEX_MAX_KEYS];
	double		reltuples = 0.0;

	(void) allow_sync;
	(void) progress;

	if (numblocks == 0)
		return 0.0;

	estate = CreateExecutorState();
	econtext = GetPerTupleExprContext(estate);
	slot = table_slot_create(table_rel, NULL);
	econtext->ecxt_scantuple = slot;
	predicate = ExecPrepareQual(index_info->ii_Predicate, estate);

	if (use_scan == NULL)
	{
		Snapshot	snap;

		if (anyvisible)
		{
			memset(&nonvac_snap, 0, sizeof(nonvac_snap));
			InitNonVacuumableSnapshot(nonvac_snap, GlobalVisTestFor(table_rel));
			snap = &nonvac_snap;
		}
		else
		{
			snap = SnapshotSelf;
		}

		if (numblocks != InvalidBlockNumber)
		{
			ItemPointerData mintid;
			ItemPointerData maxtid;

			ItemPointerSet(&mintid, start_blockno, FirstOffsetNumber);
			ItemPointerSet(&maxtid, start_blockno + numblocks - 1,
						   (OffsetNumber) ZAP_TUPLES_PER_BLOCK);
			use_scan = table_beginscan_tidrange(table_rel, snap,
												&mintid, &maxtid, SO_NONE);
			use_tidrange = true;
		}
		else
		{
			use_scan = table_beginscan(table_rel, snap, 0, NULL, SO_NONE);
		}
		own_scan = true;
	}

	while (use_tidrange ?
		   table_scan_getnextslot_tidrange(use_scan, ForwardScanDirection, slot) :
		   table_scan_getnextslot(use_scan, ForwardScanDirection, slot))
	{
		BlockNumber blkno;

		CHECK_FOR_INTERRUPTS();

		if (numblocks != InvalidBlockNumber)
		{
			blkno = ItemPointerGetBlockNumber(&slot->tts_tid);
			if (blkno < start_blockno || blkno >= start_blockno + numblocks)
				continue;
		}

		ResetExprContext(econtext);

		if (predicate != NULL && !ExecQual(predicate, econtext))
			continue;

		FormIndexDatum(index_info, slot, estate, values, isnull);
		callback(index_rel, &slot->tts_tid, values, isnull, true, callback_state);
		reltuples += 1.0;
	}

	if (own_scan)
		table_endscan(use_scan);

	ExecDropSingleTupleTableSlot(slot);
	FreeExecutorState(estate);

	return reltuples;
}

static void
zap_tam_index_validate_scan(Relation table_rel,
							Relation index_rel,
							IndexInfo *index_info,
							Snapshot snapshot,
							ValidateIndexState *state)
{
	EState	   *estate;
	ExprContext *econtext;
	ExprState  *predicate;
	TupleTableSlot *slot;
	TableScanDesc scan;
	Datum		values[INDEX_MAX_KEYS];
	bool		isnull[INDEX_MAX_KEYS];
	ItemPointer indexcursor = NULL;
	ItemPointerData decoded;
	bool		tuplesort_empty = false;

	estate = CreateExecutorState();
	econtext = GetPerTupleExprContext(estate);
	slot = table_slot_create(table_rel, NULL);
	econtext->ecxt_scantuple = slot;
	predicate = ExecPrepareQual(index_info->ii_Predicate, estate);

	scan = table_beginscan_strat(table_rel, snapshot, 0, NULL, true, false);

	while (table_scan_getnextslot(scan, ForwardScanDirection, slot))
	{
		ItemPointer heapcursor = &slot->tts_tid;

		CHECK_FOR_INTERRUPTS();
		state->htups += 1.0;

		while (!tuplesort_empty &&
			   (indexcursor == NULL ||
				ItemPointerCompare(indexcursor, heapcursor) < 0))
		{
			Datum		ts_val;
			bool		ts_isnull;

			tuplesort_empty = !tuplesort_getdatum(state->tuplesort, true,
												  false, &ts_val, &ts_isnull,
												  NULL);
			if (!tuplesort_empty)
			{
				itemptr_decode(&decoded, DatumGetInt64(ts_val));
				indexcursor = &decoded;
			}
			else
			{
				indexcursor = NULL;
			}
		}

		if (tuplesort_empty ||
			ItemPointerCompare(indexcursor, heapcursor) > 0)
		{
			ResetExprContext(econtext);
			if (predicate != NULL && !ExecQual(predicate, econtext))
				continue;

			FormIndexDatum(index_info, slot, estate, values, isnull);
			index_insert(index_rel, values, isnull, heapcursor, table_rel,
						 index_info->ii_Unique ? UNIQUE_CHECK_YES : UNIQUE_CHECK_NO,
						 false, index_info);
			state->tups_inserted += 1.0;
		}
	}

	table_endscan(scan);
	ExecDropSingleTupleTableSlot(slot);
	FreeExecutorState(estate);
}

/* ------------------------------------------------------------------------
 * Miscellaneous & planner callbacks
 * ------------------------------------------------------------------------
 */

static uint64
zap_tam_relation_size(Relation rel, ForkNumber forkNumber)
{
	ZapStore   *store;
	uint64		bytes = 0;
	uint64		next_seq = 0;
	uint64		synthetic_nblocks;
	uint64		min_block_bytes;

	if (forkNumber != MAIN_FORKNUM && forkNumber != InvalidForkNumber)
		return 0;

	store = zap_store_get_shared(zap_tam_endpoint);
	zap_store_rel_stats(store,
						rel->rd_locator.dbOid,
						rel->rd_locator.relNumber,
						&bytes, NULL, &next_seq);

	/*
	 * Ensure RelationGetNumberOfBlocks() (used by BRIN and ANALYZE) always
	 * covers every synthetic block allocated by next_seq.
	 */
	synthetic_nblocks = (next_seq > 0) ?
		((next_seq + ZAP_TUPLES_PER_BLOCK - 1) / ZAP_TUPLES_PER_BLOCK) : 0;
	min_block_bytes = synthetic_nblocks * (uint64) BLCKSZ;

	return Max(bytes, min_block_bytes);
}

/*
 * ZERO TOAST tables: ZapDB stores arbitrary multi-MiB varlena payloads inline
 * inside canonical "ZPT2" binary tuples.
 */
static bool
zap_tam_relation_needs_toast_table(Relation rel)
{
	(void) rel;
	return false;
}

static void
zap_tam_relation_estimate_size(Relation rel, int32 *attr_widths,
							   BlockNumber *pages, double *tuples,
							   double *allvisfrac)
{
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
	uint64		bytes = 0;
	uint64		entries = 0;

	(void) attr_widths;

	zap_store_rel_stats(store,
						rel->rd_locator.dbOid,
						rel->rd_locator.relNumber,
						&bytes, &entries, NULL);

	*pages = (bytes > 0) ? (BlockNumber) ((bytes + BLCKSZ - 1) / BLCKSZ) : 1;
	*tuples = (entries > 0) ? (double) entries :
		(rel->rd_rel->reltuples >= 0 ? rel->rd_rel->reltuples : 0.0);
	*allvisfrac = 1.0;
}

/* ------------------------------------------------------------------------
 * Executor bitmap & sample scan callbacks
 * ------------------------------------------------------------------------
 */

static bool
zap_tam_scan_bitmap_next_tuple(TableScanDesc scan,
							   TupleTableSlot *slot,
							   bool *recheck,
							   uint64 *lossy_pages,
							   uint64 *exact_pages)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;
	Relation	rel = scan->rs_rd;
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);

	for (;;)
	{
		ItemPointerData tid;
		uint8	   *val = NULL;
		Size		vlen = 0;

		CHECK_FOR_INTERRUPTS();

		if (!zscan->bm_has_block || zscan->bm_cindex >= zscan->bm_noffsets)
		{
			TBMIterateResult tbmres;

			if (!tbm_iterate(&scan->st.rs_tbmiterator, &tbmres))
			{
				zscan->bm_has_block = false;
				ExecClearTuple(slot);
				return false;
			}

			zscan->bm_has_block = true;
			zscan->bm_blockno = tbmres.blockno;
			zscan->bm_lossy = tbmres.lossy;
			zscan->bm_recheck = tbmres.recheck;
			zscan->bm_cindex = 0;

			if (tbmres.lossy)
			{
				int			off;

				(*lossy_pages)++;
				for (off = 0; off < ZAP_TUPLES_PER_BLOCK; off++)
					zscan->bm_offsets[off] = (OffsetNumber) (FirstOffsetNumber + off);
				zscan->bm_noffsets = ZAP_TUPLES_PER_BLOCK;
			}
			else
			{
				(*exact_pages)++;
				zscan->bm_noffsets = tbm_extract_page_tuple(&tbmres,
															zscan->bm_offsets,
															TBM_MAX_TUPLES_PER_PAGE);
			}
			continue;
		}

		ItemPointerSet(&tid, zscan->bm_blockno,
					   zscan->bm_offsets[zscan->bm_cindex++]);

		if (zap_fetch_tid_version(store, db_oid, rel_oid,
								  zap_tid_to_u64(&tid), scan->rs_snapshot,
								  NULL, &val, &vlen, NULL, NULL))
		{
			zap_tuple_decode_slot(RelationGetDescr(rel), val, vlen, slot);
			pfree(val);
			ItemPointerCopy(&tid, &slot->tts_tid);
			slot->tts_tableOid = RelationGetRelid(rel);
			*recheck = zscan->bm_recheck;
			return true;
		}
	}
}

static bool
zap_tam_scan_sample_next_block(TableScanDesc scan, SampleScanState *scanstate)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;
	TsmRoutine *tsm = scanstate->tsmroutine;
	BlockNumber blockno;

	if (!zscan->sample_inited)
	{
		ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);
		uint64		next_seq = 0;

		zap_store_rel_stats(store,
							scan->rs_rd->rd_locator.dbOid,
							scan->rs_rd->rd_locator.relNumber,
							NULL, NULL, &next_seq);
		zscan->sample_nblocks = (next_seq > 0) ?
			(BlockNumber) ((next_seq + ZAP_TUPLES_PER_BLOCK - 1) / ZAP_TUPLES_PER_BLOCK) : 0;
		zscan->sample_cblock = InvalidBlockNumber;
		zscan->sample_inited = true;
	}

	if (zscan->sample_nblocks == 0)
		return false;

	if (tsm->NextSampleBlock != NULL)
	{
		blockno = tsm->NextSampleBlock(scanstate, zscan->sample_nblocks);
	}
	else
	{
		if (zscan->sample_cblock == InvalidBlockNumber)
			blockno = 0;
		else
			blockno = zscan->sample_cblock + 1;

		if (blockno >= zscan->sample_nblocks)
			blockno = InvalidBlockNumber;
	}

	zscan->sample_cblock = blockno;
	return BlockNumberIsValid(blockno);
}

static bool
zap_tam_scan_sample_next_tuple(TableScanDesc scan,
							   SampleScanState *scanstate,
							   TupleTableSlot *slot)
{
	ZapTableScanDesc zscan = (ZapTableScanDesc) scan;
	TsmRoutine *tsm = scanstate->tsmroutine;
	Relation	rel = scan->rs_rd;
	Oid			db_oid = rel->rd_locator.dbOid;
	Oid			rel_oid = rel->rd_locator.relNumber;
	ZapStore   *store = zap_store_get_shared(zap_tam_endpoint);

	for (;;)
	{
		OffsetNumber offnum;
		ItemPointerData tid;
		uint8	   *val = NULL;
		Size		vlen = 0;

		CHECK_FOR_INTERRUPTS();

		offnum = tsm->NextSampleTuple(scanstate,
									  zscan->sample_cblock,
									  (OffsetNumber) ZAP_TUPLES_PER_BLOCK);
		if (!OffsetNumberIsValid(offnum))
		{
			ExecClearTuple(slot);
			return false;
		}

		ItemPointerSet(&tid, zscan->sample_cblock, offnum);
		if (zap_fetch_tid_version(store, db_oid, rel_oid,
								  zap_tid_to_u64(&tid), scan->rs_snapshot,
								  NULL, &val, &vlen, NULL, NULL))
		{
			zap_tuple_decode_slot(RelationGetDescr(rel), val, vlen, slot);
			pfree(val);
			ItemPointerCopy(&tid, &slot->tts_tid);
			slot->tts_tableOid = RelationGetRelid(rel);
			return true;
		}
	}
}

/* ------------------------------------------------------------------------
 * TableAmRoutine definition (verified against Hanzo SQL 19 tableam.h)
 * ------------------------------------------------------------------------
 */

static const TableAmRoutine zap_tam_methods = {
	.type = T_TableAmRoutine,

	.slot_callbacks = zap_tam_slot_callbacks,

	.scan_begin = zap_tam_scan_begin,
	.scan_end = zap_tam_scan_end,
	.scan_rescan = zap_tam_scan_rescan,
	.scan_getnextslot = zap_tam_scan_getnextslot,

	.scan_set_tidrange = zap_tam_scan_set_tidrange,
	.scan_getnextslot_tidrange = zap_tam_scan_getnextslot_tidrange,

	.parallelscan_estimate = zap_tam_parallelscan_estimate,
	.parallelscan_initialize = zap_tam_parallelscan_initialize,
	.parallelscan_reinitialize = zap_tam_parallelscan_reinitialize,

	.index_fetch_begin = zap_tam_index_fetch_begin,
	.index_fetch_reset = zap_tam_index_fetch_reset,
	.index_fetch_end = zap_tam_index_fetch_end,
	.index_fetch_tuple = zap_tam_index_fetch_tuple,

	.tuple_fetch_row_version = zap_tam_tuple_fetch_row_version,
	.tuple_tid_valid = zap_tam_tuple_tid_valid,
	.tuple_get_latest_tid = zap_tam_tuple_get_latest_tid,
	.tuple_satisfies_snapshot = zap_tam_tuple_satisfies_snapshot,
	.index_delete_tuples = zap_tam_index_delete_tuples,

	.tuple_insert = zap_tam_tuple_insert,
	.tuple_insert_speculative = zap_tam_tuple_insert_speculative,
	.tuple_complete_speculative = zap_tam_tuple_complete_speculative,
	.multi_insert = zap_tam_multi_insert,
	.tuple_delete = zap_tam_tuple_delete,
	.tuple_update = zap_tam_tuple_update,
	.tuple_lock = zap_tam_tuple_lock,
	.finish_bulk_insert = NULL,

	.relation_set_new_filelocator = zap_tam_relation_set_new_filelocator,
	.relation_nontransactional_truncate = zap_tam_relation_nontransactional_truncate,
	.relation_copy_data = zap_tam_relation_copy_data,
	.relation_copy_for_cluster = zap_tam_relation_copy_for_cluster,
	.relation_vacuum = zap_tam_relation_vacuum,
	.scan_analyze_next_block = zap_tam_scan_analyze_next_block,
	.scan_analyze_next_tuple = zap_tam_scan_analyze_next_tuple,
	.index_build_range_scan = zap_tam_index_build_range_scan,
	.index_validate_scan = zap_tam_index_validate_scan,

	.relation_size = zap_tam_relation_size,
	.relation_needs_toast_table = zap_tam_relation_needs_toast_table,
	.relation_toast_am = NULL,
	.relation_fetch_toast_slice = NULL,

	.relation_estimate_size = zap_tam_relation_estimate_size,

	.scan_bitmap_next_tuple = zap_tam_scan_bitmap_next_tuple,
	.scan_sample_next_block = zap_tam_scan_sample_next_block,
	.scan_sample_next_tuple = zap_tam_scan_sample_next_tuple
};

void
_PG_init(void)
{
	DefineCustomStringVariable("zap_tam.endpoint",
							   "Shared ZapDB storage plane endpoint URI or local directory.",
							   "Accepts unix:///run/hanzo/zapdb.sock, zap+pq://127.0.0.1:9182, "
							   "a local filesystem directory, or empty string for automatic default.",
							   &zap_tam_endpoint,
							   "",
							   PGC_SUSET,
							   0,
							   NULL,
							   NULL,
							   NULL);

	DefineCustomBoolVariable("zap_tam.quasar_replication",
							 "Emit Quasar ZAP binary commit notifications on transaction commit.",
							 NULL,
							 &zap_tam_quasar_replication,
							 true,
							 PGC_SUSET,
							 0,
							 NULL,
							 NULL,
							 NULL);

	MarkGUCPrefixReserved("zap_tam");

	RegisterXactCallback(zap_tam_xact_callback, NULL);
	RegisterSubXactCallback(zap_tam_subxact_callback, NULL);
}

Datum
zap_tam_handler(PG_FUNCTION_ARGS)
{
	PG_RETURN_POINTER(&zap_tam_methods);
}
