/*-------------------------------------------------------------------------
 *
 * zap_tam.h
 *	  Hanzo SQL native ZapDB Table Access Method (USING zapdb) internal
 *	  definitions: Stage 2 MVCC snapshot visibility, 64-row batched ZAP1
 *	  scan cursor, and secondary index point fetch state.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_tam.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef ZAP_TAM_H
#define ZAP_TAM_H

#include "access/tableam.h"
#include "nodes/tidbitmap.h"
#include "port/atomics.h"
#include "utils/snapshot.h"

#include "zap_store.h"
#include "zap_tuple.h"

/* Table scan descriptor with embedded 64-row ZAP1 batch prefetch buffer */
typedef struct ZapTableScanDescData
{
	TableScanDescData rs_base;
	ZapStoreIter *iter;
	ZapScanBatch batch;
	ScanDirection batch_dir;
	bool		batch_dir_set;
	bool		parallel_skip;
	bool		tidrange_active;
	uint64		min_tid_u64;
	uint64		max_tid_u64;
	/* ANALYZE state */
	bool		analyze_started;
	/* Bitmap scan state (B-tree / GIN / BRIN) */
	BlockNumber bm_blockno;
	OffsetNumber bm_offsets[TBM_MAX_TUPLES_PER_PAGE];
	int			bm_noffsets;
	int			bm_cindex;
	bool		bm_lossy;
	bool		bm_recheck;
	bool		bm_has_block;
	/* TABLESAMPLE state */
	BlockNumber sample_nblocks;
	BlockNumber sample_cblock;
	bool		sample_inited;
} ZapTableScanDescData;

typedef struct ZapTableScanDescData *ZapTableScanDesc;

typedef struct ZapParallelTableScanDescData
{
	ParallelTableScanDescData base;
	pg_atomic_uint32 claimed;
} ZapParallelTableScanDescData;

typedef struct ZapParallelTableScanDescData *ZapParallelTableScanDesc;

/* Secondary index fetch handle (B-tree / GIN / BRIN point fetch in 0x02) */
typedef struct ZapIndexFetchData
{
	IndexFetchTableData base;
	ZapStore   *store;
	Oid			db_oid;
	Oid			rel_oid;
	MemoryContext fetch_mcxt;
	uint64		fetches_total;
	uint64		hits_total;
} ZapIndexFetchData;

/* MVCC snapshot visibility predicate over canonical LE "ZPT2" headers */
extern bool zap_tuple_satisfies_snapshot(Snapshot snapshot,
										 Oid db_oid, Oid rel_oid,
										 uint64 tid_u64,
										 const ZapTupleHeader *hdr,
										 uint32 *hint_mask_out);

#endif							/* ZAP_TAM_H */
