/*-------------------------------------------------------------------------
 *
 * zap_tuple.h
 *	  Canonical cross-architecture portable little-endian ZAP binary tuple
 *	  codec ("ZPT2") and sort-preserving big-endian SqlTupleKey layout.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_tuple.h
 *
 * Key Layout (25 bytes, sort-preserving big-endian; matches ZapDB SqlTupleKey):
 *   byte  0      : keyspace tag 0x02 (ZAP_KEY_TAG_SQL_TUPLE)
 *   bytes 1..4   : db_oid   (uint32 BE)
 *   bytes 5..8   : rel_oid  (uint32 BE, RelFileLocator.relNumber)
 *   bytes 9..16  : tid      (uint64 BE: (blkno << 16) | offnum)
 *   bytes 17..24 : inv_xid  (uint64 BE: ~xmin_u64, newest version sorts first)
 *
 * Value Layout ("ZPT2" v2, 100% little-endian, ARM64 <-> x86_64 byte-identical):
 *   bytes  0..3  : magic     "ZPT2"
 *   bytes  4..5  : version   (uint16 LE, currently 2; reader also decodes v1)
 *   bytes  6..7  : natts     (uint16 LE, column count at write time)
 *   bytes  8..15 : xmin_xid  (uint64 LE, FullTransactionId value)
 *   bytes 16..23 : xmax_xid  (uint64 LE, FullTransactionId value, 0 = live)
 *   bytes 24..27 : infomask  (uint32 LE, ZAP_TUPLE_FLAG_* / hint bits)
 *   bytes 28..31 : tuple_len (uint32 LE, exact byte length of ZPT2 payload)
 *   bytes 32..   : null bitmap of length (natts + 7) / 8 (bit i = 1 => NULL)
 *   following    : canonical LE column values (byval 1/2/4/8B scalars in LE,
 *                  varlena as u32 LE length + raw uncompressed payload inline
 *                  with ZERO TOAST tables, cstring as u32 LE len + NUL bytes,
 *                  fixed pass-by-ref as attlen raw bytes).
 *
 *-------------------------------------------------------------------------
 */
#ifndef ZAP_TUPLE_H
#define ZAP_TUPLE_H

#include "access/tupdesc.h"
#include "executor/tuptable.h"
#include "storage/itemptr.h"

/* Keyspace tags matching ZapDB SQL storage plane */
#define ZAP_KEY_TAG_REL_META		((uint8) 0x01)
#define ZAP_KEY_TAG_SQL_TUPLE		((uint8) 0x02)

/* Key lengths */
#define ZAP_REL_PREFIX_LEN			9	/* tag(1) + db(4) + rel(4) */
#define ZAP_TID_PREFIX_LEN			17	/* tag(1) + db(4) + rel(4) + tid(8) */
#define ZAP_TUPLE_KEY_LEN			25	/* + inv_xid(8) */

/*
 * Logical tuples per synthetic block for ItemPointer mapping.
 * Must remain <= MaxHeapTuplesPerPage (291 for 8 KiB BLCKSZ) so that
 * TIDBitmap, B-tree, GIN, BRIN, and TABLESAMPLE offsets are always valid.
 */
#define ZAP_TUPLES_PER_BLOCK		256

/* "ZPT2" binary tuple header constants */
#define ZAP_TUPLE_MAGIC_0			((uint8) 'Z')
#define ZAP_TUPLE_MAGIC_1			((uint8) 'P')
#define ZAP_TUPLE_MAGIC_2			((uint8) 'T')
#define ZAP_TUPLE_MAGIC_3			((uint8) '2')
#define ZAP_TUPLE_VERSION_V1		((uint16) 1)
#define ZAP_TUPLE_VERSION			((uint16) 2)

/* Stage 1 v1 header (28 bytes) and Stage 2 v2 header (32 bytes, 8B-aligned) */
#define ZAP_TUPLE_HDR_SIZE_V1		28
#define ZAP_TUPLE_HDR_SIZE			32

/* Tuple header infomask bits (uint32 LE: state + MVCC commit/abort hints) */
#define ZAP_TUPLE_FLAG_DELETED			((uint32) 0x00000001U)
#define ZAP_TUPLE_FLAG_UPDATED			((uint32) 0x00000002U)
#define ZAP_TUPLE_FLAG_SPECULATIVE		((uint32) 0x00000004U)
#define ZAP_TUPLE_FLAG_FROZEN			((uint32) 0x00000008U)

#define ZAP_TUPLE_INFOMASK_XMIN_COMMITTED	((uint32) 0x00000100U)
#define ZAP_TUPLE_INFOMASK_XMIN_ABORTED		((uint32) 0x00000200U)
#define ZAP_TUPLE_INFOMASK_XMAX_COMMITTED	((uint32) 0x00000400U)
#define ZAP_TUPLE_INFOMASK_XMAX_ABORTED		((uint32) 0x00000800U)
#define ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY	((uint32) 0x00001000U)

#define ZAP_TUPLE_INFOMASK_XMAX_BITS \
	(ZAP_TUPLE_FLAG_DELETED | ZAP_TUPLE_FLAG_UPDATED | \
	 ZAP_TUPLE_INFOMASK_XMAX_COMMITTED | ZAP_TUPLE_INFOMASK_XMAX_ABORTED | \
	 ZAP_TUPLE_INFOMASK_XMAX_LOCK_ONLY)

typedef struct ZapTupleHeader
{
	uint16		version;
	uint16		natts;
	uint64		xmin_xid;
	uint64		xmax_xid;
	uint32		infomask;
	uint32		tuple_len;
	uint16		hdr_size;		/* 32 for v2, 28 for legacy v1 */
} ZapTupleHeader;

/* Explicit endian-independent byte encoding helpers */
static inline void
zap_put_le16(uint8 *p, uint16 v)
{
	p[0] = (uint8) (v & 0xFFU);
	p[1] = (uint8) ((v >> 8) & 0xFFU);
}

static inline uint16
zap_get_le16(const uint8 *p)
{
	return (uint16) ((uint16) p[0] | ((uint16) p[1] << 8));
}

static inline void
zap_put_le32(uint8 *p, uint32 v)
{
	p[0] = (uint8) (v & 0xFFU);
	p[1] = (uint8) ((v >> 8) & 0xFFU);
	p[2] = (uint8) ((v >> 16) & 0xFFU);
	p[3] = (uint8) ((v >> 24) & 0xFFU);
}

static inline uint32
zap_get_le32(const uint8 *p)
{
	return ((uint32) p[0]) |
		((uint32) p[1] << 8) |
		((uint32) p[2] << 16) |
		((uint32) p[3] << 24);
}

static inline void
zap_put_le64(uint8 *p, uint64 v)
{
	p[0] = (uint8) (v & 0xFFULL);
	p[1] = (uint8) ((v >> 8) & 0xFFULL);
	p[2] = (uint8) ((v >> 16) & 0xFFULL);
	p[3] = (uint8) ((v >> 24) & 0xFFULL);
	p[4] = (uint8) ((v >> 32) & 0xFFULL);
	p[5] = (uint8) ((v >> 40) & 0xFFULL);
	p[6] = (uint8) ((v >> 48) & 0xFFULL);
	p[7] = (uint8) ((v >> 56) & 0xFFULL);
}

static inline uint64
zap_get_le64(const uint8 *p)
{
	return ((uint64) p[0]) |
		((uint64) p[1] << 8) |
		((uint64) p[2] << 16) |
		((uint64) p[3] << 24) |
		((uint64) p[4] << 32) |
		((uint64) p[5] << 40) |
		((uint64) p[6] << 48) |
		((uint64) p[7] << 56);
}

static inline void
zap_put_be32(uint8 *p, uint32 v)
{
	p[0] = (uint8) ((v >> 24) & 0xFFU);
	p[1] = (uint8) ((v >> 16) & 0xFFU);
	p[2] = (uint8) ((v >> 8) & 0xFFU);
	p[3] = (uint8) (v & 0xFFU);
}

static inline uint32
zap_get_be32(const uint8 *p)
{
	return ((uint32) p[0] << 24) |
		((uint32) p[1] << 16) |
		((uint32) p[2] << 8) |
		((uint32) p[3]);
}

static inline void
zap_put_be64(uint8 *p, uint64 v)
{
	p[0] = (uint8) ((v >> 56) & 0xFFULL);
	p[1] = (uint8) ((v >> 48) & 0xFFULL);
	p[2] = (uint8) ((v >> 40) & 0xFFULL);
	p[3] = (uint8) ((v >> 32) & 0xFFULL);
	p[4] = (uint8) ((v >> 24) & 0xFFULL);
	p[5] = (uint8) ((v >> 16) & 0xFFULL);
	p[6] = (uint8) ((v >> 8) & 0xFFULL);
	p[7] = (uint8) (v & 0xFFULL);
}

static inline uint64
zap_get_be64(const uint8 *p)
{
	return ((uint64) p[0] << 56) |
		((uint64) p[1] << 48) |
		((uint64) p[2] << 40) |
		((uint64) p[3] << 32) |
		((uint64) p[4] << 24) |
		((uint64) p[5] << 16) |
		((uint64) p[6] << 8) |
		((uint64) p[7]);
}

/* ItemPointer <-> uint64 monotonic TID conversion */
static inline uint64
zap_tid_to_u64(const ItemPointerData *tid)
{
	BlockNumber blkno;
	OffsetNumber offnum;

	if (!ItemPointerIsValid(tid))
		return 0;

	blkno = ItemPointerGetBlockNumber(tid);
	offnum = ItemPointerGetOffsetNumber(tid);
	return ((uint64) blkno << 16) | (uint64) offnum;
}

static inline void
zap_u64_to_tid(uint64 tid_u64, ItemPointerData *tid)
{
	BlockNumber blkno = (BlockNumber) (tid_u64 >> 16);
	OffsetNumber offnum = (OffsetNumber) (tid_u64 & 0xFFFFU);

	if (offnum == InvalidOffsetNumber)
		ItemPointerSetInvalid(tid);
	else
		ItemPointerSet(tid, blkno, offnum);
}

static inline void
zap_seq_to_tid(uint64 seq, ItemPointerData *tid)
{
	BlockNumber blkno = (BlockNumber) (seq / ZAP_TUPLES_PER_BLOCK);
	OffsetNumber offnum = (OffsetNumber) ((seq % ZAP_TUPLES_PER_BLOCK) + FirstOffsetNumber);

	ItemPointerSet(tid, blkno, offnum);
}

/* Key encoding / decoding */
extern void zap_encode_meta_key(uint8 out[ZAP_REL_PREFIX_LEN],
								Oid db_oid, Oid rel_oid);
extern void zap_encode_rel_prefix(uint8 out[ZAP_REL_PREFIX_LEN],
								  Oid db_oid, Oid rel_oid);
extern void zap_encode_tid_prefix(uint8 out[ZAP_TID_PREFIX_LEN],
								  Oid db_oid, Oid rel_oid, uint64 tid_u64);
extern void zap_encode_tuple_key(uint8 out[ZAP_TUPLE_KEY_LEN],
								 Oid db_oid, Oid rel_oid,
								 uint64 tid_u64, uint64 xmin_u64);
extern bool zap_decode_tuple_key(const uint8 *key, Size klen,
								 Oid *db_oid, Oid *rel_oid,
								 uint64 *tid_u64, uint64 *xmin_u64);
extern bool zap_prefix_upper_bound(const uint8 *prefix, Size len, uint8 *out);

/* "ZPT2" tuple codec */
extern bool zap_tuple_read_header(const uint8 *buf, Size len,
								  ZapTupleHeader *hdr);
extern void zap_tuple_patch_header(uint8 *buf, Size len,
								   uint32 infomask, uint64 xmax_xid);
extern void zap_tuple_encode(TupleDesc tupdesc, TupleTableSlot *slot,
							 uint64 xmin_xid, uint64 xmax_xid, uint32 infomask,
							 uint8 **out_buf, Size *out_len);
extern void zap_tuple_decode_slot(TupleDesc tupdesc,
								  const uint8 *buf, Size len,
								  TupleTableSlot *slot);

#endif							/* ZAP_TUPLE_H */
