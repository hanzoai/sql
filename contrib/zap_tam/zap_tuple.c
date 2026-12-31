/*-------------------------------------------------------------------------
 *
 * zap_tuple.c
 *	  Canonical cross-architecture portable little-endian "ZPT2" binary
 *	  tuple codec and big-endian SqlTupleKey encoding.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_tuple.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <string.h>

#include "catalog/pg_attribute.h"
#include "fmgr.h"
#include "utils/memutils.h"
#include "varatt.h"

#include "zap_tuple.h"

void
zap_encode_meta_key(uint8 out[ZAP_REL_PREFIX_LEN], Oid db_oid, Oid rel_oid)
{
	out[0] = ZAP_KEY_TAG_REL_META;
	zap_put_be32(out + 1, (uint32) db_oid);
	zap_put_be32(out + 5, (uint32) rel_oid);
}

void
zap_encode_rel_prefix(uint8 out[ZAP_REL_PREFIX_LEN], Oid db_oid, Oid rel_oid)
{
	out[0] = ZAP_KEY_TAG_SQL_TUPLE;
	zap_put_be32(out + 1, (uint32) db_oid);
	zap_put_be32(out + 5, (uint32) rel_oid);
}

void
zap_encode_tid_prefix(uint8 out[ZAP_TID_PREFIX_LEN],
					  Oid db_oid, Oid rel_oid, uint64 tid_u64)
{
	out[0] = ZAP_KEY_TAG_SQL_TUPLE;
	zap_put_be32(out + 1, (uint32) db_oid);
	zap_put_be32(out + 5, (uint32) rel_oid);
	zap_put_be64(out + 9, tid_u64);
}

void
zap_encode_tuple_key(uint8 out[ZAP_TUPLE_KEY_LEN],
					 Oid db_oid, Oid rel_oid,
					 uint64 tid_u64, uint64 xmin_u64)
{
	uint64		inv_xid = ~xmin_u64;

	out[0] = ZAP_KEY_TAG_SQL_TUPLE;
	zap_put_be32(out + 1, (uint32) db_oid);
	zap_put_be32(out + 5, (uint32) rel_oid);
	zap_put_be64(out + 9, tid_u64);
	zap_put_be64(out + 17, inv_xid);
}

bool
zap_decode_tuple_key(const uint8 *key, Size klen,
					 Oid *db_oid, Oid *rel_oid,
					 uint64 *tid_u64, uint64 *xmin_u64)
{
	if (key == NULL || klen != ZAP_TUPLE_KEY_LEN)
		return false;

	if (key[0] != ZAP_KEY_TAG_SQL_TUPLE)
		return false;

	if (db_oid != NULL)
		*db_oid = (Oid) zap_get_be32(key + 1);
	if (rel_oid != NULL)
		*rel_oid = (Oid) zap_get_be32(key + 5);
	if (tid_u64 != NULL)
		*tid_u64 = zap_get_be64(key + 9);
	if (xmin_u64 != NULL)
		*xmin_u64 = ~zap_get_be64(key + 17);

	return true;
}

/*
 * Compute the smallest byte string strictly greater than all keys starting
 * with `prefix` (of length `len`), by incrementing the big-endian prefix by 1.
 * Returns false only if every byte of prefix is 0xFF.
 */
bool
zap_prefix_upper_bound(const uint8 *prefix, Size len, uint8 *out)
{
	Size		i;

	memcpy(out, prefix, len);
	for (i = len; i > 0; i--)
	{
		if (out[i - 1] < 0xFFU)
		{
			out[i - 1]++;
			return true;
		}
		out[i - 1] = 0;
	}
	return false;
}

bool
zap_tuple_read_header(const uint8 *buf, Size len, ZapTupleHeader *hdr)
{
	uint16		version;

	if (buf == NULL || len < ZAP_TUPLE_HDR_SIZE_V1)
		return false;

	if (buf[0] != ZAP_TUPLE_MAGIC_0 ||
		buf[1] != ZAP_TUPLE_MAGIC_1 ||
		buf[2] != ZAP_TUPLE_MAGIC_2 ||
		buf[3] != ZAP_TUPLE_MAGIC_3)
		return false;

	version = zap_get_le16(buf + 4);
	if (version == ZAP_TUPLE_VERSION)
	{
		if (len < ZAP_TUPLE_HDR_SIZE)
			return false;

		hdr->version = version;
		hdr->natts = zap_get_le16(buf + 6);
		hdr->xmin_xid = zap_get_le64(buf + 8);
		hdr->xmax_xid = zap_get_le64(buf + 16);
		hdr->infomask = zap_get_le32(buf + 24);
		hdr->tuple_len = zap_get_le32(buf + 28);
		hdr->hdr_size = ZAP_TUPLE_HDR_SIZE;

		if (hdr->tuple_len < ZAP_TUPLE_HDR_SIZE ||
			(Size) hdr->tuple_len > len)
			return false;
		return true;
	}
	else if (version == ZAP_TUPLE_VERSION_V1)
	{
		hdr->version = version;
		hdr->infomask = (uint32) zap_get_le16(buf + 6);
		hdr->xmin_xid = zap_get_le64(buf + 8);
		hdr->xmax_xid = zap_get_le64(buf + 16);
		hdr->natts = zap_get_le16(buf + 24);
		hdr->tuple_len = (uint32) len;
		hdr->hdr_size = ZAP_TUPLE_HDR_SIZE_V1;
		return true;
	}

	return false;
}

void
zap_tuple_patch_header(uint8 *buf, Size len, uint32 infomask, uint64 xmax_xid)
{
	uint16		version;

	if (buf == NULL || len < ZAP_TUPLE_HDR_SIZE_V1)
		elog(ERROR, "zap_tam: cannot patch truncated ZPT2 tuple (%zu bytes)", len);

	version = zap_get_le16(buf + 4);
	if (version == ZAP_TUPLE_VERSION)
	{
		if (len < ZAP_TUPLE_HDR_SIZE)
			elog(ERROR, "zap_tam: cannot patch truncated ZPT2 v2 tuple (%zu bytes)", len);
		zap_put_le64(buf + 16, xmax_xid);
		zap_put_le32(buf + 24, infomask);
	}
	else if (version == ZAP_TUPLE_VERSION_V1)
	{
		zap_put_le16(buf + 6, (uint16) (infomask & 0xFFFFU));
		zap_put_le64(buf + 16, xmax_xid);
	}
	else
	{
		elog(ERROR, "zap_tam: unsupported ZPT2 tuple version %u", version);
	}
}

/*
 * Encode a TupleTableSlot into canonical little-endian "ZPT2" v2 wire format.
 * Allocates *out_buf in CurrentMemoryContext; caller must pfree(*out_buf).
 * All varlena values (including multi-MiB payloads) are stored inline without
 * TOAST tables.
 */
void
zap_tuple_encode(TupleDesc tupdesc, TupleTableSlot *slot,
				 uint64 xmin_xid, uint64 xmax_xid, uint32 infomask,
				 uint8 **out_buf, Size *out_len)
{
	int			natts;
	Size		bitmap_len;
	Size		total_len;
	varlena   **detoasted;
	bool	   *should_free_detoasted;
	uint8	   *buf;
	uint8	   *bitmap;
	uint8	   *cursor;
	int			i;

	slot_getallattrs(slot);

	natts = tupdesc->natts;
	if (natts < 0 || natts > PG_UINT16_MAX)
		elog(ERROR, "zap_tam: invalid attribute count %d", natts);

	bitmap_len = (Size) ((natts + 7) / 8);
	detoasted = (varlena **) palloc0(sizeof(varlena *) * (Size) Max(1, natts));
	should_free_detoasted = (bool *) palloc0(sizeof(bool) * (Size) Max(1, natts));

	/* Pass 1: detoast varlenas and compute exact wire payload size */
	total_len = ZAP_TUPLE_HDR_SIZE + bitmap_len;

	for (i = 0; i < natts; i++)
	{
		Form_pg_attribute att = TupleDescAttr(tupdesc, i);

		if (att->attisdropped ||
			att->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL ||
			slot->tts_isnull[i])
			continue;

		if (att->attbyval)
		{
			if (att->attlen != 1 && att->attlen != 2 &&
				att->attlen != 4 && att->attlen != 8)
				elog(ERROR, "zap_tam: unsupported byval attlen %d on column %d",
					 att->attlen, i + 1);
			total_len += (Size) att->attlen;
		}
		else if (att->attlen == -1)
		{
			Datum		val = slot->tts_values[i];
			varlena    *v = PG_DETOAST_DATUM_PACKED(val);
			Size		vlen = VARSIZE_ANY_EXHDR(v);

			if (vlen > PG_UINT32_MAX - VARHDRSZ)
				elog(ERROR, "zap_tam: varlena payload exceeds 32-bit length");

			detoasted[i] = v;
			should_free_detoasted[i] = ((void *) v != DatumGetPointer(val));
			total_len += 4 + vlen;
		}
		else if (att->attlen == -2)
		{
			const char *s = DatumGetCString(slot->tts_values[i]);
			Size		slen = strlen(s) + 1;

			if (slen > PG_UINT32_MAX)
				elog(ERROR, "zap_tam: cstring payload exceeds 32-bit length");
			total_len += 4 + slen;
		}
		else if (att->attlen > 0)
		{
			total_len += (Size) att->attlen;
		}
		else
		{
			elog(ERROR, "zap_tam: unsupported attlen %d on column %d",
				 att->attlen, i + 1);
		}
	}

	if (total_len > PG_UINT32_MAX)
		ereport(ERROR,
				(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
				 errmsg("zap_tam: encoded ZPT2 tuple exceeds 32-bit tuple_len")));

	buf = (uint8 *) palloc(total_len);

	/* Write canonical 32-byte LE "ZPT2" v2 header */
	buf[0] = ZAP_TUPLE_MAGIC_0;
	buf[1] = ZAP_TUPLE_MAGIC_1;
	buf[2] = ZAP_TUPLE_MAGIC_2;
	buf[3] = ZAP_TUPLE_MAGIC_3;
	zap_put_le16(buf + 4, ZAP_TUPLE_VERSION);
	zap_put_le16(buf + 6, (uint16) natts);
	zap_put_le64(buf + 8, xmin_xid);
	zap_put_le64(buf + 16, xmax_xid);
	zap_put_le32(buf + 24, infomask);
	zap_put_le32(buf + 28, (uint32) total_len);

	bitmap = buf + ZAP_TUPLE_HDR_SIZE;
	if (bitmap_len > 0)
		memset(bitmap, 0, bitmap_len);

	cursor = bitmap + bitmap_len;

	/* Pass 2: serialize column values in canonical LE */
	for (i = 0; i < natts; i++)
	{
		Form_pg_attribute att = TupleDescAttr(tupdesc, i);

		if (att->attisdropped ||
			att->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL ||
			slot->tts_isnull[i])
		{
			bitmap[i >> 3] |= (uint8) (1U << (i & 7));
			continue;
		}

		if (att->attbyval)
		{
			Datum		val = slot->tts_values[i];

			switch (att->attlen)
			{
				case 1:
					*cursor++ = (uint8) DatumGetChar(val);
					break;
				case 2:
					zap_put_le16(cursor, (uint16) DatumGetInt16(val));
					cursor += 2;
					break;
				case 4:
					zap_put_le32(cursor, (uint32) DatumGetInt32(val));
					cursor += 4;
					break;
				case 8:
					zap_put_le64(cursor, (uint64) DatumGetInt64(val));
					cursor += 8;
					break;
				default:
					elog(ERROR, "zap_tam: unsupported byval attlen %d", att->attlen);
			}
		}
		else if (att->attlen == -1)
		{
			varlena    *v = detoasted[i];
			uint32		vlen = (uint32) VARSIZE_ANY_EXHDR(v);

			zap_put_le32(cursor, vlen);
			cursor += 4;
			if (vlen > 0)
			{
				memcpy(cursor, VARDATA_ANY(v), vlen);
				cursor += vlen;
			}
			if (should_free_detoasted[i])
				pfree(v);
		}
		else if (att->attlen == -2)
		{
			const char *s = DatumGetCString(slot->tts_values[i]);
			uint32		slen = (uint32) (strlen(s) + 1);

			zap_put_le32(cursor, slen);
			cursor += 4;
			memcpy(cursor, s, slen);
			cursor += slen;
		}
		else
		{
			memcpy(cursor, DatumGetPointer(slot->tts_values[i]), (Size) att->attlen);
			cursor += att->attlen;
		}
	}

	Assert((Size) (cursor - buf) == total_len);

	pfree(detoasted);
	pfree(should_free_detoasted);

	*out_buf = buf;
	*out_len = total_len;
}

/*
 * Decode a canonical little-endian "ZPT2" binary payload into a TupleTableSlot.
 * For VirtualTupleTableSlots, all pass-by-reference values are packed into a
 * single contiguous arena owned by the slot (TTS_FLAG_SHOULDFREE), ensuring
 * zero leaks across full table scans and zero extra materialization copies.
 */
void
zap_tuple_decode_slot(TupleDesc tupdesc,
					  const uint8 *buf, Size len,
					  TupleTableSlot *slot)
{
	ZapTupleHeader hdr;
	int			stored_natts;
	int			desc_natts;
	int			decode_natts;
	Size		bitmap_len;
	const uint8 *bitmap;
	const uint8 *scan_ptr;
	const uint8 *end_ptr;
	Size		arena_size;
	char	   *arena;
	char	   *arena_ptr;
	int			i;

	if (!zap_tuple_read_header(buf, len, &hdr))
		elog(ERROR, "zap_tam: corrupt or unsupported ZPT2 tuple header");

	stored_natts = (int) hdr.natts;
	desc_natts = tupdesc->natts;
	decode_natts = Min(stored_natts, desc_natts);
	bitmap_len = (Size) ((stored_natts + 7) / 8);

	if ((Size) hdr.tuple_len < (Size) hdr.hdr_size + bitmap_len)
		elog(ERROR, "zap_tam: truncated ZPT2 null bitmap");

	bitmap = buf + hdr.hdr_size;
	end_ptr = buf + hdr.tuple_len;

	/* Pass 1: validate payload bounds and measure pass-by-ref arena size */
	scan_ptr = bitmap + bitmap_len;
	arena_size = 0;

	for (i = 0; i < decode_natts; i++)
	{
		Form_pg_attribute att = TupleDescAttr(tupdesc, i);
		bool		is_null = ((bitmap[i >> 3] & (1U << (i & 7))) != 0);

		if (is_null || att->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
			continue;

		if (att->attbyval)
		{
			if ((Size) (end_ptr - scan_ptr) < (Size) att->attlen)
				elog(ERROR, "zap_tam: truncated byval attribute %d", i + 1);
			scan_ptr += att->attlen;
		}
		else if (att->attlen == -1)
		{
			uint32		vlen;

			if ((Size) (end_ptr - scan_ptr) < 4)
				elog(ERROR, "zap_tam: truncated varlena length on attr %d", i + 1);
			vlen = zap_get_le32(scan_ptr);
			scan_ptr += 4;
			if ((Size) (end_ptr - scan_ptr) < (Size) vlen)
				elog(ERROR, "zap_tam: truncated varlena payload on attr %d", i + 1);
			scan_ptr += vlen;

			if (!att->attisdropped)
				arena_size = MAXALIGN(arena_size) + MAXALIGN((Size) VARHDRSZ + (Size) vlen);
		}
		else if (att->attlen == -2)
		{
			uint32		slen;

			if ((Size) (end_ptr - scan_ptr) < 4)
				elog(ERROR, "zap_tam: truncated cstring length on attr %d", i + 1);
			slen = zap_get_le32(scan_ptr);
			scan_ptr += 4;
			if (slen == 0 || (Size) (end_ptr - scan_ptr) < (Size) slen)
				elog(ERROR, "zap_tam: truncated cstring payload on attr %d", i + 1);
			scan_ptr += slen;

			if (!att->attisdropped)
				arena_size = MAXALIGN(arena_size) + MAXALIGN((Size) slen);
		}
		else if (att->attlen > 0)
		{
			if ((Size) (end_ptr - scan_ptr) < (Size) att->attlen)
				elog(ERROR, "zap_tam: truncated fixed-ref attribute %d", i + 1);
			scan_ptr += att->attlen;

			if (!att->attisdropped)
				arena_size = MAXALIGN(arena_size) + MAXALIGN((Size) att->attlen);
		}
		else
		{
			elog(ERROR, "zap_tam: unsupported attlen %d on decode", att->attlen);
		}
	}

	ExecClearTuple(slot);

	arena = NULL;
	arena_ptr = NULL;
	if (arena_size > 0)
	{
		if (!AllocSizeIsValid(arena_size))
			ereport(ERROR,
					(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
					 errmsg("zap_tam: decoded tuple exceeds maximum allocation size")));
		arena = (char *) MemoryContextAlloc(slot->tts_mcxt, arena_size);
		arena_ptr = arena;
	}

	/* Pass 2: populate slot->tts_values and slot->tts_isnull */
	scan_ptr = bitmap + bitmap_len;

	for (i = 0; i < decode_natts; i++)
	{
		Form_pg_attribute att = TupleDescAttr(tupdesc, i);
		bool		is_null = ((bitmap[i >> 3] & (1U << (i & 7))) != 0);

		if (is_null || att->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
		{
			slot->tts_isnull[i] = true;
			slot->tts_values[i] = (Datum) 0;
			continue;
		}

		if (att->attisdropped)
		{
			/* Skip bytes of a column dropped after this tuple was written */
			if (att->attbyval || att->attlen > 0)
				scan_ptr += att->attlen;
			else if (att->attlen == -1 || att->attlen == -2)
			{
				uint32		skip_len = zap_get_le32(scan_ptr);

				scan_ptr += 4 + skip_len;
			}
			slot->tts_isnull[i] = true;
			slot->tts_values[i] = (Datum) 0;
			continue;
		}

		slot->tts_isnull[i] = false;

		if (att->attbyval)
		{
			switch (att->attlen)
			{
				case 1:
					slot->tts_values[i] = CharGetDatum((char) *scan_ptr);
					scan_ptr += 1;
					break;
				case 2:
					slot->tts_values[i] = Int16GetDatum((int16) zap_get_le16(scan_ptr));
					scan_ptr += 2;
					break;
				case 4:
					slot->tts_values[i] = Int32GetDatum((int32) zap_get_le32(scan_ptr));
					scan_ptr += 4;
					break;
				case 8:
					slot->tts_values[i] = Int64GetDatum((int64) zap_get_le64(scan_ptr));
					scan_ptr += 8;
					break;
				default:
					elog(ERROR, "zap_tam: unsupported byval attlen %d", att->attlen);
			}
		}
		else if (att->attlen == -1)
		{
			uint32		vlen = zap_get_le32(scan_ptr);
			varlena    *dst;

			scan_ptr += 4;
			arena_ptr = (char *) MAXALIGN(arena_ptr);
			dst = (varlena *) arena_ptr;
			SET_VARSIZE(dst, VARHDRSZ + vlen);
			if (vlen > 0)
				memcpy(VARDATA(dst), scan_ptr, vlen);
			scan_ptr += vlen;

			slot->tts_values[i] = PointerGetDatum(dst);
			arena_ptr += MAXALIGN((Size) VARHDRSZ + (Size) vlen);
		}
		else if (att->attlen == -2)
		{
			uint32		slen = zap_get_le32(scan_ptr);
			char	   *dst;

			scan_ptr += 4;
			arena_ptr = (char *) MAXALIGN(arena_ptr);
			dst = arena_ptr;
			memcpy(dst, scan_ptr, slen);
			dst[slen - 1] = '\0';
			scan_ptr += slen;

			slot->tts_values[i] = CStringGetDatum(dst);
			arena_ptr += MAXALIGN((Size) slen);
		}
		else
		{
			char	   *dst;

			arena_ptr = (char *) MAXALIGN(arena_ptr);
			dst = arena_ptr;
			memcpy(dst, scan_ptr, (Size) att->attlen);
			scan_ptr += att->attlen;

			slot->tts_values[i] = PointerGetDatum(dst);
			arena_ptr += MAXALIGN((Size) att->attlen);
		}
	}

	/* Handle ALTER TABLE ADD COLUMN missing defaults / NULLs */
	if (decode_natts < desc_natts)
		slot_getmissingattrs(slot, decode_natts, desc_natts);

	ExecStoreVirtualTuple(slot);

	/* Transfer arena ownership to VirtualTupleTableSlot for zero-leak cleanup */
	if (arena != NULL && TTS_IS_VIRTUAL(slot))
	{
		VirtualTupleTableSlot *vslot = (VirtualTupleTableSlot *) slot;

		vslot->data = arena;
		slot->tts_flags |= TTS_FLAG_SHOULDFREE;
	}
}
