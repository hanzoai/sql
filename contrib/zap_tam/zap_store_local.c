/*-------------------------------------------------------------------------
 *
 * zap_store_local.c
 *	  Self-contained portable embedded ZAP-binary file-backed fallback store.
 *
 *    Used when zap_tam runs standalone or in CI regression runs without a
 *    live /run/hanzo/zapdb.sock daemon or libzapdb. Implements identical
 *    25-byte big-endian SqlTupleKey ordering, O(log N) binary-search range
 *    open, 64-row batched scan cursors, and portable "ZPT2" little-endian
 *    tuple persistence with zero external dependencies.
 *
 *    File layout (100% little-endian framing + 25-byte BE SqlTupleKey +
 *    "ZPT2" LE tuple values; ARM64 <-> x86_64 byte-identical):
 *      Header (16 bytes):
 *        bytes 0..7   : magic "ZAPDB001"
 *        bytes 8..15  : next_seq (uint64 LE, monotonic TID allocator)
 *      Records (append-only, compacted by VACUUM):
 *        byte  0      : op (1 = PUT, 2 = DELETE)
 *        bytes 1..4   : klen (uint32 LE)
 *        bytes 5..8   : vlen (uint32 LE)
 *        key[klen]    : raw 25-byte canonical big-endian SqlTupleKey
 *        val[vlen]    : raw "ZPT2" little-endian tuple payload
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_store_local.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef WIN32
#include <sys/file.h>
#endif

#include "miscadmin.h"
#include "utils/memutils.h"

#include "zap_store.h"

#define ZAP_LOCAL_MAGIC			"ZAPDB001"
#define ZAP_LOCAL_HDR_SIZE		16
#define ZAP_LOCAL_REC_HDR_SIZE	9
#define ZAP_LOCAL_OP_PUT		((uint8) 0x01)
#define ZAP_LOCAL_OP_DEL		((uint8) 0x02)

#define ZAP_COMMIT_LOG_MAGIC	"ZCM1"
#define ZAP_COMMIT_LOG_REC_SIZE	24

struct ZapLocalStore
{
	char		base_dir[MAXPGPATH];
};

typedef struct ZapLocalEntry
{
	uint8	   *key;
	Size		klen;
	uint8	   *val;
	Size		vlen;
	uint64		log_pos;
	bool		is_delete;
} ZapLocalEntry;

struct ZapLocalIter
{
	MemoryContext mcxt;
	ZapLocalEntry *entries;
	Size		count;
	int64		pos;
	bool		started;
};

static int
zap_local_lock_fd(int fd, bool exclusive)
{
#ifndef WIN32
	int			op = exclusive ? LOCK_EX : LOCK_SH;
	int			rc;

	do
	{
		rc = flock(fd, op);
	} while (rc < 0 && errno == EINTR);
	return rc;
#else
	(void) fd;
	(void) exclusive;
	return 0;
#endif
}

static void
zap_local_unlock_fd(int fd)
{
#ifndef WIN32
	int			rc;

	do
	{
		rc = flock(fd, LOCK_UN);
	} while (rc < 0 && errno == EINTR);
#else
	(void) fd;
#endif
}

static bool
zap_local_read_all(int fd, void *buf, Size len)
{
	uint8	   *p = (uint8 *) buf;
	Size		rem = len;

	while (rem > 0)
	{
		ssize_t		n = read(fd, p, rem);

		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return false;
		}
		if (n == 0)
			return false;
		p += n;
		rem -= (Size) n;
	}
	return true;
}

static bool
zap_local_write_all(int fd, const void *buf, Size len)
{
	const uint8 *p = (const uint8 *) buf;
	Size		rem = len;

	while (rem > 0)
	{
		ssize_t		n = write(fd, p, rem);

		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return false;
		}
		p += n;
		rem -= (Size) n;
	}
	return true;
}

static bool
zap_local_pread_all(int fd, void *buf, Size len, off_t offset)
{
	uint8	   *p = (uint8 *) buf;
	Size		rem = len;
	off_t		off = offset;

	while (rem > 0)
	{
		ssize_t		n = pread(fd, p, rem, off);

		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return false;
		}
		if (n == 0)
			return false;
		p += n;
		off += n;
		rem -= (Size) n;
	}
	return true;
}

static bool
zap_local_pwrite_all(int fd, const void *buf, Size len, off_t offset)
{
	const uint8 *p = (const uint8 *) buf;
	Size		rem = len;
	off_t		off = offset;

	while (rem > 0)
	{
		ssize_t		n = pwrite(fd, p, rem, off);

		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return false;
		}
		p += n;
		off += n;
		rem -= (Size) n;
	}
	return true;
}

static int
zap_key_cmp(const uint8 *a, Size alen, const uint8 *b, Size blen)
{
	Size		minlen = Min(alen, blen);
	int			cmp;

	if (minlen > 0)
	{
		cmp = memcmp(a, b, minlen);
		if (cmp != 0)
			return cmp;
	}
	if (alen < blen)
		return -1;
	if (alen > blen)
		return 1;
	return 0;
}

static int
zap_entry_qsort_cmp(const void *pa, const void *pb)
{
	const ZapLocalEntry *a = (const ZapLocalEntry *) pa;
	const ZapLocalEntry *b = (const ZapLocalEntry *) pb;
	int			cmp;

	cmp = zap_key_cmp(a->key, a->klen, b->key, b->klen);
	if (cmp != 0)
		return cmp;
	if (a->log_pos < b->log_pos)
		return -1;
	if (a->log_pos > b->log_pos)
		return 1;
	return 0;
}

static void
zap_local_rel_path(const ZapLocalStore *store, Oid db_oid, Oid rel_oid,
				   char *out, Size out_size)
{
	snprintf(out, out_size, "%s/rel_%u_%u.zap",
			 store->base_dir, (unsigned int) db_oid, (unsigned int) rel_oid);
}

static void
zap_local_ensure_dir(const char *path)
{
	struct stat st;
	char		copy[MAXPGPATH];

	if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
		return;

	strlcpy(copy, path, sizeof(copy));
	if (pg_mkdir_p(copy, 0700) != 0 && errno != EEXIST)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not create ZapDB directory \"%s\": %m",
						path)));
}

/*
 * Open (and optionally initialize) a relation's local ZAP file with the
 * requested lock held. Caller must unlock & close fd.
 */
static int
zap_local_open_rel_fd(const ZapLocalStore *store, Oid db_oid, Oid rel_oid,
					  bool create, bool exclusive, uint64 *next_seq_out)
{
	char		path[MAXPGPATH];
	int			flags;
	int			fd;
	struct stat st;
	uint8		hdr[ZAP_LOCAL_HDR_SIZE];

	zap_local_rel_path(store, db_oid, rel_oid, path, sizeof(path));

	flags = exclusive ? O_RDWR : O_RDONLY;
	if (create)
		flags |= O_CREAT;

	fd = open(path, flags, 0600);
	if (fd < 0)
	{
		if (!create && errno == ENOENT)
			return -1;
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not open \"%s\": %m", path)));
	}

	if (zap_local_lock_fd(fd, exclusive) < 0)
	{
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not lock \"%s\": %m", path)));
	}

	if (fstat(fd, &st) < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not stat \"%s\": %m", path)));
	}

	if (st.st_size == 0)
	{
		if (exclusive)
		{
			memcpy(hdr, ZAP_LOCAL_MAGIC, 8);
			zap_put_le64(hdr + 8, 0);
			if (!zap_local_pwrite_all(fd, hdr, sizeof(hdr), 0))
			{
				zap_local_unlock_fd(fd);
				close(fd);
				ereport(ERROR,
						(errcode_for_file_access(),
						 errmsg("zap_tam: could not write header to \"%s\": %m", path)));
			}
		}
		if (next_seq_out != NULL)
			*next_seq_out = 0;
		return fd;
	}

	if (st.st_size < ZAP_LOCAL_HDR_SIZE ||
		!zap_local_pread_all(fd, hdr, sizeof(hdr), 0) ||
		memcmp(hdr, ZAP_LOCAL_MAGIC, 8) != 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode(ERRCODE_DATA_CORRUPTED),
				 errmsg("zap_tam: corrupt ZAP file header in \"%s\"", path)));
	}

	if (next_seq_out != NULL)
		*next_seq_out = zap_get_le64(hdr + 8);

	return fd;
}

/*
 * Replay all records in a locked relation fd into a deduplicated, sorted
 * array of live ZapLocalEntry allocated in `mcxt`.
 */
static void
zap_local_load_entries(int fd, MemoryContext mcxt,
					   ZapLocalEntry **entries_out, Size *count_out)
{
	MemoryContext oldcxt;
	ZapLocalEntry *raw = NULL;
	Size		raw_len = 0;
	Size		raw_cap = 0;
	ZapLocalEntry *live = NULL;
	Size		live_len = 0;
	uint64		log_pos = 0;
	Size		i;

	if (lseek(fd, ZAP_LOCAL_HDR_SIZE, SEEK_SET) < 0)
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: lseek failed during replay: %m")));

	oldcxt = MemoryContextSwitchTo(mcxt);

	for (;;)
	{
		uint8		rhdr[ZAP_LOCAL_REC_HDR_SIZE];
		ssize_t		n;
		uint8		op;
		uint32		klen;
		uint32		vlen;
		uint8	   *key_buf;
		uint8	   *val_buf;

		/* Peek first byte to distinguish clean EOF from truncated record */
		do
		{
			n = read(fd, rhdr, 1);
		} while (n < 0 && errno == EINTR);

		if (n == 0)
			break;
		if (n < 0)
		{
			MemoryContextSwitchTo(oldcxt);
			ereport(ERROR,
					(errcode_for_file_access(),
					 errmsg("zap_tam: read failed during replay: %m")));
		}

		if (!zap_local_read_all(fd, rhdr + 1, ZAP_LOCAL_REC_HDR_SIZE - 1))
			break;				/* ignore incomplete trailing record on crash */

		op = rhdr[0];
		klen = zap_get_le32(rhdr + 1);
		vlen = zap_get_le32(rhdr + 5);

		if ((op != ZAP_LOCAL_OP_PUT && op != ZAP_LOCAL_OP_DEL) || klen == 0)
			break;

		key_buf = (uint8 *) palloc(klen);
		if (!zap_local_read_all(fd, key_buf, klen))
		{
			pfree(key_buf);
			break;
		}

		val_buf = NULL;
		if (vlen > 0)
		{
			val_buf = (uint8 *) palloc(vlen);
			if (!zap_local_read_all(fd, val_buf, vlen))
			{
				pfree(key_buf);
				pfree(val_buf);
				break;
			}
		}

		if (raw_len == raw_cap)
		{
			raw_cap = (raw_cap == 0) ? 64 : raw_cap * 2;
			if (raw == NULL)
				raw = (ZapLocalEntry *) palloc(sizeof(ZapLocalEntry) * raw_cap);
			else
				raw = (ZapLocalEntry *) repalloc(raw, sizeof(ZapLocalEntry) * raw_cap);
		}

		raw[raw_len].key = key_buf;
		raw[raw_len].klen = (Size) klen;
		raw[raw_len].val = val_buf;
		raw[raw_len].vlen = (Size) vlen;
		raw[raw_len].log_pos = log_pos++;
		raw[raw_len].is_delete = (op == ZAP_LOCAL_OP_DEL);
		raw_len++;
	}

	if (raw_len > 0)
	{
		qsort(raw, raw_len, sizeof(ZapLocalEntry), zap_entry_qsort_cmp);
		live = (ZapLocalEntry *) palloc(sizeof(ZapLocalEntry) * raw_len);

		i = 0;
		while (i < raw_len)
		{
			Size		j = i + 1;

			/* Advance to the newest log record for identical keys */
			while (j < raw_len &&
				   zap_key_cmp(raw[i].key, raw[i].klen,
							   raw[j].key, raw[j].klen) == 0)
				j++;

			if (!raw[j - 1].is_delete)
				live[live_len++] = raw[j - 1];

			i = j;
		}
		pfree(raw);
	}

	MemoryContextSwitchTo(oldcxt);

	*entries_out = live;
	*count_out = live_len;
}

static void
zap_local_append_record(int fd, uint8 op,
						const uint8 *key, Size klen,
						const uint8 *val, Size vlen)
{
	uint8		rhdr[ZAP_LOCAL_REC_HDR_SIZE];

	rhdr[0] = op;
	zap_put_le32(rhdr + 1, (uint32) klen);
	zap_put_le32(rhdr + 5, (uint32) vlen);

	if (!zap_local_write_all(fd, rhdr, sizeof(rhdr)) ||
		!zap_local_write_all(fd, key, klen) ||
		(vlen > 0 && !zap_local_write_all(fd, val, vlen)))
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: failed appending ZAP record: %m")));
}

ZapLocalStore *
zap_local_open(const char *endpoint)
{
	ZapLocalStore *store;
	const char *dir;

	store = (ZapLocalStore *) MemoryContextAllocZero(TopMemoryContext,
													 sizeof(ZapLocalStore));

	/*
	 * URI endpoints (unix://, zap+pq://) fall back cleanly to the local data
	 * directory when no external daemon or libzapdb is active.
	 */
	if (endpoint == NULL || endpoint[0] == '\0' ||
		strncmp(endpoint, "unix://", 7) == 0 ||
		strncmp(endpoint, "zap+pq://", 9) == 0)
	{
		snprintf(store->base_dir, sizeof(store->base_dir), "%s/%s",
				 DataDir, ZAP_DEFAULT_LOCAL_SUBDIR);
		dir = store->base_dir;
	}
	else
	{
		strlcpy(store->base_dir, endpoint, sizeof(store->base_dir));
		dir = store->base_dir;
	}

	zap_local_ensure_dir(dir);
	return store;
}

void
zap_local_close(ZapLocalStore *store)
{
	if (store != NULL)
		pfree(store);
}

void
zap_local_init_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid)
{
	int			fd;

	zap_local_ensure_dir(store->base_dir);
	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, NULL);
	zap_local_unlock_fd(fd);
	close(fd);
}

void
zap_local_truncate_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid)
{
	int			fd;
	uint8		hdr[ZAP_LOCAL_HDR_SIZE];

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, NULL);
	if (ftruncate(fd, 0) < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: ftruncate failed: %m")));
	}
	memcpy(hdr, ZAP_LOCAL_MAGIC, 8);
	zap_put_le64(hdr + 8, 0);
	if (!zap_local_pwrite_all(fd, hdr, sizeof(hdr), 0))
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: failed writing truncated header: %m")));
	}
	zap_local_unlock_fd(fd);
	close(fd);
}

void
zap_local_copy_rel(ZapLocalStore *store,
				   Oid src_db, Oid src_rel,
				   Oid dst_db, Oid dst_rel)
{
	int			src_fd;
	int			dst_fd;
	uint64		next_seq = 0;
	MemoryContext tmpcxt;
	ZapLocalEntry *entries = NULL;
	Size		count = 0;
	uint8		hdr[ZAP_LOCAL_HDR_SIZE];
	Size		i;

	src_fd = zap_local_open_rel_fd(store, src_db, src_rel, false, false, &next_seq);
	if (src_fd < 0)
	{
		zap_local_init_rel(store, dst_db, dst_rel);
		return;
	}

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapLocalCopy",
								   ALLOCSET_DEFAULT_SIZES);
	zap_local_load_entries(src_fd, tmpcxt, &entries, &count);
	zap_local_unlock_fd(src_fd);
	close(src_fd);

	dst_fd = zap_local_open_rel_fd(store, dst_db, dst_rel, true, true, NULL);
	if (ftruncate(dst_fd, 0) < 0)
	{
		zap_local_unlock_fd(dst_fd);
		close(dst_fd);
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: ftruncate failed in copy_rel: %m")));
	}

	memcpy(hdr, ZAP_LOCAL_MAGIC, 8);
	zap_put_le64(hdr + 8, next_seq);
	if (!zap_local_pwrite_all(dst_fd, hdr, sizeof(hdr), 0) ||
		lseek(dst_fd, ZAP_LOCAL_HDR_SIZE, SEEK_SET) < 0)
	{
		zap_local_unlock_fd(dst_fd);
		close(dst_fd);
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: header write failed in copy_rel: %m")));
	}

	for (i = 0; i < count; i++)
	{
		uint8		new_key[ZAP_TUPLE_KEY_LEN];

		if (entries[i].klen == ZAP_TUPLE_KEY_LEN &&
			entries[i].key[0] == ZAP_KEY_TAG_SQL_TUPLE)
		{
			memcpy(new_key, entries[i].key, ZAP_TUPLE_KEY_LEN);
			zap_put_be32(new_key + 1, (uint32) dst_db);
			zap_put_be32(new_key + 5, (uint32) dst_rel);
			zap_local_append_record(dst_fd, ZAP_LOCAL_OP_PUT,
									new_key, ZAP_TUPLE_KEY_LEN,
									entries[i].val, entries[i].vlen);
		}
		else
		{
			zap_local_append_record(dst_fd, ZAP_LOCAL_OP_PUT,
									entries[i].key, entries[i].klen,
									entries[i].val, entries[i].vlen);
		}
	}

	(void) fsync(dst_fd);
	zap_local_unlock_fd(dst_fd);
	close(dst_fd);
	MemoryContextDelete(tmpcxt);
}

void
zap_local_compact_rel(ZapLocalStore *store, Oid db_oid, Oid rel_oid)
{
	char		path[MAXPGPATH];
	char		tmp_path[MAXPGPATH];
	int			fd;
	int			tmp_fd;
	uint64		next_seq = 0;
	MemoryContext tmpcxt;
	ZapLocalEntry *entries = NULL;
	Size		count = 0;
	uint8		hdr[ZAP_LOCAL_HDR_SIZE];
	Size		i;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, false, true, &next_seq);
	if (fd < 0)
		return;

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapLocalCompact",
								   ALLOCSET_DEFAULT_SIZES);
	zap_local_load_entries(fd, tmpcxt, &entries, &count);

	zap_local_rel_path(store, db_oid, rel_oid, path, sizeof(path));
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

	tmp_fd = open(tmp_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (tmp_fd < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not open compaction file \"%s\": %m", tmp_path)));
	}

	memcpy(hdr, ZAP_LOCAL_MAGIC, 8);
	zap_put_le64(hdr + 8, next_seq);
	if (!zap_local_write_all(tmp_fd, hdr, sizeof(hdr)))
	{
		close(tmp_fd);
		unlink(tmp_path);
		zap_local_unlock_fd(fd);
		close(fd);
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: failed writing compacted header: %m")));
	}

	for (i = 0; i < count; i++)
		zap_local_append_record(tmp_fd, ZAP_LOCAL_OP_PUT,
								entries[i].key, entries[i].klen,
								entries[i].val, entries[i].vlen);

	(void) fsync(tmp_fd);
	close(tmp_fd);

	if (rename(tmp_path, path) < 0)
	{
		unlink(tmp_path);
		zap_local_unlock_fd(fd);
		close(fd);
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: could not rename \"%s\" to \"%s\": %m", tmp_path, path)));
	}

	zap_local_unlock_fd(fd);
	close(fd);
	MemoryContextDelete(tmpcxt);
}

void
zap_local_rel_stats(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
					uint64 *bytes_out, uint64 *entries_out,
					uint64 *next_seq_out)
{
	int			fd;
	struct stat st;
	uint64		next_seq = 0;
	uint64		bytes = 0;
	uint64		entries = 0;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, false, false, &next_seq);
	if (fd >= 0)
	{
		if (fstat(fd, &st) == 0 && st.st_size > 0)
			bytes = (uint64) st.st_size;

		if (entries_out != NULL)
		{
			MemoryContext tmpcxt;
			ZapLocalEntry *loaded = NULL;
			Size		count = 0;

			tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
										   "ZapLocalStats",
										   ALLOCSET_DEFAULT_SIZES);
			zap_local_load_entries(fd, tmpcxt, &loaded, &count);
			entries = (uint64) count;
			MemoryContextDelete(tmpcxt);
		}
		zap_local_unlock_fd(fd);
		close(fd);
	}

	if (bytes_out != NULL)
		*bytes_out = bytes;
	if (entries_out != NULL)
		*entries_out = entries;
	if (next_seq_out != NULL)
		*next_seq_out = next_seq;
}

uint64
zap_local_alloc_tids(ZapLocalStore *store, Oid db_oid, Oid rel_oid, uint64 count)
{
	int			fd;
	uint64		cur = 0;
	uint8		seq_buf[8];

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, &cur);
	zap_put_le64(seq_buf, cur + count);
	if (!zap_local_pwrite_all(fd, seq_buf, sizeof(seq_buf), 8))
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: failed updating next_seq in local ZAP file: %m")));
	}
	zap_local_unlock_fd(fd);
	close(fd);

	return cur;
}

void
zap_local_put(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  const uint8 *val, Size vlen)
{
	int			fd;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, NULL);
	if (lseek(fd, 0, SEEK_END) < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: lseek(SEEK_END) failed: %m")));
	}
	zap_local_append_record(fd, ZAP_LOCAL_OP_PUT, key, klen, val, vlen);
	zap_local_unlock_fd(fd);
	close(fd);
}

void
zap_local_delete(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
				 const uint8 *key, Size klen)
{
	int			fd;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, NULL);
	if (lseek(fd, 0, SEEK_END) < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: lseek(SEEK_END) failed: %m")));
	}
	zap_local_append_record(fd, ZAP_LOCAL_OP_DEL, key, klen, NULL, 0);
	zap_local_unlock_fd(fd);
	close(fd);
}

bool
zap_local_get(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  uint8 **val_out, Size *vlen_out)
{
	int			fd;
	MemoryContext tmpcxt;
	ZapLocalEntry *entries = NULL;
	Size		count = 0;
	Size		lo;
	Size		hi;
	bool		found = false;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, false, false, NULL);
	if (fd < 0)
		return false;

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapLocalGet",
								   ALLOCSET_DEFAULT_SIZES);
	zap_local_load_entries(fd, tmpcxt, &entries, &count);
	zap_local_unlock_fd(fd);
	close(fd);

	lo = 0;
	hi = count;
	while (lo < hi)
	{
		Size		mid = lo + (hi - lo) / 2;
		int			cmp = zap_key_cmp(entries[mid].key, entries[mid].klen, key, klen);

		if (cmp == 0)
		{
			uint8	   *copy = (uint8 *) palloc(entries[mid].vlen > 0 ? entries[mid].vlen : 1);

			if (entries[mid].vlen > 0)
				memcpy(copy, entries[mid].val, entries[mid].vlen);
			*val_out = copy;
			*vlen_out = entries[mid].vlen;
			found = true;
			break;
		}
		else if (cmp < 0)
			lo = mid + 1;
		else
			hi = mid;
	}

	MemoryContextDelete(tmpcxt);
	return found;
}

void
zap_local_batch_commit(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
					   const ZapWriteOp *ops, Size nops)
{
	int			fd;
	Size		i;

	if (nops == 0)
		return;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, true, true, NULL);
	if (lseek(fd, 0, SEEK_END) < 0)
	{
		zap_local_unlock_fd(fd);
		close(fd);
		ereport(ERROR,
				(errcode_for_file_access(),
				 errmsg("zap_tam: lseek(SEEK_END) failed in batch_commit: %m")));
	}

	for (i = 0; i < nops; i++)
	{
		if (ops[i].is_delete)
			zap_local_append_record(fd, ZAP_LOCAL_OP_DEL,
									ops[i].key, ops[i].klen, NULL, 0);
		else
			zap_local_append_record(fd, ZAP_LOCAL_OP_PUT,
									ops[i].key, ops[i].klen,
									ops[i].val, ops[i].vlen);
	}

	zap_local_unlock_fd(fd);
	close(fd);
}

/*
 * Open an ordered local range iterator over [start_key, end_key) using
 * O(log N) binary search on the sorted live entry array.
 */
ZapLocalIter *
zap_local_iter_open(ZapLocalStore *store, Oid db_oid, Oid rel_oid,
					const uint8 *start_key, Size start_len,
					const uint8 *end_key, Size end_len)
{
	MemoryContext mcxt;
	MemoryContext oldcxt;
	ZapLocalIter *it;
	int			fd;

	mcxt = AllocSetContextCreate(CurrentMemoryContext,
								 "ZapLocalIter",
								 ALLOCSET_DEFAULT_SIZES);
	it = (ZapLocalIter *) MemoryContextAllocZero(mcxt, sizeof(ZapLocalIter));
	it->mcxt = mcxt;
	it->pos = -1;
	it->started = false;

	fd = zap_local_open_rel_fd(store, db_oid, rel_oid, false, false, NULL);
	if (fd < 0)
		return it;

	{
		ZapLocalEntry *all_entries = NULL;
		Size		all_count = 0;
		Size		lo = 0;
		Size		hi;
		Size		range_end;
		Size		matched;

		zap_local_load_entries(fd, mcxt, &all_entries, &all_count);
		zap_local_unlock_fd(fd);
		close(fd);

		if (all_count > 0)
		{
			/* Binary search lower bound >= start_key */
			if (start_key != NULL && start_len > 0)
			{
				lo = 0;
				hi = all_count;
				while (lo < hi)
				{
					Size		mid = lo + (hi - lo) / 2;

					if (zap_key_cmp(all_entries[mid].key, all_entries[mid].klen,
									start_key, start_len) < 0)
						lo = mid + 1;
					else
						hi = mid;
				}
			}

			/* Binary search upper bound < end_key */
			if (end_key != NULL && end_len > 0)
			{
				Size		ulo = lo;
				Size		uhi = all_count;

				while (ulo < uhi)
				{
					Size		mid = ulo + (uhi - ulo) / 2;

					if (zap_key_cmp(all_entries[mid].key, all_entries[mid].klen,
									end_key, end_len) < 0)
						ulo = mid + 1;
					else
						uhi = mid;
				}
				range_end = ulo;
			}
			else
			{
				range_end = all_count;
			}

			matched = (range_end > lo) ? (range_end - lo) : 0;
			if (matched > 0)
			{
				oldcxt = MemoryContextSwitchTo(mcxt);
				it->entries = (ZapLocalEntry *) palloc(sizeof(ZapLocalEntry) * matched);
				memcpy(it->entries, all_entries + lo, sizeof(ZapLocalEntry) * matched);
				it->count = matched;
				MemoryContextSwitchTo(oldcxt);
			}
			pfree(all_entries);
		}
	}

	return it;
}

Size
zap_local_scan_batch(ZapLocalIter *it,
					 bool backward,
					 ZapScanEntry *out_entries,
					 Size max_entries)
{
	Size		n = 0;

	if (it == NULL || it->count == 0 || max_entries == 0)
		return 0;

	if (!backward)
	{
		int64		next_pos = !it->started ? 0 : (it->pos + 1);

		it->started = true;
		if (next_pos >= (int64) it->count)
		{
			it->pos = (int64) it->count;
			return 0;
		}
		while (n < max_entries && next_pos < (int64) it->count)
		{
			out_entries[n].key = it->entries[next_pos].key;
			out_entries[n].klen = it->entries[next_pos].klen;
			out_entries[n].val = it->entries[next_pos].val;
			out_entries[n].vlen = it->entries[next_pos].vlen;
			it->pos = next_pos;
			next_pos++;
			n++;
		}
	}
	else
	{
		int64		next_pos = !it->started ? ((int64) it->count - 1) : (it->pos - 1);

		it->started = true;
		if (next_pos < 0)
		{
			it->pos = -1;
			return 0;
		}
		while (n < max_entries && next_pos >= 0)
		{
			out_entries[n].key = it->entries[next_pos].key;
			out_entries[n].klen = it->entries[next_pos].klen;
			out_entries[n].val = it->entries[next_pos].val;
			out_entries[n].vlen = it->entries[next_pos].vlen;
			it->pos = next_pos;
			next_pos--;
			n++;
		}
	}

	return n;
}

void
zap_local_iter_unconsume(ZapLocalIter *it, Size n_unused, bool was_backward)
{
	if (it == NULL || !it->started || n_unused == 0)
		return;

	if (!was_backward)
	{
		it->pos -= (int64) n_unused;
		if (it->pos < -1)
			it->pos = -1;
	}
	else
	{
		it->pos += (int64) n_unused;
		if (it->pos > (int64) it->count)
			it->pos = (int64) it->count;
	}
}

bool
zap_local_iter_next(ZapLocalIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
	ZapScanEntry entry;

	if (zap_local_scan_batch(it, false, &entry, 1) == 0)
		return false;

	*key_out = entry.key;
	*klen_out = entry.klen;
	*val_out = entry.val;
	*vlen_out = entry.vlen;
	return true;
}

bool
zap_local_iter_prev(ZapLocalIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
	ZapScanEntry entry;

	if (zap_local_scan_batch(it, true, &entry, 1) == 0)
		return false;

	*key_out = entry.key;
	*klen_out = entry.klen;
	*val_out = entry.val;
	*vlen_out = entry.vlen;
	return true;
}

void
zap_local_iter_rewind(ZapLocalIter *it)
{
	if (it == NULL)
		return;
	it->pos = -1;
	it->started = false;
}

void
zap_local_iter_close(ZapLocalIter *it)
{
	if (it == NULL)
		return;
	MemoryContextDelete(it->mcxt);
}

void
zap_local_notify_commit(ZapLocalStore *store, uint64 full_xid, uint64 lsn,
						bool quasar_enabled)
{
	char		log_path[MAXPGPATH];
	int			fd;
	uint8		rec[ZAP_COMMIT_LOG_REC_SIZE];

	if (!quasar_enabled)
		return;

	snprintf(log_path, sizeof(log_path), "%s/quasar_commit.zlog", store->base_dir);
	fd = open(log_path, O_CREAT | O_WRONLY | O_APPEND, 0600);
	if (fd < 0)
		return;

	if (zap_local_lock_fd(fd, true) == 0)
	{
		memcpy(rec, ZAP_COMMIT_LOG_MAGIC, 4);
		zap_put_le64(rec + 4, full_xid);
		zap_put_le64(rec + 12, lsn);
		zap_put_le32(rec + 20, 1);
		(void) zap_local_write_all(fd, rec, sizeof(rec));
		(void) fsync(fd);
		zap_local_unlock_fd(fd);
	}
	close(fd);
}
