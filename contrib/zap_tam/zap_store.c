/*-------------------------------------------------------------------------
 *
 * zap_store.c
 *	  Multi-mode ZapDB storage adapter for Hanzo SQL zap_tam.
 *
 *    Dispatches cleanly across three storage backends sharing one canonical
 *    25-byte big-endian SqlTupleKey + little-endian "ZPT2" tuple format:
 *
 *    1. Native UDS ZAP1 binary protocol over /run/hanzo/zapdb.sock
 *       ("ZAP\0" / ZAP1 opcodes: 301 GET, 302 PUT, 303 DELETE, 304 BATCH,
 *       305 COMMIT, and 64-row batched 306 SCAN via zap_store_scan_batch).
 *    2. Direct -DHAVE_LIBZAPDB (-lzapdb) C-ABI via zapdb.h
 *       (zapdb_open_endpoint(endpoint, ZAPDB_PROFILE_SQL_OLTP), ...).
 *    3. Portable embedded "ZPT2" local store fallback (zap_store_local.c)
 *       for standalone/CI regression runs when no daemon socket exists.
 *
 * Copyright (c) 2026, Hanzo AI, Inc.
 *
 * IDENTIFICATION
 *	  contrib/zap_tam/zap_store.c
 *
 *-------------------------------------------------------------------------
 */
#include "postgres.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#ifndef WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include "miscadmin.h"
#include "utils/memutils.h"

#include "zap_store.h"

#ifdef HAVE_LIBZAPDB
#include <zapdb.h>
#endif

typedef enum ZapBackendKind
{
	ZAP_BACKEND_LOCAL = 0,
	ZAP_BACKEND_UDS,
#ifdef HAVE_LIBZAPDB
	ZAP_BACKEND_LIBZAPDB
#endif
} ZapBackendKind;

struct ZapStore
{
	ZapBackendKind kind;
	ZapLocalStore *local;
#ifndef WIN32
	int			uds_fd;
	char		uds_path[MAXPGPATH];
#endif
#ifdef HAVE_LIBZAPDB
	zapdb_t    *db;
#endif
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
	MemoryContext batch_mcxt;
	ZapStore   *store;
	ZapLocalIter *local_iter;
	uint8		start_key[ZAP_TUPLE_KEY_LEN];
	Size		start_len;
	uint8		end_key[ZAP_TUPLE_KEY_LEN];
	Size		end_len;
	/* Cursor state for 64-row batched ZAP1 306 SCAN over UDS */
	uint8		cursor_key[ZAP_TUPLE_KEY_LEN];
	Size		cursor_klen;
	bool		cursor_valid;
	bool		eof;
	ZapScanEntry batch_items[ZAP_TAM_SCAN_BATCH];
	Size		batch_count;
#ifdef HAVE_LIBZAPDB
	zapdb_iter_t *lib_iter;
	ZapBufferedKV *mat_buf;
	Size		mat_len;
	Size		mat_cap;
	int64		mat_pos;
	bool		materialized;
#endif
};

static ZapStore *shared_store = NULL;
static char *shared_endpoint = NULL;

/* ------------------------------------------------------------------------
 * Native UDS ZAP\0 / ZAP1 binary wire client (/run/hanzo/zapdb.sock)
 * ------------------------------------------------------------------------
 */

#ifndef WIN32

static bool
zap_uds_write_all(int fd, const uint8 *buf, Size len)
{
	const uint8 *p = buf;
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
zap_uds_read_all(int fd, uint8 *buf, Size len)
{
	uint8	   *p = buf;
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

static int
zap_uds_connect_path(const char *sock_path)
{
	struct sockaddr_un addr;
	int			fd;

	if (sock_path == NULL || sock_path[0] == '\0')
		return -1;
	if (strlen(sock_path) >= sizeof(addr.sun_path))
		return -1;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strlcpy(addr.sun_path, sock_path, sizeof(addr.sun_path));

	while (connect(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0)
	{
		if (errno == EINTR)
			continue;
		close(fd);
		return -1;
	}

	return fd;
}

static void
zap_uds_ensure_connected(ZapStore *store)
{
	if (store->uds_fd >= 0)
		return;

	store->uds_fd = zap_uds_connect_path(store->uds_path);
	if (store->uds_fd < 0)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: could not connect to ZapDB UDS \"%s\": %m",
						store->uds_path)));
}

/*
 * Send one length-prefixed "ZAP\0" v1 request frame and receive the response
 * payload allocated in `resp_mcxt`.
 */
static void
zap_uds_rpc(ZapStore *store, uint16 opcode,
			const uint8 *req_body, Size req_len,
			MemoryContext resp_mcxt,
			uint8 **resp_body_out, Size *resp_len_out)
{
	uint8		prefix_and_hdr[4 + ZAP1_WIRE_HDR_SIZE];
	uint32		frame_size;
	uint8		resp_len_buf[4];
	uint32		resp_frame_len;
	uint8	   *resp_frame;
	uint16		resp_ver;
	uint32		resp_root;
	uint32		resp_size;

	if (req_len > ZAP1_MAX_FRAME_SIZE - ZAP1_WIRE_HDR_SIZE)
		ereport(ERROR,
				(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
				 errmsg("zap_tam: ZAP1 request exceeds maximum frame size")));

	zap_uds_ensure_connected(store);

	frame_size = (uint32) (ZAP1_WIRE_HDR_SIZE + req_len);
	zap_put_be32(prefix_and_hdr, frame_size);
	prefix_and_hdr[4] = ZAP1_WIRE_MAGIC_0;
	prefix_and_hdr[5] = ZAP1_WIRE_MAGIC_1;
	prefix_and_hdr[6] = ZAP1_WIRE_MAGIC_2;
	prefix_and_hdr[7] = ZAP1_WIRE_MAGIC_3;
	zap_put_le16(prefix_and_hdr + 8, ZAP1_WIRE_VERSION);
	zap_put_le16(prefix_and_hdr + 10, opcode);
	zap_put_le32(prefix_and_hdr + 12, ZAP1_WIRE_HDR_SIZE);
	zap_put_le32(prefix_and_hdr + 16, frame_size);

	if (!zap_uds_write_all(store->uds_fd, prefix_and_hdr, sizeof(prefix_and_hdr)) ||
		(req_len > 0 && !zap_uds_write_all(store->uds_fd, req_body, req_len)))
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 UDS write failed (opcode=%u): %m",
						(unsigned int) opcode)));
	}

	if (!zap_uds_read_all(store->uds_fd, resp_len_buf, sizeof(resp_len_buf)))
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 UDS read length failed (opcode=%u): %m",
						(unsigned int) opcode)));
	}

	resp_frame_len = zap_get_be32(resp_len_buf);
	if (resp_frame_len < ZAP1_WIRE_HDR_SIZE || resp_frame_len > ZAP1_MAX_FRAME_SIZE)
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: invalid ZAP1 response frame length %u",
						resp_frame_len)));
	}

	resp_frame = (uint8 *) MemoryContextAlloc(resp_mcxt, resp_frame_len);
	if (!zap_uds_read_all(store->uds_fd, resp_frame, resp_frame_len))
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 UDS read body failed (opcode=%u): %m",
						(unsigned int) opcode)));
	}

	if (resp_frame[0] != ZAP1_WIRE_MAGIC_0 ||
		resp_frame[1] != ZAP1_WIRE_MAGIC_1 ||
		resp_frame[2] != ZAP1_WIRE_MAGIC_2 ||
		resp_frame[3] != ZAP1_WIRE_MAGIC_3)
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: bad ZAP1 response magic")));

	resp_ver = zap_get_le16(resp_frame + 4);
	resp_root = zap_get_le32(resp_frame + 8);
	resp_size = zap_get_le32(resp_frame + 12);
	if (resp_ver != ZAP1_WIRE_VERSION ||
		resp_root < ZAP1_WIRE_HDR_SIZE ||
		resp_size < resp_root ||
		resp_size > resp_frame_len)
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: malformed ZAP1 response header")));

	*resp_body_out = resp_frame + resp_root;
	*resp_len_out = (Size) (resp_size - resp_root);
}

static bool
zap_uds_get(ZapStore *store, const uint8 *key, Size klen,
			uint8 **val_out, Size *vlen_out)
{
	uint8	   *req;
	uint8	   *resp = NULL;
	Size		resp_len = 0;
	uint32		status;
	uint32		found;
	uint32		vlen;
	MemoryContext tmpcxt;
	bool		result = false;

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapUdsGet",
								   ALLOCSET_SMALL_SIZES);
	req = (uint8 *) MemoryContextAlloc(tmpcxt, 4 + klen);
	zap_put_le32(req, (uint32) klen);
	memcpy(req + 4, key, klen);

	zap_uds_rpc(store, ZAP1_OP_GET, req, 4 + klen, tmpcxt, &resp, &resp_len);
	if (resp_len < 12)
	{
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: truncated ZAP1 GET response")));
	}

	status = zap_get_le32(resp);
	found = zap_get_le32(resp + 4);
	vlen = zap_get_le32(resp + 8);
	if (status != 0)
	{
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 GET failed with status %u", status)));
	}

	if (found != 0)
	{
		uint8	   *copy;

		if (resp_len < 12 + (Size) vlen)
		{
			MemoryContextDelete(tmpcxt);
			ereport(ERROR,
					(errcode(ERRCODE_PROTOCOL_VIOLATION),
					 errmsg("zap_tam: truncated ZAP1 GET value payload")));
		}
		copy = (uint8 *) palloc(vlen > 0 ? vlen : 1);
		if (vlen > 0)
			memcpy(copy, resp + 12, vlen);
		*val_out = copy;
		*vlen_out = (Size) vlen;
		result = true;
	}

	MemoryContextDelete(tmpcxt);
	return result;
}

static void
zap_uds_put(ZapStore *store, const uint8 *key, Size klen,
			const uint8 *val, Size vlen)
{
	MemoryContext tmpcxt;
	uint8	   *req;
	uint8	   *resp = NULL;
	Size		resp_len = 0;
	uint32		status;

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapUdsPut",
								   ALLOCSET_SMALL_SIZES);
	req = (uint8 *) MemoryContextAlloc(tmpcxt, 8 + klen + vlen);
	zap_put_le32(req, (uint32) klen);
	zap_put_le32(req + 4, (uint32) vlen);
	memcpy(req + 8, key, klen);
	if (vlen > 0)
		memcpy(req + 8 + klen, val, vlen);

	zap_uds_rpc(store, ZAP1_OP_PUT, req, 8 + klen + vlen, tmpcxt, &resp, &resp_len);
	if (resp_len < 4)
	{
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: truncated ZAP1 PUT response")));
	}
	status = zap_get_le32(resp);
	MemoryContextDelete(tmpcxt);
	if (status != 0)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 PUT failed with status %u", status)));
}

static void
zap_uds_delete(ZapStore *store, const uint8 *key, Size klen)
{
	MemoryContext tmpcxt;
	uint8	   *req;
	uint8	   *resp = NULL;
	Size		resp_len = 0;
	uint32		status;

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapUdsDel",
								   ALLOCSET_SMALL_SIZES);
	req = (uint8 *) MemoryContextAlloc(tmpcxt, 4 + klen);
	zap_put_le32(req, (uint32) klen);
	memcpy(req + 4, key, klen);

	zap_uds_rpc(store, ZAP1_OP_DELETE, req, 4 + klen, tmpcxt, &resp, &resp_len);
	if (resp_len < 4)
	{
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: truncated ZAP1 DELETE response")));
	}
	status = zap_get_le32(resp);
	MemoryContextDelete(tmpcxt);
	if (status != 0)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 DELETE failed with status %u", status)));
}

static void
zap_uds_batch_commit(ZapStore *store, const ZapWriteOp *ops, Size nops)
{
	MemoryContext tmpcxt;
	Size		req_len = 4;
	Size		i;
	uint8	   *req;
	uint8	   *p;
	uint8	   *resp = NULL;
	Size		resp_len = 0;
	uint32		status;

	if (nops == 0)
		return;

	for (i = 0; i < nops; i++)
		req_len += 9 + ops[i].klen + (ops[i].is_delete ? 0 : ops[i].vlen);

	tmpcxt = AllocSetContextCreate(CurrentMemoryContext,
								   "ZapUdsBatch",
								   ALLOCSET_DEFAULT_SIZES);
	req = (uint8 *) MemoryContextAlloc(tmpcxt, req_len);
	p = req;
	zap_put_le32(p, (uint32) nops);
	p += 4;

	for (i = 0; i < nops; i++)
	{
		Size		vlen = ops[i].is_delete ? 0 : ops[i].vlen;

		*p++ = ops[i].is_delete ? (uint8) 2 : (uint8) 1;
		zap_put_le32(p, (uint32) ops[i].klen);
		p += 4;
		zap_put_le32(p, (uint32) vlen);
		p += 4;
		memcpy(p, ops[i].key, ops[i].klen);
		p += ops[i].klen;
		if (vlen > 0)
		{
			memcpy(p, ops[i].val, vlen);
			p += vlen;
		}
	}

	zap_uds_rpc(store, ZAP1_OP_BATCH, req, req_len, tmpcxt, &resp, &resp_len);
	if (resp_len < 4)
	{
		MemoryContextDelete(tmpcxt);
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: truncated ZAP1 BATCH response")));
	}
	status = zap_get_le32(resp);
	MemoryContextDelete(tmpcxt);
	if (status != 0)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 BATCH failed with status %u", status)));
}

static void
zap_uds_notify_commit(ZapStore *store, uint64 full_xid, uint64 lsn)
{
	uint8		frame[4 + ZAP1_WIRE_HDR_SIZE + 16];
	uint32		frame_size = ZAP1_WIRE_HDR_SIZE + 16;
	uint8		resp_len_buf[4];
	uint32		resp_frame_len;
	uint8		discard[64];
	Size		rem;

	/* Never throw ERROR inside XACT_EVENT_COMMIT; best-effort with WARNING */
	if (store->uds_fd < 0)
	{
		store->uds_fd = zap_uds_connect_path(store->uds_path);
		if (store->uds_fd < 0)
		{
			elog(WARNING, "zap_tam: could not reconnect to ZapDB UDS \"%s\" for commit notification",
				 store->uds_path);
			return;
		}
	}

	zap_put_be32(frame, frame_size);
	frame[4] = ZAP1_WIRE_MAGIC_0;
	frame[5] = ZAP1_WIRE_MAGIC_1;
	frame[6] = ZAP1_WIRE_MAGIC_2;
	frame[7] = ZAP1_WIRE_MAGIC_3;
	zap_put_le16(frame + 8, ZAP1_WIRE_VERSION);
	zap_put_le16(frame + 10, ZAP1_OP_COMMIT);
	zap_put_le32(frame + 12, ZAP1_WIRE_HDR_SIZE);
	zap_put_le32(frame + 16, frame_size);
	zap_put_le64(frame + 20, full_xid);
	zap_put_le64(frame + 28, lsn);

	if (!zap_uds_write_all(store->uds_fd, frame, sizeof(frame)) ||
		!zap_uds_read_all(store->uds_fd, resp_len_buf, sizeof(resp_len_buf)))
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		elog(WARNING, "zap_tam: ZAP1 commit notification failed (xid=%llu, lsn=%llx)",
			 (unsigned long long) full_xid,
			 (unsigned long long) lsn);
		return;
	}

	resp_frame_len = zap_get_be32(resp_len_buf);
	if (resp_frame_len > ZAP1_MAX_FRAME_SIZE)
	{
		close(store->uds_fd);
		store->uds_fd = -1;
		return;
	}

	rem = (Size) resp_frame_len;
	while (rem > 0)
	{
		Size		chunk = Min(rem, sizeof(discard));

		if (!zap_uds_read_all(store->uds_fd, discard, chunk))
		{
			close(store->uds_fd);
			store->uds_fd = -1;
			break;
		}
		rem -= chunk;
	}
}

/*
 * Stage 2: 64-row batched ZAP1 306 SCAN over /run/hanzo/zapdb.sock.
 * Resets it->batch_mcxt before each refill so returned key/val pointers point
 * zero-copy into the response buffer with O(batch_size) bounded memory.
 */
static Size
zap_uds_scan_batch(ZapStoreIter *it,
				   bool backward,
				   ZapScanEntry *out_entries,
				   Size max_entries)
{
	Size		limit;
	uint32		flags = 0;
	const uint8 *req_start;
	Size		req_start_len;
	const uint8 *req_end;
	Size		req_end_len;
	Size		req_len;
	uint8	   *req;
	uint8	   *resp = NULL;
	Size		resp_len = 0;
	uint32		status;
	uint32		has_more;
	uint32		count;
	const uint8 *p;
	const uint8 *endp;
	Size		i;

	if (it->eof || max_entries == 0)
		return 0;

	limit = Min(max_entries, (Size) ZAP_TAM_SCAN_BATCH);

	if (backward)
		flags |= ZAP1_SCAN_FLAG_REVERSE;

	if (!backward)
	{
		if (it->cursor_valid)
		{
			flags |= ZAP1_SCAN_FLAG_EXCL_START;
			req_start = it->cursor_key;
			req_start_len = it->cursor_klen;
		}
		else
		{
			req_start = it->start_key;
			req_start_len = it->start_len;
		}
		req_end = it->end_key;
		req_end_len = it->end_len;
	}
	else
	{
		req_start = it->start_key;
		req_start_len = it->start_len;
		if (it->cursor_valid)
		{
			flags |= ZAP1_SCAN_FLAG_EXCL_START;
			req_end = it->cursor_key;
			req_end_len = it->cursor_klen;
		}
		else
		{
			req_end = it->end_key;
			req_end_len = it->end_len;
		}
	}

	MemoryContextReset(it->batch_mcxt);
	it->batch_count = 0;

	req_len = 16 + req_start_len + req_end_len;
	req = (uint8 *) MemoryContextAlloc(it->batch_mcxt, req_len);
	zap_put_le32(req, (uint32) limit);
	zap_put_le32(req + 4, flags);
	zap_put_le32(req + 8, (uint32) req_start_len);
	zap_put_le32(req + 12, (uint32) req_end_len);
	if (req_start_len > 0)
		memcpy(req + 16, req_start, req_start_len);
	if (req_end_len > 0)
		memcpy(req + 16 + req_start_len, req_end, req_end_len);

	zap_uds_rpc(it->store, ZAP1_OP_SCAN, req, req_len,
				it->batch_mcxt, &resp, &resp_len);

	if (resp_len < 12)
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: truncated ZAP1 306 SCAN response")));

	status = zap_get_le32(resp);
	has_more = zap_get_le32(resp + 4);
	count = zap_get_le32(resp + 8);
	if (status != 0)
		ereport(ERROR,
				(errcode(ERRCODE_IO_ERROR),
				 errmsg("zap_tam: ZAP1 306 SCAN failed with status %u", status)));

	if (count > limit)
		ereport(ERROR,
				(errcode(ERRCODE_PROTOCOL_VIOLATION),
				 errmsg("zap_tam: ZAP1 306 SCAN returned %u > limit %zu",
						count, limit)));

	p = resp + 12;
	endp = resp + resp_len;

	for (i = 0; i < (Size) count; i++)
	{
		uint32		klen;
		uint32		vlen;
		const uint8 *kptr;
		const uint8 *vptr;

		if ((Size) (endp - p) < 4)
			ereport(ERROR,
					(errcode(ERRCODE_PROTOCOL_VIOLATION),
					 errmsg("zap_tam: truncated ZAP1 SCAN key length")));
		klen = zap_get_le32(p);
		p += 4;
		if ((Size) (endp - p) < (Size) klen + 4)
			ereport(ERROR,
					(errcode(ERRCODE_PROTOCOL_VIOLATION),
					 errmsg("zap_tam: truncated ZAP1 SCAN key payload")));
		kptr = p;
		p += klen;

		vlen = zap_get_le32(p);
		p += 4;
		if ((Size) (endp - p) < (Size) vlen)
			ereport(ERROR,
					(errcode(ERRCODE_PROTOCOL_VIOLATION),
					 errmsg("zap_tam: truncated ZAP1 SCAN value payload")));
		vptr = p;
		p += vlen;

		it->batch_items[i].key = kptr;
		it->batch_items[i].klen = (Size) klen;
		it->batch_items[i].val = vptr;
		it->batch_items[i].vlen = (Size) vlen;
		out_entries[i] = it->batch_items[i];
	}

	it->batch_count = (Size) count;
	if (count > 0)
	{
		Size		last_klen = it->batch_items[count - 1].klen;

		if (last_klen <= ZAP_TUPLE_KEY_LEN)
		{
			memcpy(it->cursor_key, it->batch_items[count - 1].key, last_klen);
			it->cursor_klen = last_klen;
			it->cursor_valid = true;
		}
	}

	if (count == 0 || has_more == 0)
		it->eof = true;

	return (Size) count;
}

#endif							/* !WIN32 */

/* ------------------------------------------------------------------------
 * Endpoint resolution & shared lifecycle
 * ------------------------------------------------------------------------
 */

/*
 * Resolve the effective endpoint string from the zap_tam.endpoint GUC.
 *   - Explicit non-empty GUC value is used verbatim.
 *   - If /run/hanzo/zapdb.sock is a live Unix socket, prefers
 *     unix:///run/hanzo/zapdb.sock for native ZAP1 UDS batch IPC.
 *   - Otherwise resolves to <DataDir>/pg_zapdb for standalone/regress runs.
 */
static void
zap_resolve_endpoint(const char *configured, char *out, Size out_size)
{
	if (configured != NULL && configured[0] != '\0')
	{
		strlcpy(out, configured, out_size);
		return;
	}

#ifndef WIN32
	{
		struct stat st;

		if (stat(ZAP_DEFAULT_UDS_PATH, &st) == 0 && S_ISSOCK(st.st_mode))
		{
			strlcpy(out, ZAP_DEFAULT_UDS_ENDPOINT, out_size);
			return;
		}
	}
#endif

	snprintf(out, out_size, "%s/%s", DataDir, ZAP_DEFAULT_LOCAL_SUBDIR);
}

#ifdef HAVE_LIBZAPDB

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
	it->mat_cap = 64;
	it->mat_buf = (ZapBufferedKV *) palloc(sizeof(ZapBufferedKV) * it->mat_cap);
	it->mat_len = 0;

	while (it->lib_iter != NULL && zapdb_iter_next(it->lib_iter, &k, &kl, &v, &vl) > 0)
	{
		if (it->mat_len == it->mat_cap)
		{
			it->mat_cap *= 2;
			it->mat_buf = (ZapBufferedKV *) repalloc(it->mat_buf,
													 sizeof(ZapBufferedKV) * it->mat_cap);
		}
		it->mat_buf[it->mat_len].key = (uint8 *) palloc(kl);
		memcpy(it->mat_buf[it->mat_len].key, k, kl);
		it->mat_buf[it->mat_len].klen = (Size) kl;
		it->mat_buf[it->mat_len].val = (uint8 *) palloc(vl > 0 ? vl : 1);
		if (vl > 0)
			memcpy(it->mat_buf[it->mat_len].val, v, vl);
		it->mat_buf[it->mat_len].vlen = (Size) vl;
		it->mat_len++;
	}

	if (it->lib_iter != NULL)
	{
		zapdb_iter_close(it->lib_iter);
		it->lib_iter = NULL;
	}
	it->mat_pos = (int64) it->mat_len;
	it->materialized = true;
	MemoryContextSwitchTo(oldcxt);
}

#endif							/* HAVE_LIBZAPDB */

ZapStore *
zap_store_get_shared(const char *endpoint)
{
	char		resolved[MAXPGPATH];
	ZapStore   *store;

	zap_resolve_endpoint(endpoint, resolved, sizeof(resolved));

	if (shared_store != NULL &&
		shared_endpoint != NULL &&
		strcmp(shared_endpoint, resolved) == 0)
		return shared_store;

	zap_store_close_shared();

	store = (ZapStore *) MemoryContextAllocZero(TopMemoryContext, sizeof(ZapStore));
#ifndef WIN32
	store->uds_fd = -1;
#endif

#ifndef WIN32
	if (strncmp(resolved, "unix://", 7) == 0)
	{
		const char *sock_path = resolved + 7;
		int			fd = zap_uds_connect_path(sock_path);

		if (fd >= 0)
		{
			store->kind = ZAP_BACKEND_UDS;
			store->uds_fd = fd;
			strlcpy(store->uds_path, sock_path, sizeof(store->uds_path));
			shared_store = store;
			shared_endpoint = MemoryContextStrdup(TopMemoryContext, resolved);
			return shared_store;
		}
	}
#endif

#ifdef HAVE_LIBZAPDB
	{
		zapdb_t    *db = zapdb_open_endpoint(resolved, ZAPDB_PROFILE_SQL_OLTP);

		if (db == NULL)
		{
			pfree(store);
			ereport(ERROR,
					(errcode(ERRCODE_IO_ERROR),
					 errmsg("zap_tam: zapdb_open_endpoint(\"%s\", ZAPDB_PROFILE_SQL_OLTP) failed",
							resolved)));
		}
		store->kind = ZAP_BACKEND_LIBZAPDB;
		store->db = db;
	}
#else
	store->kind = ZAP_BACKEND_LOCAL;
	store->local = zap_local_open(resolved);
#endif

	shared_store = store;
	shared_endpoint = MemoryContextStrdup(TopMemoryContext, resolved);
	return shared_store;
}

void
zap_store_close_shared(void)
{
	if (shared_store != NULL)
	{
		switch (shared_store->kind)
		{
			case ZAP_BACKEND_LOCAL:
				if (shared_store->local != NULL)
					zap_local_close(shared_store->local);
				break;

			case ZAP_BACKEND_UDS:
#ifndef WIN32
				if (shared_store->uds_fd >= 0)
					close(shared_store->uds_fd);
#endif
				break;

#ifdef HAVE_LIBZAPDB
			case ZAP_BACKEND_LIBZAPDB:
				if (shared_store->db != NULL)
					zapdb_close(shared_store->db);
				break;
#endif
		}
		pfree(shared_store);
		shared_store = NULL;
	}
	if (shared_endpoint != NULL)
	{
		pfree(shared_endpoint);
		shared_endpoint = NULL;
	}
}

/* ------------------------------------------------------------------------
 * Relation-level & KV operations
 * ------------------------------------------------------------------------
 */

void
zap_store_init_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
	if (store->kind == ZAP_BACKEND_LOCAL)
	{
		zap_local_init_rel(store->local, db_oid, rel_oid);
		return;
	}

	{
		uint8		meta_key[ZAP_REL_PREFIX_LEN];
		uint8		seq_buf[8];

		zap_encode_meta_key(meta_key, db_oid, rel_oid);
		zap_put_le64(seq_buf, 0);
		zap_store_put(store, db_oid, rel_oid,
					  meta_key, sizeof(meta_key),
					  seq_buf, sizeof(seq_buf));
	}
}

void
zap_store_truncate_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8		seq_buf[8];
	ZapStoreIter *it;
	ZapScanEntry batch[ZAP_TAM_SCAN_BATCH];
	ZapWriteOp *ops = NULL;
	Size		nops = 0;
	Size		cap = 0;
	Size		got;
	Size		i;

	if (store->kind == ZAP_BACKEND_LOCAL)
	{
		zap_local_truncate_rel(store->local, db_oid, rel_oid);
		return;
	}

	zap_encode_rel_prefix(start_key, db_oid, rel_oid);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zap_store_iter_open(store, db_oid, rel_oid,
							 start_key, sizeof(start_key),
							 end_key, sizeof(end_key));
	while ((got = zap_store_scan_batch(it, false, batch, ZAP_TAM_SCAN_BATCH)) > 0)
	{
		for (i = 0; i < got; i++)
		{
			if (batch[i].klen == ZAP_TUPLE_KEY_LEN &&
				memcmp(batch[i].key, start_key, ZAP_REL_PREFIX_LEN) == 0)
			{
				if (nops == cap)
				{
					cap = (cap == 0) ? 64 : cap * 2;
					if (ops == NULL)
						ops = (ZapWriteOp *) palloc(sizeof(ZapWriteOp) * cap);
					else
						ops = (ZapWriteOp *) repalloc(ops, sizeof(ZapWriteOp) * cap);
				}
				ops[nops].is_delete = true;
				memcpy(ops[nops].key, batch[i].key, ZAP_TUPLE_KEY_LEN);
				ops[nops].klen = ZAP_TUPLE_KEY_LEN;
				ops[nops].val = NULL;
				ops[nops].vlen = 0;
				nops++;
			}
		}
	}
	zap_store_iter_close(it);

	if (nops > 0)
	{
		zap_store_batch_commit(store, db_oid, rel_oid, ops, nops);
		pfree(ops);
	}

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	zap_put_le64(seq_buf, 0);
	zap_store_put(store, db_oid, rel_oid,
				  meta_key, sizeof(meta_key),
				  seq_buf, sizeof(seq_buf));
}

void
zap_store_copy_rel(ZapStore *store,
				   Oid src_db, Oid src_rel,
				   Oid dst_db, Oid dst_rel)
{
	uint8		start_key[ZAP_REL_PREFIX_LEN];
	uint8		end_key[ZAP_REL_PREFIX_LEN];
	uint8		src_meta[ZAP_REL_PREFIX_LEN];
	uint8		dst_meta[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	Size		meta_len = 0;
	ZapStoreIter *it;
	ZapScanEntry batch[ZAP_TAM_SCAN_BATCH];
	ZapWriteOp	ops[ZAP_TAM_SCAN_BATCH];
	Size		got;
	Size		i;

	if (store->kind == ZAP_BACKEND_LOCAL)
	{
		zap_local_copy_rel(store->local, src_db, src_rel, dst_db, dst_rel);
		return;
	}

	zap_encode_rel_prefix(start_key, src_db, src_rel);
	zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);

	it = zap_store_iter_open(store, src_db, src_rel,
							 start_key, sizeof(start_key),
							 end_key, sizeof(end_key));
	while ((got = zap_store_scan_batch(it, false, batch, ZAP_TAM_SCAN_BATCH)) > 0)
	{
		Size		nops = 0;

		for (i = 0; i < got; i++)
		{
			if (batch[i].klen == ZAP_TUPLE_KEY_LEN &&
				memcmp(batch[i].key, start_key, ZAP_REL_PREFIX_LEN) == 0)
			{
				ops[nops].is_delete = false;
				memcpy(ops[nops].key, batch[i].key, ZAP_TUPLE_KEY_LEN);
				zap_put_be32(ops[nops].key + 1, (uint32) dst_db);
				zap_put_be32(ops[nops].key + 5, (uint32) dst_rel);
				ops[nops].klen = ZAP_TUPLE_KEY_LEN;
				ops[nops].val = batch[i].val;
				ops[nops].vlen = batch[i].vlen;
				nops++;
			}
		}
		if (nops > 0)
			zap_store_batch_commit(store, dst_db, dst_rel, ops, nops);
	}
	zap_store_iter_close(it);

	zap_encode_meta_key(src_meta, src_db, src_rel);
	zap_encode_meta_key(dst_meta, dst_db, dst_rel);
	if (zap_store_get(store, src_db, src_rel, src_meta, sizeof(src_meta),
					  &meta_val, &meta_len))
	{
		zap_store_put(store, dst_db, dst_rel, dst_meta, sizeof(dst_meta),
					  meta_val, meta_len);
		pfree(meta_val);
	}
	else
	{
		uint8		zero_seq[8];

		zap_put_le64(zero_seq, 0);
		zap_store_put(store, dst_db, dst_rel, dst_meta, sizeof(dst_meta),
					  zero_seq, sizeof(zero_seq));
	}
}

void
zap_store_compact_rel(ZapStore *store, Oid db_oid, Oid rel_oid)
{
	if (store->kind == ZAP_BACKEND_LOCAL)
		zap_local_compact_rel(store->local, db_oid, rel_oid);
}

void
zap_store_rel_stats(ZapStore *store, Oid db_oid, Oid rel_oid,
					uint64 *bytes_out, uint64 *entries_out,
					uint64 *next_seq_out)
{
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	Size		meta_len = 0;
	uint64		bytes = 0;
	uint64		entries = 0;
	uint64		next_seq = 0;

	if (store->kind == ZAP_BACKEND_LOCAL)
	{
		zap_local_rel_stats(store->local, db_oid, rel_oid,
							bytes_out, entries_out, next_seq_out);
		return;
	}

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	if (zap_store_get(store, db_oid, rel_oid, meta_key, sizeof(meta_key),
					  &meta_val, &meta_len))
	{
		if (meta_len >= 8)
			next_seq = zap_get_le64(meta_val);
		pfree(meta_val);
	}

	if (bytes_out != NULL || entries_out != NULL)
	{
		uint8		start_key[ZAP_REL_PREFIX_LEN];
		uint8		end_key[ZAP_REL_PREFIX_LEN];
		ZapStoreIter *it;
		ZapScanEntry batch[ZAP_TAM_SCAN_BATCH];
		Size		got;
		Size		i;

		zap_encode_rel_prefix(start_key, db_oid, rel_oid);
		zap_prefix_upper_bound(start_key, sizeof(start_key), end_key);
		it = zap_store_iter_open(store, db_oid, rel_oid,
								 start_key, sizeof(start_key),
								 end_key, sizeof(end_key));
		while ((got = zap_store_scan_batch(it, false, batch, ZAP_TAM_SCAN_BATCH)) > 0)
		{
			for (i = 0; i < got; i++)
			{
				if (batch[i].klen >= ZAP_REL_PREFIX_LEN &&
					memcmp(batch[i].key, start_key, ZAP_REL_PREFIX_LEN) == 0)
				{
					entries++;
					bytes += (uint64) batch[i].klen + (uint64) batch[i].vlen;
				}
			}
		}
		zap_store_iter_close(it);
	}

	if (bytes_out != NULL)
		*bytes_out = bytes;
	if (entries_out != NULL)
		*entries_out = entries;
	if (next_seq_out != NULL)
		*next_seq_out = next_seq;
}

uint64
zap_store_alloc_tids(ZapStore *store, Oid db_oid, Oid rel_oid, uint64 count)
{
	uint8		meta_key[ZAP_REL_PREFIX_LEN];
	uint8	   *meta_val = NULL;
	Size		meta_len = 0;
	uint64		cur = 0;
	uint8		next_buf[8];

	if (store->kind == ZAP_BACKEND_LOCAL)
		return zap_local_alloc_tids(store->local, db_oid, rel_oid, count);

	zap_encode_meta_key(meta_key, db_oid, rel_oid);
	if (zap_store_get(store, db_oid, rel_oid, meta_key, sizeof(meta_key),
					  &meta_val, &meta_len))
	{
		if (meta_len >= 8)
			cur = zap_get_le64(meta_val);
		pfree(meta_val);
	}
	zap_put_le64(next_buf, cur + count);
	zap_store_put(store, db_oid, rel_oid, meta_key, sizeof(meta_key),
				  next_buf, sizeof(next_buf));
	return cur;
}

void
zap_store_put(ZapStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  const uint8 *val, Size vlen)
{
	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_put(store->local, db_oid, rel_oid, key, klen, val, vlen);
			break;

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			zap_uds_put(store, key, klen, val, vlen);
#endif
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			if (zapdb_put(store->db, key, (size_t) klen, val, (size_t) vlen) != 0)
				elog(ERROR, "zap_tam: zapdb_put failed");
			break;
#endif
	}
}

void
zap_store_delete(ZapStore *store, Oid db_oid, Oid rel_oid,
				 const uint8 *key, Size klen)
{
	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_delete(store->local, db_oid, rel_oid, key, klen);
			break;

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			zap_uds_delete(store, key, klen);
#endif
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			if (zapdb_delete(store->db, key, (size_t) klen) != 0)
				elog(ERROR, "zap_tam: zapdb_delete failed");
			break;
#endif
	}
}

bool
zap_store_get(ZapStore *store, Oid db_oid, Oid rel_oid,
			  const uint8 *key, Size klen,
			  uint8 **val_out, Size *vlen_out)
{
	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			return zap_local_get(store->local, db_oid, rel_oid,
								 key, klen, val_out, vlen_out);

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			return zap_uds_get(store, key, klen, val_out, vlen_out);
#else
			return false;
#endif

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			{
				uint8	   *raw = NULL;
				size_t		raw_len = 0;
				uint8	   *copy;

				if (zapdb_get(store->db, key, (size_t) klen, &raw, &raw_len) != 0 ||
					raw == NULL)
					return false;

				copy = (uint8 *) palloc(raw_len > 0 ? raw_len : 1);
				if (raw_len > 0)
					memcpy(copy, raw, raw_len);
				zapdb_free(raw);

				*val_out = copy;
				*vlen_out = (Size) raw_len;
				return true;
			}
#endif
	}
	return false;
}

void
zap_store_batch_commit(ZapStore *store, Oid db_oid, Oid rel_oid,
					   const ZapWriteOp *ops, Size nops)
{
	if (nops == 0)
		return;

	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_batch_commit(store->local, db_oid, rel_oid, ops, nops);
			break;

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			zap_uds_batch_commit(store, ops, nops);
#endif
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			{
				zapdb_batch_t *batch;
				Size		i;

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
				break;
			}
#endif
	}
}

/* ------------------------------------------------------------------------
 * Ordered range scan iterator with 64-row batched prefetch
 * ------------------------------------------------------------------------
 */

ZapStoreIter *
zap_store_iter_open(ZapStore *store, Oid db_oid, Oid rel_oid,
					const uint8 *start_key, Size start_len,
					const uint8 *end_key, Size end_len)
{
	MemoryContext mcxt;
	ZapStoreIter *it;

	mcxt = AllocSetContextCreate(CurrentMemoryContext,
								 "ZapStoreIter",
								 ALLOCSET_DEFAULT_SIZES);
	it = (ZapStoreIter *) MemoryContextAllocZero(mcxt, sizeof(ZapStoreIter));
	it->mcxt = mcxt;
	it->batch_mcxt = AllocSetContextCreate(mcxt,
										   "ZapStoreIterBatch",
										   ALLOCSET_DEFAULT_SIZES);
	it->store = store;

	if (start_key != NULL && start_len > 0)
	{
		Assert(start_len <= ZAP_TUPLE_KEY_LEN);
		memcpy(it->start_key, start_key, start_len);
		it->start_len = start_len;
	}
	if (end_key != NULL && end_len > 0)
	{
		Assert(end_len <= ZAP_TUPLE_KEY_LEN);
		memcpy(it->end_key, end_key, end_len);
		it->end_len = end_len;
	}

	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			it->local_iter = zap_local_iter_open(store->local, db_oid, rel_oid,
												 start_key, start_len,
												 end_key, end_len);
			break;

		case ZAP_BACKEND_UDS:
			/* Lazy 64-row ZAP1 306 SCAN prefetch on first zap_store_scan_batch */
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			it->lib_iter = zapdb_iter_range(store->db,
											it->start_key, (size_t) it->start_len,
											it->end_key, (size_t) it->end_len);
			break;
#endif
	}

	return it;
}

Size
zap_store_scan_batch(ZapStoreIter *it,
					 bool backward,
					 ZapScanEntry *out_entries,
					 Size max_entries)
{
	if (it == NULL || max_entries == 0)
		return 0;

	switch (it->store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			return zap_local_scan_batch(it->local_iter, backward,
										out_entries, max_entries);

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			return zap_uds_scan_batch(it, backward, out_entries, max_entries);
#else
			return 0;
#endif

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			{
				Size		limit = Min(max_entries, (Size) ZAP_TAM_SCAN_BATCH);
				Size		n = 0;

				if (backward)
				{
					if (!it->materialized)
						zap_lib_materialize_iter(it);

					while (n < limit && it->mat_pos > 0)
					{
						it->mat_pos--;
						out_entries[n].key = it->mat_buf[it->mat_pos].key;
						out_entries[n].klen = it->mat_buf[it->mat_pos].klen;
						out_entries[n].val = it->mat_buf[it->mat_pos].val;
						out_entries[n].vlen = it->mat_buf[it->mat_pos].vlen;
						n++;
					}
					return n;
				}

				if (it->materialized)
				{
					while (n < limit && it->mat_pos + 1 < (int64) it->mat_len)
					{
						it->mat_pos++;
						out_entries[n].key = it->mat_buf[it->mat_pos].key;
						out_entries[n].klen = it->mat_buf[it->mat_pos].klen;
						out_entries[n].val = it->mat_buf[it->mat_pos].val;
						out_entries[n].vlen = it->mat_buf[it->mat_pos].vlen;
						n++;
					}
					return n;
				}

				if (it->lib_iter == NULL)
					return 0;

				MemoryContextReset(it->batch_mcxt);
				while (n < limit)
				{
					const uint8 *k;
					size_t		kl;
					const uint8 *v;
					size_t		vl;
					uint8	   *kcopy;
					uint8	   *vcopy;

					if (zapdb_iter_next(it->lib_iter, &k, &kl, &v, &vl) <= 0)
						break;

					kcopy = (uint8 *) MemoryContextAlloc(it->batch_mcxt, kl > 0 ? kl : 1);
					if (kl > 0)
						memcpy(kcopy, k, kl);
					vcopy = (uint8 *) MemoryContextAlloc(it->batch_mcxt, vl > 0 ? vl : 1);
					if (vl > 0)
						memcpy(vcopy, v, vl);

					out_entries[n].key = kcopy;
					out_entries[n].klen = (Size) kl;
					out_entries[n].val = vcopy;
					out_entries[n].vlen = (Size) vl;
					n++;
				}
				return n;
			}
#endif
	}

	return 0;
}

void
zap_store_iter_unconsume(ZapStoreIter *it, Size n_unused, bool was_backward)
{
	if (it == NULL)
		return;

	switch (it->store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_iter_unconsume(it->local_iter, n_unused, was_backward);
			break;

		case ZAP_BACKEND_UDS:
			if (n_unused > 0)
			{
				if (n_unused < it->batch_count)
				{
					Size		last_idx = it->batch_count - n_unused - 1;
					Size		last_klen = it->batch_items[last_idx].klen;

					if (last_klen <= ZAP_TUPLE_KEY_LEN)
					{
						memcpy(it->cursor_key, it->batch_items[last_idx].key, last_klen);
						it->cursor_klen = last_klen;
						it->cursor_valid = true;
					}
				}
				else
				{
					it->cursor_valid = false;
				}
			}
			it->eof = false;
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			if (it->materialized)
			{
				if (!was_backward)
				{
					it->mat_pos -= (int64) n_unused;
					if (it->mat_pos < -1)
						it->mat_pos = -1;
				}
				else
				{
					it->mat_pos += (int64) n_unused;
					if (it->mat_pos > (int64) it->mat_len)
						it->mat_pos = (int64) it->mat_len;
				}
			}
			break;
#endif
	}
}

bool
zap_store_iter_next(ZapStoreIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
	ZapScanEntry entry;

	if (zap_store_scan_batch(it, false, &entry, 1) == 0)
		return false;

	*key_out = entry.key;
	*klen_out = entry.klen;
	*val_out = entry.val;
	*vlen_out = entry.vlen;
	return true;
}

bool
zap_store_iter_prev(ZapStoreIter *it,
					const uint8 **key_out, Size *klen_out,
					const uint8 **val_out, Size *vlen_out)
{
	ZapScanEntry entry;

	if (zap_store_scan_batch(it, true, &entry, 1) == 0)
		return false;

	*key_out = entry.key;
	*klen_out = entry.klen;
	*val_out = entry.val;
	*vlen_out = entry.vlen;
	return true;
}

void
zap_store_iter_rewind(ZapStoreIter *it)
{
	if (it == NULL)
		return;

	it->cursor_valid = false;
	it->cursor_klen = 0;
	it->eof = false;
	it->batch_count = 0;
	MemoryContextReset(it->batch_mcxt);

	switch (it->store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_iter_rewind(it->local_iter);
			break;

		case ZAP_BACKEND_UDS:
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			if (it->materialized)
			{
				it->mat_pos = -1;
			}
			else
			{
				if (it->lib_iter != NULL)
					zapdb_iter_close(it->lib_iter);
				it->lib_iter = zapdb_iter_range(it->store->db,
												it->start_key, (size_t) it->start_len,
												it->end_key, (size_t) it->end_len);
			}
			break;
#endif
	}
}

void
zap_store_iter_close(ZapStoreIter *it)
{
	if (it == NULL)
		return;

	if (it->local_iter != NULL)
	{
		zap_local_iter_close(it->local_iter);
		it->local_iter = NULL;
	}

#ifdef HAVE_LIBZAPDB
	if (it->lib_iter != NULL)
	{
		zapdb_iter_close(it->lib_iter);
		it->lib_iter = NULL;
	}
#endif

	MemoryContextDelete(it->mcxt);
}

void
zap_wal_notify_commit(ZapStore *store, uint64 full_xid, uint64 lsn,
					  bool quasar_enabled)
{
	if (store == NULL || !quasar_enabled)
		return;

	switch (store->kind)
	{
		case ZAP_BACKEND_LOCAL:
			zap_local_notify_commit(store->local, full_xid, lsn, quasar_enabled);
			break;

		case ZAP_BACKEND_UDS:
#ifndef WIN32
			zap_uds_notify_commit(store, full_xid, lsn);
#endif
			break;

#ifdef HAVE_LIBZAPDB
		case ZAP_BACKEND_LIBZAPDB:
			if (zapdb_notify_commit(store->db, full_xid, lsn) != 0)
				elog(WARNING, "zap_tam: zapdb_notify_commit(xid=%llu, lsn=%llx) returned non-zero",
					 (unsigned long long) full_xid,
					 (unsigned long long) lsn);
			break;
#endif
	}
}
