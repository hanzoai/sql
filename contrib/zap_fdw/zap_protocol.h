/*
 * zap_protocol.h — canonical binary ZAP wire codec for hanzo/sql.
 *
 * Implements two length-prefixed binary ZAP frame families over Pure-PQ mTLS 1.3
 * (MLKEM1024 + FIPS 204 ML-DSA):
 *
 *   1. Native Binary SQL ZAP opcodes (0x10..0x1F) — zero HTTP, zero JSON:
 *      ZAP_OP_SQL_QUERY    (0x10): parameterized SQL query -> binary typed columns + rows
 *      ZAP_OP_SQL_EXEC     (0x11): parameterized SQL DML/DDL -> binary affected row count
 *      ZAP_OP_SQL_BEGIN    (0x12): open transaction with binary isolation code
 *      ZAP_OP_SQL_COMMIT   (0x13): commit transaction (Quasar write-fenced)
 *      ZAP_OP_SQL_ROLLBACK (0x14): roll back transaction
 *      ZAP_OP_SQL_PING     (0x15): binary liveness/recovery probe
 *      ZAP_OP_SQL_RESP     (0x1F): binary SQL response frame
 *
 *   2. Pure Native Binary ZAP v2 operation frames (MsgTypeOpRequest 0x82 ->
 *      MsgTypeOpResponse 0x83, matching lux.network/zap + hanzoai/gateway/v2/edge)
 *      with compact binary KV headers (opt-in via zap.allow_legacy_json=on when
 *      not in strict PQ / restricted-worker mode). Legacy zap-proto/http frames
 *      (0x01/0x02) are rejected fail-closed.
 *
 * Transport: each message is one length-prefixed frame — a 4-byte BIG-ENDIAN
 * length N followed by N frame bytes (never HTTP/1.x plaintext).
 *
 * Frame header (16 bytes, little-endian):
 *   [0:4]   "ZAP\0"
 *   [4:6]   version    u16 LE (1 or 2)
 *   [6:8]   flags      u16 LE (msgType << 8)
 *   [8:12]  rootOffset u32 LE (= 16)
 *   [12:16] size       u32 LE (= frame length N)
 *
 * OpRequest (0x82) root object (64-byte fixed section):
 *   [0:1]   isAdmin     bool
 *   [4:8]   edgeFlags   u32 LE
 *   [8:16]  permissions i64 LE
 *   [16:24] opId        text  {relOffset u32 LE, len u32 LE} ("METHOD /path" or "/path")
 *   [24:32] tenantId    text  {relOffset u32 LE, len u32 LE}
 *   [32:40] userId      text  {relOffset u32 LE, len u32 LE}
 *   [40:48] streamId    text  {relOffset u32 LE, len u32 LE}
 *   [48:56] headers     bytes {relOffset u32 LE, len u32 LE} (compact binary KV list)
 *   [56:64] payload     bytes {relOffset u32 LE, len u32 LE} (request body)
 *
 * OpResponse (0x83) root object (24-byte fixed section):
 *   [0:4]   status      u32 LE
 *   [4:8]   edgeFlags   u32 LE
 *   [8:16]  headers     bytes {relOffset u32 LE, len u32 LE} (compact binary KV list)
 *   [16:24] payload     bytes {relOffset u32 LE, len u32 LE} (response body)
 *
 * Binary KV header list encoding (headers slot):
 *   [count u16 LE]([klen u16 LE][key bytes][vlen u16 LE][val bytes])*
 */
#ifndef ZAP_PROTOCOL_H
#define ZAP_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#define ZAP_MAGIC        "ZAP\0"
#define ZAP_HEADER_SIZE  16u
#define ZAP_ROOT_OFFSET  16u

#define ZAP_VERSION_1    1u
#define ZAP_VERSION_2    2u

/* Native Binary SQL ZAP opcodes (flags >> 8, zero HTTP, zero JSON) */
#define ZAP_OP_SQL_QUERY    0x10u
#define ZAP_OP_SQL_EXEC     0x11u
#define ZAP_OP_SQL_BEGIN    0x12u
#define ZAP_OP_SQL_COMMIT   0x13u
#define ZAP_OP_SQL_ROLLBACK 0x14u
#define ZAP_OP_SQL_PING     0x15u
#define ZAP_OP_SQL_RESP     0x1Fu

/* Pure Native Binary ZAP v2 operation message types (flags >> 8) */
#define ZAP_MSG_OP_REQUEST  0x82u
#define ZAP_MSG_OP_RESPONSE 0x83u

/* Native Binary SQL request flags */
#define ZAP_SQL_FLAG_READ_ONLY  0x00000001u
#define ZAP_SQL_ISO_SHIFT       1u
#define ZAP_SQL_ISO_MASK        0x07u
#define ZAP_SQL_ISO_READ_COMMITTED  0u
#define ZAP_SQL_ISO_REPEATABLE_READ 1u
#define ZAP_SQL_ISO_SERIALIZABLE    2u

/* Native Binary SQL request root object slots (32 bytes) */
#define ZAP_BIN_REQ_FLAGS       0   /* u32 LE */
#define ZAP_BIN_REQ_NARGS       4   /* u32 LE */
#define ZAP_BIN_REQ_SQL         8   /* {relOff u32, len u32} UTF-8 SQL */
#define ZAP_BIN_REQ_ARGS        16  /* {relOff u32, len u32} packed binary args */
#define ZAP_BIN_REQ_SEARCH_PATH 24  /* {relOff u32, len u32} optional search_path */
#define ZAP_BIN_REQ_SLOTSIZE    32

/* Native Binary SQL response root object slots (48 bytes) */
#define ZAP_BIN_RESP_STATUS     0   /* u32 LE (0=OK, 400/409/500=error) */
#define ZAP_BIN_RESP_NCOLS      4   /* u32 LE */
#define ZAP_BIN_RESP_ROWS       8   /* u64 LE (nrows / rows_affected / in_recovery) */
#define ZAP_BIN_RESP_SQLSTATE   16  /* {relOff u32, len u32} 5-char SQLSTATE or PG version */
#define ZAP_BIN_RESP_META       24  /* {relOff u32, len u32} column descriptors (OK) or error msg (err) */
#define ZAP_BIN_RESP_DATA       32  /* {relOff u32, len u32} packed binary rows */
#define ZAP_BIN_RESP_RESERVED   40  /* u64 LE reserved */
#define ZAP_BIN_RESP_SLOTSIZE   48

/* Pure Native Binary ZAP v2 OpRequest (0x82) root object field offsets */
#define ZAP_OP_REQ_IS_ADMIN     0u    /* bool (1) */
#define ZAP_OP_REQ_EDGE_FLAGS   4u    /* u32 LE */
#define ZAP_OP_REQ_PERMISSIONS  8u    /* i64 LE */
#define ZAP_OP_REQ_OP_ID        16u   /* text slot */
#define ZAP_OP_REQ_TENANT_ID    24u   /* text slot */
#define ZAP_OP_REQ_USER_ID      32u   /* text slot */
#define ZAP_OP_REQ_STREAM_ID    40u   /* text slot */
#define ZAP_OP_REQ_HEADERS      48u   /* bytes slot (binary KV list) */
#define ZAP_OP_REQ_PAYLOAD      56u   /* bytes slot (body) */
#define ZAP_OP_REQ_SLOTSIZE     64u

/* Pure Native Binary ZAP v2 OpResponse (0x83) root object field offsets */
#define ZAP_OP_RESP_STATUS      0u    /* u32 LE */
#define ZAP_OP_RESP_EDGE_FLAGS  4u    /* u32 LE */
#define ZAP_OP_RESP_HEADERS     8u    /* bytes slot (binary KV list) */
#define ZAP_OP_RESP_PAYLOAD     16u   /* bytes slot (body) */
#define ZAP_OP_RESP_SLOTSIZE    24u

/* little-endian scalars (frame body) */
static inline uint16_t zap_rd_u16(const uint8_t *b) {
    return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}
static inline uint32_t zap_rd_u32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static inline uint64_t zap_rd_u64(const uint8_t *b) {
    return (uint64_t)zap_rd_u32(b) | ((uint64_t)zap_rd_u32(b + 4) << 32);
}
static inline void zap_wr_u16(uint8_t *b, uint16_t v) {
    b[0] = v & 0xFF; b[1] = (v >> 8) & 0xFF;
}
static inline void zap_wr_u32(uint8_t *b, uint32_t v) {
    b[0] = v & 0xFF; b[1] = (v >> 8) & 0xFF;
    b[2] = (v >> 16) & 0xFF; b[3] = (v >> 24) & 0xFF;
}
static inline void zap_wr_u64(uint8_t *b, uint64_t v) {
    zap_wr_u32(b, (uint32_t)(v & 0xFFFFFFFFu));
    zap_wr_u32(b + 4, (uint32_t)(v >> 32));
}

/* big-endian length prefix (transport) */
static inline uint32_t zap_rd_u32be(const uint8_t *b) {
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}
static inline void zap_wr_u32be(uint8_t *b, uint32_t v) {
    b[0] = (v >> 24) & 0xFF; b[1] = (v >> 16) & 0xFF;
    b[2] = (v >> 8) & 0xFF; b[3] = v & 0xFF;
}

/* Detect raw HTTP/1.x prefix bytes so plaintext/HTTP probes are rejected immediately. */
static inline bool zap_looks_like_http(const uint8_t hdr[4]) {
    return (memcmp(hdr, "GET ", 4) == 0 ||
            memcmp(hdr, "POST", 4) == 0 ||
            memcmp(hdr, "PUT ", 4) == 0 ||
            memcmp(hdr, "HEAD", 4) == 0 ||
            memcmp(hdr, "DELE", 4) == 0 ||
            memcmp(hdr, "OPTI", 4) == 0 ||
            memcmp(hdr, "PATC", 4) == 0 ||
            memcmp(hdr, "HTTP", 4) == 0);
}

/*
 * Parse and validate a frame's 16-byte ZAP header, returning type, root, and size.
 * Returns 0 on success, -1 if the frame is malformed.
 */
static inline int zap_frame_header(const uint8_t *f, uint32_t flen,
                                   uint16_t *type_out, uint32_t *root_out,
                                   uint32_t *size_out) {
    uint16_t ver, type;
    uint32_t size, root;

    if (flen < ZAP_HEADER_SIZE)
        return -1;
    if (memcmp(f, ZAP_MAGIC, 4) != 0)
        return -1;
    ver = zap_rd_u16(f + 4);
    if (ver != 1 && ver != 2)
        return -1;
    size = zap_rd_u32(f + 12);
    if (size < ZAP_HEADER_SIZE || size > flen)
        return -1;
    type = zap_rd_u16(f + 6) >> 8;
    root = zap_rd_u32(f + 8);
    if (root < ZAP_HEADER_SIZE || root >= size)
        return -1;

    *type_out = type;
    *root_out = root;
    *size_out = size;
    return 0;
}

/*
 * Validate a frame's header and require want_type.
 * Returns 0 on success, -1 if the frame is malformed or not want_type.
 */
static inline int
zap_frame_root(const uint8_t *f, uint32_t flen, uint16_t want_type,
			   uint32_t *root_out, uint32_t *size_out)
{
	uint16_t	type;

	if (zap_frame_header(f, flen, &type, root_out, size_out) < 0)
		return -1;
	if (type != want_type)
		return -1;
	return 0;
}

/*
 * Read a text/bytes field at a root object slot, zero-copy and overflow-safe.
 * Returns a pointer into f and sets *len_out, or NULL for a null/out-of-range
 * field.
 */
static inline const uint8_t *
zap_read_var(const uint8_t *f, uint32_t size,
			 uint32_t root, uint32_t field_off,
			 uint32_t *len_out)
{
	uint32_t	slot,
				rel,
				len,
				abs;

	if (field_off > size || root > size - field_off)
	{
		*len_out = 0;
		return NULL;
	}
	slot = root + field_off;
	if (size - slot < 8u)
	{
		*len_out = 0;
		return NULL;
	}
	rel = zap_rd_u32(f + slot);
	if (rel == 0)
	{
		*len_out = 0;
		return NULL;
	}
	len = zap_rd_u32(f + slot + 4);
	if (rel > size - slot)
	{
		*len_out = 0;
		return NULL;
	}
	abs = slot + rel;
	if (abs < ZAP_HEADER_SIZE || len > size - abs)
	{
		*len_out = 0;
		return NULL;
	}

	*len_out = len;
	return f + abs;
}

/*
 * Validate a compact binary KV header list:
 *   [count u16 LE]([klen u16 LE][key][vlen u16 LE][val])*
 * Returns 0 on valid (or empty) headers, -1 if truncated/malformed.
 */
static inline int
zap_validate_headers(const uint8_t *hdr, uint32_t hdr_len)
{
	uint16_t	count,
				i;
	uint32_t	off;

	if (hdr == NULL || hdr_len == 0)
		return 0;
	if (hdr_len < 2u)
		return -1;
	count = zap_rd_u16(hdr);
	off = 2u;
	for (i = 0; i < count; i++)
	{
		uint32_t	klen,
					vlen;

		if (hdr_len - off < 2u)
			return -1;
		klen = zap_rd_u16(hdr + off);
		off += 2u;
		if (hdr_len - off < klen + 2u)
			return -1;
		off += klen;
		vlen = zap_rd_u16(hdr + off);
		off += 2u;
		if (hdr_len - off < vlen)
			return -1;
		off += vlen;
	}
	return 0;
}

/*
 * Extract the route path from an OpRequest opId ("METHOD /path?q" or "/path").
 * Strips any query/fragment suffix, requires a leading '/', and rejects paths
 * that do not fit in path_cap. Returns 0 on success, -1 if invalid.
 */
static inline int
zap_extract_op_path(const uint8_t *op_id, uint32_t op_id_len,
					char *path_out, size_t path_cap)
{
	uint32_t	i = 0,
				start,
				end,
				plen;

	if (path_out == NULL || path_cap < 2u)
		return -1;
	path_out[0] = '\0';
	if (op_id == NULL || op_id_len == 0)
		return -1;

	while (i < op_id_len && (op_id[i] == ' ' || op_id[i] == '\t'))
		i++;
	if (i >= op_id_len)
		return -1;

	start = i;
	if (op_id[start] != '/')
	{
		/* Expect "<METHOD> <TARGET>" */
		while (i < op_id_len && op_id[i] != ' ' && op_id[i] != '\t')
			i++;
		while (i < op_id_len && (op_id[i] == ' ' || op_id[i] == '\t'))
			i++;
		if (i >= op_id_len)
			return -1;
		start = i;
	}

	if (op_id[start] != '/')
		return -1;

	end = start;
	while (end < op_id_len &&
		   op_id[end] != '?' && op_id[end] != '#' &&
		   op_id[end] != ' ' && op_id[end] != '\t' &&
		   op_id[end] != '\r' && op_id[end] != '\n')
		end++;

	plen = end - start;
	if (plen == 0 || (size_t) plen >= path_cap)
		return -1;

	memcpy(path_out, op_id + start, plen);
	path_out[plen] = '\0';
	return 0;
}

static inline bool
zap_is_native_sql_op(uint16_t type)
{
	return type >= ZAP_OP_SQL_QUERY && type <= ZAP_OP_SQL_PING;
}

/*
 * Pure write-eligibility and DDL-deferral predicates shared by zap_listener.c,
 * zap_spi.c, zap_kv.c, and standalone C unit tests (test_standby.c).
 */
static inline bool zap_standby_is_fenced(bool default_ro,
                                         const char *default_ro_reset,
                                         const char *sync_standby_names) {
    if (default_ro)
        return true;
    if (default_ro_reset != NULL && strcmp(default_ro_reset, "on") == 0)
        return true;
    if (sync_standby_names != NULL && strstr(sync_standby_names, "hanzo_fenced") != NULL)
        return true;
    return false;
}

static inline bool zap_standby_can_write(bool in_recovery,
                                         bool in_tx,
                                         bool xact_ro,
                                         bool default_ro,
                                         const char *default_ro_reset,
                                         const char *sync_standby_names) {
    if (in_recovery)
        return false;
    if (zap_standby_is_fenced(default_ro, default_ro_reset, sync_standby_names))
        return false;
    if (in_tx && xact_ro)
        return false;
    return true;
}

static inline bool zap_standby_should_ensure_tables(bool legacy_json_allowed,
                                                    bool already_ensured,
                                                    bool in_recovery,
                                                    bool in_tx,
                                                    bool xact_ro,
                                                    bool default_ro,
                                                    const char *default_ro_reset,
                                                    const char *sync_standby_names) {
    if (!legacy_json_allowed || already_ensured)
        return false;
    return zap_standby_can_write(in_recovery, in_tx, xact_ro,
                                 default_ro, default_ro_reset, sync_standby_names);
}

#endif /* ZAP_PROTOCOL_H */
