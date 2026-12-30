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
 *   2. Legacy ZAP-HTTP compatibility frames (type 1=request, 2=response) for
 *      existing hanzoai/orm & hanzoai/iam clients during zero-downtime rollout
 *      (disableable via zap.allow_legacy_json=off / SQL_ZAP_DISABLE_JSON=true).
 *
 * Transport: each message is one length-prefixed frame — a 4-byte BIG-ENDIAN
 * length N followed by N frame bytes (never HTTP/1.x plaintext).
 *
 * Frame header (16 bytes):
 *   [0:4] "ZAP\0"  [4:6] version u16 LE  [6:8] flags u16 LE
 *   [8:12] rootOffset u32 LE (=16)  [12:16] size u32 LE (= frame length)
 *   type = flags >> 8.
 */
#ifndef ZAP_PROTOCOL_H
#define ZAP_PROTOCOL_H

#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#define ZAP_MAGIC        "ZAP\0"
#define ZAP_HEADER_SIZE  16
#define ZAP_ROOT_OFFSET  16

/* Legacy ZAP-HTTP compatibility frame types (flags >> 8) */
#define ZAP_FRAME_REQUEST  1
#define ZAP_FRAME_RESPONSE 2

/* Native Binary SQL ZAP opcodes (flags >> 8, zero HTTP, zero JSON) */
#define ZAP_OP_SQL_QUERY    0x10
#define ZAP_OP_SQL_EXEC     0x11
#define ZAP_OP_SQL_BEGIN    0x12
#define ZAP_OP_SQL_COMMIT   0x13
#define ZAP_OP_SQL_ROLLBACK 0x14
#define ZAP_OP_SQL_PING     0x15
#define ZAP_OP_SQL_RESP     0x1F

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

/* Legacy ZAP-HTTP request root object slots */
#define ZAP_REQ_METHOD   0
#define ZAP_REQ_TARGET   8
#define ZAP_REQ_PROTO    16
#define ZAP_REQ_HEADERS  24
#define ZAP_REQ_BODY     32
#define ZAP_REQ_TRAILER  40
#define ZAP_REQ_SLOTSIZE 48

/* Legacy ZAP-HTTP response root object slots */
#define ZAP_RESP_STATUS   0   /* u16 scalar */
#define ZAP_RESP_REASON   8
#define ZAP_RESP_PROTO    16
#define ZAP_RESP_HEADERS  24
#define ZAP_RESP_BODY     32
#define ZAP_RESP_TRAILER  40
#define ZAP_RESP_SLOTSIZE 48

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
static inline int zap_frame_root(const uint8_t *f, uint32_t flen, int want_type,
                                 uint32_t *root_out, uint32_t *size_out) {
    uint16_t type;
    if (zap_frame_header(f, flen, &type, root_out, size_out) < 0)
        return -1;
    if (type != (uint16_t)want_type)
        return -1;
    return 0;
}

/*
 * Read a text/bytes field at a root object slot, zero-copy. Returns a pointer
 * into f and sets *len_out, or NULL for a null/out-of-range field.
 */
static inline const uint8_t *zap_read_var(const uint8_t *f, uint32_t size,
                                          uint32_t root, int field_off,
                                          uint32_t *len_out) {
    uint32_t slot = root + field_off, rel, len, abs;

    if (slot + 8 > size) { *len_out = 0; return NULL; }
    rel = zap_rd_u32(f + slot);
    if (rel == 0) { *len_out = 0; return NULL; }
    len = zap_rd_u32(f + slot + 4);
    abs = slot + rel;
    if (abs < ZAP_HEADER_SIZE || abs + len > size) { *len_out = 0; return NULL; }

    *len_out = len;
    return f + abs;
}

static inline bool zap_is_native_sql_op(uint16_t type) {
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
