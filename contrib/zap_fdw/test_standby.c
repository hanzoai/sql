/*
 * test_standby.c — unit tests for zap_fdw hot-standby, read-only fencing, and
 * standby-to-primary promotion DDL-deferral predicates in zap_protocol.h.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "zap_protocol.h"

static void
test_hot_standby_blocks_ddl_and_writes(void)
{
    /* Hot standby: RecoveryInProgress() == true, even with read_only=off */
    assert(!zap_standby_can_write(true, false, false, false, "off", ""));
    assert(!zap_standby_can_write(true, true, true, false, "off", ""));
    assert(!zap_standby_should_ensure_tables(true, false, true, false, false, false, "off", ""));
    assert(!zap_standby_should_ensure_tables(true, false, true, true, true, false, "off", ""));
}

static void
test_read_only_and_fenced_primary_blocks_ddl(void)
{
    /* Demoted primary via default_transaction_read_only=on (GUC bool or reset string) */
    assert(zap_standby_is_fenced(true, "off", ""));
    assert(zap_standby_is_fenced(false, "on", ""));
    assert(!zap_standby_can_write(false, false, false, true, "off", ""));
    assert(!zap_standby_can_write(false, false, false, false, "on", ""));
    assert(!zap_standby_should_ensure_tables(true, false, false, false, false, true, "off", ""));
    assert(!zap_standby_should_ensure_tables(true, false, false, false, false, false, "on", ""));

    /* Fenced primary via synchronous_standby_names='FIRST 1 (hanzo_fenced)' */
    assert(zap_standby_is_fenced(false, "off", "FIRST 1 (hanzo_fenced)"));
    assert(!zap_standby_can_write(false, false, false, false, "off", "FIRST 1 (hanzo_fenced)"));
    assert(!zap_standby_should_ensure_tables(true, false, false, false, false, false, "off", "FIRST 1 (hanzo_fenced)"));

    /* Explicit read-only transaction on an otherwise writable primary */
    assert(!zap_standby_can_write(false, true, true, false, "off", ""));
    assert(!zap_standby_should_ensure_tables(true, false, false, true, true, false, "off", ""));
}

static void
test_standby_to_primary_promotion_lazy_provisioning(void)
{
    bool tables_ensured = false;

    /* 1. Startup on hot standby: skip DDL cleanly, keep tables_ensured=false */
    assert(!zap_standby_should_ensure_tables(true, tables_ensured, true, false, true, false, "off", ""));

    /* 2. Promoted, but still read-only fenced until sqlha lifts default_transaction_read_only */
    assert(!zap_standby_should_ensure_tables(true, tables_ensured, false, false, true, false, "on", ""));

    /* 3. Promoted and unfenced, outside a transaction (stale XactReadOnly=true from prior standby tx):
     *    MUST allow lazy provisioning on first writable request! */
    assert(zap_standby_can_write(false, false, true, false, "off", ""));
    assert(zap_standby_should_ensure_tables(true, tables_ensured, false, false, true, false, "off", ""));

    /* 4. Once provisioned, never re-run DDL on subsequent requests */
    tables_ensured = true;
    assert(!zap_standby_should_ensure_tables(true, tables_ensured, false, false, false, false, "off", ""));

    /* 5. Strict Pure-PQ mode (legacy_json_allowed=false): never run legacy _entities DDL */
    assert(!zap_standby_should_ensure_tables(false, false, false, false, false, false, "off", ""));
}

static void
test_binary_ping_header(void)
{
    uint8_t frame[ZAP_HEADER_SIZE + ZAP_BIN_REQ_SLOTSIZE];
    uint16_t type = 0;
    uint32_t root = 0, size = 0;

    memset(frame, 0, sizeof(frame));
    memcpy(frame, ZAP_MAGIC, 4);
    zap_wr_u16(frame + 4, 1);
    zap_wr_u16(frame + 6, (uint16_t)(ZAP_OP_SQL_PING << 8));
    zap_wr_u32(frame + 8, ZAP_ROOT_OFFSET);
    zap_wr_u32(frame + 12, (uint32_t)sizeof(frame));

    assert(zap_frame_header(frame, (uint32_t)sizeof(frame), &type, &root, &size) == 0);
    assert(type == ZAP_OP_SQL_PING);
    assert(zap_is_native_sql_op(type));
    assert(root == ZAP_ROOT_OFFSET);
    assert(size == sizeof(frame));
}

int
main(void)
{
    test_hot_standby_blocks_ddl_and_writes();
    test_read_only_and_fenced_primary_blocks_ddl();
    test_standby_to_primary_promotion_lazy_provisioning();
    test_binary_ping_header();
    printf("test_standby: all checks passed\n");
    return 0;
}
