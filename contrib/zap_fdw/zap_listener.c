/*
 * zap_listener.c — Pure-PQ mTLS 1.3 binary ZAP listener for hanzo/sql.
 *
 * Registers a pool of background workers that answer binary ZAP frames on a
 * configurable port (default 9651, or SQL_ZAP_LISTEN):
 *   - Native Binary SQL ZAP opcodes (0x10..0x15 -> 0x1F): zero HTTP, zero JSON
 *     (parameterized SQL query/exec, search_path binding, transactions, ping).
 *   - Pure Native Binary ZAP v2 operation frames (MsgTypeOpRequest 0x82 ->
 *     MsgTypeOpResponse 0x83, compact binary KV headers): require explicit
 *     opt-in (zap.allow_legacy_json=on) and are always disabled in strict PQ
 *     mode and for a restricted worker. Legacy zap-proto/http (0x01/0x02)
 *     frames are rejected fail-closed.
 *
 * Transport security:
 *   - Enforces OpenSSL 3.5+ Pure-PQ mTLS 1.3 (TLS 1.3 only, FIPS 203 MLKEM1024,
 *     FIPS 204 ML-DSA server + client certificates, session tickets disabled).
 *   - Fails closed (FATAL, zero plaintext fallback, zero one-way TLS downgrade,
 *     zero classical curve fallback) whenever HANZO_ZAP_REQUIRE_PQ=true,
 *     zap.require_pq=on, any *_ZAP_TLS_* / HANZO_PQ_TLS_DIR env is set, or
 *     /etc/hanzo/pq-zap-tls/{tls.crt,tls.key,ca.crt} exists.
 *   - Rejects raw HTTP/1.x requests immediately.
 *
 * Two pools of workers serve the listener (starting at consistent state so
 * hot standbys serve read-only queries and liveness pings while deferring any
 * DDL/writes until promoted to a writable primary):
 *   statement workers (zap.workers) terminate Pure-PQ mTLS 1.3, multiplex
 *   connections, run single-statement transactions, and bridge multi-statement
 *   transactions (/begin or ZAP_OP_SQL_BEGIN) to transaction workers over an
 *   anonymous kernel AF_UNIX socketpair.
 *
 *   transaction workers (zap.tx_workers) each hold one open PostgreSQL
 *   transaction until /commit, /rollback, idle timeout, or client disconnect.
 */
#include "postgres.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "access/htup_details.h"
#include "catalog/pg_authid.h"
#include "utils/syscache.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/proc.h"
#include "utils/guc.h"
#include "tcop/tcopprot.h"
#include "utils/memutils.h"
#include "access/xact.h"
#include "utils/snapmgr.h"
#include "utils/wait_event.h"
#include "utils/timestamp.h"
#include "storage/pmsignal.h"
#include "lib/stringinfo.h"
#include "libpq/pqsignal.h"
#include "postmaster/interrupt.h"
#include "replication/syncrep.h"
#include "replication/walsender_private.h"
#include "access/transam.h"
#include "access/xlog.h"
#include "storage/lwlock.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/evp.h>

#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "zap_protocol.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

PG_MODULE_MAGIC;

#define ZAP_MAX_FRAME            (64u << 20) /* 64 MiB frame cap */
#define ZAP_HANDSHAKE_TIMEOUT_MS 5000
#define ZAP_DEFAULT_PQ_TLS_DIR   "/etc/hanzo/pq-zap-tls"

/* GUCs */
static bool  zap_enabled = false;
static char *zap_listen_address = NULL;
static int   zap_port = 9651;
static int   zap_workers = 4;
static char *zap_database = NULL;
static char *zap_worker_role = NULL;
static int   zap_tx_workers = 8;
static int   zap_tx_idle_timeout = 10000;    /* ms */
static int   zap_max_conns = 256;            /* per statement worker */
static bool  zap_require_pq = false;
static char *zap_tls_cert = NULL;
static char *zap_tls_key = NULL;
static char *zap_tls_ca = NULL;
static char *zap_tls_groups = NULL;
static bool  zap_allow_legacy_json = false;

/* Process-local Pure-PQ mTLS 1.3 SSL_CTX (initialized in statement workers). */
static SSL_CTX *zap_ssl_ctx = NULL;
static bool     zap_tls_active = false;

/* The two ends of the hand-off socket, opened by the postmaster in _PG_init and
 * inherited by every worker it forks. */
static int  zap_handoff[2] = {-1, -1};      /* [0] statement workers send, [1] transaction workers receive */

typedef struct ZapHandoff
{
    int32_t level;
    uint8_t is_binary;
    uint8_t pad[3];
} ZapHandoff;

void _PG_init(void);
PGDLLEXPORT void zap_worker_main(Datum main_arg);

/* SQL execution (zap_spi.c) and KV layer (zap_kv.c) */
extern char *zap_sql_query(const char *body, int body_len, uint32_t *status);
extern char *zap_sql_exec(const char *body, int body_len, uint32_t *status);
extern void  zap_bin_sql_query(const char *sql, uint32_t sql_len,
                               const uint8_t *args_buf, uint32_t args_len, uint32_t nargs,
                               const char *search_path, bool read_only,
                               uint32_t *status, uint32_t *ncols_out, uint64_t *nrows_out,
                               StringInfo cols_out, StringInfo rows_out, StringInfo err_out);
extern void  zap_bin_sql_exec(const char *sql, uint32_t sql_len,
                              const uint8_t *args_buf, uint32_t args_len, uint32_t nargs,
                              const char *search_path, bool read_only,
                              uint32_t *status, uint64_t *affected_out, StringInfo err_out);
extern bool  zap_ensure_tables(void);
static void  zap_check_worker_role(void);
extern void  zap_append_json_string(StringInfo buf, const char *s);
extern char *zap_kv_get(const char *key);
extern char *zap_kv_set(const char *key, const char *value, const char *kind);
extern char *zap_kv_del(const char *key);

/* ---- env & Pure-PQ mTLS 1.3 helpers ---- */

static bool
env_is_truthy(const char *name)
{
    const char *v = getenv(name);
    if (!v)
        return false;
    while (*v == ' ' || *v == '\t')
        v++;
    return pg_strcasecmp(v, "1") == 0 ||
           pg_strcasecmp(v, "true") == 0 ||
           pg_strcasecmp(v, "yes") == 0 ||
           pg_strcasecmp(v, "on") == 0;
}

static bool
file_readable(const char *path)
{
    struct stat st;
    if (!path || path[0] == '\0')
        return false;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, R_OK) == 0;
}

static const char *
first_nonempty(const char *a, const char *b, const char *c)
{
    if (a && a[0] != '\0') return a;
    if (b && b[0] != '\0') return b;
    if (c && c[0] != '\0') return c;
    return NULL;
}

static bool
zap_effective_require_pq(void)
{
    return zap_require_pq ||
	   (zap_worker_role && zap_worker_role[0]) ||
           env_is_truthy("HANZO_ZAP_REQUIRE_PQ") ||
           env_is_truthy("SQL_ZAP_REQUIRE_PQ");
}

static bool
zap_legacy_json_allowed(void)
{
	return zap_allow_legacy_json && !zap_effective_require_pq() &&
		   !(zap_worker_role && zap_worker_role[0]) &&
		   !env_is_truthy("SQL_ZAP_DISABLE_JSON") &&
		   !env_is_truthy("HANZO_ZAP_DISABLE_JSON");
}

static bool
zap_pkey_is_mldsa(const EVP_PKEY *pk)
{
    if (!pk)
        return false;
    return EVP_PKEY_is_a(pk, "ML-DSA-65") ||
           EVP_PKEY_is_a(pk, "ML-DSA-87") ||
           EVP_PKEY_is_a(pk, "ML-DSA-44");
}

static bool
zap_group_is_pure_pq(const char *name)
{
    if (!name || name[0] == '\0')
        return false;
    return strcmp(name, "MLKEM1024") == 0 ||
           strcmp(name, "MLKEM768") == 0 ||
           strcmp(name, "MLKEM512") == 0 ||
           strcmp(name, "ML-KEM-1024") == 0 ||
           strcmp(name, "ML-KEM-768") == 0 ||
           strcmp(name, "ML-KEM-512") == 0;
}

static bool
zap_groups_list_is_pure_pq(const char *groups)
{
    char copy[256];
    char *tok, *saveptr = NULL;
    int count = 0;

    if (!groups || groups[0] == '\0' || strlen(groups) >= sizeof(copy))
        return false;
    strcpy(copy, groups);
    for (tok = strtok_r(copy, ":", &saveptr); tok != NULL; tok = strtok_r(NULL, ":", &saveptr))
    {
        if (!zap_group_is_pure_pq(tok))
            return false;
        count++;
    }
    return count > 0;
}

static void
zap_log_openssl_err(const char *prefix)
{
    unsigned long e = ERR_get_error();
    char buf[256];
    if (e != 0)
    {
        ERR_error_string_n(e, buf, sizeof(buf));
        ereport(FATAL, (errmsg("zap pq-mtls: %s: %s", prefix, buf)));
    }
    ereport(FATAL, (errmsg("zap pq-mtls: %s", prefix)));
}

/*
 * Resolve bind address and port, honoring SQL_ZAP_LISTEN (e.g. ":9651",
 * "0.0.0.0:9651", "127.0.0.1:9652") when zap.listen_address / zap.port are at
 * their defaults.
 */
static void
zap_resolve_listen(char *addr_out, size_t addr_out_sz, int *port_out)
{
    const char *bind_addr = (zap_listen_address && zap_listen_address[0] != '\0')
                            ? zap_listen_address : "127.0.0.1";
    int port = zap_port;
    const char *env_listen = getenv("SQL_ZAP_LISTEN");

    if (env_listen && env_listen[0] != '\0' &&
        strcmp(bind_addr, "127.0.0.1") == 0 && port == 9651)
    {
        const char *colon = strrchr(env_listen, ':');
        if (colon)
        {
            long p = strtol(colon + 1, NULL, 10);
            if (p > 0 && p <= 65535)
                port = (int) p;
            if (colon > env_listen)
            {
                size_t hlen = (size_t) (colon - env_listen);
                if (hlen >= addr_out_sz)
                    hlen = addr_out_sz - 1;
                memcpy(addr_out, env_listen, hlen);
                addr_out[hlen] = '\0';
                *port_out = port;
                return;
            }
        }
    }

    snprintf(addr_out, addr_out_sz, "%s", bind_addr);
    *port_out = port;
}

/*
 * Initialize OpenSSL 3.5+ Pure-PQ mTLS 1.3 SSL_CTX.
 * Fails closed (FATAL) if HANZO_ZAP_REQUIRE_PQ=true (or zap.require_pq=on) and
 * cert/key/CA are missing, partial, invalid, or non-ML-DSA.
 */
static void
zap_init_pq_tls(void)
{
    bool require_pq = zap_effective_require_pq();
    const char *cert_path = first_nonempty(zap_tls_cert, getenv("SQL_ZAP_TLS_CERT"), getenv("HANZO_ZAP_TLS_CERT"));
    const char *key_path  = first_nonempty(zap_tls_key,  getenv("SQL_ZAP_TLS_KEY"),  getenv("HANZO_ZAP_TLS_KEY"));
    const char *ca_path   = first_nonempty(zap_tls_ca,   getenv("SQL_ZAP_TLS_CA"),   getenv("HANZO_ZAP_TLS_CA"));
    const char *groups    = first_nonempty(getenv("SQL_ZAP_TLS_GROUPS"), zap_tls_groups, "MLKEM1024");
    const char *env_dir   = getenv("HANZO_PQ_TLS_DIR");
    char dir_cert[512], dir_key[512], dir_ca[512];
    const char *tls_dir;
    bool has_any;

    /* Auto-load canonical PQ-TLS bundle from HANZO_PQ_TLS_DIR or /etc/hanzo/pq-zap-tls */
    tls_dir = (env_dir && env_dir[0] != '\0') ? env_dir : ZAP_DEFAULT_PQ_TLS_DIR;
    if (!cert_path && !key_path && !ca_path)
    {
        snprintf(dir_cert, sizeof(dir_cert), "%s/tls.crt", tls_dir);
        snprintf(dir_key,  sizeof(dir_key),  "%s/tls.key", tls_dir);
        snprintf(dir_ca,   sizeof(dir_ca),   "%s/ca.crt",  tls_dir);
        if ((env_dir && env_dir[0] != '\0') ||
            (file_readable(dir_cert) && file_readable(dir_key) && file_readable(dir_ca)))
        {
            cert_path = dir_cert;
            key_path  = dir_key;
            ca_path   = dir_ca;
        }
    }

    has_any = (cert_path != NULL) || (key_path != NULL) || (ca_path != NULL);
    if (!has_any)
    {
        if (require_pq)
            ereport(FATAL,
                    (errmsg("zap pq-mtls: HANZO_ZAP_REQUIRE_PQ/zap.require_pq is enabled but Pure-PQ TLS materials are missing (checked SQL_ZAP_TLS_*, HANZO_ZAP_TLS_*, %s) — zero plaintext fallback",
                            tls_dir)));
        zap_tls_active = false;
        zap_ssl_ctx = NULL;
        return;
    }

    /* Fail closed on partial configuration — never downgrade to one-way TLS. */
    if (!cert_path || !key_path || !ca_path)
        ereport(FATAL,
                (errmsg("zap pq-mtls: partial TLS config (cert=%s key=%s ca=%s); all three are required for Pure-PQ mTLS 1.3",
                        cert_path ? "set" : "missing",
                        key_path ? "set" : "missing",
                        ca_path ? "set" : "missing")));

    if (!zap_groups_list_is_pure_pq(groups))
        ereport(FATAL,
                (errmsg("zap pq-mtls: invalid TLS groups \"%s\" — only pure FIPS 203 ML-KEM groups (MLKEM1024/MLKEM768/MLKEM512) are permitted",
                        groups)));

    zap_ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!zap_ssl_ctx)
        zap_log_openssl_err("SSL_CTX_new failed");

    if (SSL_CTX_set_min_proto_version(zap_ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(zap_ssl_ctx, TLS1_3_VERSION) != 1)
        zap_log_openssl_err("failed to pin TLS 1.3");

    SSL_CTX_set_options(zap_ssl_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(zap_ssl_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(zap_ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (SSL_CTX_set1_groups_list(zap_ssl_ctx, groups) != 1)
        zap_log_openssl_err("failed to pin Pure-PQ ML-KEM groups (OpenSSL 3.5+ required)");

    if (SSL_CTX_set1_sigalgs_list(zap_ssl_ctx, "ML-DSA-65:ML-DSA-87:ML-DSA-44") != 1 ||
        SSL_CTX_set1_client_sigalgs_list(zap_ssl_ctx, "ML-DSA-65:ML-DSA-87:ML-DSA-44") != 1)
        zap_log_openssl_err("failed to pin FIPS 204 ML-DSA signature algorithms");

    if (SSL_CTX_use_certificate_chain_file(zap_ssl_ctx, cert_path) != 1)
        zap_log_openssl_err("failed to load server certificate chain");
    if (SSL_CTX_use_PrivateKey_file(zap_ssl_ctx, key_path, SSL_FILETYPE_PEM) != 1)
        zap_log_openssl_err("failed to load server private key");
    if (SSL_CTX_check_private_key(zap_ssl_ctx) != 1)
        zap_log_openssl_err("server certificate and private key mismatch");

    /* Enforce FIPS 204 ML-DSA on our own server certificate. */
    {
        X509 *srv_cert = SSL_CTX_get0_certificate(zap_ssl_ctx);
        EVP_PKEY *srv_pk = srv_cert ? X509_get0_pubkey(srv_cert) : NULL;
        if (!zap_pkey_is_mldsa(srv_pk))
            ereport(FATAL,
                    (errmsg("zap pq-mtls: server certificate \"%s\" must use FIPS 204 ML-DSA (ML-DSA-44/65/87)",
                            cert_path)));
    }

    if (SSL_CTX_load_verify_locations(zap_ssl_ctx, ca_path, NULL) != 1)
        zap_log_openssl_err("failed to load client CA bundle");

    {
        STACK_OF(X509_NAME) *ca_list = SSL_load_client_CA_file(ca_path);
        if (!ca_list)
            zap_log_openssl_err("failed to parse client CA names");
        SSL_CTX_set_client_CA_list(zap_ssl_ctx, ca_list);
    }

    SSL_CTX_set_verify(zap_ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_verify_depth(zap_ssl_ctx, 4);

    zap_tls_active = true;
    elog(LOG, "zap: Pure-PQ mTLS 1.3 enabled (groups=%s cert=%s ca=%s legacy_json=%s)",
         groups, cert_path, ca_path, zap_legacy_json_allowed() ? "on" : "off");
}

/*
 * Post-handshake defense-in-depth verification on every accepted TLS connection:
 * TLS 1.3 only, non-resumed, Pure-PQ ML-KEM group, X509_V_OK, and FIPS 204
 * ML-DSA public keys across the verified peer certificate chain.
 */
static bool
zap_verify_peer_pq(SSL *ssl)
{
    int gid;
    const char *gname;
    X509 *peer;
    EVP_PKEY *pk;
    STACK_OF(X509) *chain;
    int i, n;

    if (SSL_version(ssl) != TLS1_3_VERSION)
    {
        elog(WARNING, "zap pq-mtls: rejected non-TLS-1.3 peer (version=0x%x)", SSL_version(ssl));
        return false;
    }
    if (SSL_session_reused(ssl))
    {
        elog(WARNING, "zap pq-mtls: rejected resumed TLS session");
        return false;
    }
    gid = SSL_get_negotiated_group(ssl);
    gname = SSL_group_to_name(ssl, gid);
    if (!zap_group_is_pure_pq(gname))
    {
        elog(WARNING, "zap pq-mtls: rejected non-Pure-PQ negotiated group \"%s\"", gname ? gname : "(null)");
        return false;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK)
    {
        elog(WARNING, "zap pq-mtls: rejected peer certificate verify result=%ld", SSL_get_verify_result(ssl));
        return false;
    }
    peer = SSL_get1_peer_certificate(ssl);
    if (!peer)
    {
        elog(WARNING, "zap pq-mtls: rejected peer without client certificate");
        return false;
    }
    pk = X509_get0_pubkey(peer);
    if (!zap_pkey_is_mldsa(pk))
    {
        elog(WARNING, "zap pq-mtls: rejected non-ML-DSA peer leaf certificate");
        X509_free(peer);
        return false;
    }
    X509_free(peer);

    chain = SSL_get0_verified_chain(ssl);
    if (!chain || sk_X509_num(chain) <= 0)
    {
        elog(WARNING, "zap pq-mtls: rejected peer with empty verified chain");
        return false;
    }
    n = sk_X509_num(chain);
    for (i = 0; i < n; i++)
    {
        X509 *c = sk_X509_value(chain, i);
        EVP_PKEY *cpk = c ? X509_get0_pubkey(c) : NULL;
        if (!zap_pkey_is_mldsa(cpk))
        {
            elog(WARNING, "zap pq-mtls: rejected non-ML-DSA certificate at verified chain[%d]", i);
            return false;
        }
    }
    return true;
}

/*
 * Extract a string value for a key from a flat JSON object {"k":"v",...}.
 * Returns a palloc'd string or NULL. Used by legacy KV paths.
 */
static char *
json_extract_string(const char *json, const char *key)
{
    char search[256];
    const char *p, *start, *end;
    size_t len;
    char *result;

    snprintf(search, sizeof(search), "\"%s\"", key);
    p = strstr(json, search);
    if (!p)
        return NULL;
    p += strlen(search);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ':')
        p++;
    if (*p != '"')
        return NULL;
    p++;
    start = p;
    while (*p && !(*p == '"' && *(p - 1) != '\\'))
        p++;
    if (*p != '"')
        return NULL;
    end = p;
    len = end - start;
    result = palloc(len + 1);
    memcpy(result, start, len);
    result[len] = '\0';
    return result;
}

/* One accepted connection and the transaction / TLS state it holds. */
typedef struct ZapConn
{
    int         fd;
    SSL        *ssl;
    bool        handshake_done;
    bool        handshake_want_write;
    int         tx_fd;          /* >= 0 when bridged to a transaction worker */
    bool        in_tx;          /* a client transaction is open on this connection */
    bool        failed;         /* a statement failed inside it; only rollback is accepted */
    TimestampTz last;           /* when its last activity occurred */
} ZapConn;

/* ---- length-prefixed frame I/O (TLS-aware & shutdown-aware) ---- */

static int
read_fully_fd(int fd, uint8_t *buf, uint32_t n)
{
    uint32_t got = 0;

    while (got < n)
    {
        int rc = WaitLatchOrSocket(MyLatch,
                                   WL_LATCH_SET | WL_SOCKET_READABLE | WL_EXIT_ON_PM_DEATH,
                                   fd, -1L, PG_WAIT_EXTENSION);
        ResetLatch(MyLatch);
        CHECK_FOR_INTERRUPTS();
        if (rc & WL_SOCKET_READABLE)
        {
            ssize_t r = recv(fd, buf + got, n - got, 0);
            if (r > 0)
                got += (uint32_t) r;
            else if (r == 0)
                return -1;
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                return -1;
        }
    }
    return 0;
}

static int
read_fully(ZapConn *c, uint8_t *buf, uint32_t n)
{
    uint32_t got = 0;

    if (!c->ssl)
        return read_fully_fd(c->fd, buf, n);

    while (got < n)
    {
        int r = SSL_read(c->ssl, buf + got, (int) (n - got));
        if (r > 0)
        {
            got += (uint32_t) r;
            continue;
        }
        {
            int err = SSL_get_error(c->ssl, r);
            uint32_t events = WL_LATCH_SET | WL_EXIT_ON_PM_DEATH;

            if (err == SSL_ERROR_WANT_READ)
                events |= WL_SOCKET_READABLE;
            else if (err == SSL_ERROR_WANT_WRITE)
                events |= WL_SOCKET_WRITEABLE;
            else
                return -1;

            WaitLatchOrSocket(MyLatch, events, c->fd, -1L, PG_WAIT_EXTENSION);
            ResetLatch(MyLatch);
            CHECK_FOR_INTERRUPTS();
        }
    }
    return 0;
}

static int
read_frame_fd(int fd, uint8_t **frame, uint32_t *flen)
{
    uint8_t hdr[4];
    uint32_t n;

    if (read_fully_fd(fd, hdr, 4) < 0)
        return -1;
    if (zap_looks_like_http(hdr))
        return -1;
    n = zap_rd_u32be(hdr);
    if (n < ZAP_HEADER_SIZE || n > ZAP_MAX_FRAME)
        return -1;
    *frame = palloc(n);
    if (read_fully_fd(fd, *frame, n) < 0)
        return -1;
    *flen = n;
    return 0;
}

static int
read_frame(ZapConn *c, uint8_t **frame, uint32_t *flen)
{
    uint8_t hdr[4];
    uint32_t n;

    if (read_fully(c, hdr, 4) < 0)
        return -1;
    if (zap_looks_like_http(hdr))
    {
        elog(WARNING, "zap: rejected raw HTTP/1.x request on binary ZAP port");
        return -1;
    }
    n = zap_rd_u32be(hdr);
    if (n < ZAP_HEADER_SIZE || n > ZAP_MAX_FRAME)
        return -1;
    *frame = palloc(n);
    if (read_fully(c, *frame, n) < 0)
        return -1;
    *flen = n;
    return 0;
}

static int
write_all_fd(int fd, const uint8_t *buf, uint32_t n)
{
    uint32_t sent = 0;

    while (sent < n)
    {
        ssize_t w = send(fd, buf + sent, n - sent, MSG_NOSIGNAL);
        if (w > 0)
            sent += (uint32_t) w;
        else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        {
            WaitLatchOrSocket(MyLatch,
                              WL_LATCH_SET | WL_SOCKET_WRITEABLE | WL_EXIT_ON_PM_DEATH,
                              fd, -1L, PG_WAIT_EXTENSION);
            ResetLatch(MyLatch);
        }
        else
            return -1;
        CHECK_FOR_INTERRUPTS();
    }
    return 0;
}

static int
write_all(ZapConn *c, const uint8_t *buf, uint32_t n)
{
    uint32_t sent = 0;

    if (!c->ssl)
        return write_all_fd(c->fd, buf, n);

    while (sent < n)
    {
        int w = SSL_write(c->ssl, buf + sent, (int) (n - sent));
        if (w > 0)
        {
            sent += (uint32_t) w;
            continue;
        }
        {
            int err = SSL_get_error(c->ssl, w);
            uint32_t events = WL_LATCH_SET | WL_EXIT_ON_PM_DEATH;

            if (err == SSL_ERROR_WANT_READ)
                events |= WL_SOCKET_READABLE;
            else if (err == SSL_ERROR_WANT_WRITE)
                events |= WL_SOCKET_WRITEABLE;
            else
                return -1;

            WaitLatchOrSocket(MyLatch, events, c->fd, -1L, PG_WAIT_EXTENSION);
            ResetLatch(MyLatch);
            CHECK_FOR_INTERRUPTS();
        }
    }
    return 0;
}

/* ---- Frame builders ---- */

/* Compact binary KV header list: Content-Type: application/json (34 bytes). */
static const uint8_t zap_json_headers[] = {
	0x01, 0x00,					/* count = 1 */
	0x0c, 0x00,					/* klen = 12 */
	'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'T', 'y', 'p', 'e',
	0x10, 0x00,					/* vlen = 16 */
	'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'j', 's', 'o', 'n'
};

/* Build [BE length][OpResponse 0x83 frame] for status + JSON payload. palloc'd. */
static uint8_t *
build_response(uint32_t status, const char *body, uint32_t body_len, uint32_t *outlen)
{
	const uint32_t hdr_len = (uint32_t) sizeof(zap_json_headers);
	const uint32_t fixed_len = ZAP_HEADER_SIZE + ZAP_OP_RESP_SLOTSIZE + hdr_len;
	uint32_t	frame_len,
				total,
				root,
				hslot,
				pslot,
				data_pos;
	uint8_t    *out,
			   *f;

	if (body_len > ZAP_MAX_FRAME - fixed_len)
		return NULL;

	frame_len = fixed_len + body_len;
	total = 4u + frame_len;
	out = palloc0(total);
	f = out + 4;
	root = ZAP_ROOT_OFFSET;

	zap_wr_u32be(out, frame_len);

	memcpy(f, ZAP_MAGIC, 4);
	zap_wr_u16(f + 4, ZAP_VERSION_2);
	zap_wr_u16(f + 6, (uint16_t) (ZAP_MSG_OP_RESPONSE << 8));
	zap_wr_u32(f + 8, ZAP_ROOT_OFFSET);
	zap_wr_u32(f + 12, frame_len);

	zap_wr_u32(f + root + ZAP_OP_RESP_STATUS, status);
	zap_wr_u32(f + root + ZAP_OP_RESP_EDGE_FLAGS, 0u);

	data_pos = root + ZAP_OP_RESP_SLOTSIZE;

	hslot = root + ZAP_OP_RESP_HEADERS;
	zap_wr_u32(f + hslot, data_pos - hslot);
	zap_wr_u32(f + hslot + 4, hdr_len);
	memcpy(f + data_pos, zap_json_headers, hdr_len);
	data_pos += hdr_len;

	if (body_len > 0 && body != NULL)
	{
		pslot = root + ZAP_OP_RESP_PAYLOAD;
		zap_wr_u32(f + pslot, data_pos - pslot);
		zap_wr_u32(f + pslot + 4, body_len);
		memcpy(f + data_pos, body, body_len);
	}

	*outlen = total;
	return out;
}

/*
 * Build native binary [BE length][ZAP_OP_SQL_RESP] (zero HTTP, zero JSON).
 * Slots: status(0), ncols(4), rows(8), sqlstate(16), meta(24), data(32).
 */
static uint8_t *
build_bin_response(uint32_t status, uint32_t ncols, uint64_t rows,
                   const char *sqlstate, uint32_t sqlstate_len,
                   const uint8_t *meta, uint32_t meta_len,
                   const uint8_t *data, uint32_t data_len,
                   uint32_t *outlen)
{
    uint32_t tail_start = ZAP_ROOT_OFFSET + ZAP_BIN_RESP_SLOTSIZE;
    uint32_t frame_len = tail_start + sqlstate_len + meta_len + data_len;
    uint32_t total = 4 + frame_len;
    uint8_t *out = palloc0(total);
    uint8_t *f = out + 4;
    uint32_t root = ZAP_ROOT_OFFSET;
    uint32_t cursor = tail_start;

    zap_wr_u32be(out, frame_len);

    memcpy(f, ZAP_MAGIC, 4);
    zap_wr_u16(f + 4, 1);
    zap_wr_u16(f + 6, (uint16_t) (ZAP_OP_SQL_RESP << 8));
    zap_wr_u32(f + 8, ZAP_ROOT_OFFSET);
    zap_wr_u32(f + 12, frame_len);

    zap_wr_u32(f + root + ZAP_BIN_RESP_STATUS, status);
    zap_wr_u32(f + root + ZAP_BIN_RESP_NCOLS, ncols);
    zap_wr_u64(f + root + ZAP_BIN_RESP_ROWS, rows);

    if (sqlstate && sqlstate_len > 0)
    {
        uint32_t slot = root + ZAP_BIN_RESP_SQLSTATE;
        zap_wr_u32(f + slot, cursor - slot);
        zap_wr_u32(f + slot + 4, sqlstate_len);
        memcpy(f + cursor, sqlstate, sqlstate_len);
        cursor += sqlstate_len;
    }
    if (meta && meta_len > 0)
    {
        uint32_t slot = root + ZAP_BIN_RESP_META;
        zap_wr_u32(f + slot, cursor - slot);
        zap_wr_u32(f + slot + 4, meta_len);
        memcpy(f + cursor, meta, meta_len);
        cursor += meta_len;
    }
    if (data && data_len > 0)
    {
        uint32_t slot = root + ZAP_BIN_RESP_DATA;
        zap_wr_u32(f + slot, cursor - slot);
        zap_wr_u32(f + slot + 4, data_len);
        memcpy(f + cursor, data, data_len);
    }

    *outlen = total;
    return out;
}

static int
reply(ZapConn *c, MemoryContext ctx, uint32_t status, const char *body)
{
	MemoryContext old = MemoryContextSwitchTo(ctx);
	size_t		blen = body ? strlen(body) : 0;
	uint32_t	len = 0;
	uint8_t    *resp = NULL;
	int			rc;

	if (blen <= ZAP_MAX_FRAME)
		resp = build_response(status, body, (uint32_t) blen, &len);
	MemoryContextSwitchTo(old);
	if (!resp)
		return -1;
	rc = write_all(c, resp, len);
	pfree(resp);
	return rc;
}

static int
reply_bin(ZapConn *c, MemoryContext ctx, uint32_t status, uint32_t ncols, uint64_t rows,
          const char *sqlstate, const uint8_t *meta, uint32_t meta_len,
          const uint8_t *data, uint32_t data_len)
{
    MemoryContext old = MemoryContextSwitchTo(ctx);
    uint32_t len;
    uint32_t stlen = sqlstate ? (uint32_t) strlen(sqlstate) : 0;
    uint8_t *resp = build_bin_response(status, ncols, rows, sqlstate, stlen,
                                       meta, meta_len, data, data_len, &len);
    int rc;

    MemoryContextSwitchTo(old);
    rc = write_all(c, resp, len);
    pfree(resp);
    return rc;
}

static int
reply_bin_err(ZapConn *c, MemoryContext ctx, uint32_t status, const char *sqlstate, const char *msg)
{
    const uint8_t *m = msg ? (const uint8_t *) msg : (const uint8_t *) "error";
    uint32_t mlen = (uint32_t) strlen((const char *) m);
    return reply_bin(c, ctx, status, 0, 0, sqlstate, m, mlen, NULL, 0);
}

/* ---- Legacy request execution ---- */

static char *
run_request(const char *path, const uint8_t *body, uint32_t body_len, uint32_t *status)
{
    char *result = NULL;

    *status = 200;
    if (strcmp(path, "/query") == 0 && body)
        result = zap_sql_query((const char *) body, body_len, status);
    else if (strcmp(path, "/exec") == 0 && body)
        result = zap_sql_exec((const char *) body, body_len, status);
    else if (strcmp(path, "/get") == 0 && body)
    {
        char *json = palloc(body_len + 1), *key;
        memcpy(json, body, body_len);
        json[body_len] = '\0';
        key = json_extract_string(json, "key");
        if (key)
        {
            result = zap_kv_get(key);
            if (!result) { result = "{\"error\":\"not found\"}"; *status = 404; }
        }
        else { result = "{\"error\":\"key required\"}"; *status = 400; }
    }
    else if (strcmp(path, "/set") == 0 && body)
    {
        char *json = palloc(body_len + 1), *key, *val, *kind;
        memcpy(json, body, body_len);
        json[body_len] = '\0';
        key = json_extract_string(json, "key");
        val = json_extract_string(json, "value");
        kind = json_extract_string(json, "kind");
        if (key && val)
            result = zap_kv_set(key, val, kind ? kind : "");
        else { result = "{\"error\":\"key and value required\"}"; *status = 400; }
    }
    else if (strcmp(path, "/del") == 0 && body)
    {
        char *json = palloc(body_len + 1), *key;
        memcpy(json, body, body_len);
        json[body_len] = '\0';
        key = json_extract_string(json, "key");
        if (key)
            result = zap_kv_del(key);
        else { result = "{\"error\":\"key required\"}"; *status = 400; }
    }
    else
    {
        result = "{\"error\":\"unknown path\"}";
        *status = 404;
    }
    if (!result)
    {
        result = "{\"error\":\"no result\"}";
        *status = 500;
    }
    return result;
}

static char *
caught_error(MemoryContext ctx, const char *path, uint32_t *status)
{
    ErrorData *edata;
    StringInfoData buf;
    const char *state;

    MemoryContextSwitchTo(ctx);
    edata = CopyErrorData();
    FlushErrorState();
    state = unpack_sql_state(edata->sqlerrcode);
    *status = (edata->sqlerrcode == ERRCODE_T_R_SERIALIZATION_FAILURE ||
               edata->sqlerrcode == ERRCODE_T_R_DEADLOCK_DETECTED) ? 409 : 500;
    elog(LOG, "zap: %s failed: %s (%s)", path[0] ? path : "(none)", edata->message, state);
    initStringInfo(&buf);
    appendStringInfoString(&buf, "{\"error\":");
    zap_append_json_string(&buf, edata->message ? edata->message : "query failed");
    appendStringInfo(&buf, ",\"sqlstate\":\"%s\"}", state);
    FreeErrorData(edata);
    return buf.data;
}

static void
caught_error_bin(MemoryContext ctx, const char *opname, uint32_t *status,
                 char **sqlstate_out, char **msg_out)
{
    ErrorData *edata;
    const char *state;

    MemoryContextSwitchTo(ctx);
    edata = CopyErrorData();
    FlushErrorState();
    state = unpack_sql_state(edata->sqlerrcode);
    *status = (edata->sqlerrcode == ERRCODE_T_R_SERIALIZATION_FAILURE ||
               edata->sqlerrcode == ERRCODE_T_R_DEADLOCK_DETECTED) ? 409 : 500;
    elog(LOG, "zap: %s failed: %s (%s)", opname, edata->message ? edata->message : "(null)", state);
    *sqlstate_out = pstrdup(state ? state : "XX000");
    *msg_out = pstrdup(edata->message ? edata->message : "query failed");
    FreeErrorData(edata);
}

static int
parse_isolation(const uint8_t *body, uint32_t body_len)
{
    char *iso = NULL;

    if (body && body_len > 0)
    {
        char *json = palloc(body_len + 1);
        memcpy(json, body, body_len);
        json[body_len] = '\0';
        iso = json_extract_string(json, "isolation");
    }
    if (iso == NULL || strcmp(iso, "read committed") == 0)
        return XACT_READ_COMMITTED;
    if (strcmp(iso, "repeatable read") == 0)
        return XACT_REPEATABLE_READ;
    if (strcmp(iso, "serializable") == 0)
        return XACT_SERIALIZABLE;
    return -1;
}

static int
bin_isolation_level(uint32_t flags)
{
    uint32_t code = (flags >> ZAP_SQL_ISO_SHIFT) & ZAP_SQL_ISO_MASK;
    switch (code)
    {
        case ZAP_SQL_ISO_READ_COMMITTED:  return XACT_READ_COMMITTED;
        case ZAP_SQL_ISO_REPEATABLE_READ: return XACT_REPEATABLE_READ;
        case ZAP_SQL_ISO_SERIALIZABLE:    return XACT_SERIALIZABLE;
        default:                          return -1;
    }
}

/* ---- Quasar HA fencing & transaction lifecycle ---- */

static void
zap_reload(void)
{
    if (ConfigReloadPending)
    {
        ConfigReloadPending = false;
        ProcessConfigFile(PGC_SIGHUP);
    }
}

static bool zap_wrote = false;
static bool zap_tables_ensured = false;

static bool
zap_is_read_only_config(void)
{
    const char *ro = GetConfigOptionResetString("default_transaction_read_only");
    return DefaultXactReadOnly || (ro != NULL && strcmp(ro, "on") == 0);
}

static bool
zap_is_fenced(void)
{
    return zap_standby_is_fenced(DefaultXactReadOnly,
                                 GetConfigOptionResetString("default_transaction_read_only"),
                                 SyncRepStandbyNames);
}

static bool
zap_can_write(void)
{
    return zap_standby_can_write(RecoveryInProgress(),
                                 IsTransactionState(),
                                 XactReadOnly,
                                 DefaultXactReadOnly,
                                 GetConfigOptionResetString("default_transaction_read_only"),
                                 SyncRepStandbyNames);
}

/*
 * Provision legacy _entities/_zap_kv tables in a dedicated transaction when
 * legacy JSON is enabled and this server is writable. Skipped on hot standbys
 * (RecoveryInProgress()) and fenced/read-only nodes; lazily runs on the first
 * writable transaction after standby-to-primary promotion or unfencing.
 */
static void
zap_try_ensure_tables(void)
{
    MemoryContext saved_ctx = CurrentMemoryContext;
    volatile bool ensured = false;
    volatile bool deferred = false;

    zap_reload();
    if (!zap_standby_should_ensure_tables(zap_legacy_json_allowed(),
                                          zap_tables_ensured,
                                          RecoveryInProgress(),
                                          IsTransactionState(),
                                          XactReadOnly,
                                          DefaultXactReadOnly,
                                          GetConfigOptionResetString("default_transaction_read_only"),
                                          SyncRepStandbyNames))
        return;

    PG_TRY();
    {
        SetCurrentStatementStartTimestamp();
        StartTransactionCommand();
        PushActiveSnapshot(GetTransactionSnapshot());
        if (zap_can_write())
            ensured = zap_ensure_tables();
        PopActiveSnapshot();
        CommitTransactionCommand();
    }
    PG_CATCH();
    {
        int ecode;

        MemoryContextSwitchTo(saved_ctx);
        ecode = geterrcode();
        if (ecode == ERRCODE_READ_ONLY_SQL_TRANSACTION)
        {
            FlushErrorState();
            AbortCurrentTransaction();
            deferred = true;
        }
        else
            PG_RE_THROW();
    }
    PG_END_TRY();

    MemoryContextSwitchTo(saved_ctx);
    if (deferred)
        elog(LOG, "zap: deferred _entities/_zap_kv table provisioning (read-only/fenced)");
    else if (ensured)
        zap_tables_ensured = true;
}

static void
zap_precommit(XactEvent event, void *arg)
{
    if (event != XACT_EVENT_PRE_COMMIT)
        return;
    if (!TransactionIdIsValid(GetTopTransactionIdIfAny()))
        return;
    zap_wrote = XactLastRecEnd != 0;
    if (synchronous_commit < SYNCHRONOUS_COMMIT_REMOTE_FLUSH)
        SetConfigOption("synchronous_commit", "on", PGC_USERSET, PGC_S_SESSION);
    zap_reload();
    if (RecoveryInProgress() || zap_is_fenced())
        ereport(ERROR, (errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION),
                        errmsg("zap: this server is fenced")));
}

static bool
zap_commit(void)
{
    XLogRecPtr replicated;

    zap_wrote = false;
    XactLastCommitEnd = InvalidXLogRecPtr;
    CommitTransactionCommand();
    if (!zap_wrote)
        return true;
    zap_reload();
    if (RecoveryInProgress() || zap_is_read_only_config())
    {
        ereport(WARNING,
                (errmsg("zap: demoted during a commit; closing the connection without a reply")));
        return false;
    }
    if (SyncRepStandbyNames == NULL || SyncRepStandbyNames[0] == '\0')
        return true;
    LWLockAcquire(SyncRepLock, LW_SHARED);
    replicated = WalSndCtl->lsn[SYNC_REP_WAIT_FLUSH];
    LWLockRelease(SyncRepLock);
    if (XactLastCommitEnd <= replicated)
        return true;
    ereport(WARNING,
            (errmsg("zap: a commit is not on a standby; closing the connection without a reply")));
    return false;
}

static void
zap_start(void)
{
    zap_reload();
    StartTransactionCommand();
	zap_check_worker_role();
    ResetAllOptions();
    SetConfigOption("session_authorization",
                    GetUserNameFromId(GetAuthenticatedUserId(), false),
                    PGC_SUSET, PGC_S_SESSION);
    SetConfigOption("role", "none", PGC_SUSET, PGC_S_SESSION);
    CommitTransactionCommand();
    if (zap_standby_should_ensure_tables(zap_legacy_json_allowed(),
                                         zap_tables_ensured,
                                         RecoveryInProgress(),
                                         false,
                                         false,
                                         DefaultXactReadOnly,
                                         GetConfigOptionResetString("default_transaction_read_only"),
                                         SyncRepStandbyNames))
        zap_try_ensure_tables();
    StartTransactionCommand();
}

static int
begin_tx(ZapConn *c, MemoryContext ctx, int level, bool is_binary)
{
    if (c->in_tx || c->failed)
    {
        if (is_binary)
            return reply_bin_err(c, ctx, 409, "25001", "a transaction is already open on this connection");
        return reply(c, ctx, 409, "{\"error\":\"a transaction is already open on this connection\"}");
    }
    SetCurrentStatementStartTimestamp();
    zap_start();
    XactIsoLevel = level;
    c->in_tx = true;
    c->failed = false;
    if (is_binary)
        return reply_bin(c, ctx, 0, 0, 0, NULL, NULL, 0, NULL, 0);
    return reply(c, ctx, 200, "{\"ok\":true}");
}

static int
commit_tx(ZapConn *c, MemoryContext ctx, bool is_binary)
{
    uint32_t status = is_binary ? 0 : 200;
    char *body = "{\"ok\":true}";
    char *err_state = NULL;
    char *err_msg = NULL;
    volatile bool confirmed = true;

    if (c->failed)
    {
        c->failed = false;
        if (is_binary)
            return reply_bin_err(c, ctx, 409, "25P02", "the transaction failed and was rolled back");
        return reply(c, ctx, 409, "{\"error\":\"the transaction failed and was rolled back\"}");
    }
    if (!c->in_tx)
    {
        if (is_binary)
            return reply_bin_err(c, ctx, 400, "25P01", "no transaction is open on this connection");
        return reply(c, ctx, 400, "{\"error\":\"no transaction is open on this connection\"}");
    }

    c->in_tx = false;
    PG_TRY();
    {
        confirmed = zap_commit();
    }
    PG_CATCH();
    {
        if (is_binary)
            caught_error_bin(ctx, "SQL_COMMIT", &status, &err_state, &err_msg);
        else
            body = caught_error(ctx, "/commit", &status);
        AbortCurrentTransaction();
    }
    PG_END_TRY();
    MemoryContextSwitchTo(ctx);
    if (!confirmed)
        return -1;
    if (is_binary)
    {
        if (status != 0)
            return reply_bin_err(c, ctx, status, err_state, err_msg);
        return reply_bin(c, ctx, 0, 0, 0, NULL, NULL, 0, NULL, 0);
    }
    return reply(c, ctx, status, body);
}

static void
abort_tx(ZapConn *c)
{
    if (c->in_tx)
        AbortCurrentTransaction();
    c->in_tx = false;
    c->failed = false;
}

static int
tx_request(ZapConn *c, MemoryContext ctx, const char *path, const uint8_t *body, uint32_t body_len)
{
    uint32_t status = 200;
    char *result = NULL;
    char *out = NULL;

    if (c->failed)
        return reply(c, ctx, 409, "{\"error\":\"the transaction failed; roll it back\"}");

    PG_TRY();
    {
        SetCurrentStatementStartTimestamp();
        PushActiveSnapshot(GetTransactionSnapshot());
        result = run_request(path, body, body_len, &status);
        PopActiveSnapshot();
        CommandCounterIncrement();
        MemoryContextSwitchTo(ctx);
        out = pstrdup(result);
    }
    PG_CATCH();
    {
        out = caught_error(ctx, path, &status);
        AbortCurrentTransaction();
        c->in_tx = false;
        c->failed = true;
    }
    PG_END_TRY();
    MemoryContextSwitchTo(ctx);
    return reply(c, ctx, status, out);
}

static int
single_request(ZapConn *c, MemoryContext ctx, const char *path, const uint8_t *body, uint32_t body_len)
{
    uint32_t status = 200;
    char *result = NULL;
    char *out = NULL;
    volatile bool confirmed = true;

    PG_TRY();
    {
        SetCurrentStatementStartTimestamp();
        zap_start();
        PushActiveSnapshot(GetTransactionSnapshot());
        result = run_request(path, body, body_len, &status);
        PopActiveSnapshot();
        MemoryContextSwitchTo(ctx);
        out = pstrdup(result);
        confirmed = zap_commit();
    }
    PG_CATCH();
    {
        out = caught_error(ctx, path, &status);
        AbortCurrentTransaction();
    }
    PG_END_TRY();
    MemoryContextSwitchTo(ctx);
    if (!confirmed)
        return -1;
    return reply(c, ctx, status, out);
}

/* ---- Native Binary SQL execution (single-statement or inside open tx) ---- */

static int
run_bin_sql_frame(ZapConn *c, MemoryContext ctx, uint16_t op,
                  const uint8_t *frame, uint32_t root, uint32_t size, bool in_tx)
{
    uint32_t flags, nargs, sql_len, args_len, sp_len;
    const uint8_t *sql_b, *args_b, *sp_b;
    char *search_path = NULL;
    bool read_only;
    uint32_t status = 0, ncols = 0;
    uint64_t rows = 0;
    StringInfoData cols_buf, rows_buf, err_buf;
    char *err_state = NULL, *err_msg = NULL;
    volatile bool confirmed = true;

    if (root + ZAP_BIN_REQ_SLOTSIZE > size)
        return reply_bin_err(c, ctx, 400, "08P01", "truncated binary SQL request");

    if (in_tx && c->failed)
        return reply_bin_err(c, ctx, 409, "25P02", "the transaction failed; roll it back");

    flags = zap_rd_u32(frame + root + ZAP_BIN_REQ_FLAGS);
    nargs = zap_rd_u32(frame + root + ZAP_BIN_REQ_NARGS);
    read_only = (flags & ZAP_SQL_FLAG_READ_ONLY) != 0;

    sql_b  = zap_read_var(frame, size, root, ZAP_BIN_REQ_SQL, &sql_len);
    args_b = zap_read_var(frame, size, root, ZAP_BIN_REQ_ARGS, &args_len);
    sp_b   = zap_read_var(frame, size, root, ZAP_BIN_REQ_SEARCH_PATH, &sp_len);

    MemoryContextSwitchTo(ctx);
    initStringInfo(&cols_buf);
    initStringInfo(&rows_buf);
    initStringInfo(&err_buf);
    if (sp_b && sp_len > 0)
    {
        search_path = palloc(sp_len + 1);
        memcpy(search_path, sp_b, sp_len);
        search_path[sp_len] = '\0';
    }

    PG_TRY();
    {
        StringInfoData tx_cols, tx_rows, tx_err;

        SetCurrentStatementStartTimestamp();
        if (!in_tx)
            zap_start();
        PushActiveSnapshot(GetTransactionSnapshot());

        initStringInfo(&tx_cols);
        initStringInfo(&tx_rows);
        initStringInfo(&tx_err);

        if (op == ZAP_OP_SQL_QUERY)
            zap_bin_sql_query((const char *) sql_b, sql_len, args_b, args_len, nargs,
                              search_path, read_only, &status, &ncols, &rows,
                              &tx_cols, &tx_rows, &tx_err);
        else
            zap_bin_sql_exec((const char *) sql_b, sql_len, args_b, args_len, nargs,
                             search_path, read_only, &status, &rows, &tx_err);

        PopActiveSnapshot();
        if (in_tx)
            CommandCounterIncrement();

        MemoryContextSwitchTo(ctx);
        if (tx_cols.len > 0)
            appendBinaryStringInfo(&cols_buf, tx_cols.data, tx_cols.len);
        if (tx_rows.len > 0)
            appendBinaryStringInfo(&rows_buf, tx_rows.data, tx_rows.len);
        if (tx_err.len > 0)
            appendBinaryStringInfo(&err_buf, tx_err.data, tx_err.len);

        if (!in_tx)
            confirmed = zap_commit();
    }
    PG_CATCH();
    {
        caught_error_bin(ctx, op == ZAP_OP_SQL_QUERY ? "SQL_QUERY" : "SQL_EXEC",
                         &status, &err_state, &err_msg);
        AbortCurrentTransaction();
        if (in_tx)
        {
            c->in_tx = false;
            c->failed = true;
        }
    }
    PG_END_TRY();

    MemoryContextSwitchTo(ctx);
    if (!confirmed)
        return -1;
    if (err_msg != NULL)
        return reply_bin_err(c, ctx, status, err_state, err_msg);
    if (status != 0)
        return reply_bin_err(c, ctx, status, "42601", err_buf.len > 0 ? err_buf.data : "request failed");
    return reply_bin(c, ctx, 0, ncols, rows, NULL,
                     (const uint8_t *) cols_buf.data, (uint32_t) cols_buf.len,
                     (const uint8_t *) rows_buf.data, (uint32_t) rows_buf.len);
}

/* ---- Frame dispatch ---- */

typedef enum
{
    FRAME_DONE,         /* answered */
    FRAME_CLOSE,        /* close the connection */
    FRAME_HANDOFF       /* begin tx: hand connection to a transaction worker */
} FrameOutcome;

static FrameOutcome
handle_frame(ZapConn *c, MemoryContext ctx, const uint8_t *frame, uint32_t flen,
             bool tx_worker, int *level, bool *is_binary_handoff)
{
    uint16_t ftype;
    uint32_t root, size;
    int rc;

    if (zap_frame_header(frame, flen, &ftype, &root, &size) < 0)
        return FRAME_CLOSE;

    /* Native Binary SQL ZAP opcodes (0x10..0x15) — zero HTTP, zero JSON */
    if (zap_is_native_sql_op(ftype))
    {
        switch (ftype)
        {
            case ZAP_OP_SQL_PING:
                rc = reply_bin(c, ctx, 0, 0, RecoveryInProgress() ? 1 : 0,
                               PG_VERSION_STR, NULL, 0, NULL, 0);
                return rc < 0 ? FRAME_CLOSE : FRAME_DONE;

            case ZAP_OP_SQL_BEGIN:
            {
                uint32_t flags = (root + ZAP_BIN_REQ_SLOTSIZE <= size)
                                 ? zap_rd_u32(frame + root + ZAP_BIN_REQ_FLAGS) : 0;
                *level = bin_isolation_level(flags);
                if (*level < 0)
                    rc = reply_bin_err(c, ctx, 400, "22023", "invalid isolation level");
                else if (!tx_worker)
                {
                    *is_binary_handoff = true;
                    return FRAME_HANDOFF;
                }
                else
                    rc = begin_tx(c, ctx, *level, true);
                return rc < 0 ? FRAME_CLOSE : FRAME_DONE;
            }

            case ZAP_OP_SQL_COMMIT:
                rc = commit_tx(c, ctx, true);
                return rc < 0 ? FRAME_CLOSE : FRAME_DONE;

            case ZAP_OP_SQL_ROLLBACK:
                abort_tx(c);
                rc = reply_bin(c, ctx, 0, 0, 0, NULL, NULL, 0, NULL, 0);
                return rc < 0 ? FRAME_CLOSE : FRAME_DONE;

            case ZAP_OP_SQL_QUERY:
            case ZAP_OP_SQL_EXEC:
                rc = run_bin_sql_frame(c, ctx, ftype, frame, root, size, c->in_tx || c->failed);
                return rc < 0 ? FRAME_CLOSE : FRAME_DONE;
        }
        return FRAME_CLOSE;
    }

	/* Legacy zap-proto/http frames (0x01) are rejected fail-closed. */
	if (ftype == 1u)
	{
		rc = reply_bin_err(c, ctx, 400, "0A000",
						   "legacy zap-proto/http frames (0x01/0x02) are rejected; use native binary SQL ZAP opcodes (0x10..0x15) or ZAP v2 OpRequest (0x82)");
		return rc < 0 ? FRAME_CLOSE : FRAME_DONE;
	}

	/* Pure Native Binary ZAP v2 OpRequest (0x82 -> OpResponse 0x83) */
	if (ftype != ZAP_MSG_OP_REQUEST)
		return FRAME_CLOSE;

	if (!zap_legacy_json_allowed())
	{
		rc = reply_bin_err(c, ctx, 400, "0A000",
						   "JSON-in-ZAP OpRequest (0x82) frames disabled; use native binary SQL ZAP opcodes (0x10..0x15)");
		return rc < 0 ? FRAME_CLOSE : FRAME_DONE;
	}

	{
		uint32_t	op_id_len,
					hdrs_len,
					body_len;
		const uint8_t *op_id_b,
				   *hdrs_b,
				   *body_b;
		char		path[128];

		if (size - root < ZAP_OP_REQ_SLOTSIZE)
			return reply(c, ctx, 400, "{\"error\":\"bad frame\"}") < 0 ? FRAME_CLOSE : FRAME_DONE;

		hdrs_b = zap_read_var(frame, size, root, ZAP_OP_REQ_HEADERS, &hdrs_len);
		if (hdrs_b && zap_validate_headers(hdrs_b, hdrs_len) < 0)
			return reply(c, ctx, 400, "{\"error\":\"bad headers\"}") < 0 ? FRAME_CLOSE : FRAME_DONE;

		op_id_b = zap_read_var(frame, size, root, ZAP_OP_REQ_OP_ID, &op_id_len);
		if (zap_extract_op_path(op_id_b, op_id_len, path, sizeof(path)) < 0)
			return reply(c, ctx, 400, "{\"error\":\"bad op_id\"}") < 0 ? FRAME_CLOSE : FRAME_DONE;

		body_b = zap_read_var(frame, size, root, ZAP_OP_REQ_PAYLOAD, &body_len);

		if (strcmp(path, "/begin") == 0 || strcmp(path, "/tx/begin") == 0)
		{
			*level = parse_isolation(body_b, body_len);
			if (*level < 0)
				rc = reply(c, ctx, 400, "{\"error\":\"isolation is read committed, repeatable read or serializable\"}");
			else if (!tx_worker)
			{
				*is_binary_handoff = false;
				return FRAME_HANDOFF;
			}
			else
				rc = begin_tx(c, ctx, *level, false);
		}
		else if (strcmp(path, "/commit") == 0 || strcmp(path, "/tx/commit") == 0)
			rc = commit_tx(c, ctx, false);
		else if (strcmp(path, "/rollback") == 0 || strcmp(path, "/tx/rollback") == 0)
		{
			abort_tx(c);
			rc = reply(c, ctx, 200, "{\"ok\":true}");
		}
		else if (c->in_tx || c->failed)
			rc = tx_request(c, ctx, path, body_b, body_len);
		else
			rc = single_request(c, ctx, path, body_b, body_len);
		return rc < 0 ? FRAME_CLOSE : FRAME_DONE;
	}
}

static FrameOutcome
serve_frame(ZapConn *c, MemoryContext ctx, bool tx_worker, int *level, bool *is_binary_handoff)
{
    uint8_t *frame;
    uint32_t flen;
    FrameOutcome out;

    MemoryContextSwitchTo(ctx);
    if (read_frame(c, &frame, &flen) < 0)
        return FRAME_CLOSE;
    c->last = GetCurrentTimestamp();
    out = handle_frame(c, ctx, frame, flen, tx_worker, level, is_binary_handoff);
    MemoryContextSwitchTo(ctx);
    MemoryContextReset(ctx);
    return out;
}

/* ---- hand-off: a connection and its isolation + wire mode, one datagram ---- */

static int
handoff_send(int fd, int level, bool is_binary)
{
    struct msghdr msg;
    struct iovec iov;
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr *cm;
    ZapHandoff payload;

    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));
    memset(&payload, 0, sizeof(payload));
    payload.level = level;
    payload.is_binary = is_binary ? 1 : 0;

    iov.iov_base = &payload;
    iov.iov_len = sizeof(payload);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    for (;;)
    {
        if (sendmsg(zap_handoff[0], &msg, 0) >= 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static int
handoff_recv(int *level, bool *is_binary)
{
    struct msghdr msg;
    struct iovec iov;
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr *cm;
    ZapHandoff payload;
    int fd = -1;

    memset(&msg, 0, sizeof(msg));
    memset(&payload, 0, sizeof(payload));
    iov.iov_base = &payload;
    iov.iov_len = sizeof(payload);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(zap_handoff[1], &msg, MSG_DONTWAIT) < (ssize_t) sizeof(payload))
        return -1;
    for (cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm))
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS)
            memcpy(&fd, CMSG_DATA(cm), sizeof(int));
    *level = payload.level;
    *is_binary = payload.is_binary != 0;
    return fd;
}

static void
close_conn(ZapConn *c)
{
    abort_tx(c);
    if (c->tx_fd >= 0)
    {
        close(c->tx_fd);
        c->tx_fd = -1;
    }
    if (c->ssl)
    {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd >= 0)
    {
        close(c->fd);
        c->fd = -1;
    }
    c->handshake_done = false;
    c->handshake_want_write = false;
}

static const char *
zap_resolve_database(void)
{
    const char *db;

    if (zap_database && zap_database[0] != '\0')
        return zap_database;
    db = getenv("SQL_DB");
    if (db && db[0] != '\0')
        return db;
    return "postgres";
}

/*
 * A listener is bound to a single identity at postmaster startup. Neither
 * a client frame nor a search path may choose its login. Check the actual
 * authenticated role, including changes made after startup, before each
 * new transaction on a reused worker.
 */
static void
zap_check_worker_role(void)
{
	HeapTuple tuple;
	Form_pg_authid role;
	bool valid;

	if (!zap_worker_role || !zap_worker_role[0])
		return;
	tuple = SearchSysCache1(AUTHOID, ObjectIdGetDatum(GetAuthenticatedUserId()));
	if (!HeapTupleIsValid(tuple))
		ereport(FATAL, (errmsg("zap: configured worker role no longer exists")));
	role = (Form_pg_authid) GETSTRUCT(tuple);
	valid = strcmp(NameStr(role->rolname), zap_worker_role) == 0 &&
			role->rolcanlogin && !role->rolsuper && !role->rolcreaterole &&
			!role->rolcreatedb && !role->rolreplication && !role->rolbypassrls;
	ReleaseSysCache(tuple);
	if (!valid)
		ereport(FATAL,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("zap: worker_role must be a non-administrative login")));
}

static bool
zap_check_role_setting(char **value, void **extra, GucSource source)
{
	if (*value && (!(*value)[0] || strlen(*value) >= NAMEDATALEN))
	{
		GUC_check_errdetail("Specify a nonempty Hanzo SQL role name shorter than NAMEDATALEN.");
		return false;
	}
	return true;
}

static void
zap_worker_init(void)
{
    pqsignal(SIGTERM, die);
    pqsignal(SIGHUP, SignalHandlerForConfigReload);
    BackgroundWorkerUnblockSignals();
    RegisterXactCallback(zap_precommit, NULL);
	BackgroundWorkerInitializeConnection(zap_resolve_database(),
										 zap_worker_role && zap_worker_role[0] ? zap_worker_role : NULL, 0);

    SetCurrentStatementStartTimestamp();
    StartTransactionCommand();
    PushActiveSnapshot(GetTransactionSnapshot());
	zap_check_worker_role();
    PopActiveSnapshot();
    CommitTransactionCommand();

    if (zap_legacy_json_allowed())
    {
        if (zap_can_write())
            zap_try_ensure_tables();
        else
            elog(LOG, "zap: deferring _entities/_zap_kv table provisioning (%s)",
                 RecoveryInProgress() ? "recovery in progress" : "read-only/fenced");
    }
}

static int
zap_listen(const char *bind_addr, int port)
{
    struct sockaddr_in addr;
    int opt = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        ereport(ERROR, (errmsg("zap: socket() failed: %m")));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (strcmp(bind_addr, "*") == 0 || strcmp(bind_addr, "0.0.0.0") == 0)
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    else if (strcmp(bind_addr, "localhost") == 0)
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1)
    {
        close(fd);
        ereport(ERROR, (errmsg("zap: invalid zap.listen_address \"%s\" (expected IPv4 address)", bind_addr)));
    }
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0)
    {
        int save_errno = errno;
        close(fd);
        errno = save_errno;
        ereport(ERROR, (errmsg("zap: bind() %s:%d failed: %m", bind_addr, port)));
    }
    if (listen(fd, 1024) < 0)
    {
        int save_errno = errno;
        close(fd);
        errno = save_errno;
        ereport(ERROR, (errmsg("zap: listen() failed: %m")));
    }
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
    {
        int save_errno = errno;
        close(fd);
        errno = save_errno;
        ereport(ERROR, (errmsg("zap: fcntl(O_NONBLOCK) failed: %m")));
    }
    return fd;
}

/* Forward one complete length-prefixed frame from TLS client -> tx worker socketpair. */
static int
bridge_client_to_tx(ZapConn *c, MemoryContext ctx)
{
    uint8_t *frame;
    uint32_t flen;
    uint8_t hdr[4];
    int rc;

    MemoryContextSwitchTo(ctx);
    if (read_frame(c, &frame, &flen) < 0)
    {
        MemoryContextReset(ctx);
        return -1;
    }
    zap_wr_u32be(hdr, flen);
    rc = write_all_fd(c->tx_fd, hdr, 4);
    if (rc == 0)
        rc = write_all_fd(c->tx_fd, frame, flen);
    MemoryContextReset(ctx);
    return rc;
}

/* Forward one complete length-prefixed reply frame from tx worker -> TLS client. */
static int
bridge_tx_to_client(ZapConn *c, MemoryContext ctx)
{
    uint8_t *frame;
    uint32_t flen;
    uint8_t hdr[4];
    int rc;

    MemoryContextSwitchTo(ctx);
    if (read_frame_fd(c->tx_fd, &frame, &flen) < 0)
    {
        MemoryContextReset(ctx);
        return -1;
    }
    zap_wr_u32be(hdr, flen);
    rc = write_all(c, hdr, 4);
    if (rc == 0)
        rc = write_all(c, frame, flen);
    MemoryContextReset(ctx);
    return rc;
}

/* Drive non-blocking Pure-PQ mTLS 1.3 handshake for one connection.
 * Returns 1 when complete+verified, 0 if still in progress, -1 to close. */
static int
drive_handshake(ZapConn *c)
{
    int rc = SSL_accept(c->ssl);
    if (rc == 1)
    {
        if (!zap_verify_peer_pq(c->ssl))
            return -1;
        c->handshake_done = true;
        c->handshake_want_write = false;
        c->last = GetCurrentTimestamp();
        return 1;
    }
    {
        int err = SSL_get_error(c->ssl, rc);
        if (err == SSL_ERROR_WANT_READ)
        {
            c->handshake_want_write = false;
            return 0;
        }
        if (err == SSL_ERROR_WANT_WRITE)
        {
            c->handshake_want_write = true;
            return 0;
        }
        {
            unsigned long e = ERR_get_error();
            char ebuf[256];
            if (e != 0)
            {
                ERR_error_string_n(e, ebuf, sizeof(ebuf));
                elog(LOG, "zap pq-mtls: handshake rejected (ssl_err=%d): %s", err, ebuf);
            }
            else
            {
                int se = errno;
                elog(LOG, "zap pq-mtls: handshake rejected (ssl_err=%d errno=%d)", err, se);
            }
        }
    }
    return -1;
}

static void
statement_loop(const char *bind_addr, int port)
{
    int zap_listen_fd;
    MemoryContext msgctx = AllocSetContextCreate(TopMemoryContext, "zap message", ALLOCSET_DEFAULT_SIZES);
    ZapConn *conns = palloc0(sizeof(ZapConn) * zap_max_conns);
    /* Up to 1 listen fd + 2 fds per connection (client fd + optional tx_fd bridge) */
    struct pollfd *pfds = palloc0(sizeof(struct pollfd) * (2 * zap_max_conns + 1));
    int *pfd_conn = palloc0(sizeof(int) * (2 * zap_max_conns + 1));
    bool *pfd_is_tx = palloc0(sizeof(bool) * (2 * zap_max_conns + 1));
    int nconns = 0;

    zap_init_pq_tls();
    zap_listen_fd = zap_listen(bind_addr, port);

    for (;;)
    {
        int nfds = 0, i, rc;
        int poll_ms = 200;
        TimestampTz now = GetCurrentTimestamp();

        CHECK_FOR_INTERRUPTS();
        if (!PostmasterIsAlive())
            proc_exit(1);

        pfds[nfds].fd = nconns < zap_max_conns ? zap_listen_fd : -1;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_conn[nfds] = -1;
        pfd_is_tx[nfds] = false;
        nfds++;

        for (i = 0; i < nconns; i++)
        {
            ZapConn *c = &conns[i];
            if (c->fd < 0)
                continue;

            /* Reap stalled TLS handshakes promptly. */
            if (c->ssl && !c->handshake_done)
            {
                long elapsed_ms = (long) ((now - c->last) / 1000);
                if (elapsed_ms >= ZAP_HANDSHAKE_TIMEOUT_MS)
                {
                    close_conn(c);
                    continue;
                }
            }

            if (c->ssl && c->handshake_done && SSL_pending(c->ssl) > 0)
                poll_ms = 0;

            pfds[nfds].fd = c->fd;
            pfds[nfds].events = (c->ssl && !c->handshake_done && c->handshake_want_write)
                                ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            pfd_conn[nfds] = i;
            pfd_is_tx[nfds] = false;
            nfds++;

            if (c->tx_fd >= 0)
            {
                pfds[nfds].fd = c->tx_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                pfd_conn[nfds] = i;
                pfd_is_tx[nfds] = true;
                nfds++;
            }
        }

        rc = poll(pfds, nfds, poll_ms);
        if (rc < 0)
            continue;

        if (pfds[0].revents & POLLIN)
        {
            int fd = accept(zap_listen_fd, NULL, NULL);
            if (fd >= 0)
            {
                if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0)
                {
                    ZapConn *c = &conns[nconns];
                    memset(c, 0, sizeof(*c));
                    c->fd = fd;
                    c->tx_fd = -1;
                    c->last = GetCurrentTimestamp();

                    if (zap_tls_active)
                    {
                        c->ssl = SSL_new(zap_ssl_ctx);
                        if (!c->ssl || SSL_set_fd(c->ssl, fd) != 1)
                        {
                            close_conn(c);
                        }
                        else
                        {
                            SSL_set_accept_state(c->ssl);
                            if (drive_handshake(c) < 0)
                                close_conn(c);
                            else
                                nconns++;
                        }
                    }
                    else
                    {
                        c->handshake_done = true;
                        nconns++;
                    }
                }
                else
                    close(fd);
            }
        }

        for (i = 1; i < nfds; i++)
        {
            int ci = pfd_conn[i];
            ZapConn *c;
            short rev;

            if (ci < 0 || ci >= nconns)
                continue;
            c = &conns[ci];
            if (c->fd < 0)
                continue;

            rev = pfds[i].revents;

            if (pfd_is_tx[i])
            {
                if (c->tx_fd < 0 || !(rev & (POLLIN | POLLHUP | POLLERR)))
                    continue;
                if (bridge_tx_to_client(c, msgctx) < 0)
                    close_conn(c);
                continue;
            }

            /* Client socket event (or buffered SSL_pending bytes) */
            if (!(rev & (POLLIN | POLLOUT | POLLHUP | POLLERR)) &&
                !(c->ssl && c->handshake_done && SSL_pending(c->ssl) > 0))
                continue;

            if (c->ssl && !c->handshake_done)
            {
                if (drive_handshake(c) < 0)
                    close_conn(c);
                continue;
            }

            if (c->tx_fd >= 0)
            {
                if (bridge_client_to_tx(c, msgctx) < 0)
                    close_conn(c);
                continue;
            }

            {
                int level = 0;
                bool is_bin = false;

                switch (serve_frame(c, msgctx, false, &level, &is_bin))
                {
                    case FRAME_DONE:
                        break;
                    case FRAME_HANDOFF:
                        if (!c->ssl)
                        {
                            if (handoff_send(c->fd, level, is_bin) < 0)
                            {
                                int e = errno;
                                elog(WARNING, "zap: hand-off failed: %s", strerror(e));
                            }
                            close(c->fd);
                            c->fd = -1;
                        }
                        else
                        {
                            /* Keep TLS state in this worker and bridge plaintext
                             * frames over an anonymous kernel AF_UNIX socketpair. */
                            int sp[2];
                            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) < 0)
                            {
                                int e = errno;
                                elog(WARNING, "zap: tx bridge socketpair() failed: %s", strerror(e));
                                close_conn(c);
                                break;
                            }
                            if (fcntl(sp[0], F_SETFL, O_NONBLOCK) < 0 ||
                                handoff_send(sp[1], level, is_bin) < 0)
                            {
                                int e = errno;
                                elog(WARNING, "zap: TLS tx hand-off failed: %s", strerror(e));
                                close(sp[0]);
                                close(sp[1]);
                                close_conn(c);
                                break;
                            }
                            close(sp[1]);
                            c->tx_fd = sp[0];
                        }
                        break;
                    case FRAME_CLOSE:
                        close_conn(c);
                        break;
                }
            }
        }

        for (i = 0; i < nconns;)
        {
            if (conns[i].fd < 0)
                conns[i] = conns[--nconns];
            else
                i++;
        }
    }

    for (int i = 0; i < nconns; i++)
        close_conn(&conns[i]);
    close(zap_listen_fd);
    if (zap_ssl_ctx)
        SSL_CTX_free(zap_ssl_ctx);
}

/* A transaction worker: takes one handed-off connection (either direct loopback
 * fd or anonymous AF_UNIX socketpair from a TLS statement worker), opens its
 * transaction, and serves it until close or idle timeout. */
static void
transaction_loop(void)
{
    MemoryContext msgctx = AllocSetContextCreate(TopMemoryContext, "zap message", ALLOCSET_DEFAULT_SIZES);

    for (;;)
    {
        ZapConn c;
        int level = 0;
        bool is_binary = false;
        int rc;

        CHECK_FOR_INTERRUPTS();
        rc = WaitLatchOrSocket(MyLatch,
                               WL_LATCH_SET | WL_SOCKET_READABLE | WL_EXIT_ON_PM_DEATH,
                               zap_handoff[1], -1L, PG_WAIT_EXTENSION);
        ResetLatch(MyLatch);
        if (!(rc & WL_SOCKET_READABLE))
            continue;

        memset(&c, 0, sizeof(c));
        c.tx_fd = -1;
        c.fd = handoff_recv(&level, &is_binary);
        if (c.fd < 0)
            continue;
        if (fcntl(c.fd, F_SETFL, O_NONBLOCK) != 0)
        {
            close(c.fd);
            continue;
        }
        c.handshake_done = true;
        c.last = GetCurrentTimestamp();

        MemoryContextSwitchTo(msgctx);
        if (begin_tx(&c, msgctx, level, is_binary) < 0)
        {
            close_conn(&c);
            MemoryContextReset(msgctx);
            continue;
        }
        MemoryContextReset(msgctx);

        while (c.fd >= 0)
        {
            struct pollfd pfd;
            long waited = (long) ((GetCurrentTimestamp() - c.last) / 1000);
            int next = 0;
            bool next_bin = false;

            CHECK_FOR_INTERRUPTS();
            if (!PostmasterIsAlive())
                proc_exit(1);
            if (waited >= zap_tx_idle_timeout)
            {
                if (c.in_tx)
                    elog(LOG, "zap: transaction idle %ld ms; rolled back", waited);
                close_conn(&c);
                break;
            }
            pfd.fd = c.fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, (int) Min(200, zap_tx_idle_timeout - waited)) <= 0)
                continue;
            if (serve_frame(&c, msgctx, true, &next, &next_bin) == FRAME_CLOSE)
                close_conn(&c);
        }
        if (c.fd >= 0)
            close_conn(&c);
    }
}

void
zap_worker_main(Datum main_arg)
{
    bool tx_worker = DatumGetInt32(main_arg) >= zap_workers;
    char bind_addr[128];
    int port;

    zap_worker_init();
    zap_resolve_listen(bind_addr, sizeof(bind_addr), &port);
    elog(LOG, "zap: %s worker serving %s:%d (require_pq=%s)",
         tx_worker ? "transaction" : "statement",
         bind_addr, port,
         zap_effective_require_pq() ? "on" : "off");
    if (tx_worker)
        transaction_loop();
    else
        statement_loop(bind_addr, port);
}

static void
zap_open_handoff(void)
{
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, zap_handoff) < 0)
        ereport(FATAL, (errmsg("zap: socketpair() failed: %m")));
}

void
_PG_init(void)
{
    int i;
    char bind_addr[128];
    int port;

    DefineCustomBoolVariable("zap.enabled",
                             "Enable the binary ZAP listener background workers.",
                             NULL, &zap_enabled, false,
                             PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.listen_address",
                               "IPv4 address the ZAP listener binds (default \"127.0.0.1\").",
                               NULL, &zap_listen_address, "127.0.0.1",
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("zap.port",
                            "Port the ZAP listener binds.",
                            NULL, &zap_port, 9651, 1, 65535,
                            PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("zap.workers",
                            "ZAP statement workers: each answers many connections, a request at a time.",
                            NULL, &zap_workers, 4, 1, 64,
                            PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("zap.tx_workers",
                            "ZAP transaction workers: each serves one connection holding a transaction.",
                            NULL, &zap_tx_workers, 8, 1, 256,
                            PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.database",
                               "Database the ZAP listener connects to (default $SQL_DB).",
                               NULL, &zap_database, NULL,
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomStringVariable("zap.worker_role",
							   "Non-administrative login for all binary SQL workers on this listener.",
							   NULL, &zap_worker_role, NULL,
							   PGC_POSTMASTER, 0, zap_check_role_setting, NULL, NULL);
    DefineCustomIntVariable("zap.tx_idle_timeout",
                            "Milliseconds a transaction connection may sit idle before it is closed and its transaction rolled back.",
                            NULL, &zap_tx_idle_timeout, 10000, 100, 3600000,
                            PGC_POSTMASTER, GUC_UNIT_MS, NULL, NULL, NULL);
    DefineCustomIntVariable("zap.max_connections",
                            "Connections one ZAP statement worker serves at once.",
                            NULL, &zap_max_conns, 256, 1, 4096,
                            PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomBoolVariable("zap.require_pq",
                             "Require Pure-PQ mTLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA) with zero plaintext fallback.",
                             NULL, &zap_require_pq, false,
                             PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.tls_cert",
                               "Path to Pure-PQ ML-DSA server certificate PEM (or $SQL_ZAP_TLS_CERT / $HANZO_ZAP_TLS_CERT).",
                               NULL, &zap_tls_cert, NULL,
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.tls_key",
                               "Path to Pure-PQ ML-DSA server private key PEM (or $SQL_ZAP_TLS_KEY / $HANZO_ZAP_TLS_KEY).",
                               NULL, &zap_tls_key, NULL,
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.tls_ca",
                               "Path to Pure-PQ ML-DSA client CA bundle PEM (or $SQL_ZAP_TLS_CA / $HANZO_ZAP_TLS_CA).",
                               NULL, &zap_tls_ca, NULL,
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("zap.tls_groups",
                               "Colon-separated pure FIPS 203 ML-KEM TLS 1.3 groups (default \"MLKEM1024\").",
                               NULL, &zap_tls_groups, "MLKEM1024",
                               PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("zap.allow_legacy_json",
							 "Allow JSON-payload ZAP v2 OpRequest (0x82/0x83) frames alongside native binary SQL opcodes (0x10..0x15) when not in strict PQ mode.",
							 NULL, &zap_allow_legacy_json, false,
							 PGC_POSTMASTER, 0, NULL, NULL, NULL);

	if (!process_shared_preload_libraries_in_progress || !zap_enabled)
	{
		return;
	}

	/*
	 * Do not give a network client the bootstrap superuser's privileges.
	 * Keep PostgreSQL available for recovery and role provisioning, but
	 * register no PQ listener or workers without an explicit login.
	 */
	if (zap_effective_require_pq() && (!zap_worker_role || !zap_worker_role[0]))
	{
		ereport(WARNING,
				(errmsg("zap: PQ listener disabled until zap.worker_role is configured"),
				 errhint("Set a restricted LOGIN role and restart the member.")));
		return;
	}

    zap_open_handoff();
    zap_resolve_listen(bind_addr, sizeof(bind_addr), &port);

    for (i = 0; i < zap_workers + zap_tx_workers; i++)
    {
        BackgroundWorker worker;

        memset(&worker, 0, sizeof(worker));
        worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION;
        worker.bgw_start_time = BgWorkerStart_ConsistentState;
        worker.bgw_restart_time = 5;
        snprintf(worker.bgw_library_name, BGW_MAXLEN, "zap_fdw");
        snprintf(worker.bgw_function_name, BGW_MAXLEN, "zap_worker_main");
        snprintf(worker.bgw_name, BGW_MAXLEN, "zap %s %d",
                 i < zap_workers ? "statement" : "transaction", i);
        snprintf(worker.bgw_type, BGW_MAXLEN, "zap listener");
        worker.bgw_main_arg = Int32GetDatum(i);
        RegisterBackgroundWorker(&worker);
    }
    elog(LOG, "zap: %d statement and %d transaction worker(s) on %s:%d (require_pq=%s)",
         zap_workers, zap_tx_workers, bind_addr, port,
         zap_effective_require_pq() ? "on" : "off");
}
