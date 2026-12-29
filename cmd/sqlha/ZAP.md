# Native SQL over ZAP

Each listener serves one PostgreSQL login and one database. Use a separate
endpoint for each required identity. The driver checks both names on a fresh
connection before returning it to the pool. Preserve the native authorization
and write fence on every member.

## Prepare a member

1. Provision a dedicated PostgreSQL LOGIN role and grant only the application
   privileges it needs. The role cannot have SUPERUSER, CREATEROLE, CREATEDB,
   REPLICATION or BYPASSRLS. Review its memberships as well. Configure
   `zap.worker_role` and `zap.database` with the same values the client expects.
   A missing role leaves the strict listener disabled and the local SQL
   control socket available for recovery. Workers recheck the role before
   each new transaction.
2. Preload `zap_fdw` and enable `zap.enabled`. Set `zap.listen_address` to
   `127.0.0.1`, `zap.port` to `9652`, `HANZO_ZAP_REQUIRE_PQ=true` and
   `zap.tls_groups` to `MLKEM1024`. Keep `zap.allow_legacy_json` off. Strict
   workers accept binary frames only.
3. Give the proxy its own client identity. Mount the certificate, key and
   trust bundle read-only. Use `SQL_ZAP_BACKEND_TLS_CERT`,
   `SQL_ZAP_BACKEND_TLS_KEY`, `SQL_ZAP_BACKEND_TLS_CA` and
   `SQL_ZAP_BACKEND_SERVER_NAME`. The name must match the backend certificate
   SAN even though `SQL_ZAP_BACKEND_ADDR=127.0.0.1:9652`. The canonical
   `HANZO_PQ_TLS_DIR` layout uses `client.crt`, `client.key` and `ca.crt`
   for this hop, and `tls.crt`, `tls.key` and `ca.crt` for the listener.
   Check both certificate chains and their extended key usages.
4. Use `SQL_ZAP_PQ_LISTEN` for the front listener. Both hops require mutual
   TLS 1.3, ML-KEM-1024 and an ML-DSA-65 leaf signed by an ML-DSA-65 or
   ML-DSA-87 authority. The SQL supervisor module sets Go's `tlsauth=pq`
   and `tlskex=pq` defaults in the executable. Do not set process-wide TLS
   overrides on other services. `SQL_ZAP_PROXY_ONLY=true` requires a separate
   host coordinator for the database lease.

## Verify and roll out

Build the extension and proxy together. Run the Go race suite under
`cmd/sqlha` and the PostgreSQL 19 tests in `contrib/zap_fdw/verify-pq-zap.sh`
and `verify-fence.sh` as an unprivileged user. Run
`TestZapFDW_PurePQmTLS_BinarySQL_E2E` with the installed extension and
`pg_config` in PATH. A skipped integration test is incomplete.

Before routing traffic to a canary, verify the proxy handshake, a typed
query, the expected role and database, failed wrong-identity checks and a
refused fenced write in an isolated environment. Confirm streaming health
and current lease ownership independently. Keep the previous image and
configuration available together until all checks pass. On a failed check,
stop the rollout and restore the previous pair on the canary. Never start a
second writer or remove a database fence to recover a listener.
