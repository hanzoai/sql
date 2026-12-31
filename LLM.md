# Hanzo SQL (`sql` / `sqld`)

Hanzo SQL 19.0 Relational Database Engine
=========================================

This repository contains the C source fork of Hanzo SQL 19.0 (`sqld`, `sql`,
`sql_*`, `contrib/zap_fdw`, `contrib/hanzo_iam`) and its native Pure-PQ Quasar
HA supervisor (`cmd/sqlha/`).

## hanzo-sql: the image, native Quasar HA (`hanzo-sql-ha`), and its reconciler

`ghcr.io/hanzoai/sql` compiles `sqld`, `sql`, and the full `sql_*` CLI suite
(`/usr/local/bin/sql* -> /usr/lib/hanzo-sql/bin/*`) 100% from this repository's
Hanzo SQL 19.0 GA C source fork on Ubuntu 26.04 LTS (OpenSSL 3.5+ native FIPS 203
MLKEM1024 + FIPS 204 ML-DSA-65 + io_uring AIO, zero upstream `FROM postgres:*`
image and zero database apt packages), with source-built PostGIS, pgvector,
pg_cron, `contrib/zap_fdw`, and `contrib/hanzo_iam`, a self-contained
`entrypoint.sh` (`SQL_*` env vars only), and `sqlha` -> `hanzo-sql-ha`
(`cmd/sqlha/`), backed directly by `hanzoai/ha` Quasar consensus (`hanzod`
Pure-PQ binary ZAP on `zap+pq://127.0.0.1:9182`, zero Patroni/Raft/gRPC/etcd).
`hanzo-wal-archive` (`cmd/archive/`) archives, restores and verifies WAL in S3 over
`zap+pq://` (TLS 1.3, MLKEM1024, ML-DSA, client certificate) and refuses every other
scheme, key exchange and certificate; the image build runs its tests.
`contrib/zap_fdw` speaks native binary SQL ZAP (`0x10..0x1F`) and Pure Native
Binary ZAP v2 (`0x82` `OpRequest` -> `0x83` `OpResponse`, zero legacy
`zap-proto/http` `0x01/0x02`).

- `AC_INIT([Hanzo SQL], [19.0], [security@hanzo.ai], [hanzo-sql], [https://hanzo.ai/sql])`:
  `SELECT version();` reports `Hanzo SQL 19.0 ...`, `sqld --version` reports
  `sqld (Hanzo SQL) 19.0`, and `sql --version` reports `sql (Hanzo SQL) 19.0`,
  while keeping C extension ABI symbols (`postgres.h`, `PGconn`, `libpq.so.5`,
  `server_version = 19.0`, `server_version_num = 190000`) intact.
- `libpq` (`src/interfaces/libpq/fe-connect.c`) natively resolves canonical
  `SQL_HOST`, `SQL_HOSTADDR`, `SQL_PORT`, `SQL_DB`, `SQL_USER`, `SQL_PASSWORD`,
  `SQL_PASSFILE`, `SQL_SSLMODE`, `SQL_SSLROOTCERT`, `SQL_SSLCERT`, `SQL_SSLKEY`,
  `SQL_APPNAME`, and `sql://` URIs first before legacy `PG*` fallbacks.
- `hanzo-sql-ha` accepts ONLY canonical `SQL_*`, `QUASAR_*`, and `ZAP_*` env vars
  (default writer lease `/hanzo/ha/sql/writer`, honoring `QUASAR_LEASE_KEY` /
  `HANZO_HA_LEASE_KEY` overrides) and rejects any `PATRONI_*` env var fail-closed.
- Primary holds the Quasar writer lease, monotonically advances `hanzo_ha_fence`, and
  fails closed (`ALTER SYSTEM SET default_transaction_read_only = on`,
  `pg_reload_conf()`, and stale writer backend termination) on quorum or lease loss.
- Standbys write `standby.signal` + `primary_conninfo` pointing at the Quasar lease
  owner, monitor WAL replay LSN, and when `QUASAR_TAKEOVER=1` win highest-LSN
  selection + Quasar CAS BEFORE running `sql_ctl promote`. Demoted primaries run
  `sql_rewind` against the new primary before rejoining as standbys.
- `docker-entrypoint-initdb.d/02-hanzo-ha-fence.sql` installs `hanzo_ha_fence` and
  `hanzo_ha_assert_writer_epoch(p_service, p_expected_epoch)`.

`bin/reconcile` runs under lightweight system `python3` (`python3-psycopg2`,
`python3-yaml`, zero Patroni) as the sidecar of a sql pod. Each pass it makes the
cluster equal a declared file, and acts only on the leader (`pg_is_in_recovery()`
false), over the local socket; on a standby it does nothing. It reads the file only
when its bytes equal the SHA-256 it is started with (`--sha256`, an argument in the
pod spec; a pin beside the file would be edited with it). In order it:

- creates each declared role `LOGIN NOSUPERUSER NOREPLICATION NOBYPASSRLS` with no
  password (`CREATEDB`/`CREATEROLE` only where declared) and sets
  `synchronous_commit=on` on it;
- adds every `oauth` role to the group `sql_iam` (`enroll` adds ADMIN OPTION);
- runs `CREATE DATABASE ... OWNER`, revokes CONNECT from PUBLIC on each declared
  database and grants it to the roles whose `connect` lists it;
- adopts an existing database (`adopt: <role>`) by `ALTER ... OWNER TO` on each
  object that role owns there, never `REASSIGN OWNED BY`, then lists what the role
  still owns there and reports each object (a foreign-data wrapper, an event
  trigger and a subscription can only belong to a superuser); an `adopt` role
  that does not exist is reported;
- reports every `sql_iam` member whose `rolpassword` is not NULL (exit status 1);
- PATCHes the declared `dcs:` block through Patroni's local REST API until
  `/config` equals it, and reloads pg_hba when the hash of its lines changes. The
  hash is kept as the comment on the role `sql_iam`.

It drops nothing, sets no password, alters no role the file does not name, and
logs every statement. Identifiers are always quoted. Every connection sets
`lock_timeout` (5 s) and `statement_timeout` (60 s): a session holding a lock
fails one step, which is reported, and the next pass retries; the pass and the
table's other users are never held longer. Declared file keys: `roles` (`oauth`,
`createdb`, `createrole`, `enroll`, `connect`), `databases` (`owner`, `adopt`),
`dcs` (Patroni's dynamic config, whole); the module docstring is the reference.

A declared role is converged to `LOGIN NOSUPERUSER NOREPLICATION NOBYPASSRLS` and
the two flags, so a role that needs more (REPLICATION, BYPASSRLS, a membership such
as `pg_read_all_data`) is not declared: it is left as it is. The file refuses the
superuser (`SQL_USER`), the Patroni replication user (`SQL_REPLICATION_USER`),
`sql_iam` and `pg_*`, so a declaration cannot strip `replicator` of REPLICATION.

pg_hba lives in the DCS and Patroni writes it to every member. A
`postgresql.pg_hba` in a member's own Patroni file shadows it, and the pass then
errors on every run (after waiting 30 s) that pg_hba.conf does not hold the
declared lines: remove the local one.

The sidecar needs the server's socket directory shared with it, `SQL_USER`,
`SQL_REPLICATION_USER`, and `PATRONI_RESTAPI_USERNAME`/`PATRONI_RESTAPI_PASSWORD`.

Tests: `python3 bin/test_reconcile.py` starts a leader and a standby under Patroni
(server binaries via `sql_config` on PATH, else the newest
`/usr/lib/postgresql/*/bin`; `patroni[raft]`, psycopg2 and PyYAML importable). It
is run by hand, against the image's PostgreSQL major (18): CI has no server and the
image has no raft extra. Last run on PostgreSQL 16.15 and 18.6.

## One disk format on every architecture

A data directory, a base backup and WAL written on amd64 work on arm64 and the
reverse, so a cluster may mix them. The page layout is already the same on both.
What could differ is what the server computes and then stores in an index, so:

- `configure.ac`, `configure` and `meson.build` add `-ffp-contract=off` (aarch64
  fuses `a*b+c` by default, x86-64 does not) and `-fsigned-char`. `sql_config`
  hands both flags to every PGXS extension. PostGIS
  builds its core outside PGXS, so the Dockerfile passes them to it.
- `entrypoint.sh` creates clusters with the builtin `C.UTF-8` locale. Sort order
  is then compiled into the server and does not move with the C library. A
  database made with a libc locale such as `en_US.utf8` is only safe between
  hosts whose C library is the same version: dump and load it to move it over.
- `.hanzo/workflows/portable.yml` runs `scripts/portable.sh` on real hardware of
  each architecture. One writes a cluster, the other replays its WAL, compares
  every row, checks every index against its table, rebuilds the indexes and
  compares them byte for byte, then takes over as the writer.

`sin`, `exp` and the like come from the C library. Do not index their results
unless every host has the same C library.

## contrib/hanzo_iam

OAuth validator for hanzo-sql (`oauth_validator_libraries = 'hanzo_iam'`), built with PGXS
against PostgreSQL 18 (the server the image ships), not by the top-level build. The pg_hba.conf
line is `oauth issuer="https://hanzo.id" scope="hanzo-sql" validator=hanzo_iam
delegate_ident_mapping=1`.

- **Trust**: the public keys `<kid>.pem` in GUC `hanzo_iam.dir` (SIGHUP), read on every
  connection, so removing a file revokes its key at once. Rotation adds a file, runs both, removes
  the old one. No HTTP to IAM.
- **Token**: compact JWS, RS256 (OpenSSL EVP, RSA key of at least 2048 bits, at most 16 KiB of
  PEM). At most 8192 bytes whole, three parts; each part decodes into a buffer capped at 6 KiB, so
  the size check is not the only bound. `iss` is `https://hanzo.id`, `aud` holds `hanzo-sql`, `typ`
  is `sql`, no `act`, `sub` is `sql:<role>`, `exp` and `iat` required, `exp` at most 60 s past,
  `iat` at most 60 s ahead, `nbf` optional and, when present, at most 60 s ahead, `exp - iat` in
  (0, 600] s. `typ` is a claim: the JOSE header's own `typ` is not read, so a minter puts `typ`
  in the claims (a header of `JWT` is fine). The claims are not parsed until the signature
  verifies. JSON goes through PG's jsonapi, escapes decoded; a member a check names may appear
  once, however it is spelled.
- **Authorization**: `authn_id` is the role in `sub`; the connection is authorized only when it
  equals the role requested. Why a token was refused is one `hanzo_iam: <reason>` log line from a
  fixed list (a role mismatch logs `role mismatch` and neither role), never sent to the client. A
  key file that cannot be opened or is no PEM public key is also named by its path, for the
  operator.
- **Files**: `token.c` is pure (server module and fuzz target both compile it), `hanzo_iam.c` is
  the module. Tests: `make installcheck` runs `t/001_hanzo_iam.pl` against an installed server;
  `make fuzz` builds `fuzz/fuzz` (libFuzzer, ASan, UBSan; seeds in `fuzz/corpus`), run with
  `-max_len=9500` so inputs reach past the 8 KiB bound.
- **CI**: nothing runs the TAP test or the fuzz target. `hanzo.yml` declares no `test:` lane and
  the Dockerfile only compiles the module, so run both by hand (PostgreSQL 18, `make installcheck`;
  `make fuzz`, 10 minutes clean) before changing `token.c` or `hanzo_iam.c`.
