#!/usr/bin/env bash
# Verify that hanzoai/sql builds 100% from its own Hanzo SQL 19.0 GA C source
# fork on Ubuntu 26.04 LTS with 100% Hanzo SQL (`sql` / `sqld` / `sql_*`)
# product branding, canonical `SQL_*` libpq environment variables, ZERO upstream
# `FROM postgres:*` images, ZERO `FROM debian:*` images, ZERO upstream database
# apt packages, ZERO documentdb/mongo shims, ZERO external entrypoint
# dependencies, and ZERO legacy HA tools.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "==> Checking Dockerfile and hanzo/compose.yml for forbidden upstream images/packages..."

if grep -Eiq '^[[:space:]]*FROM[[:space:]]+postgres(:|[[:space:]]|$)' Dockerfile; then
  fail "Dockerfile contains forbidden upstream FROM postgres:*"
fi

if grep -Eiq '^[[:space:]]*FROM[[:space:]]+(debian:|golang:.*(trixie|bookworm|bullseye))' Dockerfile; then
  fail "Dockerfile contains forbidden Debian base image (must use Ubuntu 26.04 / Alpine)"
fi

if grep -Eiq '(^|[[:space:]])image:[[:space:]]*postgres(:|[[:space:]]|$)' hanzo/compose.yml; then
  fail "hanzo/compose.yml references upstream postgres:* image"
fi

if grep -Eiq 'FROM[[:space:]]+postgres' hanzo/compose.yml; then
  fail "hanzo/compose.yml contains FROM postgres"
fi

if grep -Eiq 'postgresql-19|postgresql-server-dev|postgresql-[0-9]+-postgis' Dockerfile hanzo/compose.yml; then
  fail "Dockerfile or hanzo/compose.yml installs upstream database apt packages"
fi

if grep -Eiq 'documentdb|mongo-c-driver|intelmathlib' Dockerfile conf/sql.conf docker-entrypoint-initdb.d/01-extensions.sql; then
  fail "Unused documentdb/mongo-c-driver references remain in Dockerfile, conf/sql.conf, or init SQL"
fi

echo "==> Checking Dockerfile and sqlha.sh for zero legacy HA references..."

if grep -Eiq 'patroni|PATRONI_' Dockerfile sqlha.sh; then
  fail "Dockerfile or sqlha.sh contains legacy Patroni reference"
fi

echo "==> Checking entrypoint.sh is self-contained (zero external docker-entrypoint.sh exec)..."

if grep -Eq 'exec[[:space:]]+docker-entrypoint\.sh' entrypoint.sh; then
  fail "entrypoint.sh still delegates to external docker-entrypoint.sh"
fi

echo "==> Checking Hanzo SQL 19.0 GA identity in configure.ac, configure & C headers..."

grep -Fq 'AC_INIT([Hanzo SQL], [19.0], [security@hanzo.ai], [hanzo-sql], [https://hanzo.ai/sql])' configure.ac \
  || fail "configure.ac missing canonical AC_INIT([Hanzo SQL], [19.0], ...)"
grep -Fq "PACKAGE_NAME='Hanzo SQL'" configure || fail "configure missing PACKAGE_NAME='Hanzo SQL'"
grep -Fq "PACKAGE_TARNAME='hanzo-sql'" configure || fail "configure missing PACKAGE_TARNAME='hanzo-sql'"
grep -Fq "PACKAGE_STRING='Hanzo SQL 19.0'" configure || fail "configure missing PACKAGE_STRING='Hanzo SQL 19.0'"
grep -Fq "PACKAGE_BUGREPORT='security@hanzo.ai'" configure || fail "configure missing PACKAGE_BUGREPORT='security@hanzo.ai'"
grep -Fq "PACKAGE_URL='https://hanzo.ai/sql'" configure || fail "configure missing PACKAGE_URL='https://hanzo.ai/sql'"
! grep -Eq "PACKAGE_NAME='PostgreSQL'" configure || fail "configure still contains PACKAGE_NAME='PostgreSQL'"
grep -Fq '"Hanzo SQL $PG_VERSION on $host' configure.ac || fail "configure.ac PG_VERSION_STR not branded Hanzo SQL"
grep -Fq '#define PG_VERSION_STR "Hanzo SQL $PG_VERSION on $host' configure || fail "configure PG_VERSION_STR not branded Hanzo SQL"
! grep -qi 'beta' configure.ac || fail "configure.ac still reports beta"
grep -Fq '#define PG_BACKEND_VERSIONSTR "sqld (Hanzo SQL) " PG_VERSION "\n"' src/include/port.h \
  || fail "src/include/port.h PG_BACKEND_VERSIONSTR must be sqld (Hanzo SQL)"
grep -Fq 'is the Hanzo SQL server.' src/backend/main/main.c || fail "src/backend/main/main.c help not branded Hanzo SQL"
grep -Fq 'sql is the Hanzo SQL interactive terminal.' src/bin/psql/help.c || fail "src/bin/psql/help.c not branded sql / Hanzo SQL"
grep -Fq 'puts("sql (Hanzo SQL) " PG_VERSION);' src/bin/psql/startup.c || fail "src/bin/psql/startup.c showVersion not branded sql (Hanzo SQL)"
grep -q 'case NID_undef:' src/backend/libpq/be-secure-openssl.c || fail "be-secure-openssl.c missing PR #21 NID_undef fallback"
grep -q 'case NID_undef:' src/interfaces/libpq/fe-secure-openssl.c || fail "fe-secure-openssl.c missing PR #21 NID_undef fallback"
grep -Eq '^#define DEFAULT_PGSOCKET_DIR[[:space:]]+"/var/run/postgresql"' src/include/pg_config_manual.h || fail "pg_config_manual.h DEFAULT_PGSOCKET_DIR mismatch"

echo "==> Checking canonical SQL_* environment variables in libpq (fe-connect.c)..."

for var in \
  SQL_HOST \
  SQL_HOSTADDR \
  SQL_PORT \
  SQL_DB \
  SQL_USER \
  SQL_PASSWORD \
  SQL_PASSFILE \
  SQL_SSLMODE \
  SQL_SSLROOTCERT \
  SQL_SSLCERT \
  SQL_SSLKEY \
  SQL_APPNAME; do
  grep -Fq "\"${var}\"" src/interfaces/libpq/fe-connect.c \
    || fail "src/interfaces/libpq/fe-connect.c missing canonical ${var} support"
done

echo "==> Checking complete first-class sql / sqld / sql_* CLI suite & runtime paths..."

if grep -Fq -- '--with-extra-version' Dockerfile; then
  fail "Dockerfile must not pass redundant --with-extra-version now that PACKAGE_NAME is Hanzo SQL"
fi

for cli in \
  sqld \
  sql \
  sql_ctl \
  sql_initdb \
  sql_rewind \
  sql_dump \
  sql_dumpall \
  sql_restore \
  sql_basebackup \
  sql_config \
  sql_controldata \
  sql_checksums \
  sql_resetwal \
  sql_waldump \
  sql_walsummary \
  sql_verifybackup \
  sql_combinebackup \
  sql_amcheck \
  sql_archivecleanup \
  sql_upgrade \
  sql_bench \
  sql_isready \
  sql_recvlogical \
  sql_receivewal \
  sql_createsubscriber \
  sql_createdb \
  sql_dropdb \
  sql_createuser \
  sql_dropuser \
  sql_vacuumdb \
  sql_reindexdb \
  sql_clusterdb; do
  grep -Fq ":${cli}" Dockerfile || fail "Dockerfile missing canonical CLI link for ${cli}"
  grep -Fq ":${cli}" GNUmakefile.in || fail "GNUmakefile.in missing canonical CLI link for ${cli}"
done

grep -Fq 'FROM golang:${GO_VERSION}-alpine AS sqlha-builder' Dockerfile || fail "Dockerfile missing golang alpine sqlha-builder stage"
grep -Fq 'FROM ubuntu:26.04 AS builder' Dockerfile || fail "Dockerfile missing ubuntu:26.04 builder stage"
grep -Fq 'FROM ubuntu:26.04' Dockerfile || fail "Dockerfile missing ubuntu:26.04 runtime stage"
grep -Fq -- '--prefix="${SQL_PREFIX}"' Dockerfile || fail "Dockerfile missing --prefix=\${SQL_PREFIX} configure"
grep -Fq -- '--with-liburing' Dockerfile || fail "Dockerfile missing --with-liburing AIO support"
grep -Fq 'world-bin' Dockerfile || fail "Dockerfile missing make world-bin"
grep -Fq 'install-world-bin' Dockerfile || fail "Dockerfile missing make install-world-bin"
grep -Fq '/var/lib/hanzo-sql/data' Dockerfile || fail "Dockerfile missing canonical /var/lib/hanzo-sql/data"
grep -Fq '/run/hanzo-sql' Dockerfile || fail "Dockerfile missing canonical /run/hanzo-sql"
grep -Fq 'ldconfig' Dockerfile || fail "Dockerfile missing ldconfig for /usr/lib/hanzo-sql/lib"
grep -Fq '/hanzo/ha/sql/writer' sqlha.sh || fail "sqlha.sh missing canonical /hanzo/ha/sql/writer default lease key"
grep -Fq 'defaultHALeaseKey     = "/hanzo/ha/sql/writer"' cmd/sqlha/supervisor.go || fail "cmd/sqlha/supervisor.go missing canonical /hanzo/ha/sql/writer default lease key"

echo "==> Checking conf/sql.conf Pure-PQ TLS 1.3, Quasar HA tuning & durability contract..."

grep -Eq "^ssl_min_protocol_version[[:space:]]*=[[:space:]]*'TLSv1\.3'$" conf/sql.conf || fail "conf/sql.conf must enforce ssl_min_protocol_version = 'TLSv1.3'"
grep -Eq "^ssl_groups[[:space:]]*=[[:space:]]*'MLKEM1024'$" conf/sql.conf || fail "conf/sql.conf must enforce strict Pure-PQ ssl_groups = 'MLKEM1024'"
if grep -Eiq 'X25519MLKEM768|X25519' conf/sql.conf Dockerfile .hanzo/workflows/*; then
  fail "Hybrid X25519MLKEM768 or classical X25519 found in conf/sql.conf, Dockerfile, or workflows (must use Pure-PQ MLKEM1024 only)"
fi

grep -Eq '^synchronous_commit[[:space:]]*=[[:space:]]*on$' conf/sql.conf || fail "conf/sql.conf must keep synchronous_commit = on"
grep -Eq '^commit_delay[[:space:]]*=[[:space:]]*2000$' conf/sql.conf || fail "conf/sql.conf missing commit_delay = 2000"
grep -Eq '^commit_siblings[[:space:]]*=[[:space:]]*3$' conf/sql.conf || fail "conf/sql.conf missing commit_siblings = 3"
grep -Eq '^checkpoint_timeout[[:space:]]*=[[:space:]]*15min$' conf/sql.conf || fail "conf/sql.conf missing checkpoint_timeout = 15min"
grep -Eq '^max_slot_wal_keep_size[[:space:]]*=[[:space:]]*16GB$' conf/sql.conf || fail "conf/sql.conf missing max_slot_wal_keep_size = 16GB"
grep -Eq '^hot_standby_feedback[[:space:]]*=[[:space:]]*on$' conf/sql.conf || fail "conf/sql.conf missing hot_standby_feedback = on"
grep -Eq '^wal_sender_timeout[[:space:]]*=[[:space:]]*15s$' conf/sql.conf || fail "conf/sql.conf missing wal_sender_timeout = 15s"
grep -Eq '^wal_receiver_timeout[[:space:]]*=[[:space:]]*15s$' conf/sql.conf || fail "conf/sql.conf missing wal_receiver_timeout = 15s"
grep -Eq "^shared_preload_libraries[[:space:]]*=[[:space:]]*'vector,pg_cron,zap_fdw'$" conf/sql.conf || fail "conf/sql.conf shared_preload_libraries mismatch"
[ -L conf/postgresql.conf ] && [ "$(readlink conf/postgresql.conf)" = "sql.conf" ] || fail "conf/postgresql.conf must symlink to sql.conf"

echo "==> Checking version pinning in hanzo.yml and hanzo/compose.yml..."

grep -Eq '^version:[[:space:]]*19\.0\.5$' hanzo.yml || fail "hanzo.yml must set version: 19.0.5"
grep -Fq 'ghcr.io/hanzoai/sql:19.0.5' hanzo/compose.yml || fail "hanzo/compose.yml must reference ghcr.io/hanzoai/sql:19.0.5"

echo "==> Checking shell script syntax..."

bash -n entrypoint.sh
bash -n scripts/portable.sh
sh -n sqlha.sh
sh -n contrib/zap_fdw/verify-fence.sh
sh -n contrib/zap_fdw/verify-pq-zap.sh

echo "PASS: all Hanzo SQL 19.0.5 branding, source-build, Ubuntu 26.04, Quasar HA tuning, and zero-upstream-image checks succeeded."
