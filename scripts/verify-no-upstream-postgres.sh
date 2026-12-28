#!/usr/bin/env bash
# Verify that hanzoai/sql builds 100% from its own Hanzo SQL 19.0 GA C source
# fork on Ubuntu 26.04 LTS with ZERO upstream `FROM postgres:*` images, ZERO
# `FROM debian:*` images, ZERO upstream database apt packages, ZERO documentdb/
# mongo shims, ZERO external entrypoint dependencies, and ZERO legacy HA tools.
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

echo "==> Checking C source fork version (19.0 GA) & Pure-PQ NID_undef patch..."

grep -Eq 'AC_INIT\(\[[^]]+\], \[19\.[0-9]+\]' configure.ac || fail "configure.ac is not on 19.x GA"
! grep -qi 'beta' configure.ac || fail "configure.ac still reports beta"
grep -q 'case NID_undef:' src/backend/libpq/be-secure-openssl.c || fail "be-secure-openssl.c missing PR #21 NID_undef fallback"
grep -q 'case NID_undef:' src/interfaces/libpq/fe-secure-openssl.c || fail "fe-secure-openssl.c missing PR #21 NID_undef fallback"
grep -Eq '^#define DEFAULT_PGSOCKET_DIR[[:space:]]+"/var/run/postgresql"' src/include/pg_config_manual.h || fail "pg_config_manual.h DEFAULT_PGSOCKET_DIR mismatch"

echo "==> Checking source build structure in Dockerfile..."

grep -Fq 'FROM golang:${GO_VERSION}-alpine AS sqlha-builder' Dockerfile || fail "Dockerfile missing golang alpine sqlha-builder stage"
grep -Fq 'FROM ubuntu:26.04 AS builder' Dockerfile || fail "Dockerfile missing ubuntu:26.04 builder stage"
grep -Fq 'FROM ubuntu:26.04' Dockerfile || fail "Dockerfile missing ubuntu:26.04 runtime stage"
grep -Fq -- '--prefix="${SQL_PREFIX}"' Dockerfile || fail "Dockerfile missing --prefix=\${SQL_PREFIX} configure"
grep -Fq -- '--with-liburing' Dockerfile || fail "Dockerfile missing --with-liburing AIO support"
grep -Fq 'world-bin' Dockerfile || fail "Dockerfile missing make world-bin"
grep -Fq 'install-world-bin' Dockerfile || fail "Dockerfile missing make install-world-bin"
grep -Fq '/usr/local/bin/sqld' Dockerfile || fail "Dockerfile missing /usr/local/bin/sqld symlink"
grep -Fq 'ldconfig' Dockerfile || fail "Dockerfile missing ldconfig for /usr/lib/hanzo-sql/lib"

echo "==> Checking conf/sql.conf Pure-PQ TLS 1.3, Quasar HA tuning & durability contract..."

grep -Eq "^ssl_min_protocol_version[[:space:]]*=[[:space:]]*'TLSv1\.3'$" conf/sql.conf || fail "conf/sql.conf must enforce ssl_min_protocol_version = 'TLSv1.3'"
grep -Eq "^ssl_groups[[:space:]]*=[[:space:]]*'MLKEM1024'$" conf/sql.conf || fail "conf/sql.conf must enforce strict Pure-PQ ssl_groups = 'MLKEM1024'"
if grep -Eiq 'X25519MLKEM768|X25519' conf/sql.conf Dockerfile .hanzo/workflows/* .github/workflows/*; then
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

grep -Eq '^version:[[:space:]]*19\.0\.4$' hanzo.yml || fail "hanzo.yml must set version: 19.0.4"
grep -Fq 'ghcr.io/hanzoai/sql:19.0.4' hanzo/compose.yml || fail "hanzo/compose.yml must reference ghcr.io/hanzoai/sql:19.0.4"

echo "==> Checking shell script syntax..."

bash -n entrypoint.sh
sh -n sqlha.sh

echo "PASS: all source-build, Ubuntu 26.04, Quasar HA tuning, and zero-upstream-image checks succeeded."
