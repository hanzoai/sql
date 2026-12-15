#!/usr/bin/env bash
# Verify that hanzoai/sql builds 100% from its own PostgreSQL 19 C source fork
# with ZERO upstream `FROM postgres:*` Docker Hub images, ZERO `postgresql-19*`
# apt packages, ZERO external docker-entrypoint.sh dependencies, and ZERO
# Patroni references in Dockerfile / sqlha.sh.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "==> Checking Dockerfile and hanzo/compose.yml for upstream postgres images/packages..."

if grep -Eiq '^[[:space:]]*FROM[[:space:]]+postgres(:|[[:space:]]|$)' Dockerfile; then
  fail "Dockerfile contains upstream FROM postgres:*"
fi

if grep -Eiq '(^|[[:space:]])image:[[:space:]]*postgres(:|[[:space:]]|$)' hanzo/compose.yml; then
  fail "hanzo/compose.yml references upstream postgres:* image"
fi

if grep -Eiq 'FROM[[:space:]]+postgres' hanzo/compose.yml; then
  fail "hanzo/compose.yml contains FROM postgres"
fi

if grep -Eiq 'postgresql-19|postgresql-\$\{?PG_MAJOR\}?' Dockerfile hanzo/compose.yml; then
  fail "Dockerfile or hanzo/compose.yml references upstream postgresql-19* apt packages"
fi

if grep -Eiq 'postgresql-server-dev|postgresql-[0-9]+-postgis' Dockerfile; then
  fail "Dockerfile installs upstream postgresql-* apt packages"
fi

echo "==> Checking Dockerfile and sqlha.sh for zero Patroni references..."

if grep -Eiq 'patroni|PATRONI_' Dockerfile; then
  fail "Dockerfile contains patroni / PATRONI_ reference"
fi

if grep -Eiq 'patroni|PATRONI_' sqlha.sh; then
  fail "sqlha.sh contains patroni / PATRONI_ reference"
fi

echo "==> Checking entrypoint.sh is self-contained (zero docker-entrypoint.sh exec)..."

if grep -Eq 'exec[[:space:]]+docker-entrypoint\.sh' entrypoint.sh; then
  fail "entrypoint.sh still delegates to upstream docker-entrypoint.sh"
fi

echo "==> Checking source build structure in Dockerfile..."

grep -Fq 'FROM debian:bookworm-slim AS builder' Dockerfile || fail "Dockerfile missing debian:bookworm-slim builder stage"
grep -Fq 'FROM debian:bookworm-slim' Dockerfile || fail "Dockerfile missing debian:bookworm-slim runtime stage"
grep -Fq -- '--prefix="${PG_PREFIX}"' Dockerfile || fail "Dockerfile missing --prefix=/usr/lib/hanzo-sql configure"
grep -Fq 'world-bin' Dockerfile || fail "Dockerfile missing make world-bin"
grep -Fq 'install-world-bin' Dockerfile || fail "Dockerfile missing make install-world-bin"
grep -Fq '/usr/local/bin/sqld' Dockerfile || fail "Dockerfile missing /usr/local/bin/sqld symlink"
grep -Fq 'ldconfig' Dockerfile || fail "Dockerfile missing ldconfig for /usr/lib/hanzo-sql/lib"

echo "==> Checking version pinning in hanzo.yml and hanzo/compose.yml..."

grep -Eq '^version:[[:space:]]*19\.0\.2$' hanzo.yml || fail "hanzo.yml must set version: 19.0.2"
grep -Fq 'ghcr.io/hanzoai/sql:19.0.2' hanzo/compose.yml || fail "hanzo/compose.yml must reference ghcr.io/hanzoai/sql:19.0.2"

echo "==> Checking shell script syntax..."

bash -n entrypoint.sh
sh -n sqlha.sh

echo "PASS: all source-build and no-upstream-postgres checks succeeded."
