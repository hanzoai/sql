#!/usr/bin/env bash
# Hanzo SQL self-contained entrypoint — canonical SQL_* interface only.
#
# Built directly from this repository's PostgreSQL 19 C source fork into
# /usr/lib/hanzo-sql, with zero dependency on any upstream container image or
# external docker-entrypoint.sh.
#
# THERE IS NO POSTGRES_* FALLBACK, deliberately. One name, one way.
set -euo pipefail

# Native Quasar HA supervisor mode: delegate directly to /usr/local/bin/sqlha.
if [ "${1:-}" = "sqlha" ] || [ "${1:-}" = "/usr/local/bin/sqlha" ]; then
  shift
  exec /usr/local/bin/sqlha "$@"
fi

# Leading flags (e.g. `-c max_connections=200`) default to starting sqld.
if [ $# -eq 0 ] || [ "${1:0:1}" = "-" ]; then
  set -- sqld "$@"
fi

# Non-server commands (e.g. reconcile, psql, bash) run directly.
case "$1" in
  sqld|/usr/local/bin/sqld|postgres|/usr/lib/hanzo-sql/bin/postgres|/usr/lib/postgresql/19/bin/postgres)
    shift
    ;;
  *)
    exec "$@"
    ;;
esac

require_env() {
  local name="$1" legacy="$2"
  if [ -z "${!name:-}" ]; then
    echo "sql: ${name} is required (Hanzo SQL reads ${name}, never ${legacy})" >&2
    exit 1
  fi
}

require_env SQL_USER POSTGRES_USER
require_env SQL_DB   POSTGRES_DB

SQL_DATA="${SQL_DATA:-/var/lib/postgresql/data}"
export SQL_DATA
export PGDATA="$SQL_DATA"

# Ensure runtime socket and data directories exist and drop privileges to UID 999 (postgres).
if [ "$(id -u)" = "0" ]; then
  mkdir -p /var/run/postgresql "$SQL_DATA"
  chown postgres:postgres /var/run/postgresql
  chmod 2777 /var/run/postgresql
  if [ "$(stat -c %u "$SQL_DATA")" != "$(id -u postgres)" ]; then
    chown -R postgres:postgres "$SQL_DATA"
  fi
  chmod 700 "$SQL_DATA"
  exec gosu postgres "$0" sqld "$@"
fi

mkdir -p "$SQL_DATA"
chmod 700 "$SQL_DATA" 2>/dev/null || true

# Initialize a fresh data directory if PG_VERSION is absent.
if [ ! -s "$SQL_DATA/PG_VERSION" ]; then
  auth_method="${SQL_HOST_AUTH_METHOD:-}"
  if [ -z "$auth_method" ]; then
    if [ -n "${SQL_PASSWORD:-}" ]; then
      auth_method="scram-sha-256"
    else
      echo "sql: database is uninitialized and SQL_PASSWORD is not set; set SQL_PASSWORD or SQL_HOST_AUTH_METHOD=trust" >&2
      exit 1
    fi
  fi

  initdb_args=(
    -D "$SQL_DATA"
    --username="$SQL_USER"
    --encoding=UTF8
    --data-checksums
    --auth-local=trust
    --auth-host="$auth_method"
  )

  if [ -n "${SQL_INITDB_ARGS:-}" ]; then
    # shellcheck disable=SC2206
    extra_initdb_args=($SQL_INITDB_ARGS)
    initdb_args+=("${extra_initdb_args[@]}")
  fi

  pwfile=""
  temp_server_started=0
  cleanup() {
    if [ "$temp_server_started" -eq 1 ]; then
      pg_ctl -D "$SQL_DATA" -m fast -w stop >/dev/null 2>&1 || true
    fi
    if [ -n "$pwfile" ] && [ -f "$pwfile" ]; then
      rm -f "$pwfile"
    fi
  }
  trap cleanup EXIT

  if [ -n "${SQL_PASSWORD:-}" ]; then
    pwfile="$(mktemp)"
    chmod 600 "$pwfile"
    printf '%s\n' "$SQL_PASSWORD" > "$pwfile"
    initdb_args+=(--pwfile="$pwfile")
  fi

  initdb "${initdb_args[@]}"

  if [ -n "$pwfile" ] && [ -f "$pwfile" ]; then
    rm -f "$pwfile"
    pwfile=""
  fi

  # Allow remote TCP connections using the configured authentication method.
  {
    echo ""
    echo "# Hanzo SQL: allow TCP connections"
    echo "host all all all ${auth_method}"
  } >> "$SQL_DATA/pg_hba.conf"

  # Start temporary local-only sqld (Unix socket only, no TCP) for DB creation & init scripts.
  pg_ctl_opts=""
  for arg in "$@"; do
    pg_ctl_opts+=" $(printf '%q' "$arg")"
  done
  pg_ctl_opts+=" -c listen_addresses=''"

  pg_ctl -D "$SQL_DATA" -o "$pg_ctl_opts" -w start
  temp_server_started=1

  if [ "$SQL_DB" != "postgres" ]; then
    db_exists="$(psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname postgres \
      --tuples-only --no-align -v db="$SQL_DB" \
      -c "SELECT 1 FROM pg_database WHERE datname = :'db'")"
    if [ "$db_exists" != "1" ]; then
      psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname postgres \
        -v db="$SQL_DB" \
        -c 'CREATE DATABASE :"db"'
    fi
  fi

  if [ -d /docker-entrypoint-initdb.d ]; then
    for f in /docker-entrypoint-initdb.d/*; do
      [ -e "$f" ] || continue
      case "$f" in
        *.sh)
          if [ -x "$f" ]; then
            echo "sql: running $f"
            "$f"
          else
            echo "sql: sourcing $f"
            # shellcheck disable=SC1090
            . "$f"
          fi
          ;;
        *.sql)
          echo "sql: running $f"
          psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB" -f "$f"
          ;;
        *.sql.gz)
          echo "sql: running $f"
          gunzip -c "$f" | psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *.sql.xz)
          echo "sql: running $f"
          xzcat "$f" | psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *.sql.zst)
          echo "sql: running $f"
          zstd -dc "$f" | psql -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *)
          echo "sql: ignoring $f"
          ;;
      esac
    done
  fi

  pg_ctl -D "$SQL_DATA" -m fast -w stop
  temp_server_started=0
  trap - EXIT
fi

exec /usr/local/bin/sqld "$@"
