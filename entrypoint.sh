#!/usr/bin/env bash
# Hanzo SQL self-contained entrypoint — canonical SQL_* interface only.
#
# Built directly from this repository's Hanzo SQL 19.0 GA C source fork into
# /usr/lib/hanzo-sql on Ubuntu 26.04 LTS, with zero dependency on any upstream
# database container image or external entrypoint script.
set -euo pipefail

# Native Quasar HA supervisor mode: delegate directly to /usr/local/bin/sqlha.
if [ "${1:-}" = "sqlha" ] || [ "${1:-}" = "/usr/local/bin/sqlha" ]; then
  shift
  exec /usr/local/bin/sqlha "$@"
fi

# Leading flags (e.g. `-c max_connections=300`) default to starting sqld.
if [ $# -eq 0 ] || [ "${1:0:1}" = "-" ]; then
  set -- sqld "$@"
fi

# Non-server commands (e.g. reconcile, sql, bash) run directly.
case "$1" in
  sqld|/usr/local/bin/sqld|/usr/lib/hanzo-sql/bin/sqld|postgres|/usr/lib/hanzo-sql/bin/postgres|/usr/lib/postgresql/19/bin/postgres)
    shift
    ;;
  *)
    exec "$@"
    ;;
esac

require_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "sql: ${name} is required (Hanzo SQL reads canonical SQL_* environment variables only)" >&2
    exit 1
  fi
}

require_env SQL_USER
require_env SQL_DB

SQL_DATA="${SQL_DATA:-/var/lib/hanzo-sql/data}"
SQL_RUN_USER="${SQL_RUN_USER:-sql}"
export SQL_DATA
export PGDATA="$SQL_DATA"

SQL_BIN_DIR="/usr/lib/hanzo-sql/bin"

# Ensure runtime socket (/run/hanzo-sql <-> /var/run/postgresql) and canonical data
# (/var/lib/hanzo-sql/data <-> /var/lib/postgresql/data) directories resolve identically
# across legacy and canonical volume mounts, and drop privileges to UID 999 (sql).
if [ "$(id -u)" = "0" ]; then
  if [ ! -L /var/run/postgresql ] && [ -d /var/run/postgresql ]; then
    ln -sfn /var/run/postgresql /run/hanzo-sql
    sock_dir="/var/run/postgresql"
  else
    mkdir -p /run/hanzo-sql
    ln -sfn /run/hanzo-sql /var/run/postgresql
    sock_dir="/run/hanzo-sql"
  fi
  chown "${SQL_RUN_USER}:${SQL_RUN_USER}" "$sock_dir"
  chmod 2777 "$sock_dir"

  if [ ! -L /var/lib/postgresql/data ] && [ -d /var/lib/postgresql/data ]; then
    mkdir -p /var/lib/hanzo-sql
    if [ -L /var/lib/hanzo-sql/data ] || [ ! -e /var/lib/hanzo-sql/data ] || [ -z "$(ls -A /var/lib/hanzo-sql/data 2>/dev/null)" ]; then
      rm -rf /var/lib/hanzo-sql/data
      ln -sfn /var/lib/postgresql/data /var/lib/hanzo-sql/data
    fi
  fi

  mkdir -p "$SQL_DATA"
  if [ "$(stat -c %u "$SQL_DATA")" != "$(id -u "$SQL_RUN_USER")" ]; then
    chown -R "${SQL_RUN_USER}:${SQL_RUN_USER}" "$SQL_DATA"
  fi
  chmod 700 "$SQL_DATA"
  exec gosu "$SQL_RUN_USER" "$0" sqld "$@"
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

  init_args=(
    -D "$SQL_DATA"
    --username="$SQL_USER"
    --encoding=UTF8
    # Sort order comes from the server itself, so an index built on one host's
    # architecture and C library stays valid on every other.
    --locale-provider=builtin
    --builtin-locale=C.UTF-8
    --locale=C.UTF-8
    --data-checksums
    --auth-local=trust
    --auth-host="$auth_method"
  )

  if [ -n "${SQL_INITDB_ARGS:-}" ]; then
    # shellcheck disable=SC2206
    extra_init_args=($SQL_INITDB_ARGS)
    init_args+=("${extra_init_args[@]}")
  fi

  pwfile=""
  temp_server_started=0
  cleanup() {
    if [ "$temp_server_started" -eq 1 ]; then
      "${SQL_BIN_DIR}/sql-ctl" -D "$SQL_DATA" -m fast -w stop >/dev/null 2>&1 || true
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
    init_args+=(--pwfile="$pwfile")
  fi

  "${SQL_BIN_DIR}/sql-initdb" "${init_args[@]}"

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
  ctl_opts=""
  for arg in "$@"; do
    ctl_opts+=" $(printf '%q' "$arg")"
  done
  ctl_opts+=" -c listen_addresses=''"

  "${SQL_BIN_DIR}/sql-ctl" -D "$SQL_DATA" -o "$ctl_opts" -w start
  temp_server_started=1

  if [ "$SQL_DB" != "postgres" ]; then
    db_exists="$("${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname postgres \
      --tuples-only --no-align -v db="$SQL_DB" \
      -c "SELECT 1 FROM pg_database WHERE datname = :'db'")"
    if [ "$db_exists" != "1" ]; then
      "${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname postgres \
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
          "${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB" -f "$f"
          ;;
        *.sql.gz)
          echo "sql: running $f"
          gunzip -c "$f" | "${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *.sql.xz)
          echo "sql: running $f"
          xzcat "$f" | "${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *.sql.zst)
          echo "sql: running $f"
          zstd -dc "$f" | "${SQL_BIN_DIR}/sql" -v ON_ERROR_STOP=1 --username "$SQL_USER" --dbname "$SQL_DB"
          ;;
        *)
          echo "sql: ignoring $f"
          ;;
      esac
    done
  fi

  "${SQL_BIN_DIR}/sql-ctl" -D "$SQL_DATA" -m fast -w stop
  temp_server_started=0
  trap - EXIT
fi

exec /usr/local/bin/sqld "$@"
