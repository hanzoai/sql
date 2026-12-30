# Hanzo SQL — pg-wire endpoint over embedded Postgres (pglite).
# Image: ghcr.io/hanzoai/sql-managed  (semver tags only, e.g. v0.1.0 — never :latest, never sha)
FROM oven/bun:1.3.9-slim

WORKDIR /app

# Deterministic install of the two embedded-Postgres deps (pinned).
COPY package.json ./
RUN bun install --production

COPY server.ts provision.ts ./

# One tenant's embedded Postgres data directory lives on a mounted PVC.
ENV SQL_DATA=/data/db \
    SQL_HOST=0.0.0.0 \
    SQL_PORT=5432
VOLUME ["/data"]
EXPOSE 5432

# Non-root; the PVC is chown'd to this gid via the CR's fsGroup.
USER 65532:65532

CMD ["bun", "run", "server.ts"]
