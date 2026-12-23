# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27
ARG PG_MAJOR=19

# Stage 1: Build native Go hanzo-sql-ha supervisor (backed by hanzo.ai/ha Quasar consensus)
FROM golang:${GO_VERSION}-trixie AS sqlha-builder
ENV GOTOOLCHAIN=auto \
    GOPRIVATE=github.com/luxfi/*,github.com/hanzoai/*,github.com/hanzo-inc/*,hanzo.ai/*,zap-proto.io/*
WORKDIR /src/cmd/sqlha
COPY cmd/sqlha/go.mod cmd/sqlha/go.sum ./
RUN --mount=type=secret,id=GITHUB_TOKEN \
    --mount=type=secret,id=gh_token \
    tok=""; \
    if [ -s /run/secrets/GITHUB_TOKEN ]; then tok="$(cat /run/secrets/GITHUB_TOKEN)"; \
    elif [ -s /run/secrets/gh_token ]; then tok="$(cat /run/secrets/gh_token)"; fi; \
    if [ -n "$tok" ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:${tok}@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    go mod download
COPY cmd/sqlha/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hanzo-sql-ha .

# Stage 1b: Build patched GA PostgreSQL 19.0 postgres + libpq5 with PR #21 (7d80843d)
# Pure-PQ (ML-DSA-44/65/87) & Ed25519 SCRAM-SHA-256-PLUS channel binding (NID_undef -> EVP_sha256).
FROM postgres:${PG_MAJOR}-trixie AS pg-patcher
ARG PG_MAJOR=19
ARG PG_VERSION=19.0
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        bison \
        flex \
        curl \
        ca-certificates \
        pkg-config \
        python3 \
        gettext \
        libssl-dev \
        libicu-dev \
        libkrb5-dev \
        libldap-dev \
        libpam0g-dev \
        libxml2-dev \
        libxslt1-dev \
        liblz4-dev \
        libzstd-dev \
        liburing-dev \
        libsystemd-dev \
        libnuma-dev \
        libreadline-dev \
        zlib1g-dev \
        uuid-dev \
        libselinux1-dev \
    && rm -rf /var/lib/apt/lists/*

RUN <<'EOF'
set -eux
mkdir -p /tmp/pgsrc /out
curl -fsSL "https://ftp.postgresql.org/pub/source/v${PG_VERSION}/postgresql-${PG_VERSION}.tar.bz2" \
  | tar xj -C /tmp/pgsrc --strip-components=1
cd /tmp/pgsrc
python3 - <<'PY'
for path in ("src/backend/libpq/be-secure-openssl.c", "src/interfaces/libpq/fe-secure-openssl.c"):
    with open(path, "r") as f:
        src = f.read()
    target = "\t\tcase NID_md5:\n\t\tcase NID_sha1:\n\t\t\talgo_type = EVP_sha256();"
    repl   = "\t\tcase NID_md5:\n\t\tcase NID_sha1:\n\t\tcase NID_undef:\n\t\t\talgo_type = EVP_sha256();"
    assert src.count(target) == 1, f"expected 1 patch site in {path}, found {src.count(target)}"
    with open(path, "w") as f:
        f.write(src.replace(target, repl, 1))
    print(f"Patched {path} (NID_undef -> EVP_sha256)")
PY
grep -q 'case NID_undef:' src/backend/libpq/be-secure-openssl.c
grep -q 'case NID_undef:' src/interfaces/libpq/fe-secure-openssl.c
sed -Ei 's|^(#define DEFAULT_PGSOCKET_DIR[[:space:]]+)"/tmp"|\1"/var/run/postgresql"|' src/include/pg_config_manual.h
grep -Eq '^#define DEFAULT_PGSOCKET_DIR[[:space:]]+"/var/run/postgresql"' src/include/pg_config_manual.h
EXTRA_VER="$(/usr/lib/postgresql/${PG_MAJOR}/bin/postgres --version | sed -E 's/^postgres \(PostgreSQL\) [0-9.]+//')"
./configure \
  --prefix=/usr \
  --bindir="/usr/lib/postgresql/${PG_MAJOR}/bin" \
  --libdir="/usr/lib/postgresql/${PG_MAJOR}/lib" \
  --datadir="/usr/share/postgresql/${PG_MAJOR}" \
  --sysconfdir=/etc/postgresql-common \
  --includedir=/usr/include/postgresql \
  --with-extra-version="${EXTRA_VER}" \
  --enable-nls \
  --with-openssl \
  --with-icu \
  --with-gssapi \
  --with-ldap \
  --with-pam \
  --with-libxml \
  --with-libxslt \
  --with-lz4 \
  --with-zstd \
  --with-liburing \
  --with-systemd \
  --with-libnuma \
  --with-uuid=e2fs \
  --with-system-tzdata=/usr/share/zoneinfo \
  --with-pgport=5432 \
  --disable-rpath
make -j"$(nproc)" -C src/backend generated-headers
make -j"$(nproc)" -C src/port
make -j"$(nproc)" -C src/common
make -j"$(nproc)" -C src/backend postgres
make -j"$(nproc)" -C src/interfaces/libpq
install -m 0755 src/backend/postgres /out/postgres
install -m 0644 src/interfaces/libpq/libpq.so.5.* /out/libpq.so.5.19
rm -rf /tmp/pgsrc
EOF

# Stage 2: Compile extensions against GA PostgreSQL 19 on Debian 13 (trixie, OpenSSL 3.5+ ML-KEM)
FROM postgres:${PG_MAJOR}-trixie AS builder
ARG PG_MAJOR

ENV DEBIAN_FRONTEND=noninteractive

# Verify GA PostgreSQL 19 (no beta) and OpenSSL 3.5+ native FIPS 203 ML-KEM
RUN postgres --version | tee /dev/stderr | grep -Eq '\(PostgreSQL\) 19\.[0-9]' \
    && ! postgres --version | grep -qi 'beta' \
    && openssl version \
    && openssl list -kem-algorithms | grep -q 'X25519MLKEM768' \
    && openssl list -kem-algorithms | grep -q 'MLKEM1024'

# Install build dependencies for pgvector, pg_cron, pg_documentdb, zap_fdw, and hanzo_iam
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        git \
        curl \
        ca-certificates \
        pkg-config \
        postgresql-server-dev-${PG_MAJOR} \
        libpq-dev \
        libicu-dev \
        libkrb5-dev \
        libssl-dev \
        postgresql-${PG_MAJOR}-postgis-3 \
    && rm -rf /var/lib/apt/lists/*

# --- pgvector ---
ARG PGVECTOR_VERSION=v1.0.0
RUN cd /tmp && \
    curl -fsSL "https://github.com/pgvector/pgvector/archive/refs/tags/${PGVECTOR_VERSION}.tar.gz" | tar xz && \
    cd pgvector-* && \
    make clean && \
    make -j"$(nproc)" OPTFLAGS="" PG_CONFIG=/usr/bin/pg_config && \
    make install PG_CONFIG=/usr/bin/pg_config && \
    cd / && rm -rf /tmp/pgvector-*

# --- pg_cron ---
ARG PG_CRON_VERSION=v1.6.8
RUN cd /tmp && \
    curl -fsSL "https://github.com/citusdata/pg_cron/archive/refs/tags/${PG_CRON_VERSION}.tar.gz" | tar xz && \
    cd pg_cron-* && \
    make -j"$(nproc)" PG_CONFIG=/usr/bin/pg_config && \
    make install PG_CONFIG=/usr/bin/pg_config && \
    cd / && rm -rf /tmp/pg_cron-*

# --- pg_documentdb dependencies: libbson, Intel Decimal Math Lib, pcre2 ---
ARG LIBBSON_VERSION=1.28.0
RUN cd /tmp && \
    curl -fsSL "https://github.com/mongodb/mongo-c-driver/releases/download/${LIBBSON_VERSION}/mongo-c-driver-${LIBBSON_VERSION}.tar.gz" | tar xz && \
    mkdir -p "mongo-c-driver-${LIBBSON_VERSION}/build" && \
    cd "mongo-c-driver-${LIBBSON_VERSION}/build" && \
    cmake -DENABLE_MONGOC=ON -DMONGOC_ENABLE_ICU=OFF -DENABLE_ICU=OFF \
          -DCMAKE_C_FLAGS="-fPIC -g" -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_INSTALL_PREFIX=/usr .. && \
    make -j"$(nproc)" install && \
    cd / && rm -rf /tmp/mongo-c-driver-*

ARG INTEL_MATH_LIB_VERSION=applied/2.0u3-1
RUN cd /tmp && \
    mkdir -p intelmathlib/lib/intelmathlib && \
    cd intelmathlib/lib/intelmathlib && \
    git init && \
    git remote add origin https://git.launchpad.net/ubuntu/+source/intelrdfpmath && \
    git fetch --depth 1 origin "${INTEL_MATH_LIB_VERSION}" && \
    git checkout FETCH_HEAD && \
    cd LIBRARY && \
    make -j"$(nproc)" _CFLAGS_OPT="-fPIC -Wno-implicit-int -Wno-implicit-function-declaration -Wno-incompatible-pointer-types" CC=gcc CALL_BY_REF=0 GLOBAL_RND=0 GLOBAL_FLAGS=0 UNCHANGED_BINARY_FLAGS=0 && \
    cd /tmp/intelmathlib && \
    printf 'prefix=/usr/lib/intelmathlib\nlibdir=${prefix}/LIBRARY\nincludedir=${prefix}/LIBRARY/src\n\nName: intelmathlib\nDescription: Intel Decimal Floating point math library\nVersion: 2.0 Update 2\nCflags: -I${includedir}\nLibs: -L${libdir} -lbid\n' > intelmathlib.pc && \
    cp -R lib/intelmathlib /usr/lib/ && \
    mkdir -p /usr/lib/pkgconfig && \
    cp intelmathlib.pc /usr/lib/pkgconfig/ && \
    cd / && rm -rf /tmp/intelmathlib

ARG PCRE2_VERSION=10.44
RUN cd /tmp && \
    curl -fsSL "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${PCRE2_VERSION}/pcre2-${PCRE2_VERSION}.tar.gz" | tar xz && \
    cd "pcre2-${PCRE2_VERSION}" && \
    ./configure --prefix=/usr --disable-shared --enable-static --enable-jit && \
    make -j"$(nproc)" AM_CFLAGS=-fPIC install && \
    cd / && rm -rf /tmp/pcre2-*

# --- zap_fdw (ZAP binary protocol — enabled by default in conf/postgresql.conf: zap.enabled = true, zap.port = 9651) ---
COPY contrib/zap_fdw /tmp/zap_fdw
RUN cd /tmp/zap_fdw && \
    make USE_PGXS=1 PG_CONFIG=/usr/bin/pg_config && \
    make USE_PGXS=1 PG_CONFIG=/usr/bin/pg_config install && \
    cd / && rm -rf /tmp/zap_fdw

# --- hanzo_iam (OAuth validator for hanzo-sql tokens: oauth_validator_libraries) ---
COPY contrib/hanzo_iam /tmp/hanzo_iam
RUN cd /tmp/hanzo_iam && \
    make PG_CONFIG=/usr/bin/pg_config && \
    make PG_CONFIG=/usr/bin/pg_config install && \
    cd / && rm -rf /tmp/hanzo_iam

# --- pg_documentdb (core + api + extended_rum) ---
ARG DOCUMENTDB_VERSION=v1.2-0
RUN cd /tmp && \
    curl -fsSL "https://github.com/documentdb/documentdb/archive/refs/tags/${DOCUMENTDB_VERSION}.tar.gz" | tar xz && \
    cd documentdb-* && \
    make -C pg_documentdb_core PG_CONFIG=/usr/bin/pg_config install && \
    make -C pg_documentdb PG_CONFIG=/usr/bin/pg_config install && \
    make -C pg_documentdb_extended_rum PG_CONFIG=/usr/bin/pg_config install && \
    cd / && rm -rf /tmp/documentdb-*

# Stage 3: Production runtime image — GA PostgreSQL 19 on Debian 13 (trixie, OpenSSL 3.5+ ML-KEM)
FROM postgres:${PG_MAJOR}-trixie
ARG PG_MAJOR=19

LABEL maintainer="dev@hanzo.ai"
LABEL org.opencontainers.image.source="https://github.com/hanzoai/sql"
LABEL org.opencontainers.image.description="Hanzo SQL - GA PostgreSQL 19 on Debian 13 (trixie, OpenSSL 3.5+ ML-KEM) with PostGIS, pgvector, pg_cron, pg_documentdb, zap_fdw, hanzo_iam, and native Quasar HA"

ENV DEBIAN_FRONTEND=noninteractive

# Runtime dependencies: PostGIS (documentdb geospatial), libpq5, and lightweight python3 for reconcile/sql-ha
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 \
        postgresql-${PG_MAJOR}-postgis-3 \
        ca-certificates \
        python3 \
        python3-psycopg2 \
        python3-yaml \
    && rm -rf /var/lib/apt/lists/*

# Install patched GA PostgreSQL 19.0 postgres server binary + libpq5 (PR #21 NID_undef -> EVP_sha256)
COPY --from=pg-patcher /out/postgres /usr/lib/postgresql/${PG_MAJOR}/bin/postgres
COPY --from=pg-patcher /out/libpq.so.5.19 /tmp/libpq.so.5.19
RUN set -eux; \
    MULTIARCH=$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || basename "$(dirname "$(find /usr/lib -maxdepth 2 -name 'libpq.so.5.*' | head -n 1)")"); \
    install -m 0644 /tmp/libpq.so.5.19 "/usr/lib/${MULTIARCH}/libpq.so.5.19"; \
    ln -sf libpq.so.5.19 "/usr/lib/${MULTIARCH}/libpq.so.5"; \
    rm -f /tmp/libpq.so.5.19; \
    ldconfig

# Copy Intel Decimal Math Library (runtime dep for documentdb)
COPY --from=builder /usr/lib/intelmathlib /usr/lib/intelmathlib

# Copy pgvector extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/vector.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/vector* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy pg_cron extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_cron.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/pg_cron* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy pg_documentdb_core extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_documentdb_core.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/documentdb_core* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy pg_documentdb extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_documentdb.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/documentdb* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy pg_documentdb_extended_rum extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_documentdb_extended_rum*.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/documentdb_extended_rum* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy zap_fdw extension
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/zap_fdw.so /usr/lib/postgresql/${PG_MAJOR}/lib/
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/zap_fdw* /usr/share/postgresql/${PG_MAJOR}/extension/

# Copy hanzo_iam OAuth validator
COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/hanzo_iam.so /usr/lib/postgresql/${PG_MAJOR}/lib/

# Copy custom postgresql.conf tuned for AI workloads, PQ TLS 1.3, and Quasar HA
COPY conf/postgresql.conf /etc/postgresql/postgresql.conf

# Init scripts: enable extensions and hanzo_ha_fence on fresh cluster boot
COPY docker-entrypoint-initdb.d/ /docker-entrypoint-initdb.d/

# Self-contained Hanzo SQL entrypoint (SQL_* contract only)
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

# Native hanzo-sql-ha supervisor backed by hanzoai/ha Quasar consensus
COPY --from=sqlha-builder /out/hanzo-sql-ha /usr/local/bin/hanzo-sql-ha
COPY sqlha.sh /usr/local/bin/sqlha

# reconcile sidecar
COPY bin/reconcile /usr/local/bin/reconcile

# No image ships that tells a ZAP client a write succeeded when it did not.
# Its own loopback: two builds on one host must not reach each other's server.
RUN --network=none --mount=type=bind,source=contrib/zap_fdw/verify-fence.sh,target=/tmp/verify-fence.sh \
    gosu postgres sh /tmp/verify-fence.sh /usr/lib/postgresql/$PG_MAJOR/bin

# `sqld` symlink + /usr/lib/hanzo-sql compatibility link + build-time PQ & extension verification
RUN ln -sf "/usr/lib/postgresql/${PG_MAJOR}/bin/postgres" /usr/local/bin/sqld \
    && ln -sfn "/usr/lib/postgresql/${PG_MAJOR}" /usr/lib/hanzo-sql \
    && echo "/usr/lib/postgresql/${PG_MAJOR}/lib" > /etc/ld.so.conf.d/hanzo-sql.conf \
    && ldconfig \
    && chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/sqlha /usr/local/bin/reconcile \
    && /usr/local/bin/reconcile --help >/dev/null \
    && /usr/local/bin/sqld --version | tee /dev/stderr | grep -Eq '\(PostgreSQL\) 19\.[0-9]' \
    && ! /usr/local/bin/sqld --version | grep -qi 'beta' \
    && openssl version \
    && openssl list -kem-algorithms | grep -q 'X25519MLKEM768' \
    && openssl list -kem-algorithms | grep -q 'MLKEM1024' \
    && for so in vector.so pg_cron.so pg_documentdb_core.so pg_documentdb.so zap_fdw.so hanzo_iam.so; do \
         ! ldd "/usr/lib/postgresql/${PG_MAJOR}/lib/${so}" | grep -q 'not found'; \
       done \
    && set -eux; \
       TDIR=/tmp/pq-scram-selftest; \
       rm -rf "$TDIR" && mkdir -p "$TDIR/data" "$TDIR/tls" && chown -R postgres:postgres "$TDIR"; \
       openssl req -x509 -newkey ML-DSA-65 -nodes -days 1 -subj "/CN=localhost" \
         -keyout "$TDIR/tls/server.key" -out "$TDIR/tls/server.crt" 2>/dev/null; \
       chown postgres:postgres "$TDIR/tls/server.key" "$TDIR/tls/server.crt"; \
       chmod 0600 "$TDIR/tls/server.key"; \
       gosu postgres /usr/lib/postgresql/${PG_MAJOR}/bin/initdb -D "$TDIR/data" -U hanzo --auth-local=trust --auth-host=scram-sha-256 >/dev/null; \
       gosu postgres /usr/lib/postgresql/${PG_MAJOR}/bin/pg_ctl -D "$TDIR/data" -l "$TDIR/pg.log" \
         -o "-p 15432 -k $TDIR -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_min_protocol_version=TLSv1.3 -c ssl_groups=X25519MLKEM768:MLKEM1024:X25519 -c ssl_cert_file=$TDIR/tls/server.crt -c ssl_key_file=$TDIR/tls/server.key -c password_encryption=scram-sha-256 -c shared_preload_libraries='vector,pg_cron,pg_documentdb_core,pg_documentdb,zap_fdw'" -w start; \
       gosu postgres psql -h "$TDIR" -p 15432 -U hanzo -d postgres -v ON_ERROR_STOP=1 -c "ALTER ROLE hanzo WITH PASSWORD 'pq-selftest-pass';"; \
       PGPASSWORD='pq-selftest-pass' PGSSLMODE=require PGCHANNELBINDING=require \
         psql -h 127.0.0.1 -p 15432 -U hanzo -d postgres -XAt -v ON_ERROR_STOP=1 \
         -c "SELECT 'PQ_SCRAM_PLUS_OK', ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();" \
         | tee /dev/stderr | grep -q 'PQ_SCRAM_PLUS_OK|t|TLSv1.3'; \
       gosu postgres /usr/lib/postgresql/${PG_MAJOR}/bin/pg_ctl -D "$TDIR/data" -m fast -w stop; \
       rm -rf "$TDIR"

VOLUME /var/lib/postgresql/data

HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD pg_isready -U "${SQL_USER:?}" || exit 1

EXPOSE 5432 9651

STOPSIGNAL SIGINT

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sqld", "-c", "config_file=/etc/postgresql/postgresql.conf"]
