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
       done

VOLUME /var/lib/postgresql/data

HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD pg_isready -U "${SQL_USER:?}" || exit 1

EXPOSE 5432 9651

STOPSIGNAL SIGINT

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sqld", "-c", "config_file=/etc/postgresql/postgresql.conf"]
