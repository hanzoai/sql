# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27

# Stage 1: Build native Go hanzo-sql-ha supervisor (backed by hanzo.ai/ha Quasar consensus)
FROM golang:${GO_VERSION}-bookworm AS sqlha-builder
ENV GOTOOLCHAIN=auto
WORKDIR /src/cmd/sqlha
COPY cmd/sqlha/go.mod cmd/sqlha/go.sum ./
RUN --mount=type=secret,id=gh_token \
    if [ -s /run/secrets/gh_token ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/gh_token)@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    go mod download
COPY cmd/sqlha/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hanzo-sql-ha .

# Stage 2: Compile Hanzo SQL (PostgreSQL 19 C source fork) and all extensions from source
FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
ENV PG_PREFIX=/usr/lib/hanzo-sql
ENV PATH="${PG_PREFIX}/bin:${PATH}"

# Install C toolchain, PostgreSQL build libraries, and PostGIS build libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        bison \
        flex \
        cmake \
        git \
        curl \
        ca-certificates \
        pkg-config \
        perl \
        libreadline-dev \
        zlib1g-dev \
        libicu-dev \
        libssl-dev \
        libkrb5-dev \
        liblz4-dev \
        libzstd-dev \
        libxml2-dev \
        libxslt1-dev \
        uuid-dev \
        libcurl4-openssl-dev \
        libgeos-dev \
        libproj-dev \
        libjson-c-dev \
        libprotobuf-c-dev \
        protobuf-c-compiler \
        gosu \
    && rm -rf /var/lib/apt/lists/*

# Copy this repository's PostgreSQL 19 C source fork into /usr/src/hanzo-sql
WORKDIR /usr/src/hanzo-sql
COPY configure GNUmakefile.in Makefile COPYRIGHT ./
COPY config/ ./config/
COPY src/ ./src/
COPY contrib/ ./contrib/

# Build and install Hanzo SQL core server + built-in contrib modules into /usr/lib/hanzo-sql.
# Set default Unix socket directory to /var/run/postgresql to match Debian libpq & hanzo-sql-ha.
RUN sed -ri 's!^#define DEFAULT_PGSOCKET_DIR[[:space:]]+"/tmp"!#define DEFAULT_PGSOCKET_DIR "/var/run/postgresql"!' \
        src/include/pg_config_manual.h && \
    ./configure \
        --prefix="${PG_PREFIX}" \
        --with-icu \
        --with-openssl \
        --with-lz4 \
        --with-zstd \
        --with-libxml \
        --with-libxslt \
        --with-uuid=e2fs \
        --with-libcurl \
        --with-extra-version=" (Hanzo SQL)" && \
    make -j"$(nproc)" world-bin && \
    make install-world-bin && \
    echo "${PG_PREFIX}/lib" > /etc/ld.so.conf.d/hanzo-sql.conf && \
    ldconfig

# --- zap_fdw (ZAP binary protocol — enabled by default in conf/postgresql.conf: zap.enabled = true, zap.port = 9651) ---
RUN make -C /usr/src/hanzo-sql/contrib/zap_fdw USE_PGXS=1 PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
    make -C /usr/src/hanzo-sql/contrib/zap_fdw USE_PGXS=1 PG_CONFIG="${PG_PREFIX}/bin/pg_config" install

# --- hanzo_iam (OAuth validator for hanzo-sql tokens: oauth_validator_libraries) ---
RUN make -C /usr/src/hanzo-sql/contrib/hanzo_iam PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
    make -C /usr/src/hanzo-sql/contrib/hanzo_iam PG_CONFIG="${PG_PREFIX}/bin/pg_config" install

# --- PostGIS (built from source against our own pg_config; runtime dep for documentdb geospatial) ---
ARG POSTGIS_VERSION=3.6.4
RUN cd /tmp && \
    curl -fsSL "https://download.osgeo.org/postgis/source/postgis-${POSTGIS_VERSION}.tar.gz" | tar xz && \
    cd "postgis-${POSTGIS_VERSION}" && \
    ./configure \
        --with-pgconfig="${PG_PREFIX}/bin/pg_config" \
        --without-raster \
        --without-address-standardizer && \
    make -j"$(nproc)" && \
    make install && \
    cd / && rm -rf /tmp/postgis-*

# --- pgvector ---
ARG PGVECTOR_VERSION=v0.8.7
RUN cd /tmp && \
    curl -fsSL "https://github.com/pgvector/pgvector/archive/refs/tags/${PGVECTOR_VERSION}.tar.gz" | tar xz && \
    cd pgvector-* && \
    make clean && \
    make -j"$(nproc)" OPTFLAGS="" PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
    make install PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
    cd / && rm -rf /tmp/pgvector-*

# --- pg_cron ---
ARG PG_CRON_VERSION=v1.6.8
RUN cd /tmp && \
    curl -fsSL "https://github.com/citusdata/pg_cron/archive/refs/tags/${PG_CRON_VERSION}.tar.gz" | tar xz && \
    cd pg_cron-* && \
    make -j"$(nproc)" PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
    make install PG_CONFIG="${PG_PREFIX}/bin/pg_config" && \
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
    make -j"$(nproc)" _CFLAGS_OPT=-fPIC CC=gcc CALL_BY_REF=0 GLOBAL_RND=0 GLOBAL_FLAGS=0 UNCHANGED_BINARY_FLAGS=0 && \
    cd /tmp/intelmathlib && \
    printf 'prefix=/usr/lib/intelmathlib\nlibdir=${prefix}/LIBRARY\nincludedir=${prefix}/LIBRARY/src\n\nName: intelmathlib\nDescription: Intel Decimal Floating point math library\nVersion: 2.0 Update 2\nCflags: -I${includedir}\nLibs: -L${libdir} -lbid\n' > intelmathlib.pc && \
    cp -R lib/intelmathlib /usr/lib/ && \
    mkdir -p /usr/lib/pkgconfig && \
    cp intelmathlib.pc /usr/lib/pkgconfig/ && \
    cd / && rm -rf /tmp/intelmathlib

ARG PCRE2_VERSION=10.40
RUN cd /tmp && \
    curl -fsSL "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${PCRE2_VERSION}/pcre2-${PCRE2_VERSION}.tar.gz" | tar xz && \
    cd "pcre2-${PCRE2_VERSION}" && \
    ./configure --prefix=/usr --disable-shared --enable-static --enable-jit && \
    make -j"$(nproc)" AM_CFLAGS=-fPIC install && \
    cd / && rm -rf /tmp/pcre2-*

# --- pg_documentdb (core + api + extended_rum) ---
ARG DOCUMENTDB_VERSION=v1.2-0
RUN cd /tmp && \
    curl -fsSL "https://github.com/documentdb/documentdb/archive/refs/tags/${DOCUMENTDB_VERSION}.tar.gz" | tar xz && \
    cd documentdb-* && \
    make -C pg_documentdb_core PG_CONFIG="${PG_PREFIX}/bin/pg_config" install && \
    make -C pg_documentdb PG_CONFIG="${PG_PREFIX}/bin/pg_config" install && \
    make -C pg_documentdb_extended_rum PG_CONFIG="${PG_PREFIX}/bin/pg_config" install && \
    cd / && rm -rf /tmp/documentdb-*

# Stage 3: Minimal Debian Bookworm runtime image (100% source-built Hanzo SQL)
FROM debian:bookworm-slim

LABEL maintainer="dev@hanzo.ai"
LABEL org.opencontainers.image.source="https://github.com/hanzoai/sql"
LABEL org.opencontainers.image.description="Hanzo SQL - Source-built PostgreSQL 19 fork with PostGIS, pgvector, pg_cron, pg_documentdb, zap_fdw, hanzo_iam, and native Quasar HA"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.utf8 \
    LC_ALL=en_US.utf8 \
    PG_PREFIX=/usr/lib/hanzo-sql \
    PATH="/usr/lib/hanzo-sql/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Create dedicated postgres system user (UID/GID 999) matching existing PV ownership
RUN set -eux; \
    groupadd -r postgres --gid=999; \
    useradd -r -g postgres --uid=999 --home-dir=/var/lib/postgresql --shell=/bin/bash postgres; \
    mkdir -p /var/lib/postgresql /var/lib/postgresql/data /var/run/postgresql /docker-entrypoint-initdb.d /etc/postgresql; \
    chown -R postgres:postgres /var/lib/postgresql /var/run/postgresql; \
    chmod 2777 /var/run/postgresql; \
    chmod 700 /var/lib/postgresql/data

# Minimal runtime shared libraries, locales, gosu, and lightweight python3 for reconcile
RUN apt-get update && apt-get install -y --no-install-recommends \
        libreadline8 \
        zlib1g \
        libicu72 \
        libssl3 \
        libkrb5-3 \
        liblz4-1 \
        libzstd1 \
        libxml2 \
        libxslt1.1 \
        libuuid1 \
        libcurl4 \
        libgeos-c1v5 \
        libproj25 \
        proj-data \
        libjson-c5 \
        libprotobuf-c1 \
        locales \
        ca-certificates \
        gosu \
        python3 \
        python3-psycopg2 \
        python3-yaml \
    && sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen \
    && locale-gen \
    && update-locale LANG=en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

# Copy self-compiled Hanzo SQL server, libraries, headers, and all extensions
COPY --from=builder /usr/lib/hanzo-sql /usr/lib/hanzo-sql
COPY --from=builder /usr/lib/intelmathlib /usr/lib/intelmathlib
RUN echo "/usr/lib/hanzo-sql/lib" > /etc/ld.so.conf.d/hanzo-sql.conf && ldconfig

# Custom postgresql.conf tuned for AI workloads and Quasar HA
COPY conf/postgresql.conf /etc/postgresql/postgresql.conf

# Init scripts: enable extensions and hanzo_ha_fence on fresh cluster boot
COPY docker-entrypoint-initdb.d/ /docker-entrypoint-initdb.d/

# Self-contained Hanzo SQL entrypoint (SQL_* contract only)
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

# sqlha runs a member of a replicated cluster under native hanzo-sql-ha backed by
# hanzoai/ha Quasar consensus (hanzod on 127.0.0.1:2379): monotonic writer leases,
# hanzo_ha_fence epoch fencing, fail-closed demotion, and pg_rewind rejoin.
COPY --from=sqlha-builder /out/hanzo-sql-ha /usr/local/bin/hanzo-sql-ha
COPY sqlha.sh /usr/local/bin/sqlha

# reconcile is the sidecar of a sql pod: on the leader it makes roles, databases,
# and grants equal the declared file the pod mounts. --help imports psycopg2 and
# yaml, so a build lacking either fails here and not in a pod.
COPY bin/reconcile /usr/local/bin/reconcile
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/sqlha /usr/local/bin/reconcile \
    && /usr/local/bin/reconcile --help >/dev/null

# `sqld` is the daemon, matching luxd / hanzod / zood / kvd.
RUN ln -sf /usr/lib/hanzo-sql/bin/postgres /usr/local/bin/sqld

VOLUME /var/lib/postgresql/data

# Health check
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD pg_isready -U "${SQL_USER:?}" || exit 1

EXPOSE 5432 9651

STOPSIGNAL SIGINT

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sqld", "-c", "config_file=/etc/postgresql/postgresql.conf"]
