# syntax=docker/dockerfile:1
ARG GO_VERSION=1.27
ARG SQL_MAJOR=19
ARG SQL_PREFIX=/usr/lib/hanzo-sql

# Stage 1: Build native Go hanzo-sql-ha supervisor (backed by hanzo.ai/ha Quasar consensus)
FROM golang:${GO_VERSION}-alpine AS sqlha-builder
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

# The WAL archiver, which reaches S3 over Pure-PQ ZAP only. Its tests refuse every
# other key exchange, certificate and scheme, so an image that ships it passed them.
FROM golang:${GO_VERSION}-alpine AS archive-builder
ENV GOTOOLCHAIN=auto CGO_ENABLED=0 \
    GOPRIVATE=hanzo.ai/*
WORKDIR /src/cmd/archive
COPY cmd/archive/go.mod cmd/archive/go.sum ./
RUN go mod download
COPY cmd/archive/ ./
RUN go test ./... && go build -trimpath -ldflags="-s -w" -o /out/hanzo-wal-archive .

# Stage 2: Compile Hanzo SQL 19.0 GA 100% from our C source fork on Ubuntu 26.04 LTS
# (OpenSSL 3.5+ native FIPS 203 ML-KEM / FIPS 204 ML-DSA + Linux io_uring AIO)
FROM ubuntu:26.04 AS builder
ARG SQL_MAJOR=19
ARG SQL_PREFIX=/usr/lib/hanzo-sql

ENV DEBIAN_FRONTEND=noninteractive \
    SQL_PREFIX="${SQL_PREFIX}" \
    PATH="${SQL_PREFIX}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Install C toolchain, OpenSSL 3.5+, liburing AIO, and spatial/vector build libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        bison \
        flex \
        git \
        curl \
        ca-certificates \
        pkg-config \
        perl \
        gettext \
        openssl \
        libreadline-dev \
        zlib1g-dev \
        libicu-dev \
        libssl-dev \
        libkrb5-dev \
        libldap-dev \
        libpam0g-dev \
        liblz4-dev \
        libzstd-dev \
        liburing-dev \
        libsystemd-dev \
        libnuma-dev \
        libxml2-dev \
        libxslt1-dev \
        uuid-dev \
        libcurl4-openssl-dev \
        libgeos-dev \
        libproj-dev \
        libjson-c-dev \
        libprotobuf-c-dev \
        protobuf-c-compiler \
        tzdata \
    && rm -rf /var/lib/apt/lists/*

# Verify OpenSSL 3.5+ native FIPS 203 Pure-PQ MLKEM1024 support before compiling
RUN openssl version \
    && openssl list -kem-algorithms | grep -q 'MLKEM1024'

# Copy this repository's Hanzo SQL 19.0 GA C source fork into /usr/src/hanzo-sql
WORKDIR /usr/src/hanzo-sql
COPY configure configure.ac GNUmakefile.in Makefile COPYRIGHT ./
COPY config/ ./config/
COPY src/ ./src/
COPY contrib/ ./contrib/

# Guard source tree invariants (Hanzo SQL 19.0 GA, PR #21 Pure-PQ NID_undef fallback, socket dir)
# and compile Hanzo SQL core + built-in contrib + libpq 100% from our C source fork.
RUN set -eux; \
    grep -Fq 'AC_INIT([Hanzo SQL], [19.0], [security@hanzo.ai], [hanzo-sql], [https://hanzo.ai/sql])' configure.ac; \
    grep -Fq "PACKAGE_NAME='Hanzo SQL'" configure; \
    ! grep -qi 'beta' configure.ac; \
    grep -q 'case NID_undef:' src/backend/libpq/be-secure-openssl.c; \
    grep -q 'case NID_undef:' src/interfaces/libpq/fe-secure-openssl.c; \
    grep -Eq '^#define DEFAULT_PGSOCKET_DIR[[:space:]]+"/var/run/postgresql"' src/include/pg_config_manual.h; \
    ./configure \
        --prefix="${SQL_PREFIX}" \
        --enable-nls \
        --with-icu \
        --with-openssl \
        --with-gssapi \
        --with-ldap \
        --with-pam \
        --with-lz4 \
        --with-zstd \
        --with-liburing \
        --with-systemd \
        --with-libnuma \
        --with-libxml \
        --with-libxslt \
        --with-uuid=e2fs \
        --with-libcurl \
        --with-system-tzdata=/usr/share/zoneinfo \
        --with-pgport=5432; \
    make -j"$(nproc)" world-bin; \
    make install-world-bin; \
    echo "${SQL_PREFIX}/lib" > /etc/ld.so.conf.d/00-hanzo-sql.conf; \
    ldconfig

# --- zap_fdw (native ZAP binary protocol on :9651 with Quasar fence enforcement) ---
RUN make -C /usr/src/hanzo-sql/contrib/zap_fdw USE_PGXS=1 PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && make -C /usr/src/hanzo-sql/contrib/zap_fdw USE_PGXS=1 PG_CONFIG="${SQL_PREFIX}/bin/sql_config" install

# --- hanzo_iam (OAuth validator for Hanzo IAM tokens) ---
RUN make -C /usr/src/hanzo-sql/contrib/hanzo_iam PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && make -C /usr/src/hanzo-sql/contrib/hanzo_iam PG_CONFIG="${SQL_PREFIX}/bin/sql_config" install

# --- vector extension ---
ARG SQL_VECTOR_VERSION=v1.0.0
RUN cd /tmp \
    && curl -fsSL "https://github.com/pgvector/pgvector/archive/refs/tags/${SQL_VECTOR_VERSION}.tar.gz" | tar xz \
    && cd pgvector-* \
    && make clean \
    && make -j"$(nproc)" OPTFLAGS="" PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && make install PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && cd / && rm -rf /tmp/pgvector-*

# --- scheduled jobs extension ---
ARG SQL_CRON_VERSION=v1.6.8
RUN cd /tmp \
    && curl -fsSL "https://github.com/citusdata/pg_cron/archive/refs/tags/${SQL_CRON_VERSION}.tar.gz" | tar xz \
    && cd pg_cron-* \
    && make -j"$(nproc)" PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && make install PG_CONFIG="${SQL_PREFIX}/bin/sql_config" \
    && cd / && rm -rf /tmp/pg_cron-*

# --- geospatial extension (compiled against our own Hanzo SQL headers) ---
ARG SQL_POSTGIS_VERSION=3.7.1
RUN cd /tmp \
    && curl -fsSL "https://download.osgeo.org/postgis/source/postgis-${SQL_POSTGIS_VERSION}.tar.gz" | tar xz \
    && cd "postgis-${SQL_POSTGIS_VERSION}" \
    && ./configure \
        --with-pgconfig="${SQL_PREFIX}/bin/sql_config" \
        --without-raster \
        --without-address-standardizer \
        CFLAGS="-g -O2 -ffp-contract=off -fsigned-char" \
        CXXFLAGS="-g -O2 -ffp-contract=off -fsigned-char" \
    && make -j"$(nproc)" \
    && make install \
    && cd / && rm -rf /tmp/postgis-*

# Stage 3: Minimal Ubuntu 26.04 LTS runtime image (100% source-built Hanzo SQL)
FROM ubuntu:26.04
ARG SQL_MAJOR=19
ARG SQL_PREFIX=/usr/lib/hanzo-sql

LABEL maintainer="dev@hanzo.ai"
LABEL org.opencontainers.image.source="https://github.com/hanzoai/sql"
LABEL org.opencontainers.image.description="Hanzo SQL 19.0 GA compiled 100% from source on Ubuntu 26.04 LTS (OpenSSL 3.5+ FIPS 203 ML-KEM, io_uring AIO) with vector, cron, spatial, zap_fdw, hanzo_iam, and native Quasar HA"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.utf8 \
    LC_ALL=en_US.utf8 \
    SQL_MAJOR="${SQL_MAJOR}" \
    SQL_PREFIX="${SQL_PREFIX}" \
    PATH="${SQL_PREFIX}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Create dedicated sql system user (UID/GID 999) and canonical Hanzo SQL runtime directories
RUN set -eux; \
    groupadd -r sql --gid=999; \
    useradd -r -g sql --uid=999 --home-dir=/var/lib/hanzo-sql --shell=/bin/bash sql; \
    mkdir -p /var/lib/hanzo-sql/data /var/lib/hanzo/sql /var/lib/postgresql /run/hanzo-sql /docker-entrypoint-initdb.d /etc/hanzo-sql /etc/postgresql; \
    ln -sfn /var/lib/hanzo-sql/data /var/lib/postgresql/data; \
    ln -sfn /var/lib/hanzo-sql/data /var/lib/hanzo/sql/data; \
    ln -sfn /run/hanzo-sql /var/run/postgresql; \
    chown -R sql:sql /var/lib/hanzo-sql /var/lib/hanzo /var/lib/postgresql /run/hanzo-sql; \
    chmod 2777 /run/hanzo-sql; \
    chmod 700 /var/lib/hanzo-sql/data

# Minimal runtime libraries (OpenSSL 3.5+, liburing2, ICU, spatial, gosu, python3 for reconcile)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libreadline8t64 \
        zlib1g \
        libicu78 \
        libssl3t64 \
        openssl \
        libkrb5-3 \
        libldap2 \
        libpam0g \
        liblz4-1 \
        libzstd1 \
        liburing2 \
        libsystemd0 \
        libnuma1 \
        libxml2-16 \
        libxslt1.1 \
        libuuid1 \
        libcurl4t64 \
        libgeos-c1t64 \
        libproj25 \
        proj-data \
        libjson-c5 \
        libprotobuf-c1 \
        locales \
        tzdata \
        ca-certificates \
        gosu \
        perl \
        python3 \
        python3-psycopg2 \
        python3-yaml \
    && sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen \
    && locale-gen \
    && update-locale LANG=en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

# Copy self-compiled Hanzo SQL server, libraries, and extensions (00-hanzo-sql.conf takes precedence over system libpq)
# and expose the complete first-class Hanzo SQL CLI suite (sqld, sql, sql_*) in both ${SQL_PREFIX}/bin and /usr/local/bin.
COPY --from=builder "${SQL_PREFIX}" "${SQL_PREFIX}"
RUN set -eux; \
    echo "${SQL_PREFIX}/lib" > /etc/ld.so.conf.d/00-hanzo-sql.conf; \
    ldconfig; \
    for pair in \
        postgres:sqld \
        psql:sql \
        pg_ctl:sql_ctl \
        initdb:sql_initdb \
        pg_rewind:sql_rewind \
        pg_dump:sql_dump \
        pg_dumpall:sql_dumpall \
        pg_restore:sql_restore \
        pg_basebackup:sql_basebackup \
        pg_config:sql_config \
        pg_controldata:sql_controldata \
        pg_checksums:sql_checksums \
        pg_resetwal:sql_resetwal \
        pg_waldump:sql_waldump \
        pg_walsummary:sql_walsummary \
        pg_verifybackup:sql_verifybackup \
        pg_combinebackup:sql_combinebackup \
        pg_amcheck:sql_amcheck \
        pg_archivecleanup:sql_archivecleanup \
        pg_upgrade:sql_upgrade \
        pgbench:sql_bench \
        pg_isready:sql_isready \
        pg_recvlogical:sql_recvlogical \
        pg_receivewal:sql_receivewal \
        pg_createsubscriber:sql_createsubscriber \
        createdb:sql_createdb \
        dropdb:sql_dropdb \
        createuser:sql_createuser \
        dropuser:sql_dropuser \
        vacuumdb:sql_vacuumdb \
        reindexdb:sql_reindexdb \
        clusterdb:sql_clusterdb; \
    do \
        src="${pair%%:*}"; \
        dst="${pair#*:}"; \
        ln -sfn "${SQL_PREFIX}/bin/${src}" "${SQL_PREFIX}/bin/${dst}"; \
        ln -sfn "${SQL_PREFIX}/bin/${dst}" "/usr/local/bin/${dst}"; \
        test -x "${SQL_PREFIX}/bin/${dst}"; \
        test -x "/usr/local/bin/${dst}"; \
    done; \
    mkdir -p /usr/lib/postgresql; \
    ln -sfn "${SQL_PREFIX}" "/usr/lib/postgresql/${SQL_MAJOR}"

# Tuned Hanzo SQL configuration (canonical /etc/hanzo-sql/sql.conf + compatibility link)
COPY conf/sql.conf /etc/hanzo-sql/sql.conf
RUN ln -sfn /etc/hanzo-sql/sql.conf /etc/postgresql/postgresql.conf

# Init scripts: enable core extensions and hanzo_ha_fence on fresh cluster boot
COPY docker-entrypoint-initdb.d/ /docker-entrypoint-initdb.d/

# Self-contained Hanzo SQL entrypoint (canonical SQL_* contract only)
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

# Native hanzo-sql-ha supervisor backed by hanzoai/ha Quasar consensus
COPY --from=sqlha-builder /out/hanzo-sql-ha /usr/local/bin/hanzo-sql-ha
COPY sqlha.sh /usr/local/bin/sqlha

# archive_command and restore_command: WAL to and from S3 over zap+pq:// (cmd/archive)
COPY --from=archive-builder /out/hanzo-wal-archive /usr/local/bin/hanzo-wal-archive

# Declarative role/database reconciler
COPY bin/reconcile /usr/local/bin/reconcile

# No image ships that tells a ZAP client a write succeeded when it did not,
# or serves ZAP without OpenSSL 3.5+ Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA).
# Its own loopback: two builds on one host must not reach each other's server.
RUN --network=none --mount=type=bind,source=contrib/zap_fdw/verify-fence.sh,target=/tmp/verify-fence.sh \
    --mount=type=bind,source=contrib/zap_fdw/verify-pq-zap.sh,target=/tmp/verify-pq-zap.sh \
    gosu sql sh /tmp/verify-fence.sh "${SQL_PREFIX}/bin" \
    && gosu sql sh /tmp/verify-pq-zap.sh "${SQL_PREFIX}/bin"

# Build-time verification: Hanzo SQL 19.0 GA identity, OpenSSL 3.5+ ML-KEM, shared library
# integrity, canonical SQL_* libpq env vars, and Pure-PQ ML-DSA-65 + ML-KEM + SCRAM-SHA-256-PLUS.
RUN <<'EOF'
set -eux
chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/sqlha /usr/local/bin/reconcile
/usr/local/bin/reconcile --help >/dev/null
/usr/local/bin/sqld --version | tee /dev/stderr | grep -Eq '^sqld \(Hanzo SQL\) 19\.[0-9]+$'
/usr/local/bin/sql --version | tee /dev/stderr | grep -Eq '^sql \(Hanzo SQL\) 19\.[0-9]+$'
/usr/local/bin/sql_config --version | tee /dev/stderr | grep -Eq '^Hanzo SQL 19\.[0-9]+$'
/usr/local/bin/sql_isready --version >/dev/null
/usr/local/bin/sql_dump --version >/dev/null
/usr/local/bin/sql_restore --version >/dev/null
/usr/local/bin/sql_basebackup --version >/dev/null
! /usr/local/bin/sqld --version | grep -qiE 'postgres|beta'
! /usr/local/bin/sql --version | grep -qiE 'postgres|psql|beta'
openssl version
openssl list -kem-algorithms | grep -q 'MLKEM1024'
for so in vector.so pg_cron.so postgis-3.so zap_fdw.so hanzo_iam.so; do
    ! ldd "${SQL_PREFIX}/lib/${so}" | grep -q 'not found'
done

TDIR=/tmp/pq-scram-selftest
rm -rf "$TDIR" && mkdir -p "$TDIR/data" "$TDIR/tls" && chown -R sql:sql "$TDIR"
openssl req -x509 -newkey ML-DSA-65 -nodes -days 1 -subj "/CN=localhost" \
    -keyout "$TDIR/tls/server.key" -out "$TDIR/tls/server.crt" 2>/dev/null
chown sql:sql "$TDIR/tls/server.key" "$TDIR/tls/server.crt"
chmod 0600 "$TDIR/tls/server.key"
gosu sql /usr/local/bin/sql_initdb -D "$TDIR/data" -U hanzo --auth-local=trust --auth-host=scram-sha-256 >/dev/null
gosu sql /usr/local/bin/sql_ctl -D "$TDIR/data" -l "$TDIR/sql.log" \
    -o "-p 15432 -k $TDIR -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_min_protocol_version=TLSv1.3 -c ssl_groups=MLKEM1024 -c ssl_cert_file=$TDIR/tls/server.crt -c ssl_key_file=$TDIR/tls/server.key -c password_encryption=scram-sha-256 -c shared_preload_libraries='vector,pg_cron,zap_fdw'" \
    -w start
gosu sql /usr/local/bin/sql_isready -h "$TDIR" -p 15432 -U hanzo >/dev/null
gosu sql /usr/local/bin/sql -h "$TDIR" -p 15432 -U hanzo -d postgres -v ON_ERROR_STOP=1 \
    -c "ALTER ROLE hanzo WITH PASSWORD 'pq-selftest-pass';"
SQL_HOST=127.0.0.1 SQL_PORT=15432 SQL_USER=hanzo SQL_DB=postgres \
SQL_PASSWORD='pq-selftest-pass' SQL_SSLMODE=require PGCHANNELBINDING=require \
    /usr/local/bin/sql -XAt -v ON_ERROR_STOP=1 \
    -c "SELECT 'PQ_SCRAM_PLUS_OK', ssl, version, current_setting('server_version'), current_setting('server_version_num'), split_part(pg_catalog.version(), ' on ', 1) FROM pg_stat_ssl WHERE pid = pg_backend_pid();" \
    | tee /dev/stderr | grep -Eq '^PQ_SCRAM_PLUS_OK\|t\|TLSv1\.3\|19\.[0-9]+\|1900[0-9]{2}\|Hanzo SQL 19\.[0-9]+$'
gosu sql /usr/local/bin/sql_ctl -D "$TDIR/data" -m fast -w stop
rm -rf "$TDIR"
EOF

VOLUME /var/lib/hanzo-sql/data

HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
    CMD /usr/local/bin/sql_isready -U "${SQL_USER:?}" || exit 1

EXPOSE 5432 9651

STOPSIGNAL SIGINT

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sqld", "-c", "config_file=/etc/hanzo-sql/sql.conf"]
