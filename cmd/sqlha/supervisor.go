// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"zap-proto.io/go/transport"
)

const (
	defaultSQLData        = "/var/lib/hanzo-sql/data"
	defaultSQLConfigFile  = "/etc/hanzo-sql/sql.conf"
	defaultSQLSocketDir   = "/run/hanzo-sql"
	defaultSQLPort        = 5432
	defaultSQLDB          = "postgres"
	defaultHAEndpoints    = "zap+pq://127.0.0.1:9182"
	defaultHALeaseKey     = "/hanzo/ha/sql/writer"
	defaultHAService      = "sql"
	defaultHALeaseTTL     = 30 * time.Second
	defaultHARenewEvery   = 5 * time.Second
	defaultHAHealthAddr   = ":8008"
	defaultZAPBackendAddr = "127.0.0.1:9652"
	defaultPQTLSPath      = "/etc/hanzo/pq-zap-tls"
	fencedAppNamePrefix   = "hanzo-sql-ha:"
	sqlAlterReadOnlyOn    = "ALTER SYSTEM SET default_transaction_read_only = on"
	sqlAlterReadOnlyOff   = "ALTER SYSTEM SET default_transaction_read_only = off"
	sqlReloadConf         = "SELECT pg_reload_conf()"
	sqlIsInRecovery       = "SELECT pg_is_in_recovery()"
	sqlLastWALReplayLSN   = "SELECT COALESCE(pg_last_wal_replay_lsn()::text, '0/0')"
	sqlControlTimelineID  = "SELECT timeline_id FROM pg_control_checkpoint()"
	sqlShowSyncCommit     = "SHOW synchronous_commit"
)

func sqlDataPlane() adapters.DataPlaneSpec {
	spec, ok := adapters.DataPlaneByName("sql")
	if !ok {
		panic("sqlha: canonical sql data plane missing from hanzo.ai/ha/adapters")
	}
	return spec
}

func canonicalSQLLeaseKey(spec adapters.DataPlaneSpec) string {
	if spec.LeaseKey != "" && spec.LeaseKey != "/hanzo/ha/pg/writer" {
		return spec.LeaseKey
	}
	return defaultHALeaseKey
}

var (
	// ErrPatroniRejected is returned whenever any PATRONI_* environment variable is present.
	ErrPatroniRejected = errors.New("sqlha: PATRONI_* environment variables are forbidden; Hanzo SQL uses native hanzoai/ha Quasar consensus (SQL_* and QUASAR_*)")
	// ErrInvalidConfig is returned when required SQL_*, QUASAR_*, or ZAP_* configuration is missing or invalid.
	ErrInvalidConfig = errors.New("sqlha: invalid configuration")
)

// Role represents the current HA role of the supervised local Hanzo SQL instance.
type Role string

const (
	RoleUnknown        Role = "unknown"
	RolePrimary        Role = "primary"
	RoleStandby        Role = "standby"
	RoleLogicalStandby Role = "logical_standby"
	RoleDemoted        Role = "demoted"
)

// Config holds canonical Hanzo SQL HA configuration loaded strictly from SQL_*, QUASAR_*, and ZAP_* env vars.
type Config struct {
	NodeID              string
	Arch                string
	AdvertiseAddr       string
	DataDir             string
	ConfigFile          string
	SocketDir           string
	Port                int
	User                string
	DB                  string
	Password            string
	ReplicationUser     string
	ReplicationPassword string

	// Mixed-architecture PostgreSQL 19.0 logical replication configuration.
	LogicalPublication        string
	LogicalSeqRefreshInterval time.Duration
	LogicalTLSCA              string
	LogicalTLSCert            string
	LogicalTLSKey             string

	HAEndpoints   []string
	LeaseKey      string
	Domain        quasarha.Domain
	ServiceName   string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	Takeover      bool
	Durability    adapters.DurabilityMode
	HealthAddr    string

	// Native Pure-PQ binary ZAP (:9182) Quasar coordination mTLS 1.3 configuration (QUASAR_*).
	HATLSCert   string
	HATLSKey    string
	HATLSCA     string
	HATLSServer string
	HARequirePQ bool
	HAPurePQ    bool

	// Native Pure-PQ mTLS 1.3 ZAP proxy/listener configuration (ZAP_*).
	ZAPProxyOnly         bool
	ZAPPQListen          string
	ZAPBackendAddr       string
	ZAPBackendTLSCert    string
	ZAPBackendTLSKey     string
	ZAPBackendTLSCA      string
	ZAPBackendServerName string
	ZAPTLSCert           string
	ZAPTLSKey            string
	ZAPTLSCA             string
	ZAPRequireClientCert bool
	ZAPPurePQ            bool
}

// LoadConfigFromEnv parses and validates Config from canonical flat env vars.
// Any PATRONI_* variable in environ causes an immediate fail-closed error.
func LoadConfigFromEnv(lookup func(string) string, environ []string) (Config, error) {
	if err := RejectPatroniEnv(environ); err != nil {
		return Config{}, err
	}
	get := func(k string) string {
		if lookup == nil {
			return ""
		}
		return strings.TrimSpace(lookup(k))
	}

	sqlPlane := sqlDataPlane()

	cfg := Config{
		NodeID:                    get("SQL_NODE_ID"),
		Arch:                      NormalizeArch(defaultIfEmpty(defaultIfEmpty(get("SQL_NODE_ARCH"), get("HANZO_NODE_ARCH")), LocalArch())),
		AdvertiseAddr:             get("SQL_ADVERTISE_ADDR"),
		DataDir:                   defaultIfEmpty(get("SQL_DATA"), defaultSQLData),
		ConfigFile:                defaultIfEmpty(get("SQL_CONFIG_FILE"), defaultSQLConfigFile),
		SocketDir:                 defaultIfEmpty(get("SQL_SOCKET_DIR"), defaultSQLSocketDir),
		Port:                      defaultSQLPort,
		User:                      get("SQL_USER"),
		DB:                        defaultIfEmpty(get("SQL_DB"), defaultSQLDB),
		Password:                  get("SQL_PASSWORD"),
		ReplicationUser:           get("SQL_REPLICATION_USER"),
		ReplicationPassword:       get("SQL_REPLICATION_PASSWORD"),
		LogicalPublication:        defaultIfEmpty(get("SQL_LOGICAL_PUBLICATION"), defaultLogicalPublication),
		LogicalSeqRefreshInterval: defaultLogicalSeqRefresh,
		LogicalTLSCA:              get("SQL_REPLICATION_TLS_CA"),
		LogicalTLSCert:            get("SQL_REPLICATION_TLS_CERT"),
		LogicalTLSKey:             get("SQL_REPLICATION_TLS_KEY"),
		HAEndpoints:               splitCSV(defaultIfEmpty(get("QUASAR_ENDPOINTS"), defaultHAEndpoints)),
		LeaseKey:                  defaultIfEmpty(get("QUASAR_LEASE_KEY"), defaultIfEmpty(get("HANZO_HA_LEASE_KEY"), canonicalSQLLeaseKey(sqlPlane))),
		Domain:                    sqlPlane.Domain,
		ServiceName:               defaultIfEmpty(get("QUASAR_SERVICE"), defaultHAService),
		LeaseTTL:                  defaultHALeaseTTL,
		RenewInterval:             defaultHARenewEvery,
		Takeover:                  false,
		Durability:                adapters.FinancialSyncStrict,
		HealthAddr:                defaultIfEmpty(get("QUASAR_HEALTH_ADDR"), defaultHAHealthAddr),
		HATLSCert:                 get("QUASAR_TLS_CERT"),
		HATLSKey:                  get("QUASAR_TLS_KEY"),
		HATLSCA:                   get("QUASAR_TLS_CA"),
		HATLSServer:               get("QUASAR_TLS_SERVER_NAME"),
		HARequirePQ:               true,
		HAPurePQ:                  true,
		ZAPPQListen:               get("ZAP_LISTEN"),
		ZAPBackendAddr:            stripZAPScheme(defaultIfEmpty(get("ZAP_BACKEND_ADDR"), defaultZAPBackendAddr)),
		ZAPBackendTLSCert:         get("ZAP_BACKEND_TLS_CERT"),
		ZAPBackendTLSKey:          get("ZAP_BACKEND_TLS_KEY"),
		ZAPBackendTLSCA:           get("ZAP_BACKEND_TLS_CA"),
		ZAPBackendServerName:      get("ZAP_BACKEND_SERVER_NAME"),
		ZAPTLSCert:                get("ZAP_TLS_CERT"),
		ZAPTLSKey:                 get("ZAP_TLS_KEY"),
		ZAPTLSCA:                  get("ZAP_TLS_CA"),
		ZAPRequireClientCert:      true,
		ZAPPurePQ:                 true,
	}

	// Canonical zero-config PQ-TLS bundle auto-load from /etc/hanzo/pq-zap-tls
	// (overridable via PQ_TLS_DIR or explicit per-file env vars).
	explicitTLSDir := get("PQ_TLS_DIR")
	tlsDir := defaultIfEmpty(explicitTLSDir, defaultPQTLSPath)
	if explicitTLSDir != "" || tlsBundleExists(tlsDir) {
		if cfg.HATLSCert == "" && cfg.HATLSKey == "" && cfg.HATLSCA == "" {
			cfg.HATLSCert = filepath.Join(tlsDir, "tls.crt")
			cfg.HATLSKey = filepath.Join(tlsDir, "tls.key")
			cfg.HATLSCA = filepath.Join(tlsDir, "ca.crt")
		}
		if cfg.ZAPBackendTLSCert == "" && cfg.ZAPBackendTLSKey == "" {
			cfg.ZAPBackendTLSCert = filepath.Join(tlsDir, "client.crt")
			cfg.ZAPBackendTLSKey = filepath.Join(tlsDir, "client.key")
		}
		if cfg.ZAPTLSCert == "" && cfg.ZAPTLSKey == "" && cfg.ZAPTLSCA == "" {
			cfg.ZAPTLSCert = filepath.Join(tlsDir, "tls.crt")
			cfg.ZAPTLSKey = filepath.Join(tlsDir, "tls.key")
			cfg.ZAPTLSCA = filepath.Join(tlsDir, "ca.crt")
		}
	}
	cfg.ZAPBackendTLSCA = defaultIfEmpty(cfg.ZAPBackendTLSCA, cfg.ZAPTLSCA)
	if cfg.ZAPBackendServerName == "" {
		cfg.ZAPBackendServerName, _, _ = net.SplitHostPort(cfg.ZAPBackendAddr)
	}
	if rawProxyOnly := get("ZAP_PROXY_ONLY"); rawProxyOnly != "" {
		b, err := parseBool(rawProxyOnly)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid ZAP_PROXY_ONLY %q", ErrInvalidConfig, rawProxyOnly)
		}
		cfg.ZAPProxyOnly = b
		if b {
			if cfg.ZAPPQListen == "" {
				cfg.ZAPPQListen = ":9651"
			}
			// Standalone proxy mode enforces Pure-PQ mTLS 1.3 unconditionally by default.
			cfg.ZAPPurePQ = true
		}
	}

	// Ignore Kubernetes service-link URLs (e.g. tcp://10.43.x.x:5432) injected when enableServiceLinks=true.
	if rawPort := get("SQL_PORT"); rawPort != "" && !isKubernetesServiceLink(rawPort) {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p <= 0 || p > 65535 {
			return Config{}, fmt.Errorf("%w: invalid SQL_PORT %q", ErrInvalidConfig, rawPort)
		}
		cfg.Port = p
	}
	if rawTTL := get("QUASAR_LEASE_TTL"); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: invalid QUASAR_LEASE_TTL %q", ErrInvalidConfig, rawTTL)
		}
		cfg.LeaseTTL = d
	}
	if rawRenew := get("QUASAR_RENEW_INTERVAL"); rawRenew != "" {
		d, err := time.ParseDuration(rawRenew)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: invalid QUASAR_RENEW_INTERVAL %q", ErrInvalidConfig, rawRenew)
		}
		cfg.RenewInterval = d
	}
	if rawTakeover := get("QUASAR_TAKEOVER"); rawTakeover != "" {
		b, err := parseBool(rawTakeover)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid QUASAR_TAKEOVER %q", ErrInvalidConfig, rawTakeover)
		}
		cfg.Takeover = b
	}
	if rawDur := get("QUASAR_DURABILITY"); rawDur != "" {
		switch adapters.DurabilityMode(rawDur) {
		case adapters.FinancialSyncStrict, adapters.StandardAsync:
			cfg.Durability = adapters.DurabilityMode(rawDur)
		default:
			return Config{}, fmt.Errorf("%w: invalid QUASAR_DURABILITY %q (want %q or %q)",
				ErrInvalidConfig, rawDur, adapters.FinancialSyncStrict, adapters.StandardAsync)
		}
	}
	if rawSeqRefresh := get("SQL_LOGICAL_SEQ_REFRESH_INTERVAL"); rawSeqRefresh != "" {
		d, err := time.ParseDuration(rawSeqRefresh)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: invalid SQL_LOGICAL_SEQ_REFRESH_INTERVAL %q", ErrInvalidConfig, rawSeqRefresh)
		}
		cfg.LogicalSeqRefreshInterval = d
	}
	if strings.EqualFold(cfg.HealthAddr, "off") || strings.EqualFold(cfg.HealthAddr, "none") {
		cfg.HealthAddr = ""
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// RejectPatroniEnv scans raw KEY=VALUE environment entries and rejects any PATRONI_* variable.
func RejectPatroniEnv(environ []string) error {
	var rejected []string
	for _, entry := range environ {
		k, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(k)), "PATRONI_") {
			rejected = append(rejected, k)
		}
	}
	if len(rejected) > 0 {
		return fmt.Errorf("%w: found %s", ErrPatroniRejected, strings.Join(rejected, ", "))
	}
	return nil
}

// Validate enforces required fields and safety invariants on Config.
func (c Config) Validate() error {
	if c.ZAPProxyOnly || c.ZAPPQListen != "" {
		if !fleetLoopbackBackend(c.ZAPBackendAddr) {
			return fmt.Errorf("%w: ZAP_BACKEND_ADDR requires a numeric loopback IP and port", ErrInvalidConfig)
		}
		if c.ZAPBackendTLSCert == "" || c.ZAPBackendTLSKey == "" || c.ZAPBackendTLSCA == "" || strings.TrimSpace(c.ZAPBackendServerName) == "" {
			return fmt.Errorf("%w: proxy requires ZAP_BACKEND_TLS_CERT/KEY (client.crt/client.key), backend CA and verified server name", ErrInvalidConfig)
		}
	}
	if c.ZAPProxyOnly {
		if strings.TrimSpace(c.ZAPPQListen) == "" {
			return fmt.Errorf("%w: ZAP_PROXY_ONLY requires ZAP_LISTEN", ErrInvalidConfig)
		}
		if c.ZAPTLSCert == "" || c.ZAPTLSKey == "" {
			return fmt.Errorf("%w: ZAP_PROXY_ONLY requires ZAP_TLS_CERT and ZAP_TLS_KEY (zero plaintext fallback)", ErrInvalidConfig)
		}
		if c.ZAPTLSCA == "" {
			return fmt.Errorf("%w: ZAP_PROXY_ONLY requires ZAP_TLS_CA for mutual Pure-PQ TLS (one-way TLS forbidden)", ErrInvalidConfig)
		}
		return nil
	}
	if strings.TrimSpace(c.NodeID) == "" {
		return fmt.Errorf("%w: SQL_NODE_ID is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.AdvertiseAddr) == "" {
		return fmt.Errorf("%w: SQL_ADVERTISE_ADDR is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.User) == "" {
		return fmt.Errorf("%w: SQL_USER is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.ReplicationUser) == "" {
		return fmt.Errorf("%w: SQL_REPLICATION_USER is required", ErrInvalidConfig)
	}
	if len(c.HAEndpoints) == 0 {
		return fmt.Errorf("%w: QUASAR_ENDPOINTS must not be empty", ErrInvalidConfig)
	}
	for _, ep := range c.HAEndpoints {
		norm, err := normalizeZAPEndpoint(ep)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		if norm == "" {
			return fmt.Errorf("%w: QUASAR_ENDPOINTS contains empty endpoint", ErrInvalidConfig)
		}
	}
	if strings.TrimSpace(c.LeaseKey) == "" {
		return fmt.Errorf("%w: QUASAR_LEASE_KEY must not be empty", ErrInvalidConfig)
	}
	if c.LeaseTTL <= 0 {
		return fmt.Errorf("%w: QUASAR_LEASE_TTL must be positive", ErrInvalidConfig)
	}
	if c.RenewInterval <= 0 || c.RenewInterval >= c.LeaseTTL {
		return fmt.Errorf("%w: QUASAR_RENEW_INTERVAL (%s) must be > 0 and < QUASAR_LEASE_TTL (%s)",
			ErrInvalidConfig, c.RenewInterval, c.LeaseTTL)
	}
	if c.Durability != adapters.FinancialSyncStrict && c.Durability != adapters.StandardAsync {
		return fmt.Errorf("%w: unsupported QUASAR_DURABILITY %q", ErrInvalidConfig, c.Durability)
	}
	if (c.HATLSCert != "") != (c.HATLSKey != "") {
		return fmt.Errorf("%w: QUASAR_TLS_CERT and QUASAR_TLS_KEY must both be set", ErrInvalidConfig)
	}
	if c.HATLSCert == "" || c.HATLSKey == "" || c.HATLSCA == "" {
		return fmt.Errorf("%w: %w: Pure-PQ mTLS 1.3 requires QUASAR_TLS_CA, QUASAR_TLS_CERT, and QUASAR_TLS_KEY",
			ErrInvalidConfig, ErrPQConfigRequired)
	}
	if (c.ZAPTLSCert != "") != (c.ZAPTLSKey != "") {
		return fmt.Errorf("%w: ZAP_TLS_CERT and ZAP_TLS_KEY must both be set", ErrInvalidConfig)
	}
	if c.ZAPPQListen != "" {
		if c.ZAPTLSCert == "" || c.ZAPTLSKey == "" || c.ZAPTLSCA == "" {
			return fmt.Errorf("%w: ZAP_LISTEN requires ZAP_TLS_CERT, ZAP_TLS_KEY, and ZAP_TLS_CA (zero plaintext or one-way TLS fallback)", ErrInvalidConfig)
		}
	}
	if c.LogicalPublication != "" {
		if err := ValidatePGIdentifier(c.LogicalPublication); err != nil {
			return err
		}
	}
	return nil
}

// BuildHanzodZAPConfig builds a HanzodZAPStoreConfig from Config,
// unconditionally enforcing strict Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65
// leaf / ML-DSA-65/87 CA) for native binary ZAP (:9182) lease coordination.
// Fails closed if cert, key, or CA are missing or non-ML-DSA-65.
func BuildHanzodZAPConfig(cfg Config) (HanzodZAPStoreConfig, error) {
	if (cfg.HATLSCert != "") != (cfg.HATLSKey != "") {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: QUASAR_TLS_CERT and QUASAR_TLS_KEY must both be set", ErrInvalidConfig)
	}
	if cfg.HATLSCert == "" || cfg.HATLSKey == "" || cfg.HATLSCA == "" {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: %w: Pure-PQ mTLS 1.3 requires QUASAR_TLS_CA, QUASAR_TLS_CERT, and QUASAR_TLS_KEY",
			ErrInvalidConfig, ErrPQConfigRequired)
	}
	cert, err := tls.LoadX509KeyPair(cfg.HATLSCert, cfg.HATLSKey)
	if err != nil {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: load QUASAR_TLS_CERT/KEY: %v", ErrInvalidConfig, err)
	}
	certMLDSA, err := certChainIsMLDSA(&cert)
	if err != nil {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: inspect QUASAR_TLS_CERT: %v", ErrInvalidConfig, err)
	}
	if !certMLDSA {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: %w: %w: QUASAR_TLS_CERT must use FIPS 204 ML-DSA-65 leaf / ML-DSA-65/87 issuer",
			ErrInvalidConfig, transport.ErrPurePQRequired, ErrNonPQCertificate)
	}
	pool, caMLDSA, err := loadCertPoolWithPQCheck(cfg.HATLSCA)
	if err != nil {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: %w: %w: load QUASAR_TLS_CA: %v",
			ErrInvalidConfig, transport.ErrPurePQRequired, ErrNonPQCertificate, err)
	}
	if !caMLDSA {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: %w: %w: QUASAR_TLS_CA must use FIPS 204 ML-DSA-65/87 CA certificates",
			ErrInvalidConfig, transport.ErrPurePQRequired, ErrNonPQCertificate)
	}
	baseTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   cfg.HATLSServer,
	}
	if err := enforceFleetIdentity(baseTLS, false); err != nil {
		return HanzodZAPStoreConfig{}, fmt.Errorf("%w: %w: %w: HanzodZAP: %v",
			ErrInvalidConfig, transport.ErrPurePQRequired, ErrNonPQCertificate, err)
	}
	return HanzodZAPStoreConfig{
		Endpoints: cfg.HAEndpoints,
		Service:   cfg.ServiceName,
		NodeID:    cfg.NodeID,
		TLSConfig: transport.PurePQTLSConfig(baseTLS),
		RequirePQ: true,
		PurePQ:    true,
	}, nil
}

func loadCertPoolWithPQCheck(caPath string) (*x509.CertPool, bool, error) {
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, false, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, false, fmt.Errorf("no valid PEM certificates in %q", caPath)
	}
	allMLDSA, count, err := parseMLDSACAPEM(pemBytes)
	if err != nil {
		return nil, false, err
	}
	if count == 0 {
		return nil, false, fmt.Errorf("no valid PEM certificates in %q", caPath)
	}
	return pool, allMLDSA, nil
}

func parseMLDSACAPEM(pemBytes []byte) (allMLDSA bool, count int, err error) {
	allMLDSA = true
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return false, count, err
		}
		count++
		if !fleetCert(parsed, true) {
			allMLDSA = false
		}
	}
	if count == 0 {
		return false, 0, nil
	}
	return allMLDSA, count, nil
}

// FencedAppName returns the Hanzo SQL application_name stamped on supervisor admin connections
// so TerminateStaleWritersSQL preserves this supervisor while killing stale writer sessions.
func (c Config) FencedAppName() string {
	return fencedAppNamePrefix + c.NodeID
}

// ProcessController abstracts local Hanzo SQL (`sqld`) process, replication config, promote, and sql_rewind operations.
type ProcessController interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	IsRunning() bool
	Promote(ctx context.Context) error
	Rewind(ctx context.Context, sourceConnInfo string) error
	ConfigureStandby(ctx context.Context, primaryConnInfo string) error
	ClearStandby(ctx context.Context) error
}

// CandidateProvider returns the cluster's standby failover candidates (including self) for
// deterministic highest-LSN selection via adapters.SelectPromotionCandidate.
type CandidateProvider interface {
	Candidates(ctx context.Context, self adapters.StandbyCandidate) ([]adapters.StandbyCandidate, uint32, error)
}

// SupervisorStatus is a concurrency-safe snapshot of the supervisor's state.
type SupervisorStatus struct {
	NodeID               string                  `json:"node_id"`
	Arch                 string                  `json:"arch,omitempty"`
	PrimaryArch          string                  `json:"primary_arch,omitempty"`
	Domain               quasarha.Domain         `json:"domain,omitempty"`
	AdvertiseAddr        string                  `json:"advertise_addr"`
	Role                 Role                    `json:"role"`
	ReplicationMode      ReplicationMode         `json:"replication_mode,omitempty"`
	WriteAuthorized      bool                    `json:"write_authorized"`
	Epoch                uint64                  `json:"epoch"`
	FencedEpoch          uint64                  `json:"fenced_epoch"`
	LeaseOwner           string                  `json:"lease_owner,omitempty"`
	LeaseAddr            string                  `json:"lease_addr,omitempty"`
	FollowingPrimary     string                  `json:"following_primary,omitempty"`
	ReplayLSN            string                  `json:"replay_lsn,omitempty"`
	TimelineID           uint32                  `json:"timeline_id,omitempty"`
	LogicalLagBytes      int64                   `json:"logical_lag_bytes,omitempty"`
	LogicalSubscriptions int                     `json:"logical_subscriptions,omitempty"`
	LogicalDatabases     []string                `json:"logical_databases,omitempty"`
	Durability           adapters.DurabilityMode `json:"durability"`
	LastError            string                  `json:"last_error,omitempty"`
}

// Supervisor manages a local Hanzo SQL (`sqld`) instance using Hanzo HA Quasar consensus leases,
// monotonic `hanzo_ha_fence` epochs, fail-closed demotion, highest-LSN standby promotion,
// same-arch sql_rewind rejoin, and cross-arch PostgreSQL 19.0 logical replication.
type Supervisor struct {
	cfg         Config
	store       lease.Store
	sqlExec     adapters.SQLExecutor
	proc        ProcessController
	logicalRepl LogicalReplicationController
	candidates  CandidateProvider
	durability  adapters.DurabilityPolicy
	override    *adapters.OperatorOverride
	now         func() time.Time
	logger      *slog.Logger

	mu               sync.RWMutex
	role             Role
	replicationMode  ReplicationMode
	primaryArch      string
	writeAuthorized  bool
	activeLease      lease.WriterLease
	hasLease         bool
	highWaterEpoch   uint64
	fencedEpoch      uint64
	followingPrimary string
	followingAddr    string
	replayLSN        string
	timelineID       uint32
	logicalLagBytes  int64
	logicalSubs      int
	logicalDatabases []string
	lastSeqRefresh   time.Time
	lastErr          string
}

// SupervisorOptions configures optional collaborators for Supervisor (mainly for testing and custom overrides).
type SupervisorOptions struct {
	Candidates  CandidateProvider
	LogicalRepl LogicalReplicationController
	Override    *adapters.OperatorOverride
	Now         func() time.Time
	Logger      *slog.Logger
}

// NewSupervisor constructs a validated Quasar HA Hanzo SQL supervisor.
func NewSupervisor(
	cfg Config,
	store lease.Store,
	sqlExec adapters.SQLExecutor,
	proc ProcessController,
	opts SupervisorOptions,
) (*Supervisor, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, fmt.Errorf("%w: lease store is required", ErrInvalidConfig)
	}
	if sqlExec == nil {
		return nil, fmt.Errorf("%w: SQL executor is required", ErrInvalidConfig)
	}
	if proc == nil {
		return nil, fmt.Errorf("%w: process controller is required", ErrInvalidConfig)
	}
	if cfg.Domain == "" {
		cfg.Domain = sqlDataPlane().Domain
	}
	cfg.Arch = NormalizeArch(cfg.Arch)
	if cfg.Arch == "" {
		cfg.Arch = LocalArch()
	}
	if strings.TrimSpace(cfg.LogicalPublication) == "" {
		cfg.LogicalPublication = defaultLogicalPublication
	}
	if cfg.LogicalSeqRefreshInterval <= 0 {
		cfg.LogicalSeqRefreshInterval = defaultLogicalSeqRefresh
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Supervisor{
		cfg:         cfg,
		store:       store,
		sqlExec:     sqlExec,
		proc:        proc,
		logicalRepl: opts.LogicalRepl,
		candidates:  opts.Candidates,
		durability: adapters.DurabilityPolicy{
			Mode:            cfg.Durability,
			MinSyncStandbys: 1,
		},
		override: opts.Override,
		now:      nowFn,
		logger:   logger,
		role:     RoleUnknown,
	}, nil
}

// Status returns a snapshot of the supervisor's current HA state.
func (s *Supervisor) Status() SupervisorStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var dbs []string
	if len(s.logicalDatabases) > 0 {
		dbs = append([]string(nil), s.logicalDatabases...)
	}
	st := SupervisorStatus{
		NodeID:               s.cfg.NodeID,
		Arch:                 s.cfg.Arch,
		PrimaryArch:          s.primaryArch,
		Domain:               s.cfg.Domain,
		AdvertiseAddr:        s.cfg.AdvertiseAddr,
		Role:                 s.role,
		ReplicationMode:      s.replicationMode,
		WriteAuthorized:      s.writeAuthorized && s.hasLease && s.activeLease.Node == s.cfg.NodeID && s.activeLease.Epoch == s.fencedEpoch && s.now().Before(s.activeLease.ExpiresAt),
		Epoch:                s.highWaterEpoch,
		FencedEpoch:          s.fencedEpoch,
		FollowingPrimary:     s.followingPrimary,
		ReplayLSN:            s.replayLSN,
		TimelineID:           s.timelineID,
		LogicalLagBytes:      s.logicalLagBytes,
		LogicalSubscriptions: s.logicalSubs,
		LogicalDatabases:     dbs,
		Durability:           s.cfg.Durability,
		LastError:            s.lastErr,
	}
	if s.hasLease {
		st.Epoch = s.activeLease.Epoch
		st.LeaseOwner = s.activeLease.Node
		st.LeaseAddr = s.activeLease.Addr
		if st.PrimaryArch == "" {
			st.PrimaryArch = LeaseArch(s.activeLease)
		}
	}
	return st
}

// Run executes the continuous reconciliation loop until ctx is canceled.
// On shutdown, if this node is primary, it demotes fail-closed and stops local sqld cleanly.
func (s *Supervisor) Run(ctx context.Context) error {
	if err := s.ReconcileOnce(ctx); err != nil {
		s.logger.Warn("initial HA reconcile error", "node", s.cfg.NodeID, "err", err)
	}
	ticker := time.NewTicker(s.cfg.RenewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if s.Status().Role == RolePrimary {
				_ = s.demoteFailClosed(shutdownCtx, "shutdown")
			}
			_ = s.proc.Stop(shutdownCtx)
			return nil
		case <-ticker.C:
			if err := s.ReconcileOnce(ctx); err != nil {
				s.logger.Warn("HA reconcile error", "node", s.cfg.NodeID, "err", err)
			}
		}
	}
}

// ReconcileOnce performs a single deterministic, fail-closed Quasar HA reconciliation cycle.
func (s *Supervisor) ReconcileOnce(ctx context.Context) error {
	rec, err := s.store.Get(ctx, s.cfg.LeaseKey)
	now := s.now().UTC()
	if err != nil {
		// FAIL CLOSED on Quasar consensus / quorum loss.
		s.setLastError(err)
		if s.currentRole() == RolePrimary {
			if demoteErr := s.demoteFailClosed(ctx, "quorum lost"); demoteErr != nil {
				return fmt.Errorf("%w: %v (fail-closed demotion also reported: %v)", lease.ErrQuorumLost, err, demoteErr)
			}
		}
		return fmt.Errorf("%w: %v", lease.ErrQuorumLost, err)
	}

	if !rec.Exists {
		if s.getHighWaterEpoch() != 0 {
			if s.currentRole() == RolePrimary {
				_ = s.demoteFailClosed(ctx, "writer record disappeared")
			}
			return fmt.Errorf("%w: observed writer record disappeared", lease.ErrStaleEpoch)
		}
		return s.handleBootstrap(ctx, now)
	}

	cur := rec.Lease
	if cur.Epoch < s.getHighWaterEpoch() {
		// Reject regressive / stale read fail-closed.
		staleErr := fmt.Errorf("%w: observed epoch %d < high_water %d", lease.ErrStaleEpoch, cur.Epoch, s.getHighWaterEpoch())
		s.setLastError(staleErr)
		if s.currentRole() == RolePrimary {
			_ = s.demoteFailClosed(ctx, "stale epoch read")
		}
		return staleErr
	}
	s.recordObservedLease(cur)

	expired := !now.Before(cur.ExpiresAt)

	// Case 1: We are the recorded lease owner.
	if cur.Node == s.cfg.NodeID {
		s.mu.RLock()
		pending := s.replicationMode == ReplicationModeLogical
		s.mu.RUnlock()
		if pending {
			return errors.New("sqlha/lr: incomplete takeover, keep subscription owner fenced")
		}
		if expired {
			// Our lease expired; fail-closed demote before attempting any fresh CAS re-acquisition.
			if s.currentRole() == RolePrimary {
				if err := s.demoteFailClosed(ctx, "own lease expired"); err != nil {
					s.setLastError(err)
					return err
				}
			}
			return s.handleExpiredLease(ctx, rec, now)
		}
		return s.maintainPrimary(ctx, rec, now)
	}

	// Case 2: Another node is the recorded lease owner.
	if s.currentRole() == RolePrimary {
		// We thought we were primary, but Quasar says another node owns the lease -> FAIL CLOSED IMMEDIATELY!
		if err := s.demoteFailClosed(ctx, "lease lost to "+cur.Node); err != nil {
			s.setLastError(err)
			return err
		}
	}

	if !expired {
		return s.maintainStandby(ctx, cur)
	}

	// Case 3: Another node's lease expired -> evaluate takeover if enabled.
	return s.handleExpiredLease(ctx, rec, now)
}

// A positive response alone cannot authorize a write. It must identify the
// exact new grant and arrive before that grant expires.
func (s *Supervisor) confirmGrant(rec lease.Record, previous int64, want lease.WriterLease) error {
	got := rec.Lease
	if !rec.Exists || rec.ModRev <= previous || got.Key != want.Key || got.Node != want.Node ||
		got.Epoch != want.Epoch || got.Addr != want.Addr || got.Payload != want.Payload ||
		got.TTLSec != want.TTLSec || !got.UpdatedAt.Equal(want.UpdatedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		return fmt.Errorf("%w: inconsistent grant for epoch %d", lease.ErrStaleEpoch, want.Epoch)
	}
	return s.checkDeadline(got)
}

func (s *Supervisor) checkDeadline(wl lease.WriterLease) error {
	if !s.now().Before(wl.ExpiresAt) {
		return fmt.Errorf("%w: epoch %d expired before write authorization", lease.ErrNotLeaseHolder, wl.Epoch)
	}
	return nil
}

func (s *Supervisor) handleBootstrap(ctx context.Context, now time.Time) error {
	nextEpoch := s.getHighWaterEpoch() + 1
	wl := lease.WriterLease{
		Key:       s.cfg.LeaseKey,
		Node:      s.cfg.NodeID,
		Addr:      s.cfg.AdvertiseAddr,
		Epoch:     nextEpoch,
		TTLSec:    int(s.cfg.LeaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(s.cfg.LeaseTTL),
		Payload:   EncodeLeasePayload(s.cfg.Arch),
	}

	ok, latest, err := s.store.Create(ctx, s.cfg.LeaseKey, wl)
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("%w: bootstrap create failed: %v", lease.ErrQuorumLost, err)
	}
	if !ok {
		if latest.Exists {
			s.recordObservedLease(latest.Lease)
			if latest.Lease.Node != s.cfg.NodeID {
				return s.maintainStandby(ctx, latest.Lease)
			}
			return s.maintainPrimary(ctx, latest, s.now().UTC())
		}
		return lease.ErrQuorumLost
	}
	if err := s.confirmGrant(latest, 0, wl); err != nil {
		return err
	}

	if err := s.proc.ClearStandby(ctx); err != nil {
		s.setLastError(err)
		return err
	}
	if !s.proc.IsRunning() {
		if err := s.proc.Start(ctx); err != nil {
			s.setLastError(err)
			return err
		}
	}
	if err := s.ensurePrimaryFenced(ctx, wl); err != nil {
		_ = s.demoteFailClosed(ctx, "fence bootstrap failed")
		s.setLastError(err)
		return err
	}

	s.mu.Lock()
	s.role = RolePrimary
	s.replicationMode = ""
	s.primaryArch = s.cfg.Arch
	s.writeAuthorized = true
	s.activeLease = wl
	s.hasLease = true
	if wl.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = wl.Epoch
	}
	s.fencedEpoch = wl.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.logicalLagBytes = 0
	s.logicalSubs = 0
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) maintainPrimary(ctx context.Context, rec lease.Record, now time.Time) error {
	wl := rec.Lease
	if err := s.checkDeadline(wl); err != nil {
		_ = s.demoteFailClosed(ctx, "late writer observation")
		return err
	}

	// Renew lease when due (or if lease lacks our CPU arch metadata).
	if now.Sub(wl.UpdatedAt) >= s.cfg.RenewInterval || wl.ExpiresAt.Sub(now) <= s.cfg.LeaseTTL/2 || LeaseArch(wl) != s.cfg.Arch {
		renewed := lease.WriterLease{
			Key:       s.cfg.LeaseKey,
			Node:      s.cfg.NodeID,
			Addr:      s.cfg.AdvertiseAddr,
			Epoch:     wl.Epoch,
			TTLSec:    int(s.cfg.LeaseTTL.Seconds()),
			UpdatedAt: now,
			ExpiresAt: now.Add(s.cfg.LeaseTTL),
			Payload:   EncodeLeasePayload(s.cfg.Arch),
		}
		ok, latest, err := s.store.CompareAndSwap(ctx, s.cfg.LeaseKey, rec.ModRev, renewed)
		if err != nil {
			s.setLastError(err)
			_ = s.demoteFailClosed(ctx, "lease renew quorum error")
			return fmt.Errorf("%w: renew failed: %v", lease.ErrQuorumLost, err)
		}
		if !ok {
			if latest.Exists {
				s.recordObservedLease(latest.Lease)
			}
			_ = s.demoteFailClosed(ctx, "lease renew CAS conflict")
			return fmt.Errorf("%w: lost lease during renewal", lease.ErrNotLeaseHolder)
		}
		if err := s.confirmGrant(latest, rec.ModRev, renewed); err != nil {
			_ = s.demoteFailClosed(ctx, "invalid renewal receipt")
			return err
		}
		wl = renewed
	}

	if !s.proc.IsRunning() {
		if err := s.proc.Start(ctx); err != nil {
			s.setLastError(err)
			return err
		}
	}

	// Ensure local Hanzo SQL (`sqld`) is writable and hanzo_ha_fence matches wl.Epoch.
	if err := s.ensurePrimaryFenced(ctx, wl); err != nil {
		_ = s.demoteFailClosed(ctx, "fence assertion failed")
		s.setLastError(err)
		return err
	}

	s.mu.Lock()
	s.role = RolePrimary
	s.replicationMode = ""
	s.primaryArch = s.cfg.Arch
	s.writeAuthorized = true
	s.activeLease = wl
	s.hasLease = true
	if wl.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = wl.Epoch
	}
	s.fencedEpoch = wl.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.logicalLagBytes = 0
	s.logicalSubs = 0
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

// ensurePrimaryFenced ensures hanzo_ha_fence exists, monotonically advances (or verifies)
// the fence epoch for this service, lifts read-only mode, and terminates any stale writers
// when entering a new epoch.
func (s *Supervisor) ensurePrimaryFenced(ctx context.Context, wl lease.WriterLease) error {
	if err := s.checkDeadline(wl); err != nil {
		return err
	}
	s.mu.RLock()
	alreadyFenced := s.role == RolePrimary && s.fencedEpoch == wl.Epoch && s.writeAuthorized
	s.mu.RUnlock()

	if !alreadyFenced {
		if _, err := s.sqlExec.ExecContext(ctx, sqlAlterReadOnlyOff); err != nil {
			return fmt.Errorf("sqlha: enable writable mode: %w", err)
		}
		var reloaded bool
		if err := s.sqlExec.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded); err != nil || !reloaded {
			return fmt.Errorf("sqlha: reload conf after enabling writes: %w", err)
		}
		if _, err := s.sqlExec.ExecContext(ctx, adapters.FenceSchemaDDL); err != nil {
			return fmt.Errorf("sqlha: ensure hanzo_ha_fence schema: %w", err)
		}
	}

	if !alreadyFenced {
		var dbEpoch uint64
		var dbOwner string
		err := s.sqlExec.QueryRowContext(ctx, adapters.AdvanceFenceSQL(), s.cfg.ServiceName, wl.Epoch, wl.Node).Scan(&dbEpoch, &dbOwner)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// Already at >= wl.Epoch; verify exact match via AssertFenceEpochSQL or fail closed!
				if aerr := s.sqlExec.QueryRowContext(ctx, adapters.AssertFenceEpochSQL(), s.cfg.ServiceName).Scan(&dbEpoch, &dbOwner); aerr != nil {
					return fmt.Errorf("sqlha: assert fence epoch: %w", aerr)
				}
				if dbEpoch != wl.Epoch || dbOwner != wl.Node {
					return fmt.Errorf("%w: db fence (%d,%s) outranks lease (%d,%s)",
						lease.ErrStaleEpoch, dbEpoch, dbOwner, wl.Epoch, wl.Node)
				}
			} else {
				return fmt.Errorf("sqlha: advance hanzo_ha_fence: %w", err)
			}
		} else if dbEpoch != wl.Epoch || dbOwner != wl.Node {
			return fmt.Errorf("%w: advance fence returned (%d,%s), want (%d,%s)",
				lease.ErrStaleEpoch, dbEpoch, dbOwner, wl.Epoch, wl.Node)
		}

		// Terminate any stale non-superuser backends left over from an earlier epoch.
		var terminated int
		if err := s.sqlExec.QueryRowContext(ctx, adapters.TerminateStaleWritersSQL(), s.cfg.FencedAppName()).Scan(&terminated); err != nil {
			return fmt.Errorf("sqlha: terminate stale writers on epoch advance: %w", err)
		}
		if terminated > 0 {
			s.logger.Info("terminated stale writer backends on epoch transition",
				"node", s.cfg.NodeID, "epoch", wl.Epoch, "terminated", terminated)
		}
		// Ensure primary-side PG 19.0 logical replication publication (FOR ALL TABLES, ALL SEQUENCES)
		// and REPLICA IDENTITY FULL on PK-less tables for any cross-architecture standbys.
		if s.logicalRepl != nil {
			dbs, lerr := s.logicalRepl.EnsurePrimaryPublications(ctx, s.cfg.LogicalPublication)
			if lerr != nil {
				return fmt.Errorf("sqlha: ensure logical publications on primary: %w", lerr)
			}
			s.mu.Lock()
			s.logicalDatabases = dbs
			s.mu.Unlock()
		}
		return s.checkDeadline(wl)
	}

	// Steady-state primary tick: verify fence row has not been superseded.
	var dbEpoch uint64
	var dbOwner string
	if err := s.sqlExec.QueryRowContext(ctx, adapters.AssertFenceEpochSQL(), s.cfg.ServiceName).Scan(&dbEpoch, &dbOwner); err != nil {
		return fmt.Errorf("sqlha: verify fence epoch: %w", err)
	}
	if dbEpoch != wl.Epoch || dbOwner != wl.Node {
		return fmt.Errorf("%w: db fence drifted to (%d,%s), expected (%d,%s)",
			lease.ErrStaleEpoch, dbEpoch, dbOwner, wl.Epoch, wl.Node)
	}
	return s.checkDeadline(wl)
}

// demoteFailClosed enforces immediate fail-closed write fencing on quorum loss or lease loss:
//  1. ALTER SYSTEM SET default_transaction_read_only = on
//  2. SELECT pg_reload_conf()
//  3. Terminate all non-superuser client backends via adapters.TerminateStaleWritersSQL()
func (s *Supervisor) demoteFailClosed(ctx context.Context, reason string) error {
	s.logger.Warn("FAIL-CLOSED demotion triggered", "node", s.cfg.NodeID, "reason", reason)

	s.mu.Lock()
	s.role = RoleDemoted
	s.writeAuthorized = false
	s.mu.Unlock()

	var errs []error
	if _, err := s.sqlExec.ExecContext(ctx, sqlAlterReadOnlyOn); err != nil {
		errs = append(errs, fmt.Errorf("ALTER SYSTEM read_only=on: %w", err))
	}
	var reloaded bool
	if err := s.sqlExec.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded); err != nil {
		errs = append(errs, fmt.Errorf("pg_reload_conf: %w", err))
	} else if !reloaded {
		errs = append(errs, errors.New("pg_reload_conf returned false"))
	}
	var terminated int
	if err := s.sqlExec.QueryRowContext(ctx, adapters.TerminateStaleWritersSQL(), s.cfg.FencedAppName()).Scan(&terminated); err != nil {
		errs = append(errs, fmt.Errorf("terminate stale writers: %w", err))
	} else {
		s.logger.Info("fail-closed demotion fenced writers",
			"node", s.cfg.NodeID, "reason", reason, "terminated_backends", terminated)
	}
	return errors.Join(errs...)
}

func (s *Supervisor) isCrossArchPrimary(primary lease.WriterLease) (bool, string) {
	primaryArch := LeaseArch(primary)
	return IsCrossArch(primaryArch, s.cfg.Arch), primaryArch
}

func (s *Supervisor) maintainStandby(ctx context.Context, primary lease.WriterLease) error {
	// HARD CROSS-ARCH PHYSICAL GUARD:
	// Whenever primary.Arch != "" && local.Arch != "" && primary.Arch != local.Arch,
	// NEVER run sql_basebackup, sql_rewind, or write standby.signal / primary_conninfo.
	// Transition directly to PostgreSQL 19.0 Logical Standby Mode instead.
	if crossArch, primaryArch := s.isCrossArchPrimary(primary); crossArch {
		return s.maintainLogicalStandby(ctx, primary, primaryArch)
	}

	role := s.currentRole()
	primaryArch := LeaseArch(primary)

	// Demoted former primary on the SAME architecture MUST run sql_rewind against
	// the new Quasar lease holder before rejoining as a physical standby.
	if role == RoleDemoted {
		return s.rejoinDemotedAsStandby(ctx, primary)
	}

	s.mu.RLock()
	needConfig := role != RoleStandby || s.followingPrimary != primary.Node || s.followingAddr != primary.Addr
	s.mu.RUnlock()

	if needConfig {
		replConnInfo := s.buildReplicationConnInfo(primary.Addr)
		if err := s.proc.ConfigureStandby(ctx, replConnInfo); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha: configure standby -> %s: %w", primary.Node, err)
		}
		if !s.proc.IsRunning() {
			if err := s.proc.Start(ctx); err != nil {
				s.setLastError(err)
				return fmt.Errorf("sqlha: start standby: %w", err)
			}
		} else {
			var reloaded bool
			_ = s.sqlExec.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded)
		}
		s.mu.Lock()
		s.role = RoleStandby
		s.replicationMode = ReplicationModePhysical
		s.primaryArch = primaryArch
		s.writeAuthorized = false
		s.followingPrimary = primary.Node
		s.followingAddr = primary.Addr
		s.logicalLagBytes = 0
		s.logicalSubs = 0
		s.lastErr = ""
		s.mu.Unlock()
	}

	// Monitor WAL replay LSN on physical standby.
	if lsn, timeline, err := s.readStandbyProgress(ctx); err == nil {
		s.mu.Lock()
		s.replayLSN = lsn
		s.timelineID = timeline
		s.mu.Unlock()
	}
	return nil
}

// maintainLogicalStandby runs cross-architecture PostgreSQL 19.0 logical standby mode.
// It strictly forbids sql_basebackup, sql_rewind, standby.signal, and primary_conninfo,
// keeps default_transaction_read_only = on for non-replication clients while logical
// apply workers stream changes over Pure-PQ TLS 1.3, periodically refreshes sequences,
// and tracks LogicalLagBytes.
func (s *Supervisor) maintainLogicalStandby(ctx context.Context, primary lease.WriterLease, primaryArch string) error {
	if s.logicalRepl == nil {
		err := fmt.Errorf("%w: primary=%s (%s) local=%s (%s)",
			ErrLogicalReplicationRequired, primary.Node, primaryArch, s.cfg.NodeID, s.cfg.Arch)
		s.setLastError(err)
		return err
	}

	s.mu.RLock()
	needConfig := s.role != RoleLogicalStandby || s.followingPrimary != primary.Node || s.followingAddr != primary.Addr
	lastSeqRefresh := s.lastSeqRefresh
	s.mu.RUnlock()

	if needConfig {
		s.logger.Info("cross-architecture primary detected; entering logical standby mode (physical streaming/sql_rewind refused)",
			"node", s.cfg.NodeID, "local_arch", s.cfg.Arch, "primary", primary.Node, "primary_arch", primaryArch)

		// Guarantee no standby.signal / primary_conninfo exists before starting local PG.
		if err := s.proc.ClearStandby(ctx); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha/lr: clear physical standby markers: %w", err)
		}
		if !s.proc.IsRunning() {
			if err := s.proc.Start(ctx); err != nil {
				s.setLastError(err)
				return fmt.Errorf("sqlha/lr: start local logical standby: %w", err)
			}
		}

		// Keep client sessions strictly read-only; PG logical replication apply workers
		// bypass default_transaction_read_only cleanly.
		if _, err := s.sqlExec.ExecContext(ctx, sqlAlterReadOnlyOn); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha/lr: set default_transaction_read_only=on: %w", err)
		}
		var reloaded bool
		if err := s.sqlExec.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded); err != nil || !reloaded {
			err = fmt.Errorf("sqlha/lr: reload conf after setting read-only: %v", err)
			s.setLastError(err)
			return err
		}

		dbs, err := s.logicalRepl.EnsureStandbySubscriptions(ctx, primary.Addr, s.cfg.LogicalPublication)
		if err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha/lr: ensure subscriptions -> %s (%s): %w", primary.Node, primaryArch, err)
		}

		s.mu.Lock()
		s.role = RoleLogicalStandby
		s.replicationMode = ReplicationModeLogical
		s.primaryArch = primaryArch
		s.writeAuthorized = false
		s.followingPrimary = primary.Node
		s.followingAddr = primary.Addr
		s.logicalDatabases = dbs
		s.lastSeqRefresh = time.Time{}
		lastSeqRefresh = time.Time{}
		s.lastErr = ""
		s.mu.Unlock()
	}

	now := s.now().UTC()
	if lastSeqRefresh.IsZero() || now.Sub(lastSeqRefresh) >= s.cfg.LogicalSeqRefreshInterval {
		if err := s.logicalRepl.RefreshSequences(ctx); err != nil {
			s.logger.Warn("logical standby sequence refresh error",
				"node", s.cfg.NodeID, "primary", primary.Node, "err", err)
		} else {
			s.mu.Lock()
			s.lastSeqRefresh = now
			s.mu.Unlock()
		}
	}

	st, err := s.logicalRepl.LogicalLag(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || !slices.Equal(st.Databases, s.logicalDatabases) {
		s.logicalLagBytes, s.logicalSubs, s.replayLSN = -1, 0, ""
		if err == nil {
			err = errors.New("sqlha/lr: subscription database set changed")
		}
		s.lastErr = err.Error()
		return err
	}
	s.logicalLagBytes = st.LagBytes
	s.logicalSubs = st.ActiveSubscriptions
	s.replayLSN = st.AppliedLSN
	s.lastErr = ""
	return nil
}

// The expected database set comes from provisioning. Never shrink it to the
// set that happened to report progress on the most recent observation.
func (s *Supervisor) logicalCandidate(ctx context.Context, primary lease.WriterLease) (string, error) {
	if s.logicalRepl == nil {
		return "", ErrLogicalReplicationRequired
	}
	s.mu.RLock()
	dbs := slices.Clone(s.logicalDatabases)
	lastRefresh := s.lastSeqRefresh
	following := s.followingPrimary == primary.Node && s.followingAddr == primary.Addr
	s.mu.RUnlock()
	if len(dbs) == 0 || !following {
		return "", errors.New("sqlha/lr: missing databases or different publisher")
	}
	// SQL 19 resets sequence states to INIT on REFRESH. Reissuing it on
	// every reconciliation can prevent a slow copy from ever completing.
	if lastRefresh.Before(primary.ExpiresAt) {
		started := s.now().UTC()
		if err := s.logicalRepl.RefreshSequences(ctx); err != nil {
			return "", fmt.Errorf("sqlha/lr: final sequence refresh: %w", err)
		}
		s.mu.Lock()
		s.lastSeqRefresh = started
		s.mu.Unlock()
	}
	if err := s.logicalRepl.CheckLogicalStandby(ctx, dbs); err != nil {
		return "", err
	}
	st, err := s.logicalRepl.LogicalLag(ctx)
	if err != nil {
		return "", fmt.Errorf("sqlha/lr: check durable replay: %w", err)
	}
	lsn, err := adapters.ParsePGWALSN(st.AppliedLSN)
	if err != nil || lsn == 0 || st.LagBytes != 0 || st.ActiveSubscriptions != len(dbs) || !slices.Equal(st.Databases, dbs) {
		return "", errors.New("sqlha/lr: incomplete or lagging logical standby")
	}
	return st.AppliedLSN, nil
}

// rejoinDemotedAsStandby stops local Hanzo SQL (`sqld`), runs sql_rewind against the new authoritative
// Quasar primary, writes standby.signal + primary_conninfo, and restarts as a read-only standby.
// Strictly refuses cross-architecture physical rewind fail-closed.
func (s *Supervisor) rejoinDemotedAsStandby(ctx context.Context, primary lease.WriterLease) error {
	if crossArch, primaryArch := s.isCrossArchPrimary(primary); crossArch {
		err := fmt.Errorf("%w: refusing sql_rewind from primary %s (%s) onto local %s (%s)",
			ErrCrossArchPhysicalForbidden, primary.Node, primaryArch, s.cfg.NodeID, s.cfg.Arch)
		s.setLastError(err)
		return err
	}
	s.logger.Info("rejoining demoted primary via sql_rewind",
		"node", s.cfg.NodeID, "new_primary", primary.Node, "new_primary_addr", primary.Addr, "epoch", primary.Epoch)

	if s.proc.IsRunning() {
		if err := s.proc.Stop(ctx); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha: stop demoted primary before rewind: %w", err)
		}
	}

	sourceConnInfo := s.buildRewindSourceConnInfo(primary.Addr)
	if err := s.proc.Rewind(ctx, sourceConnInfo); err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: sql_rewind against %s: %w", primary.Node, err)
	}

	replConnInfo := s.buildReplicationConnInfo(primary.Addr)
	if err := s.proc.ConfigureStandby(ctx, replConnInfo); err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: configure standby after rewind: %w", err)
	}

	if err := s.proc.Start(ctx); err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: restart rewound standby: %w", err)
	}

	s.mu.Lock()
	s.role = RoleStandby
	s.replicationMode = ReplicationModePhysical
	s.primaryArch = LeaseArch(primary)
	s.writeAuthorized = false
	s.followingPrimary = primary.Node
	s.followingAddr = primary.Addr
	s.logicalLagBytes = 0
	s.logicalSubs = 0
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

// handleExpiredLease participates in highest-LSN candidate selection and Quasar CAS takeover
// ONLY when QUASAR_TAKEOVER=1. It strictly acquires the Quasar CAS lease BEFORE promoting
// either a physical standby (sql_ctl promote) or a cross-architecture logical standby
// (sync sequences, disable/drop inbound subscriptions, enable writes).
func (s *Supervisor) handleExpiredLease(ctx context.Context, rec lease.Record, now time.Time) error {
	if !s.cfg.Takeover {
		s.logger.Info("writer lease expired; QUASAR_TAKEOVER is disabled, remaining non-primary",
			"node", s.cfg.NodeID, "expired_owner", rec.Lease.Node, "epoch", rec.Lease.Epoch)
		return nil
	}

	wasLogicalStandby := s.currentRole() == RoleLogicalStandby

	var (
		inRecovery bool
		lsn        string
		timeline   uint32
		err        error
	)
	if wasLogicalStandby {
		lsn, err = s.logicalCandidate(ctx, rec.Lease)
		if err != nil {
			s.setLastError(err)
			return err
		}
		if err := s.sqlExec.QueryRowContext(ctx, sqlControlTimelineID).Scan(&timeline); err != nil {
			return fmt.Errorf("sqlha/lr: read standby timeline: %w", err)
		}
		if timeline == 0 {
			return errors.New("sqlha/lr: invalid standby timeline")
		}
	} else {
		inRecovery, lsn, timeline, err = s.readStandbyState(ctx)
		if err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha: read local WAL state before takeover: %w", err)
		}
	}
	if _, err := adapters.ParsePGWALSN(lsn); err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: invalid local WAL LSN %q: %w", lsn, err)
	}

	selfCand := adapters.StandbyCandidate{
		Member:      ha.Member{ID: s.cfg.NodeID, Addr: s.cfg.AdvertiseAddr},
		TimelineID:  timeline,
		ReplayLSN:   lsn,
		Healthy:     true,
		Synchronous: s.cfg.Durability == adapters.FinancialSyncStrict && !wasLogicalStandby,
		// Logical standbys are not in PG physical WAL recovery (pg_is_in_recovery=false)
		// but are eligible standby candidates for mixed-architecture failover.
		InRecovery: inRecovery || wasLogicalStandby,
	}

	candidates := []adapters.StandbyCandidate{selfCand}
	expectedTimeline := timeline
	if archProv, ok := s.candidates.(ArchCandidateProvider); ok {
		mode := ReplicationModePhysical
		if wasLogicalStandby {
			mode = ReplicationModeLogical
		}
		archCands, expTL, cerr := archProv.ArchCandidates(ctx, StandbyCandidateInfo{
			StandbyCandidate: selfCand,
			Arch:             s.cfg.Arch,
			ReplicationMode:  mode,
		})
		if cerr != nil {
			s.setLastError(cerr)
			return fmt.Errorf("sqlha: gather arch-aware promotion candidates: %w", cerr)
		}
		candidates = make([]adapters.StandbyCandidate, 0, len(archCands))
		for _, ac := range archCands {
			candidates = append(candidates, ac.StandbyCandidate)
		}
		if expTL > 0 {
			expectedTimeline = expTL
		}
	} else if s.candidates != nil {
		cands, expTL, cerr := s.candidates.Candidates(ctx, selfCand)
		if cerr != nil {
			s.setLastError(cerr)
			return fmt.Errorf("sqlha: gather promotion candidates: %w", cerr)
		}
		candidates = cands
		if expTL > 0 {
			expectedTimeline = expTL
		}
	}

	best, err := adapters.SelectPromotionCandidate(candidates, expectedTimeline)
	if err != nil {
		s.setLastError(err)
		return err
	}
	if best.Member.ID != s.cfg.NodeID {
		s.logger.Info("yielding takeover to higher-LSN standby candidate",
			"node", s.cfg.NodeID, "self_lsn", lsn, "winner", best.Member.ID, "winner_lsn", best.ReplayLSN)
		return nil
	}

	// Count remaining healthy standbys for FinancialSyncStrict durability evaluation.
	healthyPeers := 0
	var peerNames []string
	for _, c := range candidates {
		if c.Member.ID != s.cfg.NodeID && c.Healthy && c.InRecovery && c.Synchronous {
			healthyPeers++
			peerNames = append(peerNames, c.Member.ID)
		}
	}
	syncCommit := s.isSynchronousCommitEnabled(ctx)
	nextEpoch := max(rec.Lease.Epoch, s.getHighWaterEpoch()) + 1
	if nextEpoch == 0 {
		return fmt.Errorf("%w: writer epoch exhausted", lease.ErrStaleEpoch)
	}

	if _, err := s.durability.Evaluate(
		s.cfg.LeaseKey,
		s.cfg.NodeID,
		nextEpoch,
		adapters.ReplicationStatus{
			SynchronousCommitEnabled: syncCommit,
			SyncStandbysHealthy:      healthyPeers,
			SynchronousStandbyNames:  peerNames,
		},
		s.override,
		now,
	); err != nil {
		s.setLastError(err)
		return err
	}

	// CRITICAL SAFETY INVARIANT: Win Quasar CAS lease BEFORE promoting Hanzo SQL!
	nextLease := lease.WriterLease{
		Key:       s.cfg.LeaseKey,
		Node:      s.cfg.NodeID,
		Addr:      s.cfg.AdvertiseAddr,
		Epoch:     nextEpoch,
		TTLSec:    int(s.cfg.LeaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(s.cfg.LeaseTTL),
		Payload:   EncodeLeasePayload(s.cfg.Arch),
	}
	ok, latest, err := s.store.CompareAndSwap(ctx, s.cfg.LeaseKey, rec.ModRev, nextLease)
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("%w: takeover CAS error: %v", lease.ErrQuorumLost, err)
	}
	if !ok {
		if latest.Exists {
			s.recordObservedLease(latest.Lease)
			if latest.Lease.Node != s.cfg.NodeID {
				return s.maintainStandby(ctx, latest.Lease)
			}
		}
		return fmt.Errorf("%w: another standby won Quasar CAS takeover", lease.ErrStaleEpoch)
	}

	if err := s.confirmGrant(latest, rec.ModRev, nextLease); err != nil {
		return err
	}

	// Quasar CAS succeeded — NOW promote local Hanzo SQL standby.
	if wasLogicalStandby {
		s.mu.RLock()
		dbs := slices.Clone(s.logicalDatabases)
		s.mu.RUnlock()
		if err := s.logicalRepl.PromoteLogicalStandby(ctx, dbs); err != nil {
			_ = s.demoteFailClosed(ctx, "logical standby promotion cleanup failed")
			s.setLastError(err)
			return fmt.Errorf("sqlha/lr: promote logical standby after lease win: %w", err)
		}
	} else if inRecovery {
		if err := s.proc.Promote(ctx); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha: sql_ctl promote failed after lease win: %w", err)
		}
	}
	if err := s.proc.ClearStandby(ctx); err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: clear standby.signal after promote: %w", err)
	}
	if err := s.ensurePrimaryFenced(ctx, nextLease); err != nil {
		_ = s.demoteFailClosed(ctx, "post-promote fence advance failed")
		s.setLastError(err)
		return err
	}

	s.mu.Lock()
	s.role = RolePrimary
	s.replicationMode = ""
	s.primaryArch = s.cfg.Arch
	s.writeAuthorized = true
	s.activeLease = nextLease
	s.hasLease = true
	if nextLease.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = nextLease.Epoch
	}
	s.fencedEpoch = nextLease.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.logicalLagBytes = 0
	s.logicalSubs = 0
	s.lastErr = ""
	s.mu.Unlock()

	s.logger.Info("standby promoted to Quasar-authoritative primary",
		"node", s.cfg.NodeID, "arch", s.cfg.Arch, "was_logical_standby", wasLogicalStandby, "epoch", nextLease.Epoch, "replay_lsn", lsn)
	return nil
}

func (s *Supervisor) readStandbyProgress(ctx context.Context) (string, uint32, error) {
	var lsn string
	if err := s.sqlExec.QueryRowContext(ctx, sqlLastWALReplayLSN).Scan(&lsn); err != nil {
		return "", 0, err
	}
	if _, err := adapters.ParsePGWALSN(lsn); err != nil {
		return "", 0, err
	}
	var timeline uint32
	if err := s.sqlExec.QueryRowContext(ctx, sqlControlTimelineID).Scan(&timeline); err != nil {
		timeline = 1
	}
	return lsn, timeline, nil
}

func (s *Supervisor) readStandbyState(ctx context.Context) (bool, string, uint32, error) {
	var inRecovery bool
	if err := s.sqlExec.QueryRowContext(ctx, sqlIsInRecovery).Scan(&inRecovery); err != nil {
		return false, "", 0, err
	}
	lsn, timeline, err := s.readStandbyProgress(ctx)
	if err != nil {
		return inRecovery, "", 0, err
	}
	return inRecovery, lsn, timeline, nil
}

func (s *Supervisor) isSynchronousCommitEnabled(ctx context.Context) bool {
	var v string
	if err := s.sqlExec.QueryRowContext(ctx, sqlShowSyncCommit).Scan(&v); err != nil {
		return false
	}
	v = strings.ToLower(strings.TrimSpace(v))
	return v != "" && v != "off" && v != "local"
}

func (s *Supervisor) buildReplicationConnInfo(primaryAddr string) string {
	host, port := splitHostPort(primaryAddr, defaultSQLPort)
	parts := []string{
		fmt.Sprintf("host=%s", escapeConnInfoValue(host)),
		fmt.Sprintf("port=%d", port),
		fmt.Sprintf("user=%s", escapeConnInfoValue(s.cfg.ReplicationUser)),
		fmt.Sprintf("application_name=%s", escapeConnInfoValue(s.cfg.NodeID)),
		"connect_timeout=5",
		"keepalives=1",
		"keepalives_idle=10",
		"keepalives_interval=5",
		"keepalives_count=3",
	}
	if s.cfg.ReplicationPassword != "" {
		parts = append(parts, fmt.Sprintf("password=%s", escapeConnInfoValue(s.cfg.ReplicationPassword)))
	}
	return strings.Join(parts, " ")
}

func (s *Supervisor) buildRewindSourceConnInfo(primaryAddr string) string {
	host, port := splitHostPort(primaryAddr, defaultSQLPort)
	parts := []string{
		fmt.Sprintf("host=%s", escapeConnInfoValue(host)),
		fmt.Sprintf("port=%d", port),
		fmt.Sprintf("user=%s", escapeConnInfoValue(s.cfg.User)),
		fmt.Sprintf("dbname=%s", escapeConnInfoValue(s.cfg.DB)),
		"connect_timeout=5",
	}
	if s.cfg.Password != "" {
		parts = append(parts, fmt.Sprintf("password=%s", escapeConnInfoValue(s.cfg.Password)))
	}
	return strings.Join(parts, " ")
}

func (s *Supervisor) currentRole() Role {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.role
}

func (s *Supervisor) getHighWaterEpoch() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.highWaterEpoch
}

func (s *Supervisor) recordObservedLease(wl lease.WriterLease) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeLease = wl
	s.hasLease = true
	if wl.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = wl.Epoch
	}
}

func (s *Supervisor) setLastError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.lastErr = err.Error()
	} else {
		s.lastErr = ""
	}
}

func splitHostPort(addr string, defaultPort int) (string, int) {
	host, rawPort, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err == nil {
		if p, perr := strconv.Atoi(rawPort); perr == nil && p > 0 {
			return host, p
		}
	}
	return strings.TrimSpace(addr), defaultPort
}

func escapeConnInfoValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	if strings.ContainsAny(v, " \t\n'\\") {
		return "'" + v + "'"
	}
	return v
}

func defaultIfEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func isKubernetesServiceLink(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(low, "tcp://") ||
		strings.HasPrefix(low, "udp://") ||
		strings.HasPrefix(low, "sctp://")
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("expected boolean value, got %q", v)
	}
}
