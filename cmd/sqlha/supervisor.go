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
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"zap-proto.io/go/transport"
)

const (
	defaultSQLData        = "/var/lib/postgresql/data/pgdata"
	defaultSQLConfigFile  = "/etc/postgresql/postgresql.conf"
	defaultSQLSocketDir   = "/var/run/postgresql"
	defaultSQLPort        = 5432
	defaultSQLDB          = "postgres"
	defaultHAEndpoints    = "127.0.0.1:2379"
	defaultHAService      = "pg"
	defaultHALeaseTTL     = 30 * time.Second
	defaultHARenewEvery   = 5 * time.Second
	defaultHAHealthAddr   = ":8008"
	defaultZAPBackendAddr = "127.0.0.1:9652"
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

var (
	// ErrPatroniRejected is returned whenever any PATRONI_* environment variable is present.
	ErrPatroniRejected = errors.New("sqlha: PATRONI_* environment variables are forbidden; Hanzo SQL uses native hanzoai/ha Quasar consensus (SQL_* and HANZO_HA_*)")
	// ErrInvalidConfig is returned when required SQL_* or HANZO_HA_* configuration is missing or invalid.
	ErrInvalidConfig = errors.New("sqlha: invalid configuration")
)

// Role represents the current HA role of the supervised local PostgreSQL instance.
type Role string

const (
	RoleUnknown Role = "unknown"
	RolePrimary Role = "primary"
	RoleStandby Role = "standby"
	RoleDemoted Role = "demoted"
)

// Config holds canonical Hanzo SQL HA configuration loaded strictly from SQL_* and HANZO_HA_* env vars.
type Config struct {
	NodeID              string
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

	HAEndpoints   []string
	LeaseKey      string
	Domain        quasarha.Domain
	ServiceName   string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	Takeover      bool
	Durability    adapters.DurabilityMode
	HealthAddr    string

	// Kine Quasar coordination PQ-TLS configuration (SQL_HA_*).
	HATLSCert   string
	HATLSKey    string
	HATLSCA     string
	HARequirePQ bool
	HAPurePQ    bool
	haPurePQSet bool
	fleetPQ     bool

	// Native Post-Quantum ZAP proxy/listener configuration (SQL_ZAP_*).
	ZAPProxyOnly         bool
	ZAPPQListen          string
	ZAPBackendAddr       string
	ZAPTLSCert           string
	ZAPTLSKey            string
	ZAPTLSCA             string
	ZAPRequireClientCert bool
	ZAPPurePQ            bool
	zapPurePQSet         bool
}

// LoadConfigFromEnv parses and validates Config from canonical Hanzo env vars.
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
		NodeID:              get("SQL_NODE_ID"),
		AdvertiseAddr:       get("SQL_ADVERTISE_ADDR"),
		DataDir:             defaultIfEmpty(get("SQL_DATA"), defaultSQLData),
		ConfigFile:          defaultIfEmpty(get("SQL_CONFIG_FILE"), defaultSQLConfigFile),
		SocketDir:           defaultIfEmpty(get("SQL_SOCKET_DIR"), defaultSQLSocketDir),
		Port:                defaultSQLPort,
		User:                get("SQL_USER"),
		DB:                  defaultIfEmpty(get("SQL_DB"), defaultSQLDB),
		Password:            get("SQL_PASSWORD"),
		ReplicationUser:     get("SQL_REPLICATION_USER"),
		ReplicationPassword: get("SQL_REPLICATION_PASSWORD"),
		HAEndpoints:         splitCSV(defaultIfEmpty(get("HANZO_HA_ENDPOINTS"), defaultHAEndpoints)),
		LeaseKey:            defaultIfEmpty(get("HANZO_HA_LEASE_KEY"), sqlPlane.LeaseKey),
		Domain:              sqlPlane.Domain,
		ServiceName:         defaultIfEmpty(get("HANZO_HA_SERVICE"), defaultHAService),
		LeaseTTL:            defaultHALeaseTTL,
		RenewInterval:       defaultHARenewEvery,
		Takeover:            false,
		Durability:          adapters.FinancialSyncStrict,
		HealthAddr:          defaultIfEmpty(get("HANZO_HA_HEALTH_ADDR"), defaultHAHealthAddr),
		HATLSCert:           get("SQL_HA_TLS_CERT"),
		HATLSKey:            get("SQL_HA_TLS_KEY"),
		HATLSCA:             get("SQL_HA_TLS_CA"),
		ZAPPQListen:         get("SQL_ZAP_PQ_LISTEN"),
		ZAPBackendAddr:      defaultIfEmpty(get("SQL_ZAP_BACKEND_ADDR"), defaultZAPBackendAddr),
		ZAPTLSCert:          defaultIfEmpty(get("SQL_ZAP_TLS_CERT"), get("HANZO_ZAP_TLS_CERT")),
		ZAPTLSKey:           defaultIfEmpty(get("SQL_ZAP_TLS_KEY"), get("HANZO_ZAP_TLS_KEY")),
		ZAPTLSCA:            defaultIfEmpty(get("SQL_ZAP_TLS_CA"), get("HANZO_ZAP_TLS_CA")),
	}
	if rawProxyOnly := get("SQL_ZAP_PROXY_ONLY"); rawProxyOnly != "" {
		b, err := parseBool(rawProxyOnly)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid SQL_ZAP_PROXY_ONLY %q", ErrInvalidConfig, rawProxyOnly)
		}
		cfg.ZAPProxyOnly = b
		if b {
			if cfg.ZAPPQListen == "" {
				cfg.ZAPPQListen = defaultIfEmpty(get("SQL_ZAP_LISTEN"), ":9651")
			}
			// Standalone proxy mode enforces Pure-PQ mTLS 1.3 unconditionally by default.
			cfg.ZAPPurePQ = true
		}
	}

	if rawPort := get("SQL_PORT"); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p <= 0 || p > 65535 {
			return Config{}, fmt.Errorf("%w: invalid SQL_PORT %q", ErrInvalidConfig, rawPort)
		}
		cfg.Port = p
	}
	if rawTTL := get("HANZO_HA_LEASE_TTL"); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: invalid HANZO_HA_LEASE_TTL %q", ErrInvalidConfig, rawTTL)
		}
		cfg.LeaseTTL = d
	}
	if rawRenew := get("HANZO_HA_RENEW_INTERVAL"); rawRenew != "" {
		d, err := time.ParseDuration(rawRenew)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("%w: invalid HANZO_HA_RENEW_INTERVAL %q", ErrInvalidConfig, rawRenew)
		}
		cfg.RenewInterval = d
	}
	if rawTakeover := get("HANZO_HA_TAKEOVER"); rawTakeover != "" {
		b, err := parseBool(rawTakeover)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid HANZO_HA_TAKEOVER %q", ErrInvalidConfig, rawTakeover)
		}
		cfg.Takeover = b
	}
	if rawDur := get("HANZO_HA_DURABILITY"); rawDur != "" {
		switch adapters.DurabilityMode(rawDur) {
		case adapters.FinancialSyncStrict, adapters.StandardAsync:
			cfg.Durability = adapters.DurabilityMode(rawDur)
		default:
			return Config{}, fmt.Errorf("%w: invalid HANZO_HA_DURABILITY %q (want %q or %q)",
				ErrInvalidConfig, rawDur, adapters.FinancialSyncStrict, adapters.StandardAsync)
		}
	}
	if strings.EqualFold(cfg.HealthAddr, "off") || strings.EqualFold(cfg.HealthAddr, "none") {
		cfg.HealthAddr = ""
	}
	if rawReqPQ := get("SQL_HA_REQUIRE_PQ"); rawReqPQ != "" {
		b, err := parseBool(rawReqPQ)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid SQL_HA_REQUIRE_PQ %q", ErrInvalidConfig, rawReqPQ)
		}
		cfg.HARequirePQ = b
	}
	rawHAPurePQ := get("SQL_HA_PURE_PQ")
	if rawHAPurePQ == "" {
		rawHAPurePQ = get("HANZO_HA_PURE_PQ")
	}
	if rawHAPurePQ != "" {
		b, err := parseBool(rawHAPurePQ)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid SQL_HA_PURE_PQ %q", ErrInvalidConfig, rawHAPurePQ)
		}
		cfg.HAPurePQ = b
		cfg.haPurePQSet = true
	}
	if rawZAPPurePQ := get("SQL_ZAP_PURE_PQ"); rawZAPPurePQ != "" {
		b, err := parseBool(rawZAPPurePQ)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid SQL_ZAP_PURE_PQ %q", ErrInvalidConfig, rawZAPPurePQ)
		}
		cfg.ZAPPurePQ = b
		cfg.zapPurePQSet = true
	}
	if rawReqClient := get("SQL_ZAP_REQUIRE_CLIENT_CERT"); rawReqClient != "" {
		b, err := parseBool(rawReqClient)
		if err != nil {
			return Config{}, fmt.Errorf("%w: invalid SQL_ZAP_REQUIRE_CLIENT_CERT %q", ErrInvalidConfig, rawReqClient)
		}
		cfg.ZAPRequireClientCert = b
	} else if cfg.ZAPTLSCA != "" {
		cfg.ZAPRequireClientCert = true
	}

	fleet, err := fleetPolicyForMode(get, cfg.ZAPProxyOnly)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if fleet {
		cfg.fleetPQ = true
		cfg.HARequirePQ, cfg.HAPurePQ = true, true
		cfg.ZAPPurePQ, cfg.ZAPRequireClientCert = true, true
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
	if c.ZAPProxyOnly {
		if strings.TrimSpace(c.ZAPPQListen) == "" {
			return fmt.Errorf("%w: SQL_ZAP_PROXY_ONLY requires SQL_ZAP_PQ_LISTEN or SQL_ZAP_LISTEN", ErrInvalidConfig)
		}
		if c.ZAPTLSCert == "" || c.ZAPTLSKey == "" {
			return fmt.Errorf("%w: SQL_ZAP_PROXY_ONLY requires SQL_ZAP_TLS_CERT/KEY or HANZO_ZAP_TLS_CERT/KEY (zero plaintext fallback)", ErrInvalidConfig)
		}
		if c.ZAPRequireClientCert && c.ZAPTLSCA == "" {
			return fmt.Errorf("%w: SQL_ZAP_REQUIRE_CLIENT_CERT=true requires SQL_ZAP_TLS_CA or HANZO_ZAP_TLS_CA", ErrInvalidConfig)
		}
		if strings.TrimSpace(c.ZAPBackendAddr) == "" {
			return fmt.Errorf("%w: SQL_ZAP_BACKEND_ADDR must not be empty", ErrInvalidConfig)
		}
		if c.fleetPQ && !fleetLoopbackBackend(c.ZAPBackendAddr) {
			return fmt.Errorf("%w: fleet SQL_ZAP_BACKEND_ADDR requires a numeric loopback IP and port", ErrInvalidConfig)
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
		return fmt.Errorf("%w: HANZO_HA_ENDPOINTS must not be empty", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.LeaseKey) == "" {
		return fmt.Errorf("%w: HANZO_HA_LEASE_KEY must not be empty", ErrInvalidConfig)
	}
	if c.LeaseTTL <= 0 {
		return fmt.Errorf("%w: HANZO_HA_LEASE_TTL must be positive", ErrInvalidConfig)
	}
	if c.RenewInterval <= 0 || c.RenewInterval >= c.LeaseTTL {
		return fmt.Errorf("%w: HANZO_HA_RENEW_INTERVAL (%s) must be > 0 and < HANZO_HA_LEASE_TTL (%s)",
			ErrInvalidConfig, c.RenewInterval, c.LeaseTTL)
	}
	if c.Durability != adapters.FinancialSyncStrict && c.Durability != adapters.StandardAsync {
		return fmt.Errorf("%w: unsupported HANZO_HA_DURABILITY %q", ErrInvalidConfig, c.Durability)
	}
	if (c.HATLSCert != "") != (c.HATLSKey != "") {
		return fmt.Errorf("%w: SQL_HA_TLS_CERT and SQL_HA_TLS_KEY must both be set", ErrInvalidConfig)
	}
	if (c.HARequirePQ || c.HAPurePQ) && c.HATLSCert == "" && c.HATLSCA == "" {
		return fmt.Errorf("%w: %w: SQL_HA_REQUIRE_PQ/SQL_HA_PURE_PQ requires SQL_HA_TLS_CA or SQL_HA_TLS_CERT/SQL_HA_TLS_KEY",
			ErrInvalidConfig, kine.ErrPQConfigRequired)
	}
	if (c.ZAPTLSCert != "") != (c.ZAPTLSKey != "") {
		return fmt.Errorf("%w: SQL_ZAP_TLS_CERT and SQL_ZAP_TLS_KEY must both be set", ErrInvalidConfig)
	}
	if c.ZAPRequireClientCert && c.ZAPTLSCA == "" {
		return fmt.Errorf("%w: SQL_ZAP_REQUIRE_CLIENT_CERT=true requires SQL_ZAP_TLS_CA", ErrInvalidConfig)
	}
	if c.fleetPQ && !fleetLoopbackBackend(c.ZAPBackendAddr) {
		return fmt.Errorf("%w: fleet SQL_ZAP_BACKEND_ADDR requires a numeric loopback IP and port", ErrInvalidConfig)
	}
	if c.ZAPPQListen != "" {
		if c.ZAPTLSCert == "" || c.ZAPTLSKey == "" {
			return fmt.Errorf("%w: SQL_ZAP_PQ_LISTEN requires SQL_ZAP_TLS_CERT and SQL_ZAP_TLS_KEY (zero plaintext fallback)", ErrInvalidConfig)
		}
		if strings.TrimSpace(c.ZAPBackendAddr) == "" {
			return fmt.Errorf("%w: SQL_ZAP_BACKEND_ADDR must not be empty when SQL_ZAP_PQ_LISTEN is set", ErrInvalidConfig)
		}
	}
	return nil
}

// BuildKineConfig builds a kine.Config from Config, enforcing Pure-PQ TLS 1.3
// (MLKEM1024 + ML-DSA) when SQL_HA_PURE_PQ=true or ML-DSA certs are configured,
// or PQ-TLS (MLKEM1024 / X25519MLKEM768) otherwise, failing closed when
// HARequirePQ or HAPurePQ is true without TLS cert/CA materials.
func BuildKineConfig(cfg Config) (kine.Config, error) {
	if (cfg.HATLSCert != "") != (cfg.HATLSKey != "") {
		return kine.Config{}, fmt.Errorf("%w: SQL_HA_TLS_CERT and SQL_HA_TLS_KEY must both be set", ErrInvalidConfig)
	}
	var baseTLS *tls.Config
	hasCertOrCA := false
	allMLDSA := true
	if cfg.HATLSCert != "" || cfg.HATLSCA != "" {
		baseTLS = &tls.Config{}
		if cfg.HATLSCert != "" {
			cert, err := tls.LoadX509KeyPair(cfg.HATLSCert, cfg.HATLSKey)
			if err != nil {
				return kine.Config{}, fmt.Errorf("%w: load SQL_HA_TLS_CERT/KEY: %v", ErrInvalidConfig, err)
			}
			certMLDSA, err := certChainIsMLDSA(&cert)
			if err != nil {
				return kine.Config{}, fmt.Errorf("%w: inspect SQL_HA_TLS_CERT: %v", ErrInvalidConfig, err)
			}
			hasCertOrCA = true
			if !certMLDSA {
				allMLDSA = false
			}
			baseTLS.Certificates = []tls.Certificate{cert}
		}
		if cfg.HATLSCA != "" {
			pool, caMLDSA, err := loadCertPoolWithPQCheck(cfg.HATLSCA, cfg.fleetPQ)
			if err != nil {
				return kine.Config{}, fmt.Errorf("%w: load SQL_HA_TLS_CA: %v", ErrInvalidConfig, err)
			}
			hasCertOrCA = true
			if !caMLDSA {
				allMLDSA = false
			}
			baseTLS.RootCAs = pool
		}
	} else if cfg.HARequirePQ || cfg.HAPurePQ {
		return kine.Config{}, fmt.Errorf("%w: %w: SQL_HA_REQUIRE_PQ/SQL_HA_PURE_PQ requires SQL_HA_TLS_CA or SQL_HA_TLS_CERT/SQL_HA_TLS_KEY",
			ErrInvalidConfig, kine.ErrPQConfigRequired)
	}

	purePQ := hasCertOrCA && allMLDSA
	if cfg.haPurePQSet {
		purePQ = cfg.HAPurePQ
	} else if cfg.HAPurePQ {
		purePQ = true
	}

	if cfg.fleetPQ {
		if err := enforceFleetIdentity(baseTLS, false); err != nil {
			return kine.Config{}, fmt.Errorf("%w: Kine: %w", ErrInvalidConfig, err)
		}
		purePQ = true
	}
	if purePQ {
		if baseTLS == nil {
			return kine.Config{}, fmt.Errorf("%w: %w: SQL_HA_PURE_PQ=true requires SQL_HA_TLS_CA or SQL_HA_TLS_CERT/SQL_HA_TLS_KEY",
				ErrInvalidConfig, kine.ErrPQConfigRequired)
		}
		if hasCertOrCA && !allMLDSA {
			return kine.Config{}, fmt.Errorf("%w: %w: %w: SQL_HA_PURE_PQ=true rejects non-ML-DSA certificates",
				ErrInvalidConfig, transport.ErrPurePQRequired, kine.ErrNonPQCertificate)
		}
		baseTLS = kine.PurePQTLSConfig(baseTLS)
	} else if baseTLS != nil {
		baseTLS = kine.PQTLSConfig(baseTLS)
	}
	return kine.Config{
		Endpoints: cfg.HAEndpoints,
		TLSConfig: baseTLS,
		RequirePQ: cfg.HARequirePQ || purePQ,
		PurePQ:    purePQ,
	}, nil
}

func loadCertPoolWithPQCheck(caPath string, fleet bool) (*x509.CertPool, bool, error) {
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, false, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, false, fmt.Errorf("no valid PEM certificates in %q", caPath)
	}
	allMLDSA, count, err := parseMLDSACAPEM(pemBytes, fleet)
	if err != nil {
		return nil, false, err
	}
	if count == 0 {
		return nil, false, fmt.Errorf("no valid PEM certificates in %q", caPath)
	}
	return pool, allMLDSA, nil
}

func parseMLDSACAPEM(pemBytes []byte, fleet bool) (allMLDSA bool, count int, err error) {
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
		if fleet && !fleetCert(parsed, true) {
			return false, count, errors.New("fleet trust bundle requires ML-DSA-65/87 CAs")
		}
		count++
		if !transport.IsPQCert(parsed) {
			allMLDSA = false
		}
	}
	if count == 0 {
		return false, 0, nil
	}
	return allMLDSA, count, nil
}

// FencedAppName returns the PostgreSQL application_name stamped on supervisor admin connections
// so TerminateStaleWritersSQL preserves this supervisor while killing stale writer sessions.
func (c Config) FencedAppName() string {
	return fencedAppNamePrefix + c.NodeID
}

// ProcessController abstracts local PostgreSQL process, replication config, promote, and pg_rewind operations.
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
	NodeID           string                  `json:"node_id"`
	Domain           quasarha.Domain         `json:"domain,omitempty"`
	AdvertiseAddr    string                  `json:"advertise_addr"`
	Role             Role                    `json:"role"`
	WriteAuthorized  bool                    `json:"write_authorized"`
	Epoch            uint64                  `json:"epoch"`
	FencedEpoch      uint64                  `json:"fenced_epoch"`
	LeaseOwner       string                  `json:"lease_owner,omitempty"`
	LeaseAddr        string                  `json:"lease_addr,omitempty"`
	FollowingPrimary string                  `json:"following_primary,omitempty"`
	ReplayLSN        string                  `json:"replay_lsn,omitempty"`
	TimelineID       uint32                  `json:"timeline_id,omitempty"`
	Durability       adapters.DurabilityMode `json:"durability"`
	LastError        string                  `json:"last_error,omitempty"`
}

// Supervisor manages a local PostgreSQL (`sqld`) instance using Hanzo HA Quasar consensus leases,
// monotonic `hanzo_ha_fence` epochs, fail-closed demotion, highest-LSN standby promotion, and pg_rewind rejoin.
type Supervisor struct {
	cfg        Config
	store      lease.Store
	sqlExec    adapters.SQLExecutor
	proc       ProcessController
	candidates CandidateProvider
	durability adapters.DurabilityPolicy
	override   *adapters.OperatorOverride
	now        func() time.Time
	logger     *slog.Logger

	mu               sync.RWMutex
	role             Role
	writeAuthorized  bool
	activeLease      lease.WriterLease
	hasLease         bool
	highWaterEpoch   uint64
	fencedEpoch      uint64
	followingPrimary string
	followingAddr    string
	replayLSN        string
	timelineID       uint32
	lastErr          string
}

// SupervisorOptions configures optional collaborators for Supervisor (mainly for testing and custom overrides).
type SupervisorOptions struct {
	Candidates CandidateProvider
	Override   *adapters.OperatorOverride
	Now        func() time.Time
	Logger     *slog.Logger
}

// NewSupervisor constructs a validated Quasar HA PostgreSQL supervisor.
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
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Supervisor{
		cfg:        cfg,
		store:      store,
		sqlExec:    sqlExec,
		proc:       proc,
		candidates: opts.Candidates,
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
	st := SupervisorStatus{
		NodeID:           s.cfg.NodeID,
		Domain:           s.cfg.Domain,
		AdvertiseAddr:    s.cfg.AdvertiseAddr,
		Role:             s.role,
		WriteAuthorized:  s.writeAuthorized,
		Epoch:            s.highWaterEpoch,
		FencedEpoch:      s.fencedEpoch,
		FollowingPrimary: s.followingPrimary,
		ReplayLSN:        s.replayLSN,
		TimelineID:       s.timelineID,
		Durability:       s.cfg.Durability,
		LastError:        s.lastErr,
	}
	if s.hasLease {
		st.Epoch = s.activeLease.Epoch
		st.LeaseOwner = s.activeLease.Node
		st.LeaseAddr = s.activeLease.Addr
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
	now := s.now().UTC()
	rec, err := s.store.Get(ctx, s.cfg.LeaseKey)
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
			return s.maintainPrimary(ctx, latest, now)
		}
		return lease.ErrQuorumLost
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
	s.writeAuthorized = true
	s.activeLease = wl
	s.hasLease = true
	if wl.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = wl.Epoch
	}
	s.fencedEpoch = wl.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) maintainPrimary(ctx context.Context, rec lease.Record, now time.Time) error {
	wl := rec.Lease

	// Renew lease when due.
	if now.Sub(wl.UpdatedAt) >= s.cfg.RenewInterval || wl.ExpiresAt.Sub(now) <= s.cfg.LeaseTTL/2 {
		renewed := lease.WriterLease{
			Key:       s.cfg.LeaseKey,
			Node:      s.cfg.NodeID,
			Addr:      s.cfg.AdvertiseAddr,
			Epoch:     wl.Epoch,
			TTLSec:    int(s.cfg.LeaseTTL.Seconds()),
			UpdatedAt: now,
			ExpiresAt: now.Add(s.cfg.LeaseTTL),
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
		wl = renewed
	}

	if !s.proc.IsRunning() {
		if err := s.proc.Start(ctx); err != nil {
			s.setLastError(err)
			return err
		}
	}

	// Ensure local PostgreSQL is writable and hanzo_ha_fence matches wl.Epoch.
	if err := s.ensurePrimaryFenced(ctx, wl); err != nil {
		_ = s.demoteFailClosed(ctx, "fence assertion failed")
		s.setLastError(err)
		return err
	}

	s.mu.Lock()
	s.role = RolePrimary
	s.writeAuthorized = true
	s.activeLease = wl
	s.hasLease = true
	if wl.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = wl.Epoch
	}
	s.fencedEpoch = wl.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

// ensurePrimaryFenced ensures hanzo_ha_fence exists, monotonically advances (or verifies)
// the fence epoch for this service, lifts read-only mode, and terminates any stale writers
// when entering a new epoch.
func (s *Supervisor) ensurePrimaryFenced(ctx context.Context, wl lease.WriterLease) error {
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
		return nil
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
	return nil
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

func (s *Supervisor) maintainStandby(ctx context.Context, primary lease.WriterLease) error {
	role := s.currentRole()

	// Demoted former primary MUST run pg_rewind against the new Quasar lease holder before rejoining.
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
		s.writeAuthorized = false
		s.followingPrimary = primary.Node
		s.followingAddr = primary.Addr
		s.lastErr = ""
		s.mu.Unlock()
	}

	// Monitor WAL replay LSN on standby.
	if lsn, timeline, err := s.readStandbyProgress(ctx); err == nil {
		s.mu.Lock()
		s.replayLSN = lsn
		s.timelineID = timeline
		s.mu.Unlock()
	}
	return nil
}

// rejoinDemotedAsStandby stops local PostgreSQL, runs pg_rewind against the new authoritative
// Quasar primary, writes standby.signal + primary_conninfo, and restarts as a read-only standby.
func (s *Supervisor) rejoinDemotedAsStandby(ctx context.Context, primary lease.WriterLease) error {
	s.logger.Info("rejoining demoted primary via pg_rewind",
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
		return fmt.Errorf("sqlha: pg_rewind against %s: %w", primary.Node, err)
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
	s.writeAuthorized = false
	s.followingPrimary = primary.Node
	s.followingAddr = primary.Addr
	s.lastErr = ""
	s.mu.Unlock()
	return nil
}

// handleExpiredLease participates in highest-LSN candidate selection and Quasar CAS takeover
// ONLY when HANZO_HA_TAKEOVER=1. It strictly acquires the Quasar CAS lease BEFORE calling pg_ctl promote.
func (s *Supervisor) handleExpiredLease(ctx context.Context, rec lease.Record, now time.Time) error {
	if !s.cfg.Takeover {
		s.logger.Info("writer lease expired; HANZO_HA_TAKEOVER is disabled, remaining non-primary",
			"node", s.cfg.NodeID, "expired_owner", rec.Lease.Node, "epoch", rec.Lease.Epoch)
		return nil
	}

	inRecovery, lsn, timeline, err := s.readStandbyState(ctx)
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("sqlha: read local WAL state before takeover: %w", err)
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
		Synchronous: s.cfg.Durability == adapters.FinancialSyncStrict,
		InRecovery:  inRecovery,
	}

	candidates := []adapters.StandbyCandidate{selfCand}
	expectedTimeline := timeline
	if s.candidates != nil {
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
		if c.Member.ID != s.cfg.NodeID && c.Healthy && c.InRecovery {
			healthyPeers++
			peerNames = append(peerNames, c.Member.ID)
		}
	}
	syncCommit := s.isSynchronousCommitEnabled(ctx)
	nextEpoch := rec.Lease.Epoch + 1
	if hw := s.getHighWaterEpoch(); nextEpoch <= hw {
		nextEpoch = hw + 1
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

	// CRITICAL SAFETY INVARIANT: Win Quasar CAS lease BEFORE promoting PostgreSQL!
	nextLease := lease.WriterLease{
		Key:       s.cfg.LeaseKey,
		Node:      s.cfg.NodeID,
		Addr:      s.cfg.AdvertiseAddr,
		Epoch:     nextEpoch,
		TTLSec:    int(s.cfg.LeaseTTL.Seconds()),
		UpdatedAt: now,
		ExpiresAt: now.Add(s.cfg.LeaseTTL),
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

	// Quasar CAS succeeded — NOW promote local PostgreSQL standby.
	if inRecovery {
		if err := s.proc.Promote(ctx); err != nil {
			s.setLastError(err)
			return fmt.Errorf("sqlha: pg_ctl promote failed after lease win: %w", err)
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
	s.writeAuthorized = true
	s.activeLease = nextLease
	s.hasLease = true
	if nextLease.Epoch > s.highWaterEpoch {
		s.highWaterEpoch = nextLease.Epoch
	}
	s.fencedEpoch = nextLease.Epoch
	s.followingPrimary = ""
	s.followingAddr = ""
	s.lastErr = ""
	s.mu.Unlock()

	s.logger.Info("standby promoted to Quasar-authoritative primary",
		"node", s.cfg.NodeID, "epoch", nextLease.Epoch, "replay_lsn", lsn)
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
