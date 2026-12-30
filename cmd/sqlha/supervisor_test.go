// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
)

// mockSQLRow scans values prepared by mockSQLExecutor.
type mockSQLRow struct {
	vals []any
	err  error
}

func (r mockSQLRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.vals) {
		return fmt.Errorf("mockSQLRow: dest len %d != vals len %d", len(dest), len(r.vals))
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *bool:
			*d = r.vals[i].(bool)
		case *int:
			*d = r.vals[i].(int)
		case *uint32:
			*d = r.vals[i].(uint32)
		case *uint64:
			*d = r.vals[i].(uint64)
		case *string:
			*d = r.vals[i].(string)
		default:
			return fmt.Errorf("mockSQLRow: unsupported dest type %T", dest[i])
		}
	}
	return nil
}

type mockSQLResult struct{}

func (mockSQLResult) LastInsertId() (int64, error) { return 0, nil }
func (mockSQLResult) RowsAffected() (int64, error) { return 1, nil }

// mockSQLExecutor models Hanzo SQL fence table, read-only GUC, recovery state, LSN, and backend termination.
type mockSQLExecutor struct {
	mu                sync.Mutex
	readOnly          bool
	inRecovery        bool
	replayLSN         string
	timelineID        uint32
	syncCommit        string
	fenceTableCreated bool
	fenceEpoch        uint64
	fenceOwner        string
	terminatedCount   int
	terminateCalls    int
	reloadCalls       int
	execLog           []string
	lastFencedAppName string
}

func newMockSQL(inRecovery bool, lsn string) *mockSQLExecutor {
	return &mockSQLExecutor{
		readOnly:   inRecovery,
		inRecovery: inRecovery,
		replayLSN:  lsn,
		timelineID: 1,
		syncCommit: "on",
	}
}

func (m *mockSQLExecutor) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.execLog = append(m.execLog, query)
	switch {
	case query == sqlAlterReadOnlyOn:
		m.readOnly = true
	case query == sqlAlterReadOnlyOff:
		m.readOnly = false
	case query == adapters.FenceSchemaDDL:
		if m.readOnly {
			return nil, errors.New("ERROR: cannot execute CREATE TABLE in a read-only transaction (SQLSTATE 25006)")
		}
		m.fenceTableCreated = true
	}
	return mockSQLResult{}, nil
}

func (m *mockSQLExecutor) QueryRowContext(_ context.Context, query string, args ...any) adapters.SQLRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.execLog = append(m.execLog, query)
	switch query {
	case sqlReloadConf:
		m.reloadCalls++
		return mockSQLRow{vals: []any{true}}
	case sqlIsInRecovery:
		return mockSQLRow{vals: []any{m.inRecovery}}
	case sqlLastWALReplayLSN:
		return mockSQLRow{vals: []any{m.replayLSN}}
	case sqlControlTimelineID:
		return mockSQLRow{vals: []any{m.timelineID}}
	case sqlShowSyncCommit:
		return mockSQLRow{vals: []any{m.syncCommit}}
	case adapters.AdvanceFenceSQL():
		if m.readOnly {
			return mockSQLRow{err: errors.New("ERROR: cannot execute INSERT in a read-only transaction (SQLSTATE 25006)")}
		}
		epoch := args[1].(uint64)
		owner := args[2].(string)
		if m.fenceEpoch >= epoch {
			return mockSQLRow{err: sql.ErrNoRows}
		}
		m.fenceEpoch = epoch
		m.fenceOwner = owner
		return mockSQLRow{vals: []any{m.fenceEpoch, m.fenceOwner}}
	case adapters.AssertFenceEpochSQL():
		if m.fenceEpoch == 0 {
			return mockSQLRow{err: sql.ErrNoRows}
		}
		return mockSQLRow{vals: []any{m.fenceEpoch, m.fenceOwner}}
	case adapters.TerminateStaleWritersSQL():
		m.terminateCalls++
		m.terminatedCount += 3
		if len(args) > 0 {
			m.lastFencedAppName, _ = args[0].(string)
		}
		return mockSQLRow{vals: []any{3}}
	default:
		return mockSQLRow{err: fmt.Errorf("unexpected mock SQL query: %s", query)}
	}
}

// mockProcessController records lifecycle events and enforces ordering checks.
type mockProcessController struct {
	mu              sync.Mutex
	running         bool
	standbySignal   bool
	primaryConnInfo string
	rewindConnInfo  string
	events          []string
	promoteCalls    int
	rewindCalls     int
	startCalls      int
	stopCalls       int
	onPromote       func()
}

func (p *mockProcessController) Start(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = true
	p.startCalls++
	p.events = append(p.events, "start")
	return nil
}

func (p *mockProcessController) Stop(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = false
	p.stopCalls++
	p.events = append(p.events, "stop")
	return nil
}

func (p *mockProcessController) IsRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

func (p *mockProcessController) Promote(_ context.Context) error {
	p.mu.Lock()
	p.promoteCalls++
	p.events = append(p.events, "promote")
	cb := p.onPromote
	p.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

func (p *mockProcessController) Rewind(_ context.Context, sourceConnInfo string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rewindCalls++
	p.rewindConnInfo = sourceConnInfo
	p.events = append(p.events, "rewind")
	return nil
}

func (p *mockProcessController) ConfigureStandby(_ context.Context, primaryConnInfo string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.standbySignal = true
	p.primaryConnInfo = primaryConnInfo
	p.events = append(p.events, "configure_standby")
	return nil
}

func (p *mockProcessController) ClearStandby(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.standbySignal = false
	p.primaryConnInfo = ""
	p.events = append(p.events, "clear_standby")
	return nil
}

type staticCandidateProvider struct {
	candidates       []adapters.StandbyCandidate
	expectedTimeline uint32
}

func (s staticCandidateProvider) Candidates(_ context.Context, _ adapters.StandbyCandidate) ([]adapters.StandbyCandidate, uint32, error) {
	return s.candidates, s.expectedTimeline, nil
}

func baseTestConfig(nodeID, addr string) Config {
	return Config{
		NodeID:              nodeID,
		AdvertiseAddr:       addr,
		DataDir:             "/var/lib/hanzo-sql/data",
		ConfigFile:          "/etc/hanzo-sql/sql.conf",
		SocketDir:           "/run/hanzo-sql",
		Port:                5432,
		User:                "hanzo",
		DB:                  "hanzo",
		Password:            "superpw",
		ReplicationUser:     "replicator",
		ReplicationPassword: "replpw",
		HAEndpoints:         []string{"zap+pq://127.0.0.1:9182"},
		LeaseKey:            "/hanzo/ha/sql/writer",
		ServiceName:         "sql",
		LeaseTTL:            30 * time.Second,
		RenewInterval:       5 * time.Second,
		Takeover:            true,
		Durability:          adapters.StandardAsync,
		HATLSCert:           "/etc/hanzo/tls/ha.crt",
		HATLSKey:            "/etc/hanzo/tls/ha.key",
		HATLSCA:             "/etc/hanzo/tls/ca.crt",
	}
}

func TestPatroniEnvRejected(t *testing.T) {
	env := map[string]string{
		"SQL_NODE_ID":          "sql-0",
		"SQL_ADVERTISE_ADDR":   "10.0.0.1:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
	}
	environ := []string{
		"SQL_NODE_ID=sql-0",
		"PATRONI_NAME=sql-0",
		"PATRONI_SCOPE=hanzo",
	}
	_, err := LoadConfigFromEnv(func(k string) string { return env[k] }, environ)
	if !errors.Is(err, ErrPatroniRejected) {
		t.Fatalf("expected ErrPatroniRejected, got %v", err)
	}
	if !strings.Contains(err.Error(), "PATRONI_NAME") || !strings.Contains(err.Error(), "PATRONI_SCOPE") {
		t.Fatalf("expected error to name offending PATRONI_* vars, got %q", err.Error())
	}
}

func TestConfigParsingAndDefaults(t *testing.T) {
	env := map[string]string{
		"SQL_NODE_ID":              "sql-0",
		"SQL_ADVERTISE_ADDR":       "10.0.0.1:5432",
		"SQL_USER":                 "hanzo",
		"SQL_REPLICATION_USER":     "replicator",
		"SQL_REPLICATION_PASSWORD": "secret",
		"QUASAR_TLS_CA":            "/etc/hanzo/tls/ca.crt",
		"QUASAR_TLS_CERT":          "/etc/hanzo/tls/ha.crt",
		"QUASAR_TLS_KEY":           "/etc/hanzo/tls/ha.key",
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, []string{"SQL_NODE_ID=sql-0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.HAEndpoints) != 1 || cfg.HAEndpoints[0] != "zap+pq://127.0.0.1:9182" {
		t.Fatalf("unexpected default HA endpoints: %v", cfg.HAEndpoints)
	}
	if cfg.LeaseKey != "/hanzo/ha/sql/writer" {
		t.Fatalf("unexpected default lease key: %q", cfg.LeaseKey)
	}
	if cfg.LeaseTTL != 30*time.Second || cfg.RenewInterval != 5*time.Second {
		t.Fatalf("unexpected default TTL/renew: %s / %s", cfg.LeaseTTL, cfg.RenewInterval)
	}
	if cfg.Durability != adapters.FinancialSyncStrict {
		t.Fatalf("expected default durability financial_sync_strict, got %q", cfg.Durability)
	}
	if cfg.Takeover {
		t.Fatalf("expected default Takeover=false when QUASAR_TAKEOVER unset")
	}

	// Custom overrides (including live-cluster QUASAR_LEASE_KEY / HANZO_HA_LEASE_KEY=/hanzo/ha/pg/writer compatibility).
	env["QUASAR_ENDPOINTS"] = "zap+pq://10.0.0.1:9182, zap+pq://10.0.0.2:9182"
	env["QUASAR_LEASE_KEY"] = "/hanzo/ha/pg/writer"
	env["QUASAR_LEASE_TTL"] = "45s"
	env["QUASAR_RENEW_INTERVAL"] = "10s"
	env["QUASAR_TAKEOVER"] = "1"
	env["QUASAR_DURABILITY"] = "standard_async"
	cfg, err = LoadConfigFromEnv(func(k string) string { return env[k] }, []string{"SQL_NODE_ID=sql-0"})
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if cfg.LeaseKey != "/hanzo/ha/pg/writer" {
		t.Fatalf("expected QUASAR_LEASE_KEY override to be honored, got %q", cfg.LeaseKey)
	}
	delete(env, "QUASAR_LEASE_KEY")
	env["HANZO_HA_LEASE_KEY"] = "/hanzo/ha/pg/writer"
	cfg, err = LoadConfigFromEnv(func(k string) string { return env[k] }, []string{"SQL_NODE_ID=sql-0"})
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if cfg.LeaseKey != "/hanzo/ha/pg/writer" {
		t.Fatalf("expected HANZO_HA_LEASE_KEY override to be honored, got %q", cfg.LeaseKey)
	}
	if len(cfg.HAEndpoints) != 2 || cfg.HAEndpoints[1] != "zap+pq://10.0.0.2:9182" {
		t.Fatalf("unexpected endpoints: %v", cfg.HAEndpoints)
	}
	if !cfg.Takeover || cfg.Durability != adapters.StandardAsync || cfg.LeaseTTL != 45*time.Second {
		t.Fatalf("overrides not applied: %+v", cfg)
	}

	// Legacy / insecure HA endpoints rejected fail-closed.
	for _, tc := range []struct {
		ep   string
		want error
	}{
		{"http://127.0.0.1:9182", ErrHAHTTPForbidden},
		{"https://127.0.0.1:9182", ErrHAHTTPForbidden},
		{"zap://127.0.0.1:9182", ErrHAPlainZAPForbidden},
		{"127.0.0.1:2379", ErrHALegacyPortForbidden},
		{"127.0.0.1:9183", ErrHALegacyPortForbidden},
	} {
		env["QUASAR_ENDPOINTS"] = tc.ep
		if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil); !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, tc.want) {
			t.Fatalf("expected ErrInvalidConfig+%v for QUASAR_ENDPOINTS=%q, got %v", tc.want, tc.ep, err)
		}
	}
	env["QUASAR_ENDPOINTS"] = "zap+pq://10.0.0.1:9182"

	// Invalid durability rejected.
	env["QUASAR_DURABILITY"] = "yolo_async"
	if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid durability, got %v", err)
	}
	delete(env, "QUASAR_DURABILITY")

	// Kubernetes service-link SQL_PORT="tcp://..." must not override or fail startup.
	env["SQL_PORT"] = "tcp://10.43.154.159:5432"
	cfg, err = LoadConfigFromEnv(func(k string) string { return env[k] }, []string{"SQL_NODE_ID=sql-0"})
	if err != nil {
		t.Fatalf("expected K8s service-link SQL_PORT to be ignored, got %v", err)
	}
	if cfg.Port != defaultSQLPort {
		t.Fatalf("expected default Port=%d when SQL_PORT is K8s service link, got %d", defaultSQLPort, cfg.Port)
	}
	env["SQL_PORT"] = "not-a-port"
	if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, []string{"SQL_NODE_ID=sql-0"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected invalid non-K8s SQL_PORT to fail with ErrInvalidConfig, got %v", err)
	}
}

func TestPrimaryAcquireAndFenceEpochAdvance(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	pg := newMockSQL(false, "0/0")
	proc := &mockProcessController{}
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	sup, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, pg, proc, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	// First reconcile acquires epoch 1, creates hanzo_ha_fence, advances fence to (pg, 1, sql-0).
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce bootstrap: %v", err)
	}
	st := sup.Status()
	if st.Role != RolePrimary || !st.WriteAuthorized || st.Epoch != 1 || st.FencedEpoch != 1 {
		t.Fatalf("unexpected primary status: %+v", st)
	}
	pg.mu.Lock()
	if !pg.fenceTableCreated || pg.fenceEpoch != 1 || pg.fenceOwner != "sql-0" || pg.readOnly {
		t.Fatalf("unexpected pg fence state: created=%v epoch=%d owner=%q ro=%v",
			pg.fenceTableCreated, pg.fenceEpoch, pg.fenceOwner, pg.readOnly)
	}
	pg.mu.Unlock()

	// Advance clock past RenewInterval -> renews lease at same epoch 1 and asserts fence.
	now = now.Add(6 * time.Second)
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce renew: %v", err)
	}
	rec, err := store.Get(ctx, "/hanzo/ha/sql/writer")
	if err != nil || !rec.Exists || rec.Lease.Epoch != 1 || !rec.Lease.UpdatedAt.Equal(now) {
		t.Fatalf("expected renewed lease at epoch 1 updated=%v, got %+v err=%v", now, rec, err)
	}
}

func TestFailClosedDemotionOnQuorumLossAndLeaseLoss(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	pg := newMockSQL(false, "0/0")
	proc := &mockProcessController{}
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	sup, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, pg, proc, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Simulate Quasar quorum loss.
	store.SetAvailable(false)
	err = sup.ReconcileOnce(ctx)
	if !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on partition, got %v", err)
	}

	st := sup.Status()
	if st.Role != RoleDemoted || st.WriteAuthorized {
		t.Fatalf("expected fail-closed RoleDemoted with WriteAuthorized=false, got %+v", st)
	}

	pg.mu.Lock()
	ro := pg.readOnly
	termCalls := pg.terminateCalls
	reloads := pg.reloadCalls
	appName := pg.lastFencedAppName
	pg.mu.Unlock()

	if !ro {
		t.Fatalf("expected default_transaction_read_only=on after quorum loss")
	}
	if termCalls < 2 || reloads < 2 {
		t.Fatalf("expected pg_reload_conf and TerminateStaleWritersSQL on demotion, reloads=%d termCalls=%d", reloads, termCalls)
	}
	if appName != "hanzo-sql-ha:sql-0" {
		t.Fatalf("expected supervisor app name in TerminateStaleWritersSQL, got %q", appName)
	}
}

func TestStandbyPromotionOnlyAfterQuasarCASWinAndHighestLSN(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	// Seed an active lease owned by sql-0 at epoch 1.
	ok, rec1, err := store.Create(ctx, "/hanzo/ha/sql/writer", lease.WriterLease{
		Key:       "/hanzo/ha/sql/writer",
		Node:      "sql-0",
		Addr:      "10.0.0.10:5432",
		Epoch:     1,
		TTLSec:    30,
		UpdatedAt: now,
		ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil || !ok {
		t.Fatalf("seed lease: ok=%v err=%v", ok, err)
	}

	// Standby sql-1 has lower LSN (0/10000000); sql-2 has higher LSN (0/20000000).
	pg1 := newMockSQL(true, "0/10000000")
	proc1 := &mockProcessController{}
	pg2 := newMockSQL(true, "0/20000000")
	proc2 := &mockProcessController{}
	proc2.onPromote = func() {
		// Verify Quasar CAS ALREADY committed epoch 2 owned by sql-2 BEFORE Promote() ran!
		cur, gerr := store.Get(ctx, "/hanzo/ha/sql/writer")
		if gerr != nil || !cur.Exists || cur.Lease.Node != "sql-2" || cur.Lease.Epoch != 2 {
			t.Errorf("SAFETY VIOLATION: Promote() called before Quasar CAS lease win! store=%+v err=%v", cur, gerr)
		}
		pg2.mu.Lock()
		pg2.inRecovery = false
		pg2.mu.Unlock()
	}

	candidates := staticCandidateProvider{
		expectedTimeline: 1,
		candidates: []adapters.StandbyCandidate{
			{Member: ha.Member{ID: "sql-1", Addr: "10.0.0.11:5432"}, TimelineID: 1, ReplayLSN: "0/10000000", Healthy: true, Synchronous: true, InRecovery: true},
			{Member: ha.Member{ID: "sql-2", Addr: "10.0.0.12:5432"}, TimelineID: 1, ReplayLSN: "0/20000000", Healthy: true, Synchronous: true, InRecovery: true},
		},
	}

	cfg1 := baseTestConfig("sql-1", "10.0.0.11:5432")
	cfg1.Durability = adapters.FinancialSyncStrict
	sup1, err := NewSupervisor(cfg1, store, pg1, proc1, SupervisorOptions{
		Candidates: candidates,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor sql-1: %v", err)
	}

	cfg2 := baseTestConfig("sql-2", "10.0.0.12:5432")
	cfg2.Durability = adapters.FinancialSyncStrict
	sup2, err := NewSupervisor(cfg2, store, pg2, proc2, SupervisorOptions{
		Candidates: candidates,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor sql-2: %v", err)
	}

	// While sql-0's lease is active, both configure as standbys following sql-0.
	if err := sup1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("sup1 standby: %v", err)
	}
	if err := sup2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("sup2 standby: %v", err)
	}
	if sup1.Status().Role != RoleStandby || sup2.Status().Role != RoleStandby {
		t.Fatalf("expected both standby, got %s / %s", sup1.Status().Role, sup2.Status().Role)
	}
	if !strings.Contains(proc2.primaryConnInfo, "host=10.0.0.10") ||
		!strings.Contains(proc2.primaryConnInfo, "keepalives_idle=10") ||
		!strings.Contains(proc2.primaryConnInfo, "connect_timeout=5") {
		t.Fatalf("expected primary_conninfo pointing at 10.0.0.10 with fast keepalives, got %q", proc2.primaryConnInfo)
	}

	// Expire sql-0's lease.
	now = now.Add(35 * time.Second)

	// sql-1 (lower LSN) MUST yield and NOT call Promote or touch the Quasar lease.
	if err := sup1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("sup1 yield: %v", err)
	}
	if proc1.promoteCalls != 0 {
		t.Fatalf("lower-LSN standby sql-1 must NOT promote, got %d calls", proc1.promoteCalls)
	}
	curAfterYield, _ := store.Get(ctx, "/hanzo/ha/sql/writer")
	if curAfterYield.ModRev != rec1.ModRev {
		t.Fatalf("lower-LSN standby must NOT modify Quasar lease")
	}

	// sql-2 (highest LSN + 1 remaining healthy sync standby sql-1) wins Quasar CAS epoch 2, then promotes and advances fence!
	if err := sup2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("sup2 takeover: %v", err)
	}
	if proc2.promoteCalls != 1 {
		t.Fatalf("expected sql-2 Promote() once, got %d", proc2.promoteCalls)
	}
	st2 := sup2.Status()
	if st2.Role != RolePrimary || !st2.WriteAuthorized || st2.Epoch != 2 || st2.FencedEpoch != 2 {
		t.Fatalf("unexpected promoted status for sql-2: %+v", st2)
	}
	pg2.mu.Lock()
	if pg2.fenceEpoch != 2 || pg2.fenceOwner != "sql-2" || pg2.readOnly {
		t.Fatalf("unexpected post-promote fence state: epoch=%d owner=%q ro=%v", pg2.fenceEpoch, pg2.fenceOwner, pg2.readOnly)
	}
	pg2.mu.Unlock()
}

func TestStandbyTakeoverDisabledNeverPromotes(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	_, _, _ = store.Create(ctx, "/hanzo/ha/sql/writer", lease.WriterLease{
		Key: "/hanzo/ha/sql/writer", Node: "sql-0", Addr: "10.0.0.10:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})

	cfg := baseTestConfig("sql-1", "10.0.0.11:5432")
	cfg.Takeover = false
	pg := newMockSQL(true, "0/10000000")
	proc := &mockProcessController{}
	sup, err := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	_ = sup.ReconcileOnce(ctx)

	now = now.Add(45 * time.Second)
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("unexpected error with takeover disabled: %v", err)
	}
	if proc.promoteCalls != 0 || sup.Status().Role != RoleStandby {
		t.Fatalf("standby must not promote when QUASAR_TAKEOVER=0; promoteCalls=%d role=%s", proc.promoteCalls, sup.Status().Role)
	}
}

func TestDemotedPrimaryRewindAndRejoinFlow(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	pg0 := newMockSQL(false, "0/0")
	proc0 := &mockProcessController{}
	sup0, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, pg0, proc0, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	// sql-0 bootstraps as primary at epoch 1.
	if err := sup0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("bootstrap sql-0: %v", err)
	}

	// Partition hits sql-0 -> fail-closed demotion.
	store.SetAvailable(false)
	if err := sup0.ReconcileOnce(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost, got %v", err)
	}
	if sup0.Status().Role != RoleDemoted {
		t.Fatalf("expected RoleDemoted, got %s", sup0.Status().Role)
	}

	// Quorum heals, and sql-1 has meanwhile won epoch 2.
	store.SetAvailable(true)
	rec1, _ := store.Get(ctx, "/hanzo/ha/sql/writer")
	now = now.Add(35 * time.Second)
	ok, _, err := store.CompareAndSwap(ctx, "/hanzo/ha/sql/writer", rec1.ModRev, lease.WriterLease{
		Key:       "/hanzo/ha/sql/writer",
		Node:      "sql-1",
		Addr:      "10.0.0.11:5432",
		Epoch:     2,
		TTLSec:    30,
		UpdatedAt: now,
		ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil || !ok {
		t.Fatalf("simulate sql-1 takeover: ok=%v err=%v", ok, err)
	}

	// Next reconcile on sql-0 MUST stop, run pg_rewind against sql-1, configure standby.signal + primary_conninfo, and restart!
	if err := sup0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("rejoin demoted sql-0: %v", err)
	}

	st := sup0.Status()
	if st.Role != RoleStandby || st.WriteAuthorized || st.FollowingPrimary != "sql-1" {
		t.Fatalf("expected sql-0 rejoined as standby following sql-1, got %+v", st)
	}
	proc0.mu.Lock()
	defer proc0.mu.Unlock()
	if proc0.rewindCalls != 1 {
		t.Fatalf("expected exactly 1 pg_rewind call, got %d", proc0.rewindCalls)
	}
	if !strings.Contains(proc0.rewindConnInfo, "host=10.0.0.11") {
		t.Fatalf("expected pg_rewind source pointing at 10.0.0.11, got %q", proc0.rewindConnInfo)
	}
	if !proc0.standbySignal || !strings.Contains(proc0.primaryConnInfo, "host=10.0.0.11") {
		t.Fatalf("expected standby.signal and primary_conninfo pointing at 10.0.0.11, got signal=%v conn=%q",
			proc0.standbySignal, proc0.primaryConnInfo)
	}
	// Verify ordering: stop -> rewind -> configure_standby -> start.
	gotTail := proc0.events[len(proc0.events)-4:]
	wantTail := []string{"stop", "rewind", "configure_standby", "start"}
	for i := range wantTail {
		if gotTail[i] != wantTail[i] {
			t.Fatalf("unexpected rejoin event order: got %v, want suffix %v", proc0.events, wantTail)
		}
	}
}

func TestConcurrentStandbyTakeoverRaceSingleWinner(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	baseTime := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	_, _, err := store.Create(ctx, "/hanzo/ha/sql/writer", lease.WriterLease{
		Key: "/hanzo/ha/sql/writer", Node: "sql-0", Addr: "10.0.0.10:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: baseTime, ExpiresAt: baseTime.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("seed lease: %v", err)
	}

	expiredNow := baseTime.Add(40 * time.Second)

	makeStandby := func(id, addr string) (*Supervisor, *mockProcessController) {
		cfg := baseTestConfig(id, addr)
		cfg.Durability = adapters.StandardAsync
		pg := newMockSQL(true, "0/30000000")
		proc := &mockProcessController{running: true}
		proc.onPromote = func() {
			pg.mu.Lock()
			pg.inRecovery = false
			pg.mu.Unlock()
		}
		sup, serr := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{
			Now: func() time.Time { return expiredNow },
		})
		if serr != nil {
			t.Fatalf("NewSupervisor %s: %v", id, serr)
		}
		return sup, proc
	}

	sup1, proc1 := makeStandby("sql-1", "10.0.0.11:5432")
	sup2, proc2 := makeStandby("sql-2", "10.0.0.12:5432")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = sup1.ReconcileOnce(ctx) }()
	go func() { defer wg.Done(); _ = sup2.ReconcileOnce(ctx) }()
	wg.Wait()

	totalPromotes := proc1.promoteCalls + proc2.promoteCalls
	if totalPromotes != 1 {
		t.Fatalf("SPLIT-BRAIN VIOLATION: expected exactly 1 Promote() across racing standbys, got %d (sql-1=%d, sql-2=%d)",
			totalPromotes, proc1.promoteCalls, proc2.promoteCalls)
	}
	primaries := 0
	if sup1.Status().Role == RolePrimary {
		primaries++
	}
	if sup2.Status().Role == RolePrimary {
		primaries++
	}
	if primaries != 1 {
		t.Fatalf("expected exactly 1 primary after concurrent takeover, got %d", primaries)
	}
}

func TestFailClosedDemotionOnLeaseLossToPeer(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	pg0 := newMockSQL(false, "0/0")
	proc0 := &mockProcessController{}
	sup0, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, pg0, proc0, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("bootstrap sql-0: %v", err)
	}

	// Another node sql-1 wins epoch 2 in Quasar while sql-0 still thinks it is primary.
	rec1, _ := store.Get(ctx, "/hanzo/ha/sql/writer")
	now = now.Add(35 * time.Second)
	ok, _, err := store.CompareAndSwap(ctx, "/hanzo/ha/sql/writer", rec1.ModRev, lease.WriterLease{
		Key: "/hanzo/ha/sql/writer", Node: "sql-1", Addr: "10.0.0.11:5432",
		Epoch: 2, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil || !ok {
		t.Fatalf("simulate peer lease win: ok=%v err=%v", ok, err)
	}

	// On next tick, sql-0 immediately demotes fail-closed (read_only=on + terminate writers)
	// and rewinds/rejoins as standby following sql-1.
	if err := sup0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile after lease loss: %v", err)
	}
	st := sup0.Status()
	if st.Role != RoleStandby || st.WriteAuthorized || st.FollowingPrimary != "sql-1" {
		t.Fatalf("expected demoted+rejoined standby following sql-1, got %+v", st)
	}
	pg0.mu.Lock()
	if !pg0.readOnly || pg0.terminateCalls < 2 {
		t.Fatalf("expected read_only=on and stale writer termination on lease loss, ro=%v termCalls=%d",
			pg0.readOnly, pg0.terminateCalls)
	}
	pg0.mu.Unlock()
	if proc0.rewindCalls != 1 {
		t.Fatalf("expected pg_rewind before rejoining as standby, got %d", proc0.rewindCalls)
	}
}

func TestFinancialSyncStrictFailsClosedWithoutSyncStandby(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	_, _, _ = store.Create(ctx, "/hanzo/ha/sql/writer", lease.WriterLease{
		Key: "/hanzo/ha/sql/writer", Node: "sql-0", Addr: "10.0.0.10:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})

	cfg := baseTestConfig("sql-1", "10.0.0.11:5432")
	cfg.Durability = adapters.FinancialSyncStrict
	pg := newMockSQL(true, "0/10000000")
	proc := &mockProcessController{running: true}
	sup, err := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	_ = sup.ReconcileOnce(ctx)

	now = now.Add(40 * time.Second)
	err = sup.ReconcileOnce(ctx)
	if !errors.Is(err, adapters.ErrDurabilityViolation) {
		t.Fatalf("expected ErrDurabilityViolation with 0 remaining sync standbys, got %v", err)
	}
	if proc.promoteCalls != 0 {
		t.Fatalf("must NOT promote when FinancialSyncStrict durability is violated")
	}
}

func TestCanonicalSQLDataPlaneAndPQHanzodZAPFailClosed(t *testing.T) {
	spec, ok := adapters.DataPlaneByName("sql")
	if !ok {
		t.Fatalf("expected canonical sql data plane in hanzo.ai/ha/adapters")
	}

	// Without HA TLS cert/key/CA, LoadConfigFromEnv MUST fail closed unconditionally.
	env := map[string]string{
		"SQL_NODE_ID":          "sql-0",
		"SQL_ADVERTISE_ADDR":   "10.0.0.10:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
	}
	if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil); !errors.Is(err, ErrInvalidConfig) || !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("expected ErrInvalidConfig+ErrPQConfigRequired without HA TLS certs, got %v", err)
	}

	directCfg := baseTestConfig("sql-0", "10.0.0.10:5432")
	directCfg.HATLSCert, directCfg.HATLSKey, directCfg.HATLSCA = "", "", ""
	if _, err := BuildHanzodZAPConfig(directCfg); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("expected BuildHanzodZAPConfig to fail closed with ErrPQConfigRequired, got %v", err)
	}

	// Verify NewHanzodZAPStore itself also fails closed on RequirePQ without TLSConfig.
	if _, err := NewHanzodZAPStore(HanzodZAPStoreConfig{
		Endpoints: []string{"zap+pq://127.0.0.1:9182"},
		RequirePQ: true,
	}); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("expected NewHanzodZAPStore to fail closed with ErrPQConfigRequired, got %v", err)
	}

	// With valid ML-DSA-65 CA + client cert/key, BuildHanzodZAPConfig unconditionally pins TLS 1.3 + MLKEM1024 only.
	pki := generateMLDSA65PKI(t)
	env["QUASAR_TLS_CA"] = pki.caCertPath
	env["QUASAR_TLS_CERT"] = pki.clientCertPath
	env["QUASAR_TLS_KEY"] = pki.clientKeyPath
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv with Pure-PQ HanzodZAP TLS: %v", err)
	}
	if cfg.LeaseKey != "/hanzo/ha/sql/writer" {
		t.Fatalf("expected canonical sql lease key %q, got %q", "/hanzo/ha/sql/writer", cfg.LeaseKey)
	}
	if cfg.Domain != spec.Domain || cfg.Domain != quasarha.DomainDataSQL {
		t.Fatalf("expected canonical sql domain %q, got %q", quasarha.DomainDataSQL, cfg.Domain)
	}
	if !cfg.HARequirePQ || !cfg.HAPurePQ {
		t.Fatalf("expected HARequirePQ=true and HAPurePQ=true unconditionally")
	}
	haCfg, err := BuildHanzodZAPConfig(cfg)
	if err != nil {
		t.Fatalf("BuildHanzodZAPConfig with valid Pure-PQ TLS: %v", err)
	}
	if !haCfg.RequirePQ || !haCfg.PurePQ || haCfg.TLSConfig == nil {
		t.Fatalf("expected RequirePQ=true, PurePQ=true, and non-nil TLSConfig")
	}
	if haCfg.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 MinVersion, got 0x%04x", haCfg.TLSConfig.MinVersion)
	}
	if len(haCfg.TLSConfig.CurvePreferences) != 1 ||
		haCfg.TLSConfig.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected CurvePreferences=[MLKEM1024], got %v", haCfg.TLSConfig.CurvePreferences)
	}
	if len(haCfg.TLSConfig.Certificates) != 1 || haCfg.TLSConfig.RootCAs == nil {
		t.Fatalf("expected client certificate and RootCAs loaded on HanzodZAP TLSConfig")
	}

	pqStore, err := NewHanzodZAPStore(haCfg)
	if err != nil {
		t.Fatalf("NewHanzodZAPStore: %v", err)
	}
	defer pqStore.Close()
	gotTLS := pqStore.TLSConfig()
	if gotTLS == nil || gotTLS.MinVersion != tls.VersionTLS13 ||
		len(gotTLS.CurvePreferences) != 1 ||
		gotTLS.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("unexpected HanzodZAPStore Pure-PQ TLSConfig: %+v", gotTLS)
	}
}

func TestStandbyNeverExecutesDDLAndPromotesCleanly(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// sql-0 holds the active writer lease.
	_, _, err := store.Create(ctx, "/hanzo/ha/sql/writer", lease.WriterLease{
		Key: "/hanzo/ha/sql/writer", Node: "sql-0", Addr: "10.0.0.10:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("seed lease: %v", err)
	}

	// sql-1 boots as a hot standby (inRecovery=true, readOnly=true).
	pg1 := newMockSQL(true, "0/5000000")
	proc1 := &mockProcessController{running: true}
	cfg1 := baseTestConfig("sql-1", "10.0.0.11:5432")
	cfg1.Takeover = true
	sup1, err := NewSupervisor(cfg1, store, pg1, proc1, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor standby: %v", err)
	}

	// Multiple standby reconciliation ticks must NEVER issue write DDL or fail on read-only mode.
	for i := range 3 {
		if err := sup1.ReconcileOnce(ctx); err != nil {
			t.Fatalf("standby tick %d failed: %v", i, err)
		}
		st := sup1.Status()
		if st.Role != RoleStandby || st.WriteAuthorized {
			t.Fatalf("tick %d: expected read-only standby, got %+v", i, st)
		}
	}
	pg1.mu.Lock()
	for _, q := range pg1.execLog {
		upper := strings.ToUpper(q)
		if strings.Contains(upper, "CREATE TABLE") || strings.Contains(upper, "ALTER SYSTEM") {
			pg1.mu.Unlock()
			t.Fatalf("standby executed write DDL while in recovery: %s", q)
		}
	}
	pg1.mu.Unlock()

	// Lease expires -> sql-1 wins Quasar CAS takeover, promotes, lifts read-only, and ensures fence schema.
	now = now.Add(40 * time.Second)
	if err := sup1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("standby promotion failed: %v", err)
	}
	st := sup1.Status()
	if st.Role != RolePrimary || !st.WriteAuthorized || st.Epoch != 2 {
		t.Fatalf("expected promoted writable primary epoch 2, got %+v", st)
	}
	if proc1.promoteCalls != 1 {
		t.Fatalf("expected 1 promote call, got %d", proc1.promoteCalls)
	}
	pg1.mu.Lock()
	defer pg1.mu.Unlock()
	if pg1.readOnly || !pg1.fenceTableCreated || pg1.fenceEpoch != 2 {
		t.Fatalf("expected writable promoted primary with fence epoch 2, ro=%v created=%v epoch=%d",
			pg1.readOnly, pg1.fenceTableCreated, pg1.fenceEpoch)
	}
}
