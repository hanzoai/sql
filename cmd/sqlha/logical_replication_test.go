// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/lease"
)

type mockLogicalReplController struct {
	mu sync.Mutex

	cfg                Config
	ensurePubCalls     int
	lastPubName        string
	pubDatabases       []string
	ensureSubCalls     int
	lastSubPrimaryAddr string
	lastSubConnInfo    string
	lastSubPubName     string
	subDatabases       []string
	refreshSeqCalls    int
	promoteCalls       int
	lagBytes           int64
	appliedLSN         string
	progressErr        error
	checkErr           error
	promoteErr         error
	refreshErr         error
	activeSubs         int
	events             []string
	onPromote          func()
}

func newMockLogicalRepl(cfg Config, dbs []string) *mockLogicalReplController {
	return &mockLogicalReplController{
		cfg:          cfg,
		pubDatabases: append([]string(nil), dbs...),
		subDatabases: append([]string(nil), dbs...),
		appliedLSN:   "0/20000000",
		activeSubs:   len(dbs),
	}
}

func (m *mockLogicalReplController) EnsurePrimaryPublications(_ context.Context, pubName string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensurePubCalls++
	m.lastPubName = pubName
	m.events = append(m.events, "ensure_publications:"+pubName)
	return append([]string(nil), m.pubDatabases...), nil
}

func (m *mockLogicalReplController) EnsureStandbySubscriptions(_ context.Context, primaryAddr string, pubName string) ([]string, error) {
	connInfo, err := BuildLogicalReplicationConnInfo(m.cfg, primaryAddr, m.cfg.DB)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSubCalls++
	m.lastSubPrimaryAddr = primaryAddr
	m.lastSubConnInfo = connInfo
	m.lastSubPubName = pubName
	m.events = append(m.events, "ensure_subscriptions:"+primaryAddr)
	return append([]string(nil), m.subDatabases...), nil
}

func (m *mockLogicalReplController) RefreshSequences(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshSeqCalls++
	m.events = append(m.events, "refresh_sequences")
	return m.refreshErr
}

func (m *mockLogicalReplController) LogicalLag(_ context.Context) (LogicalStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return LogicalStatus{
		LagBytes:            m.lagBytes,
		AppliedLSN:          m.appliedLSN,
		ActiveSubscriptions: m.activeSubs,
		Databases:           append([]string(nil), m.subDatabases...),
	}, m.progressErr
}

func (m *mockLogicalReplController) CheckLogicalStandby(context.Context, []string) error {
	return m.checkErr
}

func (m *mockLogicalReplController) PromoteLogicalStandby(context.Context, []string) error {
	m.mu.Lock()
	m.promoteCalls++
	m.activeSubs = 0
	m.lagBytes = 0
	m.events = append(m.events, "promote_logical_standby")
	cb := m.onPromote
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
	return m.promoteErr
}

func TestNormalizeArchAndCrossArchDetection(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"arm64", "arm64"},
		{"aarch64", "arm64"},
		{"AARCH64", "arm64"},
		{"amd64", "amd64"},
		{"x86_64", "amd64"},
		{"X86_64", "amd64"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := NormalizeArch(tc.in); got != tc.want {
			t.Errorf("NormalizeArch(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if !IsCrossArch("arm64", "amd64") || !IsCrossArch("aarch64", "x86_64") || !IsCrossArch("amd64", "arm64") {
		t.Fatalf("expected cross-arch detection for arm64 <-> amd64")
	}
	if IsCrossArch("arm64", "aarch64") || IsCrossArch("amd64", "x86_64") {
		t.Fatalf("same architecture aliases must not be treated as cross-arch")
	}
	if IsCrossArch("", "amd64") || IsCrossArch("arm64", "") {
		t.Fatalf("unknown/empty arch must not be treated as cross-arch")
	}

	wl := lease.WriterLease{Payload: EncodeLeasePayload("aarch64")}
	if got := LeaseArch(wl); got != "arm64" {
		t.Fatalf("LeaseArch round-trip = %q, want arm64", got)
	}
}

func TestLogicalReplicationConnInfoEnforcesPurePQTLS13(t *testing.T) {
	cfg := baseTestConfig("sql-amd64", "10.0.0.20:5432")
	cfg.Arch = "amd64"

	ci, err := BuildLogicalReplicationConnInfo(cfg, "10.0.0.10:5432", "appdb")
	if err != nil {
		t.Fatalf("BuildLogicalReplicationConnInfo: %v", err)
	}
	for _, want := range []string{
		"host=10.0.0.10",
		"port=5432",
		"dbname=appdb",
		"user=replicator",
		"sslmode=verify-full",
		"sslrootcert=/etc/hanzo/tls/ca.crt",
		"ssl_min_protocol_version=TLSv1.3",
		"sslcert=/etc/hanzo/tls/ha.crt",
		"sslkey=/etc/hanzo/tls/ha.key",
		"application_name=hanzo-lr:sql-amd64",
	} {
		if !strings.Contains(ci, want) {
			t.Fatalf("expected %q in logical conninfo %q", want, ci)
		}
	}

	// Missing CA must fail closed with ErrLogicalTLSRequired.
	noCA := cfg
	noCA.LogicalTLSCA, noCA.HATLSCA, noCA.ZAPTLSCA = "", "", ""
	if _, err := BuildLogicalReplicationConnInfo(noCA, "10.0.0.10:5432", "appdb"); !errors.Is(err, ErrLogicalTLSRequired) {
		t.Fatalf("expected ErrLogicalTLSRequired without CA, got %v", err)
	}
}

func TestCrossArchFollowerRefusesPhysicalAndUsesLogicalStandby(t *testing.T) {
	for _, pair := range []struct {
		name        string
		primaryArch string
		localArch   string
	}{
		{"arm64_primary_to_amd64_follower", "arm64", "amd64"},
		{"amd64_primary_to_arm64_follower", "amd64", "arm64"},
	} {
		t.Run(pair.name, func(t *testing.T) {
			ctx := context.Background()
			store := lease.NewMemoryStore("quasar-1")
			now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

			cfg := baseTestConfig("sql-follower", "10.0.0.20:5432")
			cfg.Arch = pair.localArch
			cfg.LogicalSeqRefreshInterval = 10 * time.Second

			// Seed active primary lease on primaryArch.
			ok, _, err := store.Create(ctx, cfg.LeaseKey, lease.WriterLease{
				Key:       cfg.LeaseKey,
				Node:      "sql-primary",
				Addr:      "10.0.0.10:5432",
				Epoch:     1,
				TTLSec:    30,
				UpdatedAt: now,
				ExpiresAt: now.Add(30 * time.Second),
				Payload:   EncodeLeasePayload(pair.primaryArch),
			})
			if err != nil || !ok {
				t.Fatalf("seed lease: ok=%v err=%v", ok, err)
			}

			pg := newMockSQL(false, "0/0")
			proc := &mockProcessController{}
			lr := newMockLogicalRepl(cfg, []string{"postgres", "hanzo", "analytics"})
			lr.lagBytes = 4096
			lr.appliedLSN = "0/45000000"

			sup, err := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{
				LogicalRepl: lr,
				Now:         func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewSupervisor: %v", err)
			}

			if err := sup.ReconcileOnce(ctx); err != nil {
				t.Fatalf("ReconcileOnce cross-arch standby: %v", err)
			}

			st := sup.Status()
			if st.Role != RoleLogicalStandby {
				t.Fatalf("expected RoleLogicalStandby, got %q", st.Role)
			}
			if st.ReplicationMode != ReplicationModeLogical {
				t.Fatalf("expected ReplicationModeLogical, got %q", st.ReplicationMode)
			}
			if st.WriteAuthorized {
				t.Fatalf("logical standby must not be write-authorized")
			}
			if st.Arch != pair.localArch || st.PrimaryArch != pair.primaryArch {
				t.Fatalf("unexpected arch metadata: local=%q primary=%q", st.Arch, st.PrimaryArch)
			}
			if st.LogicalLagBytes != 4096 || st.LogicalSubscriptions != 3 || st.ReplayLSN != "0/45000000" {
				t.Fatalf("unexpected logical lag status: %+v", st)
			}

			// HARD GUARD ASSERTIONS: ZERO physical standby / rewind / basebackup operations!
			proc.mu.Lock()
			if proc.rewindCalls != 0 {
				t.Fatalf("CROSS-ARCH VIOLATION: pg_rewind called %d times", proc.rewindCalls)
			}
			if proc.standbySignal || proc.primaryConnInfo != "" {
				t.Fatalf("CROSS-ARCH VIOLATION: standby.signal=%v primary_conninfo=%q", proc.standbySignal, proc.primaryConnInfo)
			}
			for _, ev := range proc.events {
				if ev == "configure_standby" || ev == "rewind" {
					t.Fatalf("CROSS-ARCH VIOLATION: forbidden physical event %q in %v", ev, proc.events)
				}
			}
			proc.mu.Unlock()

			// Client writes must remain read-only while logical apply workers stream.
			pg.mu.Lock()
			if !pg.readOnly {
				t.Fatalf("expected default_transaction_read_only=on on logical standby")
			}
			pg.mu.Unlock()

			// Subscription conninfo must strictly enforce Pure-PQ TLS 1.3.
			lr.mu.Lock()
			if lr.ensureSubCalls != 1 || lr.lastSubPubName != defaultLogicalPublication {
				t.Fatalf("expected 1 subscription sync for %q, got calls=%d pub=%q",
					defaultLogicalPublication, lr.ensureSubCalls, lr.lastSubPubName)
			}
			if !strings.Contains(lr.lastSubConnInfo, "sslmode=verify-full") ||
				!strings.Contains(lr.lastSubConnInfo, "ssl_min_protocol_version=TLSv1.3") {
				t.Fatalf("expected Pure-PQ TLS 1.3 conninfo, got %q", lr.lastSubConnInfo)
			}
			if lr.refreshSeqCalls != 1 {
				t.Fatalf("expected initial sequence refresh, got %d", lr.refreshSeqCalls)
			}
			lr.mu.Unlock()

			// Advance past LogicalSeqRefreshInterval -> periodic REFRESH SEQUENCES runs!
			now = now.Add(15 * time.Second)
			if err := sup.ReconcileOnce(ctx); err != nil {
				t.Fatalf("second reconcile: %v", err)
			}
			lr.mu.Lock()
			if lr.refreshSeqCalls != 2 {
				t.Fatalf("expected periodic RefreshSequences on second tick, got %d", lr.refreshSeqCalls)
			}
			lr.mu.Unlock()

			// Direct defense-in-depth check: rejoinDemotedAsStandby MUST refuse cross-arch.
			rec, _ := store.Get(ctx, cfg.LeaseKey)
			if err := sup.rejoinDemotedAsStandby(ctx, rec.Lease); !errors.Is(err, ErrCrossArchPhysicalForbidden) {
				t.Fatalf("expected ErrCrossArchPhysicalForbidden, got %v", err)
			}
			if proc.rewindCalls != 0 {
				t.Fatalf("rejoinDemotedAsStandby must never call Rewind across arches")
			}
		})
	}
}

func TestSameArchContinuesPhysicalStreamingAndRewind(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run("same_arch_"+arch, func(t *testing.T) {
			ctx := context.Background()
			store := lease.NewMemoryStore("quasar-1")
			now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

			cfg0 := baseTestConfig("sql-0", "10.0.0.10:5432")
			cfg0.Arch = arch
			pg0 := newMockSQL(false, "0/0")
			proc0 := &mockProcessController{}
			lr0 := newMockLogicalRepl(cfg0, []string{"postgres", "hanzo"})

			sup0, err := NewSupervisor(cfg0, store, pg0, proc0, SupervisorOptions{
				LogicalRepl: lr0,
				Now:         func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewSupervisor sql-0: %v", err)
			}
			if err := sup0.ReconcileOnce(ctx); err != nil {
				t.Fatalf("bootstrap sql-0: %v", err)
			}

			// Verify lease carries arch metadata and primary ensured publications.
			rec, _ := store.Get(ctx, cfg0.LeaseKey)
			if got := LeaseArch(rec.Lease); got != arch {
				t.Fatalf("expected lease arch %q, got %q", arch, got)
			}
			if lr0.ensurePubCalls != 1 {
				t.Fatalf("expected EnsurePrimaryPublications called once on bootstrap, got %d", lr0.ensurePubCalls)
			}

			// Same-arch follower sql-1 MUST use physical streaming (RoleStandby + standby.signal).
			cfg1 := baseTestConfig("sql-1", "10.0.0.11:5432")
			cfg1.Arch = arch
			pg1 := newMockSQL(true, "0/10000000")
			proc1 := &mockProcessController{}
			lr1 := newMockLogicalRepl(cfg1, []string{"postgres", "hanzo"})
			sup1, err := NewSupervisor(cfg1, store, pg1, proc1, SupervisorOptions{
				LogicalRepl: lr1,
				Now:         func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewSupervisor sql-1: %v", err)
			}
			if err := sup1.ReconcileOnce(ctx); err != nil {
				t.Fatalf("sql-1 follow same-arch primary: %v", err)
			}
			if st1 := sup1.Status(); st1.Role != RoleStandby || st1.ReplicationMode != ReplicationModePhysical {
				t.Fatalf("expected same-arch physical standby, got %+v", st1)
			}
			if !proc1.standbySignal || lr1.ensureSubCalls != 0 {
				t.Fatalf("expected physical standby.signal and zero logical subscriptions on same-arch")
			}

			// Expire sql-0's lease and promote sql-1 (same-arch).
			now = now.Add(40 * time.Second)
			proc1.onPromote = func() {
				pg1.mu.Lock()
				pg1.inRecovery = false
				pg1.mu.Unlock()
			}
			if err := sup1.ReconcileOnce(ctx); err != nil {
				t.Fatalf("sql-1 promote: %v", err)
			}
			if sup1.Status().Role != RolePrimary || proc1.promoteCalls != 1 {
				t.Fatalf("expected sql-1 physical promotion")
			}

			// Former primary sql-0 (same-arch) demotes and rejoins via pg_rewind!
			if err := sup0.ReconcileOnce(ctx); err != nil {
				t.Fatalf("sql-0 rejoin same-arch via pg_rewind: %v", err)
			}
			if st0 := sup0.Status(); st0.Role != RoleStandby || st0.ReplicationMode != ReplicationModePhysical || proc0.rewindCalls != 1 {
				t.Fatalf("expected same-arch demoted primary to use pg_rewind; status=%+v rewindCalls=%d", st0, proc0.rewindCalls)
			}
		})
	}
}

func TestMixedArchClusterCoexistenceAndLogicalStandbyPromotion(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// Node 0: arm64 primary (dgx).
	cfgArm0 := baseTestConfig("sql-dgx-arm64", "10.0.0.19:5432")
	cfgArm0.Arch = "arm64"
	pgArm0 := newMockSQL(false, "0/0")
	procArm0 := &mockProcessController{}
	lrArm0 := newMockLogicalRepl(cfgArm0, []string{"postgres", "hanzo"})
	supArm0, err := NewSupervisor(cfgArm0, store, pgArm0, procArm0, SupervisorOptions{
		LogicalRepl: lrArm0,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor arm0: %v", err)
	}

	// Node 1: arm64 same-arch standby (dgx-2).
	cfgArm1 := baseTestConfig("sql-arm64-2", "10.0.0.29:5432")
	cfgArm1.Arch = "arm64"
	cfgArm1.Takeover = false
	pgArm1 := newMockSQL(true, "0/15000000")
	procArm1 := &mockProcessController{}
	lrArm1 := newMockLogicalRepl(cfgArm1, []string{"postgres", "hanzo"})
	supArm1, err := NewSupervisor(cfgArm1, store, pgArm1, procArm1, SupervisorOptions{
		LogicalRepl: lrArm1,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor arm1: %v", err)
	}

	// Node 2: amd64 cross-arch logical standby (evo).
	cfgAmd := baseTestConfig("sql-evo-amd64", "10.0.0.57:5432")
	cfgAmd.Arch = "amd64"
	pgAmd := newMockSQL(false, "0/0")
	procAmd := &mockProcessController{}
	lrAmd := newMockLogicalRepl(cfgAmd, []string{"postgres", "hanzo"})
	lrAmd.appliedLSN = "0/30000000"
	lrAmd.onPromote = func() {
		// Verify Quasar CAS ALREADY committed epoch 2 owned by sql-evo-amd64 with arch=amd64
		// BEFORE logical standby drops subscriptions!
		cur, gerr := store.Get(ctx, cfgAmd.LeaseKey)
		if gerr != nil || !cur.Exists || cur.Lease.Node != "sql-evo-amd64" || cur.Lease.Epoch != 2 || LeaseArch(cur.Lease) != "amd64" {
			t.Errorf("SAFETY VIOLATION: PromoteLogicalStandby ran before Quasar CAS lease win! cur=%+v err=%v", cur, gerr)
		}
	}
	supAmd, err := NewSupervisor(cfgAmd, store, pgAmd, procAmd, SupervisorOptions{
		LogicalRepl: lrAmd,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor amd: %v", err)
	}

	// Step 1: arm64 primary bootstraps; arm64 peer enters physical streaming; amd64 peer enters logical streaming.
	if err := supArm0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("bootstrap arm0: %v", err)
	}
	if err := supArm1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("arm1 reconcile: %v", err)
	}
	if err := supAmd.ReconcileOnce(ctx); err != nil {
		t.Fatalf("amd reconcile: %v", err)
	}

	if st := supArm1.Status(); st.Role != RoleStandby || st.ReplicationMode != ReplicationModePhysical {
		t.Fatalf("expected same-arch peer in physical standby, got %+v", st)
	}
	if st := supAmd.Status(); st.Role != RoleLogicalStandby || st.ReplicationMode != ReplicationModeLogical {
		t.Fatalf("expected cross-arch peer in logical standby, got %+v", st)
	}

	// Step 2: arm64 primary lease expires -> amd64 logical standby promotes cleanly!
	now = now.Add(40 * time.Second)
	if err := supAmd.ReconcileOnce(ctx); err != nil {
		t.Fatalf("amd logical standby promote: %v", err)
	}

	stAmd := supAmd.Status()
	if stAmd.Role != RolePrimary || !stAmd.WriteAuthorized || stAmd.Epoch != 2 || stAmd.FencedEpoch != 2 || stAmd.Arch != "amd64" {
		t.Fatalf("unexpected promoted amd64 primary status: %+v", stAmd)
	}
	if procAmd.promoteCalls != 0 {
		t.Fatalf("logical standby promotion must NOT call pg_ctl promote, got %d", procAmd.promoteCalls)
	}
	lrAmd.mu.Lock()
	if lrAmd.promoteCalls != 1 || lrAmd.ensurePubCalls != 1 {
		t.Fatalf("expected PromoteLogicalStandby=1 and EnsurePrimaryPublications=1 on promoted logical standby, got promote=%d pub=%d",
			lrAmd.promoteCalls, lrAmd.ensurePubCalls)
	}
	lrAmd.mu.Unlock()
	pgAmd.mu.Lock()
	if pgAmd.readOnly || pgAmd.fenceEpoch != 2 || pgAmd.fenceOwner != "sql-evo-amd64" {
		t.Fatalf("expected promoted amd64 primary writable and fenced at epoch 2, ro=%v epoch=%d owner=%q",
			pgAmd.readOnly, pgAmd.fenceEpoch, pgAmd.fenceOwner)
	}
	pgAmd.mu.Unlock()

	// Step 3: Former arm64 primary (sql-dgx-arm64) reconciles and sees new amd64 primary!
	// It MUST demote fail-closed and flip directly to RoleLogicalStandby — NEVER calling pg_rewind!
	if err := supArm0.ReconcileOnce(ctx); err != nil {
		t.Fatalf("former arm64 primary flip to logical standby: %v", err)
	}

	stArm0 := supArm0.Status()
	if stArm0.Role != RoleLogicalStandby || stArm0.WriteAuthorized || stArm0.ReplicationMode != ReplicationModeLogical || stArm0.FollowingPrimary != "sql-evo-amd64" {
		t.Fatalf("expected former arm64 primary flipped to logical standby following sql-evo-amd64, got %+v", stArm0)
	}
	if procArm0.rewindCalls != 0 || procArm0.standbySignal || procArm0.primaryConnInfo != "" {
		t.Fatalf("CROSS-ARCH VIOLATION: former arm64 primary ran physical rewind/standby! rewind=%d signal=%v conn=%q",
			procArm0.rewindCalls, procArm0.standbySignal, procArm0.primaryConnInfo)
	}
	if lrArm0.ensureSubCalls != 1 || lrArm0.lastSubPrimaryAddr != "10.0.0.57:5432" {
		t.Fatalf("expected former arm64 primary to subscribe to new amd64 primary 10.0.0.57:5432, got calls=%d addr=%q",
			lrArm0.ensureSubCalls, lrArm0.lastSubPrimaryAddr)
	}
	pgArm0.mu.Lock()
	if !pgArm0.readOnly {
		t.Fatalf("expected former arm64 primary to be read-only in logical standby mode")
	}
	pgArm0.mu.Unlock()
}

type mockArchCandidateProvider struct {
	candidates []StandbyCandidateInfo
	timeline   uint32
	called     bool
	lastSelf   StandbyCandidateInfo
}

func (m *mockArchCandidateProvider) Candidates(_ context.Context, _ adapters.StandbyCandidate) ([]adapters.StandbyCandidate, uint32, error) {
	return nil, 0, errors.New("expected ArchCandidates to be called instead of Candidates")
}

func (m *mockArchCandidateProvider) ArchCandidates(_ context.Context, self StandbyCandidateInfo) ([]StandbyCandidateInfo, uint32, error) {
	m.called = true
	m.lastSelf = self
	return m.candidates, m.timeline, nil
}

func TestArchAwareCandidateDiscovery(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	cfg := baseTestConfig("sql-evo", "10.0.0.57:5432")
	cfg.Arch = "amd64"

	_, _, _ = store.Create(ctx, cfg.LeaseKey, lease.WriterLease{
		Key: cfg.LeaseKey, Node: "sql-arm", Addr: "10.0.0.19:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
		Payload: EncodeLeasePayload("arm64"),
	})
	pg := newMockSQL(false, "0/0")
	proc := &mockProcessController{}
	lr := newMockLogicalRepl(cfg, []string{"postgres"})
	lr.appliedLSN = "0/50000000"

	candProv := &mockArchCandidateProvider{
		timeline: 1,
		candidates: []StandbyCandidateInfo{
			{
				StandbyCandidate: adapters.StandbyCandidate{
					Member: ha.Member{ID: "sql-evo", Addr: "10.0.0.57:5432"}, TimelineID: 1, ReplayLSN: "0/50000000", Healthy: true, InRecovery: true,
				},
				Arch:            "amd64",
				ReplicationMode: ReplicationModeLogical,
			},
			{
				StandbyCandidate: adapters.StandbyCandidate{
					Member: ha.Member{ID: "sql-van", Addr: "10.0.0.70:5432"}, TimelineID: 1, ReplayLSN: "0/40000000", Healthy: true, InRecovery: true,
				},
				Arch:            "amd64",
				ReplicationMode: ReplicationModeLogical,
			},
		},
	}

	sup, err := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{
		Candidates:  candProv,
		LogicalRepl: lr,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial logical standby: %v", err)
	}

	now = now.Add(40 * time.Second)
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("takeover via ArchCandidateProvider: %v", err)
	}
	if !candProv.called || candProv.lastSelf.Arch != "amd64" || candProv.lastSelf.ReplicationMode != ReplicationModeLogical {
		t.Fatalf("expected ArchCandidates called with amd64/logical self, got called=%v self=%+v", candProv.called, candProv.lastSelf)
	}
	if sup.Status().Role != RolePrimary || sup.Status().Epoch != 2 {
		t.Fatalf("expected sql-evo promoted to primary epoch 2, got %+v", sup.Status())
	}
}

func TestCrossArchWithoutLogicalControllerFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	cfg := baseTestConfig("sql-amd", "10.0.0.57:5432")
	cfg.Arch = "amd64"

	_, _, _ = store.Create(ctx, cfg.LeaseKey, lease.WriterLease{
		Key: cfg.LeaseKey, Node: "sql-arm", Addr: "10.0.0.19:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
		Payload: EncodeLeasePayload("arm64"),
	})
	pg := newMockSQL(false, "0/0")
	proc := &mockProcessController{}
	sup, err := NewSupervisor(cfg, store, pg, proc, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	err = sup.ReconcileOnce(ctx)
	if !errors.Is(err, ErrLogicalReplicationRequired) {
		t.Fatalf("expected fail-closed ErrLogicalReplicationRequired when LogicalRepl is nil, got %v", err)
	}
	if proc.standbySignal || proc.rewindCalls != 0 || proc.primaryConnInfo != "" {
		t.Fatalf("CROSS-ARCH VIOLATION: physical standby configured despite nil LogicalRepl")
	}
}

func TestReverseCrossArchPromotionAmd64PrimaryToArm64LogicalStandby(t *testing.T) {
	ctx := context.Background()
	store := lease.NewMemoryStore("quasar-1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// Initial amd64 primary.
	cfgAmd := baseTestConfig("sql-evo", "10.0.0.57:5432")
	cfgAmd.Arch = "amd64"
	pgAmd := newMockSQL(false, "0/0")
	procAmd := &mockProcessController{}
	lrAmd := newMockLogicalRepl(cfgAmd, []string{"postgres", "hanzo"})
	supAmd, err := NewSupervisor(cfgAmd, store, pgAmd, procAmd, SupervisorOptions{
		LogicalRepl: lrAmd,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor amd: %v", err)
	}
	if err := supAmd.ReconcileOnce(ctx); err != nil {
		t.Fatalf("bootstrap amd64 primary: %v", err)
	}

	// arm64 logical standby following amd64 primary.
	cfgArm := baseTestConfig("sql-dgx", "10.0.0.19:5432")
	cfgArm.Arch = "arm64"
	pgArm := newMockSQL(false, "0/0")
	procArm := &mockProcessController{}
	lrArm := newMockLogicalRepl(cfgArm, []string{"postgres", "hanzo"})
	lrArm.appliedLSN = "0/60000000"
	supArm, err := NewSupervisor(cfgArm, store, pgArm, procArm, SupervisorOptions{
		LogicalRepl: lrArm,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor arm: %v", err)
	}
	if err := supArm.ReconcileOnce(ctx); err != nil {
		t.Fatalf("arm64 enter logical standby: %v", err)
	}
	if supArm.Status().Role != RoleLogicalStandby || procArm.standbySignal {
		t.Fatalf("expected arm64 in logical standby without standby.signal, got %+v", supArm.Status())
	}

	// Expire amd64 lease -> arm64 logical standby promotes.
	now = now.Add(40 * time.Second)
	if err := supArm.ReconcileOnce(ctx); err != nil {
		t.Fatalf("arm64 logical promote: %v", err)
	}
	if st := supArm.Status(); st.Role != RolePrimary || !st.WriteAuthorized || st.Arch != "arm64" {
		t.Fatalf("expected arm64 promoted primary, got %+v", st)
	}
	if lrArm.promoteCalls != 1 || procArm.promoteCalls != 0 {
		t.Fatalf("expected logical promote=1, physical promote=0, got %d/%d", lrArm.promoteCalls, procArm.promoteCalls)
	}

	// Former amd64 primary flips directly to logical standby without pg_rewind!
	if err := supAmd.ReconcileOnce(ctx); err != nil {
		t.Fatalf("former amd64 primary flip to logical standby: %v", err)
	}
	if st := supAmd.Status(); st.Role != RoleLogicalStandby || st.FollowingPrimary != "sql-dgx" || procAmd.rewindCalls != 0 || procAmd.standbySignal {
		t.Fatalf("expected former amd64 primary in logical standby following sql-dgx with zero rewind, got %+v rewind=%d signal=%v",
			st, procAmd.rewindCalls, procAmd.standbySignal)
	}
}
