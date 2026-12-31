// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
)

func TestSubscriberSlotsAreDistinctOnOnePublisher(t *testing.T) {
	long := strings.Repeat("a", 61)
	first := logicalSlotName("hanzo_lr", "app", "subscriber-a")
	if first != logicalSlotName("hanzo_lr", "app", "subscriber-a") {
		t.Fatal("reconnect changed replication slot")
	}
	seen := map[string]bool{first: true}
	for _, slot := range []string{
		logicalSlotName("hanzo_lr", "app", "subscriber-b"),
		logicalSlotName("other", "app", "subscriber-a"),
		logicalSlotName("hanzo_lr", "App", "subscriber-a"),
		logicalSlotName("hanzo_lr", "a-b", "subscriber-a"),
		logicalSlotName("hanzo_lr", "a_b", "subscriber-a"),
		logicalSlotName("hanzo_lr", long+"x", "subscriber-a"),
		logicalSlotName("hanzo_lr", long+"y", "subscriber-a"),
	} {
		if seen[slot] || len(slot) > 63 || ValidatePGIdentifier(slot) != nil {
			t.Fatalf("invalid or duplicate slot %q", slot)
		}
		seen[slot] = true
	}
}

func TestDurableProgressUsesSlowestDatabase(t *testing.T) {
	row := func(db, applied string, gap int64) logicalProgress {
		return logicalProgress{db, logicalSubscriptionName("lr", db), applied, gap}
	}
	slow, fast := row("a", "0/FF", 32), row("b", "1/0", 0)
	ok := summarizeProgress("lr", []logicalProgress{slow, fast})
	if ok.AppliedLSN != slow.applied || ok.LagBytes != 32 || ok.ActiveSubscriptions != 2 {
		t.Fatalf("fast receiver hid slow origin: %+v", ok)
	}
	for _, rows := range [][]logicalProgress{
		nil, {slow, slow}, {row("a", "0/0", 0), fast}, {row("a", "", 0), fast},
		{row("a", "invalid", 0), fast}, {row("a", "0/FF", -1), fast},
		{{"a", "lrx_a", "0/1", 0}, fast}, {slow, {database: "b"}},
	} {
		if st := summarizeProgress("lr", rows); st.AppliedLSN != "" || st.LagBytes != -1 {
			t.Fatalf("unknown progress reported as durable: %+v", st)
		}
	}
}

type logicalFixture struct {
	now   time.Time
	store *lease.MemoryStore
	sql   *mockSQLExecutor
	lr    *mockLogicalReplController
	sup   *Supervisor
}

func follower(t *testing.T) *logicalFixture {
	t.Helper()
	cfg := baseTestConfig("subscriber", "127.0.0.1:5544")
	cfg.Arch = "amd64"
	f := &logicalFixture{
		now:   time.Unix(1_700_000_000, 0).UTC(),
		store: lease.NewMemoryStore("quorum"),
		sql:   newMockSQL(false, "0/0"),
		lr:    newMockLogicalRepl(cfg, []string{"a", "b"}),
	}
	ok, _, err := f.store.Create(t.Context(), cfg.LeaseKey, lease.WriterLease{
		Key: cfg.LeaseKey, Node: "publisher", Addr: "127.0.0.1:5543",
		Epoch: 7, TTLSec: 30, UpdatedAt: f.now, ExpiresAt: f.now.Add(30 * time.Second),
		Payload: EncodeLeasePayload("arm64"),
	})
	if err != nil || !ok {
		t.Fatalf("seed lease: %v", err)
	}
	f.sup, err = NewSupervisor(cfg, f.store, f.sql, &mockProcessController{}, SupervisorOptions{
		LogicalRepl: f.lr,
		Now:         func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.sup.ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := f.sup.Status(); st.Role != RoleLogicalStandby || st.ReplayLSN == "" || st.WriteAuthorized {
		t.Fatalf("not following: %+v", st)
	}
	return f
}

func TestIncompleteReplayCannotClaimAnExpiredLease(t *testing.T) {
	for name, fault := range map[string]func(*logicalFixture){
		"no origin":       func(f *logicalFixture) { f.lr.appliedLSN = "" },
		"zero origin":     func(f *logicalFixture) { f.lr.appliedLSN = "0/0" },
		"malformed":       func(f *logicalFixture) { f.lr.appliedLSN = "lsn" },
		"unknown lag":     func(f *logicalFixture) { f.lr.lagBytes = -1 },
		"behind":          func(f *logicalFixture) { f.lr.lagBytes = 1 },
		"missing worker":  func(f *logicalFixture) { f.lr.activeSubs-- },
		"changed set":     func(f *logicalFixture) { f.lr.subDatabases = []string{"a", "c"} },
		"unknown history": func(f *logicalFixture) { f.sql.timelineID = 0 },
		"stats failed":    func(f *logicalFixture) { f.lr.progressErr = context.DeadlineExceeded },
		"sequence failed": func(f *logicalFixture) { f.lr.refreshErr = context.DeadlineExceeded },
		"table copying":   func(f *logicalFixture) { f.lr.checkErr = errors.New("copy") },
	} {
		t.Run(name, func(t *testing.T) {
			f := follower(t)
			fault(f)
			f.now = f.now.Add(30 * time.Second)
			if err := f.sup.ReconcileOnce(t.Context()); err == nil {
				t.Fatal("missing promotion refusal")
			}
			rec, err := f.store.Get(t.Context(), f.sup.cfg.LeaseKey)
			if err != nil || rec.Lease.Node != "publisher" || rec.Lease.Epoch != 7 || rec.ModRev != 1 ||
				f.lr.promoteCalls != 0 || f.sup.Status().WriteAuthorized {
				t.Fatalf("unsafe takeover: %+v, %v", rec, err)
			}
		})
	}
}

func TestLostProgressInvalidatesPreviousObservation(t *testing.T) {
	f := follower(t)
	f.lr.progressErr = context.DeadlineExceeded
	if err := f.sup.ReconcileOnce(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost stats error: %v", err)
	}
	if st := f.sup.Status(); st.LogicalLagBytes != -1 || st.LogicalSubscriptions != 0 || st.ReplayLSN != "" {
		t.Fatalf("stale progress: %+v", st)
	}
}

func TestSequenceRefreshResumesWithoutResettingCopy(t *testing.T) {
	f := follower(t)
	f.now = f.now.Add(31 * time.Second)
	f.lr.checkErr = errors.New("copy")
	for range 2 {
		if err := f.sup.ReconcileOnce(t.Context()); err == nil {
			t.Fatal("promoted during copy")
		}
	}
	f.lr.checkErr = nil
	if err := f.sup.ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.lr.refreshSeqCalls != 2 || f.lr.promoteCalls != 1 || !f.sup.Status().WriteAuthorized {
		t.Fatalf("refreshes=%d promotions=%d", f.lr.refreshSeqCalls, f.lr.promoteCalls)
	}
}

func TestFailedDetachNeverAuthorizesTheNextTick(t *testing.T) {
	f := follower(t)
	f.now = f.now.Add(31 * time.Second)
	f.lr.promoteErr = errors.New("detach failed")
	for range 2 {
		if err := f.sup.ReconcileOnce(t.Context()); err == nil || f.sup.Status().WriteAuthorized {
			t.Fatalf("unsafe recovery: %v, %+v", err, f.sup.Status())
		}
	}
}

type lateStore struct {
	lease.Store
	after func(*lease.Record)
}

func (s lateStore) CompareAndSwap(ctx context.Context, key string, rev int64, next lease.WriterLease) (bool, lease.Record, error) {
	ok, rec, err := s.Store.CompareAndSwap(ctx, key, rev, next)
	s.after(&rec)
	return ok, rec, err
}

func TestLateOrMismatchedReceiptsCannotPromote(t *testing.T) {
	for _, change := range []func(*logicalFixture, *lease.Record){
		func(f *logicalFixture, r *lease.Record) { f.now = r.Lease.ExpiresAt },
		func(_ *logicalFixture, r *lease.Record) { r.Exists = false },
		func(_ *logicalFixture, r *lease.Record) { r.Lease.Node = "other" },
		func(_ *logicalFixture, r *lease.Record) { r.ModRev-- },
		func(_ *logicalFixture, r *lease.Record) { r.Lease.Epoch++ },
		func(_ *logicalFixture, r *lease.Record) { r.Lease.ExpiresAt = r.Lease.ExpiresAt.Add(time.Second) },
	} {
		f := follower(t)
		f.now = f.now.Add(31 * time.Second)
		f.sup.store = lateStore{f.store, func(r *lease.Record) { change(f, r) }}
		if err := f.sup.ReconcileOnce(t.Context()); err == nil || f.lr.promoteCalls != 0 || f.sup.Status().WriteAuthorized {
			t.Fatalf("invalid grant accepted: %v", err)
		}
	}
}
