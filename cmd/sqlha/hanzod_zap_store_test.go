// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
	"zap-proto.io/go/transport"
)

func encodeTestZAPLeaseResp(ok, exists bool, errCode uint8, modRev int64, val []byte, errMsg string) []byte {
	out := make([]byte, 1+1+1+8+4+len(val)+2+len(errMsg))
	if ok {
		out[0] = 1
	}
	if exists {
		out[1] = 1
	}
	out[2] = errCode
	binary.LittleEndian.PutUint64(out[3:11], uint64(modRev))
	binary.LittleEndian.PutUint32(out[11:15], uint32(len(val)))
	pos := 15
	copy(out[pos:pos+len(val)], val)
	pos += len(val)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(errMsg)))
	pos += 2
	copy(out[pos:], errMsg)
	return out
}

func startFakePurePQZAPLeaseServer(t *testing.T, srvTLS *tls.Config) (string, *atomic.Int32, func(), func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	var accepts atomic.Int32
	var mu sync.Mutex
	var activeConns []net.Conn
	type rec struct {
		rev int64
		val []byte
	}
	store := map[string]rec{}
	var rev int64

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			mu.Lock()
			activeConns = append(activeConns, c)
			mu.Unlock()
			go func(conn net.Conn) {
				defer conn.Close()
				hs, err := zapReadLEFrame(conn)
				if err != nil {
					return
				}
				if _, ok := zapDecodeNodeIDHandshake(hs); !ok {
					return
				}
				if err := zapWriteLEFrame(conn, zapEncodeNodeIDHandshake("fake-hanzod")); err != nil {
					return
				}
				for {
					frame, err := zapReadLEFrame(conn)
					if err != nil {
						return
					}
					corrID, flag, inner, ok := zapUnwrapCorrelated(frame)
					if !ok || flag != zapReqFlagReq {
						return
					}
					op, pay, ok := zapDecodeRaw(inner)
					if !ok {
						return
					}
					var respOp uint16
					var respPay []byte
					mu.Lock()
					switch op {
					case zapOpLeaseGet:
						respOp = zapOpLeaseGetResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						if r, ok := store[key]; ok {
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, r.rev, r.val, "")
						} else {
							respPay = encodeTestZAPLeaseResp(true, false, zapLeaseErrOK, 0, nil, "")
						}
					case zapOpLeaseCreate:
						respOp = zapOpLeaseCreateResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						pos := 2 + klen
						slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
						pos += 2 + slen
						vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
						pos += 4
						val := append([]byte(nil), pay[pos:pos+vlen]...)
						if cur, exists := store[key]; exists {
							respPay = encodeTestZAPLeaseResp(false, true, zapLeaseErrConflict, cur.rev, cur.val, "exists")
						} else {
							rev++
							store[key] = rec{rev: rev, val: val}
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
						}
					case zapOpLeaseCAS:
						respOp = zapOpLeaseCASResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						pos := 2 + klen
						expRev := int64(binary.LittleEndian.Uint64(pay[pos : pos+8]))
						pos += 8
						slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
						pos += 2 + slen
						vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
						pos += 4
						val := append([]byte(nil), pay[pos:pos+vlen]...)
						cur, exists := store[key]
						if !exists || cur.rev != expRev {
							respPay = encodeTestZAPLeaseResp(false, exists, zapLeaseErrConflict, cur.rev, cur.val, "conflict")
						} else {
							rev++
							store[key] = rec{rev: rev, val: val}
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
						}
					}
					mu.Unlock()
					out := zapWrapCorrelated(corrID, zapReqFlagResp, zapEncodeRaw(respOp, respPay))
					if err := zapWriteLEFrame(conn, out); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	dropAll := func() {
		mu.Lock()
		for _, c := range activeConns {
			_ = c.Close()
		}
		activeConns = nil
		mu.Unlock()
	}
	stop := func() {
		_ = ln.Close()
		dropAll()
	}
	return ln.Addr().String(), &accepts, dropAll, stop
}

func TestNormalizeZAPEndpoint(t *testing.T) {
	valid := map[string]string{
		"127.0.0.1:9182":              "127.0.0.1:9182",
		"zap+pq://10.0.0.19:9182":     "10.0.0.19:9182",
		"zap+purepq://10.0.0.19:9182": "10.0.0.19:9182",
		"10.0.0.19":                   "10.0.0.19:9182",
		"[::1]:9182":                  "[::1]:9182",
		"zap+pq://[::1]:9182":         "[::1]:9182",
		"zap+pq://127.0.0.1:9182/":    "127.0.0.1:9182",
	}
	for in, want := range valid {
		got, err := normalizeZAPEndpoint(in)
		if err != nil || got != want {
			t.Errorf("normalizeZAPEndpoint(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	rejected := []struct {
		in   string
		want error
	}{
		{"http://127.0.0.1:9182", ErrHAHTTPForbidden},
		{"https://10.0.0.19:9182", ErrHAHTTPForbidden},
		{"https://10.0.0.19:2379/v1/ha", ErrHAHTTPForbidden},
		{"zap://127.0.0.1:9182", ErrHAPlainZAPForbidden},
		{"127.0.0.1:2379", ErrHALegacyPortForbidden},
		{"zap+pq://127.0.0.1:2379", ErrHALegacyPortForbidden},
		{"10.0.0.19:9183", ErrHALegacyPortForbidden},
		{"zap+pq://10.0.0.19:9183", ErrHALegacyPortForbidden},
		{"grpc://127.0.0.1:9182", ErrInvalidConfig},
	}
	for _, tc := range rejected {
		got, err := normalizeZAPEndpoint(tc.in)
		if !errors.Is(err, tc.want) {
			t.Errorf("normalizeZAPEndpoint(%q) = (%q, %v), want error %v", tc.in, got, err, tc.want)
		}
	}
}

func TestHanzodZAPStorePersistentPoolReconnectAndSupervisor(t *testing.T) {
	pki := generateMLDSA65PKI(t)
	srvBase := &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.rootPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	if err := enforceFleetIdentity(srvBase, true); err != nil {
		t.Fatalf("enforceFleetIdentity(server): %v", err)
	}
	srvTLS := transport.PurePQTLSConfig(srvBase)

	cliTLS := &tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.rootPool,
		ServerName:   "localhost",
	}

	addr, accepts, dropAll, stop := startFakePurePQZAPLeaseServer(t, srvTLS)
	defer stop()

	st, err := NewHanzodZAPStore(HanzodZAPStoreConfig{
		Endpoints:  []string{"zap+pq://" + addr},
		Service:    "sql",
		NodeID:     "sql-0",
		TLSConfig:  cliTLS,
		RequirePQ:  true,
		PurePQ:     true,
		RPCTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHanzodZAPStore: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Run full SQL Supervisor election, renewal, and CAS conflict check over Pure-PQ binary ZAP.
	cfg := baseTestConfig("sql-0", "sql-0.sql:5432")
	cfg.HAEndpoints = []string{"zap+pq://" + addr}
	sup, err := NewSupervisor(cfg, st, newMockSQL(false, "0/0"), &mockProcessController{}, SupervisorOptions{Now: clock})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial ReconcileOnce over Pure-PQ ZAP: %v", err)
	}
	if stSnap := sup.Status(); stSnap.Role != RolePrimary || !stSnap.WriteAuthorized || stSnap.Epoch != 1 {
		t.Fatalf("expected primary epoch 1 over Pure-PQ ZAP, got %+v", stSnap)
	}

	now = now.Add(5 * time.Second)
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("renewal ReconcileOnce over Pure-PQ ZAP: %v", err)
	}

	// All RPCs MUST have reused ONE persistent Pure-PQ mTLS 1.3 ZAP connection.
	if n := accepts.Load(); n != 1 {
		t.Fatalf("expected exactly 1 persistent Pure-PQ ZAP connection, got %d accepts", n)
	}

	// Simulate peer disconnect -> next RPC transparently reconnects once.
	dropAll()
	time.Sleep(20 * time.Millisecond)

	rec, err := st.Get(ctx, cfg.LeaseKey)
	if err != nil || !rec.Exists || rec.Lease.Node != "sql-0" {
		t.Fatalf("Get after reconnect: rec=%+v err=%v", rec, err)
	}
	if n := accepts.Load(); n != 2 {
		t.Fatalf("expected exactly 2 accepts after single transparent reconnect, got %d", n)
	}

	// Verify CAS conflict returns ok=false with latest record.
	ok, latest, err := st.CompareAndSwap(ctx, cfg.LeaseKey, rec.ModRev+99, lease.WriterLease{
		Key:   cfg.LeaseKey,
		Node:  "sql-1",
		Addr:  "sql-1.sql:5432",
		Epoch: 2,
	})
	if err != nil || ok || !latest.Exists || latest.ModRev != rec.ModRev {
		t.Fatalf("expected CAS conflict ok=false latest.ModRev=%d, got ok=%v latest=%+v err=%v", rec.ModRev, ok, latest, err)
	}

	// Verify fail-closed rejection when TLSConfig is nil.
	if _, err := NewHanzodZAPStore(HanzodZAPStoreConfig{
		Endpoints: []string{"zap+pq://" + addr},
		RequirePQ: true,
		PurePQ:    true,
	}); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired without TLSConfig, got %v", err)
	}

	// Verify fail-closed rejection on http(s)://, plaintext zap://, and legacy :2379/:9183.
	for _, tc := range []struct {
		ep   string
		want error
	}{
		{"http://" + addr, ErrHAHTTPForbidden},
		{"https://" + addr, ErrHAHTTPForbidden},
		{"zap://" + addr, ErrHAPlainZAPForbidden},
		{"127.0.0.1:2379", ErrHALegacyPortForbidden},
		{"127.0.0.1:9183", ErrHALegacyPortForbidden},
	} {
		if _, err := NewHanzodZAPStore(HanzodZAPStoreConfig{
			Endpoints: []string{tc.ep},
			TLSConfig: cliTLS,
			RequirePQ: true,
			PurePQ:    true,
		}); !errors.Is(err, tc.want) {
			t.Fatalf("NewHanzodZAPStore(%q) = %v, want %v", tc.ep, err, tc.want)
		}
	}
}

func TestHanzodZAPStoreLeaseArchWireInterop(t *testing.T) {
	// 1. Payload-carrying lease emits both payload and top-level "arch" for hanzod interop.
	wl := lease.WriterLease{
		Key:     "/hanzo/ha/pg/writer",
		Node:    "sql-dgx",
		Addr:    "10.0.0.19:5432",
		Epoch:   3,
		Payload: EncodeLeasePayload("aarch64"),
	}
	raw, err := encodeZAPLeaseValue(wl)
	if err != nil {
		t.Fatalf("encodeZAPLeaseValue: %v", err)
	}
	if !strings.Contains(string(raw), `"arch":"arm64"`) {
		t.Fatalf("expected top-level arch=arm64 in wire JSON, got %s", string(raw))
	}
	rec, err := decodeZAPLeaseRecord(zapLeaseWireResp{OK: true, Exists: true, ModRev: 7, Value: raw})
	if err != nil {
		t.Fatalf("decodeZAPLeaseRecord: %v", err)
	}
	if got := LeaseArch(rec.Lease); got != "arm64" {
		t.Fatalf("expected decoded LeaseArch=arm64, got %q", got)
	}

	// 2. Legacy/hanzod wire JSON carrying ONLY top-level "arch" bridges into WriterLease.Payload.
	hanzodJSON := []byte(`{"key":"/hanzo/ha/pg/writer","node":"evo","addr":"10.0.0.57:5432","arch":"x86_64","epoch":4}`)
	rec2, err := decodeZAPLeaseRecord(zapLeaseWireResp{OK: true, Exists: true, ModRev: 8, Value: hanzodJSON})
	if err != nil {
		t.Fatalf("decodeZAPLeaseRecord(hanzod): %v", err)
	}
	if got := LeaseArch(rec2.Lease); got != "amd64" {
		t.Fatalf("expected bridged LeaseArch=amd64 from hanzod top-level arch, got %q", got)
	}
}
