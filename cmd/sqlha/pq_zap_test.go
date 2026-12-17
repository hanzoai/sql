// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
	"zap-proto.io/go/transport"
)

type testPKI struct {
	caCertPath     string
	serverCertPath string
	serverKeyPath  string
	clientCertPath string
	clientKeyPath  string
	rootPool       *x509.CertPool
	serverCert     tls.Certificate
	clientCert     tls.Certificate
}

func generateTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-sql-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caCertPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caCertPath, caCertPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		t.Fatalf("append CA cert to pool")
	}

	writeLeaf := func(name string, serial int64, extUsage x509.ExtKeyUsage) (string, string, tls.Certificate) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", name, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", name, err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal %s key: %v", name, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

		cp := filepath.Join(dir, name+".crt")
		kp := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
			t.Fatalf("write %s.crt: %v", name, err)
		}
		if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
			t.Fatalf("write %s.key: %v", name, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load %s keypair: %v", name, err)
		}
		return cp, kp, pair
	}

	serverCertPath, serverKeyPath, serverCert := writeLeaf("server", 2, x509.ExtKeyUsageServerAuth)
	clientCertPath, clientKeyPath, clientCert := writeLeaf("client", 3, x509.ExtKeyUsageClientAuth)

	return testPKI{
		caCertPath:     caCertPath,
		serverCertPath: serverCertPath,
		serverKeyPath:  serverKeyPath,
		clientCertPath: clientCertPath,
		clientKeyPath:  clientKeyPath,
		rootPool:       pool,
		serverCert:     serverCert,
		clientCert:     clientCert,
	}
}

// startLoopbackZAPEchoBackend starts a minimal TCP loopback server simulating
// zap_fdw on 127.0.0.1:0, echoing length-prefixed [uint32 BE len][payload] frames.
func startLoopbackZAPEchoBackend(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var hdr [4]byte
				for {
					if _, err := io.ReadFull(conn, hdr[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(hdr[:])
					buf := make([]byte, n)
					if _, err := io.ReadFull(conn, buf); err != nil {
						return
					}
					if _, err := conn.Write(hdr[:]); err != nil {
						return
					}
					if _, err := conn.Write(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func roundTripZAPFrame(conn net.Conn, payload []byte) ([]byte, error) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func TestPQZAPConfigFailFastWithoutTLS(t *testing.T) {
	env := map[string]string{
		"SQL_NODE_ID":          "sql-0",
		"SQL_ADVERTISE_ADDR":   "10.0.0.10:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
		"SQL_ZAP_PQ_LISTEN":    "127.0.0.1:9651",
	}
	if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected fail-closed ErrInvalidConfig when SQL_ZAP_PQ_LISTEN set without TLS cert/key, got %v", err)
	}

	// NewPQZAPProxy also rejects missing TLSConfig or missing certificate.
	store := lease.NewMemoryStore("quasar-1")
	sup, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, newMockSQL(false, "0/0"), &mockProcessController{}, SupervisorOptions{})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if _, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:  "127.0.0.1:0",
		BackendAddr: "127.0.0.1:9652",
		TLSConfig:   &tls.Config{},
		Authorizer:  sup,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected NewPQZAPProxy to reject empty TLSConfig, got %v", err)
	}
}

func TestPQZAPProxyPrimaryPositiveAndGracefulDrain(t *testing.T) {
	ctx := context.Background()
	pki := generateTestPKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t)
	defer stopBackend()

	// Real Supervisor bootstrapped to RolePrimary + WriteAuthorized=true.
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
		t.Fatalf("ReconcileOnce primary bootstrap: %v", err)
	}
	if st := sup.Status(); st.Role != RolePrimary || !st.WriteAuthorized {
		t.Fatalf("expected primary+WriteAuthorized, got %+v", st)
	}

	env := map[string]string{
		"SQL_NODE_ID":          "sql-0",
		"SQL_ADVERTISE_ADDR":   "10.0.0.10:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
		"SQL_ZAP_PQ_LISTEN":    "127.0.0.1:0",
		"SQL_ZAP_BACKEND_ADDR": backendAddr,
		"SQL_ZAP_TLS_CERT":     pki.serverCertPath,
		"SQL_ZAP_TLS_KEY":      pki.serverKeyPath,
		"SQL_ZAP_TLS_CA":       pki.caCertPath,
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if !cfg.ZAPRequireClientCert {
		t.Fatalf("expected ZAPRequireClientCert=true when SQL_ZAP_TLS_CA is provided")
	}
	serverTLS, err := BuildZAPServerTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildZAPServerTLSConfig: %v", err)
	}

	proxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:  "127.0.0.1:0",
		BackendAddr: backendAddr,
		TLSConfig:   serverTLS,
		Authorizer:  sup,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy: %v", err)
	}
	proxy.Start()

	// Positive PQ mTLS client using transport.PQTLSConfig.
	clientTLS := transport.PQTLSConfig(&tls.Config{
		ServerName:   "localhost",
		RootCAs:      pki.rootPool,
		Certificates: []tls.Certificate{pki.clientCert},
	})
	conn, err := tls.Dial("tcp", proxy.Addr().String(), clientTLS)
	if err != nil {
		t.Fatalf("PQ TLS dial failed: %v", err)
	}

	st := conn.ConnectionState()
	if err := transport.VerifyPQTLSState(&st); err != nil {
		_ = conn.Close()
		t.Fatalf("VerifyPQTLSState failed: %v", err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		_ = conn.Close()
		t.Fatalf("expected TLS 1.3 + X25519MLKEM768, got version=0x%04x curve=%v", st.Version, st.CurveID)
	}

	// Round-trip ZAP frame payload cleanly through proxy to loopback backend.
	want := []byte("ZAP\x00/query:{\"sql\":\"SELECT 1\"}")
	got, err := roundTripZAPFrame(conn, want)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("roundTripZAPFrame: %v", err)
	}
	if !bytes.Equal(got, want) {
		_ = conn.Close()
		t.Fatalf("payload mismatch: got %q, want %q", got, want)
	}

	// Verify mTLS rejects PQ client without client certificate.
	noCertTLS := transport.PQTLSConfig(&tls.Config{
		ServerName: "localhost",
		RootCAs:    pki.rootPool,
	})
	if badConn, derr := tls.Dial("tcp", proxy.Addr().String(), noCertTLS); derr == nil {
		// In TLS 1.3, server alert for missing client cert arrives on first read.
		_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, rerr := roundTripZAPFrame(badConn, want); rerr == nil {
			_ = badConn.Close()
			t.Fatalf("expected mTLS proxy to reject PQ client without client certificate")
		}
		_ = badConn.Close()
	}

	// Graceful drain: close client while Shutdown is waiting -> Shutdown succeeds cleanly.
	shutDone := make(chan error, 1)
	go func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutDone <- proxy.Shutdown(shutCtx)
	}()
	time.Sleep(50 * time.Millisecond)
	_ = conn.Close()

	if err := <-shutDone; err != nil {
		t.Fatalf("expected graceful Shutdown without error, got %v", err)
	}
}

func TestPQZAPProxyRejectsClassicalOnlyClients(t *testing.T) {
	ctx := context.Background()
	pki := generateTestPKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t)
	defer stopBackend()

	store := lease.NewMemoryStore("quasar-1")
	sup, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store, newMockSQL(false, "0/0"), &mockProcessController{}, SupervisorOptions{})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}

	proxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:  "127.0.0.1:0",
		BackendAddr: backendAddr,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
		},
		Authorizer: sup,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy: %v", err)
	}
	proxy.Start()
	defer proxy.Close()

	cases := []struct {
		name   string
		curves []tls.CurveID
	}{
		{name: "X25519-only", curves: []tls.CurveID{tls.X25519}},
		{name: "P256-only", curves: []tls.CurveID{tls.CurveP256}},
		{name: "X25519+P256", curves: []tls.CurveID{tls.X25519, tls.CurveP256}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			classicalCfg := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				ServerName:       "localhost",
				RootCAs:          pki.rootPool,
				CurvePreferences: tc.curves,
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", proxy.Addr().String(), classicalCfg)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("SECURITY VIOLATION: classical-only client (%s) was accepted by PQ ZAP listener", tc.name)
			}
		})
	}
}

func TestPQZAPProxyRejectsStandbyAndDemotedSupervisor(t *testing.T) {
	ctx := context.Background()
	pki := generateTestPKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t)
	defer stopBackend()

	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	store := lease.NewMemoryStore("quasar-1")

	// 1. Standby supervisor (sql-0 holds active lease, sql-1 is standby with WriteAuthorized=false).
	_, _, err := store.Create(ctx, "/hanzo/ha/pg/writer", lease.WriterLease{
		Key: "/hanzo/ha/pg/writer", Node: "sql-0", Addr: "10.0.0.10:5432",
		Epoch: 1, TTLSec: 30, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("seed lease: %v", err)
	}

	standbySup, err := NewSupervisor(baseTestConfig("sql-1", "10.0.0.11:5432"), store, newMockSQL(true, "0/1000"), &mockProcessController{}, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor standby: %v", err)
	}
	if err := standbySup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("standby ReconcileOnce: %v", err)
	}
	if st := standbySup.Status(); st.Role != RoleStandby || st.WriteAuthorized {
		t.Fatalf("expected RoleStandby WriteAuthorized=false, got %+v", st)
	}

	standbyProxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:         "127.0.0.1:0",
		BackendAddr:        backendAddr,
		TLSConfig:          &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
		Authorizer:         standbySup,
		FenceCheckInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy standby: %v", err)
	}
	standbyProxy.Start()
	defer standbyProxy.Close()

	pqClientTLS := transport.PQTLSConfig(&tls.Config{
		ServerName: "localhost",
		RootCAs:    pki.rootPool,
	})
	if conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", standbyProxy.Addr().String(), pqClientTLS); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, rerr := roundTripZAPFrame(conn, []byte("should-fail")); rerr == nil {
			_ = conn.Close()
			t.Fatalf("FENCING VIOLATION: standby SQL node served ZAP traffic")
		}
		_ = conn.Close()
	}

	// 2. Primary supervisor that gets demoted on Quasar quorum loss:
	//    - Active PQ connection is severed immediately
	//    - New PQ connections are refused fail-closed.
	store2 := lease.NewMemoryStore("quasar-2")
	primarySup, err := NewSupervisor(baseTestConfig("sql-0", "10.0.0.10:5432"), store2, newMockSQL(false, "0/0"), &mockProcessController{}, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor primary: %v", err)
	}
	if err := primarySup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("primary ReconcileOnce: %v", err)
	}

	primaryProxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:         "127.0.0.1:0",
		BackendAddr:        backendAddr,
		TLSConfig:          &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
		Authorizer:         primarySup,
		FenceCheckInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy primary: %v", err)
	}
	primaryProxy.Start()
	defer primaryProxy.Close()

	activeConn, err := tls.Dial("tcp", primaryProxy.Addr().String(), pqClientTLS)
	if err != nil {
		t.Fatalf("dial primary PQ ZAP: %v", err)
	}
	defer activeConn.Close()
	if _, err := roundTripZAPFrame(activeConn, []byte("before-demotion")); err != nil {
		t.Fatalf("round-trip before demotion: %v", err)
	}

	// Trigger quorum loss -> fail-closed demotion (RoleDemoted, WriteAuthorized=false).
	store2.SetAvailable(false)
	if err := primarySup.ReconcileOnce(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on partition, got %v", err)
	}
	if st := primarySup.Status(); st.Role != RoleDemoted || st.WriteAuthorized {
		t.Fatalf("expected RoleDemoted WriteAuthorized=false, got %+v", st)
	}

	// Existing connection MUST be terminated by fence watcher.
	_ = activeConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := activeConn.Read(b[:]); err == nil {
		t.Fatalf("FENCING VIOLATION: existing ZAP connection remained open after demotion")
	}

	// New PQ connection MUST be refused while demoted.
	if conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", primaryProxy.Addr().String(), pqClientTLS); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, rerr := roundTripZAPFrame(conn, []byte("after-demotion")); rerr == nil {
			_ = conn.Close()
			t.Fatalf("FENCING VIOLATION: demoted SQL node served ZAP traffic")
		}
		_ = conn.Close()
	}
}
