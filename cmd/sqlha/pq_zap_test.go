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
	"crypto/mldsa"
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

// startLoopbackZAPEchoBackend starts a strict mTLS loopback server simulating
// zap_fdw on 127.0.0.1:0, echoing length-prefixed [uint32 BE len][payload] frames.
func startLoopbackZAPEchoBackend(t *testing.T, pki testMLDSA65PKI) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", transport.PurePQTLSConfig(&tls.Config{Certificates: []tls.Certificate{pki.serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.rootPool}))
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
	pki := generateMLDSA65PKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t, pki)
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
		"SQL_NODE_ID":              "sql-0",
		"SQL_ADVERTISE_ADDR":       "10.0.0.10:5432",
		"SQL_USER":                 "hanzo",
		"SQL_REPLICATION_USER":     "replicator",
		"SQL_HA_TLS_CA":            pki.caCertPath,
		"SQL_HA_TLS_CERT":          pki.clientCertPath,
		"SQL_HA_TLS_KEY":           pki.clientKeyPath,
		"SQL_ZAP_PQ_LISTEN":        "127.0.0.1:0",
		"SQL_ZAP_BACKEND_TLS_CERT": pki.clientCertPath, "SQL_ZAP_BACKEND_TLS_KEY": pki.clientKeyPath,
		"SQL_ZAP_BACKEND_ADDR": backendAddr,
		"SQL_ZAP_TLS_CERT":     pki.serverCertPath,
		"SQL_ZAP_TLS_KEY":      pki.serverKeyPath,
		"SQL_ZAP_TLS_CA":       pki.caCertPath,
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if !cfg.ZAPRequireClientCert || !cfg.ZAPPurePQ {
		t.Fatalf("expected unconditional Pure-PQ mTLS 1.3 defaults, got %+v", cfg)
	}
	serverTLS, err := BuildZAPServerTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildZAPServerTLSConfig: %v", err)
	}

	proxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig:        serverTLS,
		Authorizer:       sup,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy: %v", err)
	}
	proxy.Start()

	// Positive Pure-PQ mTLS 1.3 client (MLKEM1024 + ML-DSA-65).
	clientTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName:   "localhost",
		RootCAs:      pki.rootPool,
		Certificates: []tls.Certificate{pki.clientCert},
	})
	conn, err := tls.Dial("tcp", proxy.Addr().String(), clientTLS)
	if err != nil {
		t.Fatalf("Pure-PQ TLS dial failed: %v", err)
	}

	st := conn.ConnectionState()
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = conn.Close()
		t.Fatalf("VerifyPurePQTLSState failed: %v", err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 {
		_ = conn.Close()
		t.Fatalf("expected TLS 1.3 + MLKEM1024, got version=0x%04x curve=%v", st.Version, st.CurveID)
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

	// Verify mTLS rejects Pure-PQ client without client certificate.
	noCertTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName: "localhost",
		RootCAs:    pki.rootPool,
	})
	if badConn, derr := tls.Dial("tcp", proxy.Addr().String(), noCertTLS); derr == nil {
		// In TLS 1.3, server alert for missing client cert arrives on first read.
		_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, rerr := roundTripZAPFrame(badConn, want); rerr == nil {
			_ = badConn.Close()
			t.Fatalf("expected mTLS proxy to reject client without client certificate")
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
	pki := generateMLDSA65PKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t, pki)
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
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.rootPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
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
		{name: "Hybrid-X25519MLKEM768", curves: []tls.CurveID{tls.X25519MLKEM768}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			classicalCfg := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				ServerName:       "localhost",
				RootCAs:          pki.rootPool,
				Certificates:     []tls.Certificate{pki.clientCert},
				CurvePreferences: tc.curves,
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", proxy.Addr().String(), classicalCfg)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("SECURITY VIOLATION: non-MLKEM1024 client (%s) was accepted by Pure-PQ ZAP listener", tc.name)
			}
		})
	}
}

func TestPQZAPProxyRejectsStandbyAndDemotedSupervisor(t *testing.T) {
	ctx := context.Background()
	pki := generateMLDSA65PKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t, pki)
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
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.rootPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
		Authorizer:         standbySup,
		FenceCheckInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy standby: %v", err)
	}
	standbyProxy.Start()
	defer standbyProxy.Close()

	pqClientTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName:   "localhost",
		RootCAs:      pki.rootPool,
		Certificates: []tls.Certificate{pki.clientCert},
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
	//    - Active Pure-PQ connection is severed immediately
	//    - New Pure-PQ connections are refused fail-closed.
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
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.rootPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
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

type testMLDSA65PKI struct {
	caCertPath     string
	serverCertPath string
	serverKeyPath  string
	clientCertPath string
	clientKeyPath  string
	rootPool       *x509.CertPool
	caCert         *x509.Certificate
	caKey          *mldsa.PrivateKey
	serverCert     tls.Certificate
	clientCert     tls.Certificate
}

func generateMLDSA65PKI(t *testing.T) testMLDSA65PKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-sql-pure-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(ML-DSA-65 CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	writeLeaf := func(name string, serial int64, extUsage x509.ExtKeyUsage) (string, string, tls.Certificate) {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", name, err)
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
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", name, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey(%s): %v", name, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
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
			t.Fatalf("tls.X509KeyPair(%s): %v", name, err)
		}
		return cp, kp, pair
	}

	srvCertPath, srvKeyPath, srvCert := writeLeaf("server", 2, x509.ExtKeyUsageServerAuth)
	cliCertPath, cliKeyPath, cliCert := writeLeaf("client", 3, x509.ExtKeyUsageClientAuth)

	return testMLDSA65PKI{
		caCertPath:     caPath,
		serverCertPath: srvCertPath,
		serverKeyPath:  srvKeyPath,
		clientCertPath: cliCertPath,
		clientKeyPath:  cliKeyPath,
		rootPool:       pool,
		caCert:         caCert,
		caKey:          caKey,
		serverCert:     srvCert,
		clientCert:     cliCert,
	}
}

func TestPurePQ_MLKEM1024_MLDSA65_mTLS_ProxyAndHanzodZAP(t *testing.T) {
	ctx := context.Background()
	pki := generateMLDSA65PKI(t)
	ecdsaPKI := generateTestPKI(t)
	backendAddr, stopBackend := startLoopbackZAPEchoBackend(t, pki)
	defer stopBackend()

	// Real Supervisor bootstrapped to RolePrimary + WriteAuthorized=true.
	store := lease.NewMemoryStore("quasar-pure-pq")
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	sup, err := NewSupervisor(baseTestConfig("sql-pure-0", "10.0.0.10:5432"), store, newMockSQL(false, "0/0"), &mockProcessController{}, SupervisorOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce primary bootstrap: %v", err)
	}

	// 1. Auto-detect Pure-PQ on ML-DSA-65 certs (even without SQL_ZAP_PURE_PQ / SQL_HA_PURE_PQ set).
	env := map[string]string{
		"SQL_NODE_ID":              "sql-pure-0",
		"SQL_ADVERTISE_ADDR":       "10.0.0.10:5432",
		"SQL_USER":                 "hanzo",
		"SQL_REPLICATION_USER":     "replicator",
		"SQL_ZAP_PQ_LISTEN":        "127.0.0.1:0",
		"SQL_ZAP_BACKEND_TLS_CERT": pki.clientCertPath, "SQL_ZAP_BACKEND_TLS_KEY": pki.clientKeyPath,
		"SQL_ZAP_BACKEND_ADDR": backendAddr,
		"SQL_ZAP_TLS_CERT":     pki.serverCertPath,
		"SQL_ZAP_TLS_KEY":      pki.serverKeyPath,
		"SQL_ZAP_TLS_CA":       pki.caCertPath,
		"SQL_HA_TLS_CA":        pki.caCertPath,
		"SQL_HA_TLS_CERT":      pki.clientCertPath,
		"SQL_HA_TLS_KEY":       pki.clientKeyPath,
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv(ML-DSA auto): %v", err)
	}
	serverTLS, err := BuildZAPServerTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildZAPServerTLSConfig(ML-DSA auto): %v", err)
	}
	proxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig:        serverTLS,
		Authorizer:       sup,
	})
	if err != nil {
		t.Fatalf("NewPQZAPProxy(PurePQ): %v", err)
	}
	if !proxy.PurePQ() {
		t.Fatal("expected proxy.PurePQ() == true for ML-DSA-65 certs")
	}
	proxy.Start()
	defer proxy.Close()

	// 2. POSITIVE: Pure-PQ mTLS (TLS 1.3 + MLKEM1024 + ML-DSA-65) succeeds concurrently under -race.
	clientPureTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName:   "localhost",
		RootCAs:      pki.rootPool,
		Certificates: []tls.Certificate{pki.clientCert},
	})
	const concurrency = 4
	var wg sync.WaitGroup
	wg.Add(concurrency)
	for i := range concurrency {
		go func(idx int) {
			defer wg.Done()
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", proxy.Addr().String(), clientPureTLS)
			if err != nil {
				t.Errorf("worker %d: Pure-PQ mTLS dial failed: %v", idx, err)
				return
			}
			defer conn.Close()
			st := conn.ConnectionState()
			if err := transport.VerifyPurePQTLSState(&st); err != nil {
				t.Errorf("worker %d: VerifyPurePQTLSState failed: %v", idx, err)
				return
			}
			if st.Version != tls.VersionTLS13 || st.CurveID != tls.MLKEM1024 {
				t.Errorf("worker %d: got TLS 0x%x / %v, want TLS 1.3 + MLKEM1024", idx, st.Version, st.CurveID)
				return
			}
			if len(st.PeerCertificates) == 0 || st.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
				t.Errorf("worker %d: expected x509.MLDSA server cert", idx)
				return
			}
			want := []byte("ZAP\x00/pure-pq:SELECT 1")
			got, err := roundTripZAPFrame(conn, want)
			if err != nil {
				t.Errorf("worker %d: roundTripZAPFrame: %v", idx, err)
				return
			}
			if !bytes.Equal(got, want) {
				t.Errorf("worker %d: got %q, want %q", idx, got, want)
			}
		}(i)
	}
	wg.Wait()

	// 3. NEGATIVE: Pure-PQ proxy MUST REJECT P-256, X25519, and hybrid X25519MLKEM768 KEMs.
	for _, tc := range []struct {
		name  string
		curve tls.CurveID
	}{
		{"CurveP256", tls.CurveP256},
		{"X25519", tls.X25519},
		{"X25519MLKEM768", tls.X25519MLKEM768},
	} {
		t.Run("RejectKEM_"+tc.name, func(t *testing.T) {
			badKEM := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
				ServerName:       "localhost",
				RootCAs:          pki.rootPool,
				Certificates:     []tls.Certificate{pki.clientCert},
			}
			if conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", proxy.Addr().String(), badKEM); err == nil {
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				if _, rerr := roundTripZAPFrame(conn, []byte("should-fail")); rerr == nil {
					_ = conn.Close()
					t.Fatalf("Pure-PQ proxy accepted disallowed KEM %s", tc.name)
				}
				_ = conn.Close()
			}
		})
	}

	// 4. NEGATIVE: Pure-PQ mTLS proxy MUST REJECT ECDSA P-256 client cert even when signed by trusted CA & over MLKEM1024!
	ecdsaCliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecdsaCliDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "sqlha-p256-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, pki.caCert, &ecdsaCliKey.PublicKey, pki.caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(ECDSA client): %v", err)
	}
	ecdsaCliTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		ServerName:       "localhost",
		RootCAs:          pki.rootPool,
		Certificates:     []tls.Certificate{{Certificate: [][]byte{ecdsaCliDER}, PrivateKey: ecdsaCliKey}},
	}
	if conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", proxy.Addr().String(), ecdsaCliTLS); err == nil {
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, rerr := roundTripZAPFrame(conn, []byte("ecdsa-client")); rerr == nil {
			_ = conn.Close()
			t.Fatalf("SECURITY VIOLATION: Pure-PQ mTLS proxy accepted ECDSA P-256 client cert")
		}
		_ = conn.Close()
	}

	// 5. NEGATIVE: Unconditional Pure-PQ rejects ECDSA P-256 server certs and one-way TLS (missing CA) without any env flag.
	if _, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig:        &tls.Config{Certificates: []tls.Certificate{ecdsaPKI.serverCert}, ClientCAs: ecdsaPKI.rootPool},
		Authorizer:       sup,
	}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("NewPQZAPProxy(ECDSA) = %v, want transport.ErrPurePQRequired", err)
	}
	if _, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr:       "127.0.0.1:0",
		BackendAddr:      backendAddr,
		BackendTLSConfig: backendTestTLS(t, pki),
		TLSConfig:        &tls.Config{Certificates: []tls.Certificate{pki.serverCert}}, // missing ClientCAs (one-way TLS)
		Authorizer:       sup,
	}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("NewPQZAPProxy(no ClientCAs) = %v, want transport.ErrPurePQRequired", err)
	}

	badZAPEnv := map[string]string{
		"SQL_NODE_ID":              "sql-bad",
		"SQL_ADVERTISE_ADDR":       "10.0.0.10:5432",
		"SQL_USER":                 "hanzo",
		"SQL_REPLICATION_USER":     "replicator",
		"SQL_HA_TLS_CA":            pki.caCertPath,
		"SQL_HA_TLS_CERT":          pki.clientCertPath,
		"SQL_HA_TLS_KEY":           pki.clientKeyPath,
		"SQL_ZAP_PQ_LISTEN":        "127.0.0.1:0",
		"SQL_ZAP_BACKEND_TLS_CERT": pki.clientCertPath, "SQL_ZAP_BACKEND_TLS_KEY": pki.clientKeyPath,
		"SQL_ZAP_TLS_CERT": ecdsaPKI.serverCertPath,
		"SQL_ZAP_TLS_KEY":  ecdsaPKI.serverKeyPath,
		"SQL_ZAP_TLS_CA":   ecdsaPKI.caCertPath,
	}
	badZAPCfg, err := LoadConfigFromEnv(func(k string) string { return badZAPEnv[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv(ECDSA): %v", err)
	}
	if _, err := BuildZAPServerTLSConfig(badZAPCfg); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("BuildZAPServerTLSConfig(ECDSA) = %v, want ErrPurePQRequired", err)
	}

	// 6. Native Hanzod ZAP Pure-PQ: unconditional on ML-DSA-65 certs; missing TLS or ECDSA certs fail closed without any env flag.
	haCfg, err := BuildHanzodZAPConfig(cfg)
	if err != nil {
		t.Fatalf("BuildHanzodZAPConfig(ML-DSA): %v", err)
	}
	if !haCfg.PurePQ || !haCfg.RequirePQ {
		t.Fatalf("expected haCfg PurePQ=true RequirePQ=true, got %+v", haCfg)
	}
	haStore, err := NewHanzodZAPStore(haCfg)
	if err != nil {
		t.Fatalf("NewHanzodZAPStore(ML-DSA): %v", err)
	}
	defer haStore.Close()
	gotTLS := haStore.TLSConfig()
	if gotTLS == nil || gotTLS.MinVersion != tls.VersionTLS13 ||
		len(gotTLS.CurvePreferences) != 1 || gotTLS.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected Pure-PQ HanzodZAPStore TLSConfig [MLKEM1024], got %+v", gotTLS)
	}

	// Missing HA TLS MUST fail closed unconditionally with ErrPQConfigRequired.
	noTLSEnv := map[string]string{
		"SQL_NODE_ID":          "sql-notls",
		"SQL_ADVERTISE_ADDR":   "10.0.0.10:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
	}
	if _, err := LoadConfigFromEnv(func(k string) string { return noTLSEnv[k] }, nil); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("LoadConfigFromEnv(no HA TLS) = %v, want ErrPQConfigRequired", err)
	}

	// ECDSA P-256 HA certs MUST fail closed unconditionally.
	ecdsaHAEnv := map[string]string{
		"SQL_NODE_ID":          "sql-ecdsa",
		"SQL_ADVERTISE_ADDR":   "10.0.0.10:5432",
		"SQL_USER":             "hanzo",
		"SQL_REPLICATION_USER": "replicator",
		"SQL_HA_TLS_CA":        ecdsaPKI.caCertPath,
		"SQL_HA_TLS_CERT":      ecdsaPKI.clientCertPath,
		"SQL_HA_TLS_KEY":       ecdsaPKI.clientKeyPath,
	}
	ecdsaHACfg, err := LoadConfigFromEnv(func(k string) string { return ecdsaHAEnv[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv(ECDSA HA): %v", err)
	}
	if _, err := BuildHanzodZAPConfig(ecdsaHACfg); !errors.Is(err, transport.ErrPurePQRequired) || !errors.Is(err, ErrNonPQCertificate) {
		t.Fatalf("BuildHanzodZAPConfig(ECDSA) = %v, want ErrPurePQRequired+ErrNonPQCertificate", err)
	}
}

func TestFleetEnvBuilders(t *testing.T) {
	env := fleetEnv(generateMLDSA65PKI(t))
	get := func(k string) string { return env[k] }
	cfg, err := LoadConfigFromEnv(get, nil)
	if err != nil {
		t.Fatal(err)
	}
	z, err := BuildZAPServerTLSConfig(cfg)
	if err != nil || z.ClientAuth != tls.RequireAndVerifyClientCert || z.ClientCAs == nil || !z.SessionTicketsDisabled {
		t.Fatalf("fleet listener: %v", err)
	}
	h, err := BuildHanzodZAPConfig(cfg)
	if err != nil || !h.PurePQ || !h.RequirePQ || h.TLSConfig.RootCAs == nil || len(h.TLSConfig.Certificates) != 1 {
		t.Fatalf("fleet hanzod zap: %v", err)
	}
	if cfg.ZAPBackendAddr != "127.0.0.1:9652" {
		t.Fatalf("unexpected default backend %q", cfg.ZAPBackendAddr)
	}
	env["SQL_ZAP_BACKEND_ADDR"] = "sql.svc:9652"
	if _, err := LoadConfigFromEnv(get, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("allowed remote plaintext backend: %v", err)
	}
	delete(env, "SQL_ZAP_BACKEND_ADDR")
	// Legacy PQ-toggle env vars are ignored: Pure-PQ mTLS 1.3 remains unconditionally enabled.
	for _, flag := range []string{
		"HANZO_PQ_CRYPTO_SUITE",
		"SQL_ZAP_REQUIRE_CLIENT_CERT",
		"SQL_ZAP_PURE_PQ",
		"SQL_HA_PURE_PQ",
		"HANZO_HA_PURE_PQ",
		"SQL_HA_REQUIRE_PQ",
	} {
		env[flag] = "false"
		gotCfg, err := LoadConfigFromEnv(get, nil)
		if err != nil {
			t.Fatalf("leftover %s=false must not crash startup: %v", flag, err)
		}
		if !gotCfg.HARequirePQ || !gotCfg.HAPurePQ || !gotCfg.ZAPPurePQ || !gotCfg.ZAPRequireClientCert {
			t.Fatalf("leftover %s=false weakened unconditional Pure-PQ config: %+v", flag, gotCfg)
		}
		delete(env, flag)
	}
}

func TestLoadConfig_ZAPProxyOnlyMode(t *testing.T) {
	pki := generateMLDSA65PKI(t)
	// Zero opt-in PQ flags needed: SQL_ZAP_PROXY_ONLY unconditionally enforces Pure-PQ mTLS 1.3.
	env := map[string]string{
		"SQL_ZAP_PROXY_ONLY":       "true",
		"SQL_ZAP_BACKEND_TLS_CERT": pki.clientCertPath, "SQL_ZAP_BACKEND_TLS_KEY": pki.clientKeyPath,
		"SQL_ZAP_LISTEN":     ":9651",
		"HANZO_ZAP_TLS_CERT": pki.serverCertPath,
		"HANZO_ZAP_TLS_KEY":  pki.serverKeyPath,
		"HANZO_ZAP_TLS_CA":   pki.caCertPath,
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv(proxy-only): %v", err)
	}
	if !cfg.ZAPProxyOnly || cfg.ZAPPQListen != ":9651" || cfg.ZAPBackendAddr != "127.0.0.1:9652" || !cfg.ZAPPurePQ || !cfg.ZAPRequireClientCert {
		t.Fatalf("unexpected proxy-only config: %+v", cfg)
	}
	tlsCfg, err := BuildZAPServerTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildZAPServerTLSConfig: %v", err)
	}
	if tlsCfg.ClientAuth != tls.RequireAndVerifyClientCert || len(tlsCfg.CurvePreferences) != 1 || tlsCfg.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected strict Pure-PQ mTLS 1.3 MLKEM1024 config, got %+v", tlsCfg)
	}

	// Missing certs in proxy-only mode MUST fail closed.
	delete(env, "HANZO_ZAP_TLS_CERT")
	if _, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when certs missing in proxy-only mode, got %v", err)
	}
}

func backendTestTLS(t *testing.T, p testMLDSA65PKI) *tls.Config {
	t.Helper()
	env := fleetEnv(p)
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := BuildZAPBackendTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProxyBackendFailClosed(t *testing.T) {
	p := generateMLDSA65PKI(t)
	env := fleetEnv(p)
	get := func(k string) string { return env[k] }
	delete(env, "SQL_ZAP_BACKEND_TLS_KEY")
	if _, err := LoadConfigFromEnv(get, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing backend key: %v", err)
	}
	delete(env, "SQL_ZAP_PQ_LISTEN")
	if _, err := LoadConfigFromEnv(get, nil); err != nil {
		t.Fatalf("HA-only needs no backend: %v", err)
	}
	env["SQL_ZAP_PROXY_ONLY"] = "true"
	if _, err := LoadConfigFromEnv(get, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("standalone missing backend key: %v", err)
	}
	for name, weaken := range map[string]func(*PQZAPConfig){
		"remote":            func(c *PQZAPConfig) { c.BackendAddr = "192.0.2.1:9652" },
		"nil":               func(c *PQZAPConfig) { c.BackendTLSConfig = nil },
		"no roots":          func(c *PQZAPConfig) { c.BackendTLSConfig.RootCAs = nil },
		"missing name":      func(c *PQZAPConfig) { c.BackendTLSConfig.ServerName = "" },
		"no cert":           func(c *PQZAPConfig) { c.BackendTLSConfig.Certificates = nil },
		"server cert":       func(c *PQZAPConfig) { c.BackendTLSConfig.Certificates = []tls.Certificate{p.serverCert} },
		"skip verification": func(c *PQZAPConfig) { c.BackendTLSConfig.InsecureSkipVerify = true },
	} {
		t.Run(name, func(t *testing.T) {
			c := PQZAPConfig{ListenAddr: "127.0.0.1:0", Authorizer: staticPrimaryAuthorizer{}, TLSConfig: &tls.Config{Certificates: []tls.Certificate{p.serverCert}, ClientCAs: p.rootPool}, BackendTLSConfig: backendTestTLS(t, p)}
			weaken(&c)
			proxy, err := NewPQZAPProxy(c)
			if proxy != nil {
				proxy.Close()
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("unsafe proxy setup: %v", err)
			}
		})
	}
}

func TestProxyBackendRequiresFreshMutualTLS(t *testing.T) {
	p := generateMLDSA65PKI(t)
	other := generateMLDSA65PKI(t)
	reject := errors.New("custom verification rejected peer")
	for _, name := range []string{"valid", "one-way", "wrong name", "untrusted", "hybrid", "callback"} {
		t.Run(name, func(t *testing.T) {
			c := backendTestTLS(t, p)
			s := &tls.Config{Certificates: []tls.Certificate{p.serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.rootPool, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
			switch name {
			case "valid":
				c.ServerName = "localhost"
			case "one-way":
				s.ClientAuth = tls.NoClientCert
			case "wrong name":
				c.ServerName = "wrong.invalid"
			case "untrusted":
				c.RootCAs = other.rootPool
			case "hybrid":
				s.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			case "callback":
				c.VerifyConnection = func(tls.ConnectionState) error { return reject }
			}
			c, err := strictBackendTLS(c)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tls.Server(server, s).HandshakeContext(ctx) }()
			_, err = handshakeBackend(ctx, raw, c)
			raw.Close()
			serverErr := <-done
			if name == "valid" {
				if err != nil || serverErr != nil {
					t.Fatalf("backend: %v server: %v", err, serverErr)
				}
			} else if err == nil {
				t.Fatal("unsafe backend accepted")
			}
			if name == "callback" && !errors.Is(err, reject) {
				t.Fatalf("lost verify callback: %v", err)
			}
			if name == "one-way" && !errors.Is(err, transport.ErrPurePQRequired) {
				t.Fatalf("missing client certificate gate: %v", err)
			}
		})
	}
}

func TestProxyStalledPlainBackendShutdown(t *testing.T) {
	p := generateMLDSA65PKI(t)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	proxy, err := NewPQZAPProxy(PQZAPConfig{ListenAddr: "127.0.0.1:0", BackendAddr: ln.Addr().String(), Authorizer: staticPrimaryAuthorizer{}, TLSConfig: &tls.Config{Certificates: []tls.Certificate{p.serverCert}, ClientCAs: p.rootPool}, BackendTLSConfig: backendTestTLS(t, p), HandshakeTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	proxy.Start()
	defer proxy.Close()
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", proxy.Addr().String(), backendTestTLS(t, p))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	payload := []byte("binary request must never reach plaintext backend")
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	ln.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(2 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(raw, hdr[:]); err != nil || hdr[0] != 22 {
		t.Fatalf("expected TLS handshake: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- proxy.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("forced shutdown did not interrupt backend handshake")
	}
	data, err := io.ReadAll(raw)
	if err != nil || bytes.Contains(data, payload) {
		t.Fatalf("unexpected backend data or error: %v", err)
	}
}
