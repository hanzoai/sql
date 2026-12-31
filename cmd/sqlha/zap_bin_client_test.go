// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func findLocalSQL19AndZapFDW(t *testing.T) (sqlBinDir, zapLibDir string) {
	t.Helper()
	if kemOut, kerr := exec.Command("openssl", "list", "-kem-algorithms").Output(); kerr != nil || !strings.Contains(string(kemOut), "MLKEM1024") {
		t.Skip("host OpenSSL lacks MLKEM1024 (OpenSSL 3.5+ required); skipping live C zap_fdw Pure-PQ test")
	}
	sqlCfg, err := exec.LookPath("sql_config")
	if err != nil {
		sqlCfg, err = exec.LookPath("pg_config")
	}
	if err != nil {
		t.Skip("sql_config not found; skipping live zap_fdw Pure-PQ mTLS test")
	}
	verOut, err := exec.Command(sqlCfg, "--version").Output()
	if err != nil {
		t.Skipf("%s --version failed: %v", sqlCfg, err)
	}
	if !strings.Contains(string(verOut), " 19.") {
		t.Skipf("%s is %q (need Hanzo SQL 19.x); skipping live zap_fdw test", sqlCfg, strings.TrimSpace(string(verOut)))
	}
	out, err := exec.Command(sqlCfg, "--bindir").Output()
	if err != nil {
		t.Skipf("%s --bindir failed: %v", sqlCfg, err)
	}
	sqlBinDir = strings.TrimSpace(string(out))

	zapLibDir, err = filepath.Abs(filepath.Join("..", "..", "contrib", "zap_fdw"))
	if err != nil {
		t.Fatalf("abs zap_fdw path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(zapLibDir, "zap_fdw.dylib")); err != nil {
		if _, err2 := os.Stat(filepath.Join(zapLibDir, "zap_fdw.so")); err2 != nil {
			if pkgOut, perr := exec.Command(sqlCfg, "--pkglibdir").Output(); perr == nil {
				cand := strings.TrimSpace(string(pkgOut))
				if _, err3 := os.Stat(filepath.Join(cand, "zap_fdw.so")); err3 == nil {
					return sqlBinDir, cand
				}
			}
			t.Skip("zap_fdw shared library not built in contrib/zap_fdw or pkglibdir; skipping live test")
		}
	}
	return sqlBinDir, zapLibDir
}

// TestZapFDW_PurePQmTLS_BinarySQL_E2E boots a real Hanzo SQL 19 instance
// loading our compiled zap_fdw with HANZO_ZAP_REQUIRE_PQ=true and FIPS 204
// ML-DSA-65 certificates, then proves:
//  1. Native binary SQL ZAP opcodes (PING, EXEC, QUERY, BEGIN/EXEC/COMMIT,
//     BEGIN/EXEC/ROLLBACK, search_path, NULL + typed OID args) work end-to-end
//     over Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65).
//  2. Raw plaintext TCP and raw HTTP/1.1 requests are rejected fail-closed.
//  3. Classical TLS curves (P-256, X25519), hybrid X25519MLKEM768, TLS 1.2,
//     missing client cert, untrusted CA, and ECDSA client certs are rejected.
//  4. Both worker types use the configured restricted role and database,
//     and strict mode rejects legacy JSON even with a stale opt-in.
func TestZapFDW_PurePQmTLS_BinarySQL_E2E(t *testing.T) {
	sqlBinDir, zapLibDir := findLocalSQL19AndZapFDW(t)
	pki := generateMLDSA65PKI(t)
	ecdsaPKI := generateTestPKI(t)
	roguePKI := generateMLDSA65PKI(t)

	workDir, err := os.MkdirTemp("/tmp", "zappq-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	dataDir := filepath.Join(workDir, "data")
	sqlPort := pickFreePort(t)
	zapPort := pickFreePort(t)
	zapAddr := fmt.Sprintf("127.0.0.1:%d", zapPort)

	initBin := filepath.Join(sqlBinDir, "sql_initdb")
	if _, err := os.Stat(initBin); err != nil {
		initBin = filepath.Join(sqlBinDir, "initdb")
	}
	initCmd := exec.Command(initBin, "--no-sync", "-D", dataDir, "-U", "sql")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("sql_initdb failed: %v\n%s", err, string(out))
	}

	// Bootstrap the test login before any listener can bind. No credentials
	// or administrative connection are available to the ZAP client.
	sqldBin := filepath.Join(sqlBinDir, "sqld")
	if _, err := os.Stat(sqldBin); err != nil {
		sqldBin = filepath.Join(sqlBinDir, "postgres")
	}
	bootstrap := exec.Command(sqldBin, "--single", "-D", dataDir, "postgres")
	bootstrap.Stdin = strings.NewReader("CREATE ROLE zap_test LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;\n" +
		"CREATE DATABASE zap_test_db OWNER zap_test;\n")
	if out, err := bootstrap.CombinedOutput(); err != nil || strings.Contains(string(out), "ERROR:") {
		t.Fatalf("bootstrap restricted database: %v\n%s", err, out)
	}

	confAppend := fmt.Sprintf(`
port = %d
listen_addresses = ''
unix_socket_directories = '%s'
fsync = off
shared_preload_libraries = 'zap_fdw'
dynamic_library_path = '%s:$libdir'
zap.enabled = on
zap.listen_address = '127.0.0.1'
zap.port = %d
zap.database = 'zap_test_db'
zap.worker_role = 'zap_test'
zap.allow_legacy_json = on
zap.workers = 1
zap.tx_workers = 2
`, sqlPort, workDir, zapLibDir, zapPort)

	f, err := os.OpenFile(filepath.Join(dataDir, "postgresql.conf"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open postgresql.conf: %v", err)
	}
	if _, err := f.WriteString(confAppend); err != nil {
		_ = f.Close()
		t.Fatalf("write postgresql.conf: %v", err)
	}
	_ = f.Close()

	logFile := filepath.Join(workDir, "sql.log")
	sqlCtl := filepath.Join(sqlBinDir, "sql_ctl")
	if _, err := os.Stat(sqlCtl); err != nil {
		sqlCtl = filepath.Join(sqlBinDir, "pg_ctl")
	}
	startCmd := exec.Command(sqlCtl, "-D", dataDir, "-l", logFile, "-w", "start")
	startCmd.Env = append(os.Environ(),
		"HANZO_ZAP_REQUIRE_PQ=true",
		"SQL_ZAP_TLS_CERT="+pki.serverCertPath,
		"SQL_ZAP_TLS_KEY="+pki.serverKeyPath,
		"SQL_ZAP_TLS_CA="+pki.caCertPath,
		"SQL_ZAP_DISABLE_JSON=false",
		"HANZO_ZAP_DISABLE_JSON=false",
	)
	if out, err := startCmd.CombinedOutput(); err != nil {
		logBytes, _ := os.ReadFile(logFile)
		t.Fatalf("sql_ctl start failed: %v\n%s\nsql.log:\n%s", err, string(out), string(logBytes))
	}
	t.Cleanup(func() {
		_ = exec.Command(sqlCtl, "-D", dataDir, "-m", "immediate", "stop").Run()
		if t.Failed() {
			if logBytes, err := os.ReadFile(logFile); err == nil {
				t.Logf("sql.log:\n%s", string(logBytes))
			}
		}
	})

	client, err := NewSQLBinClient(SQLBinClientConfig{
		Addr:       zapAddr,
		CertFile:   pki.clientCertPath,
		KeyFile:    pki.clientKeyPath,
		CAFile:     pki.caCertPath,
		ServerName: "localhost",
	})
	if err != nil {
		t.Fatalf("NewSQLBinClient: %v", err)
	}

	// Wait for zap_fdw statement worker to bind and serve Pure-PQ mTLS 1.3.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var version string
	var inRec bool
	var lastErr error
	for i := 0; i < 30; i++ {
		attemptCtx, attemptCancel := context.WithTimeout(ctx, 2*time.Second)
		version, inRec, err = client.Ping(attemptCtx)
		attemptCancel()
		if err == nil {
			break
		}
		lastErr = err
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("zap_fdw never answered Pure-PQ PING: %v", lastErr)
	}
	if !strings.Contains(version, "Hanzo SQL 19") {
		t.Fatalf("PING version = %q, want Hanzo SQL 19", version)
	}
	if inRec {
		t.Fatalf("PING reported inRecovery=true on primary")
	}

	// 1. Native binary SQL EXEC + QUERY (typed OIDs, NULL, tenant search_path).
	checkIdentity := func(worker string, conn interface {
		Query(context.Context, string, string, bool, ...SQLArg) (*SQLResultSet, error)
	}) {
		t.Helper()
		rows, err := conn.Query(ctx, "SELECT session_user, current_user, current_database(), current_setting('is_superuser')", "", true)
		if err != nil || rows == nil || len(rows.Rows) != 1 || len(rows.Rows[0]) != 4 {
			t.Fatalf("%s worker identity: rows=%v err=%v", worker, rows, err)
		}
		for i, want := range []string{"zap_test", "zap_test", "zap_test_db", "off"} {
			if got := string(rows.Rows[0][i].Value); got != want {
				t.Fatalf("%s worker column %d = %q, want %q", worker, i, got, want)
			}
		}
	}
	checkIdentity("statement", client)

	// Exercise the production two-hop path against the actual C listener. The
	// first query on a new Cloud connection checks both login and database.
	proxyConfig := Config{
		ZAPTLSCert: pki.serverCertPath, ZAPTLSKey: pki.serverKeyPath, ZAPTLSCA: pki.caCertPath,
		ZAPBackendTLSCert: pki.clientCertPath, ZAPBackendTLSKey: pki.clientKeyPath,
		ZAPBackendTLSCA: pki.caCertPath, ZAPBackendServerName: "localhost",
	}
	front, err := BuildZAPServerTLSConfig(proxyConfig)
	if err != nil {
		t.Fatal(err)
	}
	back, err := BuildZAPBackendTLSConfig(proxyConfig)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewPQZAPProxy(PQZAPConfig{
		ListenAddr: "127.0.0.1:0", BackendAddr: zapAddr, TLSConfig: front,
		BackendTLSConfig: back, Authorizer: staticPrimaryAuthorizer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.Start()
	defer proxy.Close()
	proxied, err := NewSQLBinClient(SQLBinClientConfig{
		Addr: proxy.Addr().String(), CertFile: pki.clientCertPath,
		KeyFile: pki.clientKeyPath, CAFile: pki.caCertPath, ServerName: "localhost",
	})
	if err != nil {
		t.Fatal(err)
	}
	const identitySQL = `SELECT
    ($1 = '' OR (session_user::pg_catalog.text COLLATE "C" = $1
                AND current_user::pg_catalog.text COLLATE "C" = $1))
    AND ($2 = '' OR pg_catalog.current_database()::pg_catalog.text COLLATE "C" = $2)
    AS zap_identity`
	for _, tc := range []struct{ user, database, want string }{
		{"zap_test", "zap_test_db", "t"}, {"", "zap_test_db", "t"},
		{"unrelated", "zap_test_db", "f"}, {"zap_test", "wrong_database", "f"},
	} {
		rows, err := proxied.Query(ctx, identitySQL, "", true, TextArg(tc.user), TextArg(tc.database))
		if err != nil || rows == nil || len(rows.Columns) != 1 ||
			rows.Columns[0].Name != "zap_identity" || rows.Columns[0].OID != 16 ||
			len(rows.Rows) != 1 || len(rows.Rows[0]) != 1 || string(rows.Rows[0][0].Value) != tc.want {
			t.Fatalf("proxied identity for %q/%q: want %s, got %+v, err=%v", tc.user, tc.database, tc.want, rows, err)
		}
	}
	checkIdentity("proxy", proxied)
	if _, err := client.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS tenant_pq", ""); err != nil {
		t.Fatalf("CREATE SCHEMA: %v", err)
	}
	if _, err := client.Exec(ctx, "CREATE TABLE items (id bigint PRIMARY KEY, name text, note text)", "tenant_pq"); err != nil {
		t.Fatalf("CREATE TABLE: %v", err)
	}
	aff, err := client.Exec(ctx, "INSERT INTO items (id, name, note) VALUES ($1, $2, $3)", "tenant_pq",
		SQLArg{OID: 20, Value: []byte("42")}, // INT8OID
		TextArg("quantum-safe"),
		NullArg(),
	)
	if err != nil || aff != 1 {
		t.Fatalf("INSERT affected=%d err=%v, want 1, nil", aff, err)
	}

	rs, err := client.Query(ctx, "SELECT id, name, note FROM items WHERE id = $1", "tenant_pq", true,
		SQLArg{OID: 20, Value: []byte("42")},
	)
	if err != nil {
		t.Fatalf("SELECT: %v", err)
	}
	if len(rs.Columns) != 3 || rs.Columns[0].Name != "id" || rs.Columns[0].OID != 20 || len(rs.Rows) != 1 {
		t.Fatalf("unexpected result set: cols=%+v nrows=%d", rs.Columns, len(rs.Rows))
	}
	if string(rs.Rows[0][0].Value) != "42" || string(rs.Rows[0][1].Value) != "quantum-safe" || !rs.Rows[0][2].Null {
		t.Fatalf("unexpected row values: %+v", rs.Rows[0])
	}

	// 2. Multi-statement Pure-PQ mTLS transaction (COMMIT + ROLLBACK via TLS tx bridge).
	tx, err := client.Begin(ctx, SQLIsoSerializable)
	if err != nil {
		t.Fatalf("Begin commit tx: %v", err)
	}
	checkIdentity("transaction", tx)
	if _, err := tx.Exec(ctx, "INSERT INTO items (id, name, note) VALUES ($1, $2, $3)", "tenant_pq",
		SQLArg{OID: 20, Value: []byte("77")}, TextArg("committed-tx"), TextArg("ok"),
	); err != nil {
		t.Fatalf("tx Exec: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("tx Commit: %v", err)
	}

	tx2, err := client.Begin(ctx, SQLIsoSerializable)
	if err != nil {
		t.Fatalf("Begin rollback tx: %v", err)
	}
	if _, err := tx2.Exec(ctx, "INSERT INTO items (id, name, note) VALUES ($1, $2, $3)", "tenant_pq",
		SQLArg{OID: 20, Value: []byte("99")}, TextArg("rolled-back"), TextArg("nope"),
	); err != nil {
		t.Fatalf("tx2 Exec: %v", err)
	}
	if err := tx2.Rollback(ctx); err != nil {
		t.Fatalf("tx2 Rollback: %v", err)
	}

	rs2, err := client.Query(ctx, "SELECT count(*) FROM items", "tenant_pq", true)
	if err != nil || len(rs2.Rows) != 1 || string(rs2.Rows[0][0].Value) != "2" {
		t.Fatalf("count after commit+rollback = %+v err=%v, want 2", rs2, err)
	}

	// 3. Strict PQ mode refuses legacy JSON even if the old setting is on.
	t.Run("reject_legacy_json_frame", func(t *testing.T) {
		conn, err := client.dialPurePQ(ctx)
		if err != nil {
			t.Fatalf("dialPurePQ: %v", err)
		}
		defer conn.Close()
		frame := make([]byte, 4+ZapSQLHeaderSize+48)
		binary.BigEndian.PutUint32(frame[0:4], ZapSQLHeaderSize+48)
		copy(frame[4:8], ZapSQLMagic)
		binary.LittleEndian.PutUint16(frame[8:10], 1)
		binary.LittleEndian.PutUint16(frame[10:12], 1<<8) // ZAP_FRAME_REQUEST
		binary.LittleEndian.PutUint32(frame[12:16], ZapSQLRootOffset)
		binary.LittleEndian.PutUint32(frame[16:20], ZapSQLHeaderSize+48)
		resp, err := client.exchange(ctx, conn, frame)
		if err != nil {
			t.Fatalf("exchange legacy frame: %v", err)
		}
		if resp.status == 0 {
			t.Fatalf("expected legacy JSON frame to be rejected, got status=0")
		}
	})

	// 4. Reject raw HTTP/1.1 inside TLS!
	t.Run("reject_http_inside_tls", func(t *testing.T) {
		conn, err := client.dialPurePQ(ctx)
		if err != nil {
			t.Fatalf("dialPurePQ: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("POST /query HTTP/1.1\r\nHost: localhost\r\n\r\n"))
		buf := make([]byte, 16)
		if n, rerr := conn.Read(buf); rerr == nil && n > 0 {
			t.Fatalf("expected HTTP/1.1 over TLS to be closed, got %q", string(buf[:n]))
		}
	})

	// 5. Reject raw plaintext TCP & plaintext HTTP!
	t.Run("reject_plaintext_tcp", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp", zapAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("tcp dial: %v", err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = raw.Write([]byte("POST /query HTTP/1.1\r\nHost: localhost\r\n\r\n"))
		buf := make([]byte, 64)
		if n, rerr := raw.Read(buf); rerr == nil && n > 0 && strings.HasPrefix(string(buf[:n]), "HTTP/") {
			t.Fatalf("plaintext HTTP unexpectedly answered: %q", string(buf[:n]))
		}
	})

	// 6. Reject classical curves (P-256, X25519), hybrid X25519MLKEM768, and TLS 1.2.
	for _, tc := range []struct {
		name  string
		minV  uint16
		maxV  uint16
		curve tls.CurveID
	}{
		{"classical_P256", tls.VersionTLS13, tls.VersionTLS13, tls.CurveP256},
		{"classical_X25519", tls.VersionTLS13, tls.VersionTLS13, tls.X25519},
		{"hybrid_X25519MLKEM768", tls.VersionTLS13, tls.VersionTLS13, tls.X25519MLKEM768},
		{"tls12", tls.VersionTLS12, tls.VersionTLS12, tls.CurveP256},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates:     []tls.Certificate{pki.clientCert},
				RootCAs:          pki.rootPool,
				ServerName:       "localhost",
				MinVersion:       tc.minV,
				MaxVersion:       tc.maxV,
				CurvePreferences: []tls.CurveID{tc.curve},
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", zapAddr, cfg)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("%s unexpectedly succeeded; Pure-PQ MLKEM1024 must reject it", tc.name)
			}
		})
	}

	// 7. Reject missing client cert, untrusted ML-DSA CA, and classical ECDSA client cert.
	for _, tc := range []struct {
		name  string
		certs []tls.Certificate
	}{
		{"no_client_cert", nil},
		{"untrusted_mldsa_ca", []tls.Certificate{roguePKI.clientCert}},
		{"classical_ecdsa_client", []tls.Certificate{ecdsaPKI.clientCert}},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates:     tc.certs,
				RootCAs:          pki.rootPool,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", zapAddr, cfg)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write(EncodeSQLBinRequest(ZapOpSQLPing, 0, "", "", nil))
			buf := make([]byte, 32)
			if n, rerr := conn.Read(buf); rerr == nil && n > 0 {
				t.Fatalf("%s was not rejected (read %d bytes)", tc.name, n)
			}
		})
	}
}
