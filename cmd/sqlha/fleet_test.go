package main

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fleetEnv(p testMLDSA65PKI) map[string]string {
	return map[string]string{
		"QUASAR_ENDPOINTS": "zap+pq://localhost:9182",
		"SQL_NODE_ID":      "sql-test", "SQL_ADVERTISE_ADDR": "127.0.0.1:5432",
		"SQL_USER": "test", "SQL_REPLICATION_USER": "replicator",
		"ZAP_LISTEN": "127.0.0.1:9651", "ZAP_TLS_CA": p.caCertPath,
		"ZAP_BACKEND_TLS_CERT": p.clientCertPath, "ZAP_BACKEND_TLS_KEY": p.clientKeyPath,
		"ZAP_TLS_CERT": p.serverCertPath, "ZAP_TLS_KEY": p.serverKeyPath,
		"QUASAR_TLS_CA": p.caCertPath, "QUASAR_TLS_CERT": p.clientCertPath, "QUASAR_TLS_KEY": p.clientKeyPath,
	}
}

func TestZeroConfigDefaultPQTLSDir(t *testing.T) {
	pki := generateMLDSA65PKI(t)
	dir := t.TempDir()
	copyFile := func(src, dst string) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(pki.caCertPath, filepath.Join(dir, "ca.crt"))
	copyFile(pki.clientCertPath, filepath.Join(dir, "client.crt"))
	copyFile(pki.clientKeyPath, filepath.Join(dir, "client.key"))
	copyFile(pki.serverCertPath, filepath.Join(dir, "tls.crt"))
	copyFile(pki.serverKeyPath, filepath.Join(dir, "tls.key"))

	env := map[string]string{
		"SQL_NODE_ID":          "sql-0",
		"SQL_ADVERTISE_ADDR":   "127.0.0.1:5432",
		"SQL_USER":             "postgres",
		"SQL_REPLICATION_USER": "replicator",
		"ZAP_LISTEN":           "127.0.0.1:9651",
		"PQ_TLS_DIR":           dir,
	}
	cfg, err := LoadConfigFromEnv(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("LoadConfigFromEnv(zero-config TLS dir): %v", err)
	}
	if cfg.HATLSCA != filepath.Join(dir, "ca.crt") ||
		cfg.HATLSCert != filepath.Join(dir, "tls.crt") ||
		cfg.HATLSKey != filepath.Join(dir, "tls.key") ||
		cfg.ZAPTLSCA != filepath.Join(dir, "ca.crt") ||
		cfg.ZAPTLSCert != filepath.Join(dir, "tls.crt") ||
		cfg.ZAPTLSKey != filepath.Join(dir, "tls.key") {
		t.Fatalf("unexpected auto-loaded TLS paths: %+v", cfg)
	}
	if _, err := BuildHanzodZAPConfig(cfg); err != nil {
		t.Fatalf("BuildHanzodZAPConfig(auto-loaded): %v", err)
	}
	if _, err := BuildZAPBackendTLSConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildZAPServerTLSConfig(cfg); err != nil {
		t.Fatalf("BuildZAPServerTLSConfig(auto-loaded): %v", err)
	}
}

func TestFleetLoopbackBackend(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:9652", "127.0.0.2:10000", "[::1]:9652",
		"zap+pq://127.0.0.1:9652", "zap+purepq://127.0.0.1:9652", "zap+pq://[::1]:9652",
	} {
		if !fleetLoopbackBackend(addr) {
			t.Errorf("rejected loopback backend %q", addr)
		}
	}
	for _, addr := range []string{"", ":9652", "localhost:9652", "sql.svc:9652", "10.0.0.1:9652",
		"0.0.0.0:9652", "[::]:9652", "[fe80::1]:9652", "[::1%eth0]:9652", "[::ffff:10.0.0.1]:9652",
		"127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:sql",
		"zap+pq://sql.svc:9652", "zap+pq://10.0.0.1:9652", "http://127.0.0.1:9652"} {
		if fleetLoopbackBackend(addr) {
			t.Errorf("accepted unsafe backend %q", addr)
		}
	}
}

func TestFleetIdentityHandshake(t *testing.T) {
	p := generateMLDSA65PKI(t)
	other := generateMLDSA65PKI(t)
	server := &tls.Config{ClientCAs: p.rootPool, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{p.serverCert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
	for name, weak := range map[string]func(*tls.Config){
		"no_client_ca": func(c *tls.Config) { c.ClientCAs = nil },
		"optional":     func(c *tls.Config) { c.ClientAuth = tls.VerifyClientCertIfGiven },
		"no_identity":  func(c *tls.Config) { c.Certificates = nil },
		"unverified":   func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert },
	} {
		t.Run(name, func(t *testing.T) {
			c := server.Clone()
			weak(c)
			if enforceFleetIdentity(c, true) == nil {
				t.Fatal("accepted unsafe listener")
			}
		})
	}
	if err := enforceFleetIdentity(server, true); err != nil {
		t.Fatal(err)
	}
	for name, certs := range map[string][]tls.Certificate{"valid": {p.clientCert}, "foreign": {other.clientCert}, "anonymous": nil} {
		t.Run(name, func(t *testing.T) {
			client := &tls.Config{Certificates: certs, RootCAs: p.rootPool, ServerName: "localhost", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
			if name == "valid" {
				if err := enforceFleetIdentity(client, false); err != nil {
					t.Fatal(err)
				}
			}
			if name == "foreign" {
				client.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &other.clientCert, nil }
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			b, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			a, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			a.SetDeadline(time.Now().Add(2 * time.Second))
			b.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() { done <- tls.Server(a, server).Handshake() }()
			conn := tls.Client(b, client)
			err = conn.Handshake()
			if err == nil && name != "valid" {
				_, _ = conn.Read(make([]byte, 1))
			}
			serverErr := <-done
			if name == "valid" && (err != nil || serverErr != nil) {
				t.Fatalf("handshake: %v / %v", err, serverErr)
			}
			why := map[string]string{"anonymous": "client didn't provide a certificate", "foreign": "unknown authority"}
			if name != "valid" && (serverErr == nil || !strings.Contains(serverErr.Error(), why[name])) {
				t.Fatalf("expected %q, got %v", why[name], serverErr)
			}
		})
	}
}
