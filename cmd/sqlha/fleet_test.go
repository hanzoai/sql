package main

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func fleetEnv(p testMLDSA65PKI) map[string]string {
	return map[string]string{
		"HANZO_PQ_CRYPTO_SUITE": "mlkem1024-mldsa65",
		"HANZO_HA_ENDPOINTS":    "https://localhost:2379",
		"SQL_NODE_ID":           "sql-test", "SQL_ADVERTISE_ADDR": "127.0.0.1:5432",
		"SQL_USER": "test", "SQL_REPLICATION_USER": "replicator",
		"SQL_ZAP_PQ_LISTEN": "127.0.0.1:9651", "SQL_ZAP_TLS_CA": p.caCertPath,
		"SQL_ZAP_TLS_CERT": p.serverCertPath, "SQL_ZAP_TLS_KEY": p.serverKeyPath,
		"SQL_HA_TLS_CA": p.caCertPath, "SQL_HA_TLS_CERT": p.clientCertPath, "SQL_HA_TLS_KEY": p.clientKeyPath,
	}
}

func TestFleetPolicy(t *testing.T) {
	env := fleetEnv(generateMLDSA65PKI(t))
	get := func(k string) string { return env[k] }
	if on, err := fleetPolicy(get); !on || err != nil {
		t.Fatalf("valid profile: %v", err)
	}
	for k, v := range map[string]string{
		"SQL_ZAP_TLS_CA": "", "SQL_ZAP_TLS_CERT": "", "SQL_ZAP_TLS_KEY": "", "SQL_ZAP_PQ_LISTEN": "",
		"SQL_HA_TLS_CA": "", "SQL_HA_TLS_CERT": "", "SQL_HA_TLS_KEY": "",
		"SQL_ZAP_PURE_PQ": "false", "SQL_HA_REQUIRE_PQ": "off", "SQL_HA_PURE_PQ": "false",
		"HANZO_HA_PURE_PQ": "no", "SQL_ZAP_REQUIRE_CLIENT_CERT": "0",
		"HANZO_PQ_CRYPTO_SUITE": "typo", "HANZO_HA_ENDPOINTS": "https://localhost:2379,http://localhost:2379",
	} {
		t.Run(k, func(t *testing.T) {
			old := env[k]
			env[k] = v
			defer func() { env[k] = old }()
			if _, err := fleetPolicy(get); err == nil {
				t.Fatal("weak fleet profile accepted")
			}
		})
	}
	if on, err := fleetPolicy(func(string) string { return "" }); on || err != nil {
		t.Fatal("standalone changed")
	}
}

func TestFleetLoopbackBackend(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9652", "127.0.0.2:10000", "[::1]:9652"} {
		if !fleetLoopbackBackend(addr) {
			t.Errorf("rejected loopback backend %q", addr)
		}
	}
	for _, addr := range []string{"", ":9652", "localhost:9652", "sql.svc:9652", "10.0.0.1:9652",
		"0.0.0.0:9652", "[::]:9652", "[fe80::1]:9652", "[::1%eth0]:9652", "[::ffff:10.0.0.1]:9652",
		"127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:sql"} {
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
