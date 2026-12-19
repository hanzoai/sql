// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// fleetPolicy is opt-in. The standalone supervisor can still run without a
// proxy or use an explicitly one-way listener. A named suite cannot downgrade.
func fleetPolicy(get func(string) string) (bool, error) {
	return fleetPolicyForMode(get, false)
}

func fleetPolicyForMode(get func(string) string, proxyOnly bool) (bool, error) {
	switch get("HANZO_PQ_CRYPTO_SUITE") {
	case "":
		return false, nil
	case "mlkem1024-mldsa65":
	default:
		return false, errors.New("unsupported HANZO_PQ_CRYPTO_SUITE")
	}
	if proxyOnly {
		if get("SQL_ZAP_PQ_LISTEN") == "" && get("SQL_ZAP_LISTEN") == "" {
			return false, errors.New("fleet mTLS requires SQL_ZAP_PQ_LISTEN or SQL_ZAP_LISTEN")
		}
		for _, pair := range [][2]string{
			{"SQL_ZAP_TLS_CA", "HANZO_ZAP_TLS_CA"},
			{"SQL_ZAP_TLS_CERT", "HANZO_ZAP_TLS_CERT"},
			{"SQL_ZAP_TLS_KEY", "HANZO_ZAP_TLS_KEY"},
		} {
			if get(pair[0]) == "" && get(pair[1]) == "" {
				return false, fmt.Errorf("fleet mTLS requires %s or %s", pair[0], pair[1])
			}
		}
		for _, k := range []string{"SQL_ZAP_PURE_PQ", "HANZO_ZAP_PURE_PQ", "SQL_ZAP_REQUIRE_CLIENT_CERT"} {
			if v := get(k); v != "" {
				if b, err := parseBool(v); err != nil || !b {
					return false, fmt.Errorf("%s conflicts with fleet mTLS", k)
				}
			}
		}
		return true, nil
	}
	for _, k := range []string{"SQL_ZAP_PQ_LISTEN", "SQL_ZAP_TLS_CA", "SQL_ZAP_TLS_CERT", "SQL_ZAP_TLS_KEY",
		"HANZO_HA_ENDPOINTS", "SQL_HA_TLS_CA", "SQL_HA_TLS_CERT", "SQL_HA_TLS_KEY"} {
		if get(k) == "" {
			return false, fmt.Errorf("fleet mTLS requires %s", k)
		}
	}
	for _, k := range []string{"SQL_HA_REQUIRE_PQ", "SQL_HA_PURE_PQ", "HANZO_HA_PURE_PQ", "SQL_ZAP_PURE_PQ", "SQL_ZAP_REQUIRE_CLIENT_CERT"} {
		if v := get(k); v != "" {
			if b, err := parseBool(v); err != nil || !b {
				return false, fmt.Errorf("%s conflicts with fleet mTLS", k)
			}
		}
	}
	for _, raw := range strings.Split(get("HANZO_HA_ENDPOINTS"), ",") {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return false, errors.New("fleet HANZO_HA_ENDPOINTS requires explicit https://host:port endpoints")
		}
	}
	return true, nil
}

// The plaintext hop after ZAP termination must stay in this network namespace.
// Parse an IP literal directly so this decision never depends on DNS.
func fleetLoopbackBackend(raw string) bool {
	ap, err := netip.ParseAddrPort(raw)
	return err == nil && ap.Port() != 0 && ap.Addr().Zone() == "" && ap.Addr().IsLoopback()
}

// A 65 identity can carry an 87 issuer signature. Check both roles.
func fleetCert(c *x509.Certificate, ca bool) bool {
	key, ok := c.PublicKey.(*mldsa.PublicKey)
	return ok && c.IsCA == ca && (c.SignatureAlgorithm == x509.MLDSA65 || c.SignatureAlgorithm == x509.MLDSA87) &&
		(key.Parameters() == mldsa.MLDSA65() || (ca && key.Parameters() == mldsa.MLDSA87()))
}

// Called on freshly loaded TLS material before the Kine and ZAP wrappers.
// The wrappers preserve VerifyConnection and enforce the pure KEM group.
func enforceFleetIdentity(c *tls.Config, server bool) error {
	if c == nil || c.InsecureSkipVerify || len(c.Certificates) != 1 || len(c.Certificates[0].Certificate) == 0 ||
		c.Certificates[0].PrivateKey == nil || (server && (c.ClientCAs == nil || c.ClientAuth != tls.RequireAndVerifyClientCert)) ||
		(!server && c.RootCAs == nil) {
		return errors.New("fleet TLS requires a local identity and verified peer trust")
	}
	for i, der := range c.Certificates[0].Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !fleetCert(cert, i > 0) {
			return errors.New("invalid fleet ML-DSA-65 identity or ML-DSA-65/87 issuer")
		}
	}
	c.MaxVersion = tls.VersionTLS13
	c.SessionTicketsDisabled = true
	previous := c.VerifyConnection
	c.VerifyConnection = func(s tls.ConnectionState) error {
		if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			return errors.New("missing freshly verified fleet peer")
		}
		for _, chain := range s.VerifiedChains {
			for i, cert := range chain {
				if !fleetCert(cert, i > 0) {
					return errors.New("invalid fleet peer certificate role or algorithm")
				}
			}
		}
		if previous != nil {
			return previous(s)
		}
		return nil
	}
	return nil
}
