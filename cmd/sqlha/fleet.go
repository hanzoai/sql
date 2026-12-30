// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

func tlsBundleExists(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

// stripZAPScheme removes a zap+pq:// or zap+purepq:// prefix if present,
// returning the remaining host:port string.
func stripZAPScheme(raw string) string {
	s := strings.TrimSpace(raw)
	for _, pfx := range []string{"zap+purepq://", "zap+pq://"} {
		if len(s) >= len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			return s[len(pfx):]
		}
	}
	return s
}

// The backend hop after ZAP termination must stay in this network namespace.
// Accept bare numeric loopback host:port or zap+pq:// / zap+purepq:// loopback
// endpoints, and parse an IP literal directly so this decision never depends on DNS.
func fleetLoopbackBackend(raw string) bool {
	ap, err := netip.ParseAddrPort(stripZAPScheme(raw))
	return err == nil && ap.Port() != 0 && ap.Addr().Zone() == "" && ap.Addr().IsLoopback()
}

// A 65 identity can carry an 87 issuer signature. Check both roles.
func fleetCert(c *x509.Certificate, ca bool) bool {
	key, ok := c.PublicKey.(*mldsa.PublicKey)
	return ok && c.IsCA == ca && (c.SignatureAlgorithm == x509.MLDSA65 || c.SignatureAlgorithm == x509.MLDSA87) &&
		(key.Parameters() == mldsa.MLDSA65() || (ca && key.Parameters() == mldsa.MLDSA87()))
}

// Called on freshly loaded TLS material before the Hanzod ZAP and ZAP proxy wrappers.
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
