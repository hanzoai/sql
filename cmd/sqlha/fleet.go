// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/lease"
)

// NormalizeArch normalizes CPU architecture strings across Go (`arm64`/`amd64`)
// and Rust (`aarch64`/`x86_64`) into canonical Go-style labels (`arm64`/`amd64`).
func NormalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "arm64", "aarch64":
		return "arm64"
	case "amd64", "x86_64", "x64":
		return "amd64"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// LocalArch returns the canonical CPU architecture of the current process.
func LocalArch() string {
	return NormalizeArch(runtime.GOARCH)
}

// IsCrossArch reports whether primaryArch and localArch are both known and distinct.
// Whenever this returns true, physical PostgreSQL replication (sql_basebackup, sql_rewind,
// standby.signal / primary_conninfo) is strictly forbidden because PG data directories
// and WAL binary layouts are incompatible across CPU architectures.
func IsCrossArch(primaryArch, localArch string) bool {
	p := NormalizeArch(primaryArch)
	l := NormalizeArch(localArch)
	return p != "" && l != "" && p != l
}

// LeaseMetadata is carried in lease.WriterLease.Payload (JSON) so every standby
// discovers the authoritative primary's CPU architecture before selecting physical
// vs logical replication.
type LeaseMetadata struct {
	Arch            string `json:"arch,omitempty"`
	ReplicationMode string `json:"replication_mode,omitempty"`
}

// EncodeLeasePayload encodes normalized node CPU architecture into a compact
// JSON payload suitable for lease.WriterLease.Payload.
func EncodeLeasePayload(arch string) string {
	norm := NormalizeArch(arch)
	if norm == "" {
		return ""
	}
	b, err := json.Marshal(LeaseMetadata{Arch: norm})
	if err != nil {
		return ""
	}
	return string(b)
}

// LeaseArch extracts the normalized primary CPU architecture from a Quasar lease.
func LeaseArch(wl lease.WriterLease) string {
	raw := strings.TrimSpace(wl.Payload)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "{") {
		var meta LeaseMetadata
		if err := json.Unmarshal([]byte(raw), &meta); err == nil {
			return NormalizeArch(meta.Arch)
		}
		return ""
	}
	return NormalizeArch(raw)
}

// StandbyCandidateInfo pairs a promotion candidate with its CPU architecture
// and replication mode for mixed-architecture candidate discovery.
type StandbyCandidateInfo struct {
	adapters.StandbyCandidate
	Arch            string          `json:"arch,omitempty"`
	ReplicationMode ReplicationMode `json:"replication_mode,omitempty"`
}

// ArchCandidateProvider is an optional CandidateProvider extension that reports
// per-candidate CPU architecture and replication mode alongside WAL position.
type ArchCandidateProvider interface {
	ArchCandidates(ctx context.Context, self StandbyCandidateInfo) ([]StandbyCandidateInfo, uint32, error)
}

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
