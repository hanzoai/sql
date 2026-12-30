// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"zap-proto.io/go/transport"
)

const (
	defaultZAPHandshakeTimeout   = 5 * time.Second
	defaultZAPBackendDialTimeout = 3 * time.Second
	defaultZAPFenceCheckInterval = 250 * time.Millisecond
)

// ErrWriteNotAuthorized is returned when a ZAP connection is rejected because
// the local SQL supervisor is not the Quasar-authorized primary writer.
var ErrWriteNotAuthorized = errors.New("sqlha: ZAP connection refused (node is not Quasar-authorized primary)")

// WriteAuthorizer reports the current Quasar HA supervisor status used to gate
// inbound ZAP connections fail-closed.
type WriteAuthorizer interface {
	Status() SupervisorStatus
}

// PQZAPConfig configures the strict Pure-PQ mTLS 1.3 ZAP proxy listener.
// Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65 leaf / ML-DSA-65/87 CA) is
// unconditional — classical curves, hybrid X25519MLKEM768, non-ML-DSA-65
// certs, one-way TLS, and plaintext are always rejected fail-closed.
type PQZAPConfig struct {
	ListenAddr         string
	BackendAddr        string
	TLSConfig          *tls.Config
	BackendTLSConfig   *tls.Config
	Authorizer         WriteAuthorizer
	HandshakeTimeout   time.Duration
	DialTimeout        time.Duration
	FenceCheckInterval time.Duration
	Logger             *slog.Logger
}

func certChainIsMLDSA(cert *tls.Certificate) (bool, error) {
	if cert == nil {
		return false, fmt.Errorf("%w: nil certificate", transport.ErrPurePQRequired)
	}
	if len(cert.Certificate) > 0 {
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return false, fmt.Errorf("%w: parse certificate[%d]: %v", transport.ErrPurePQRequired, i, err)
			}
			if !fleetCert(parsed, i > 0) {
				return false, nil
			}
		}
		return true, nil
	}
	if cert.Leaf != nil {
		return fleetCert(cert.Leaf, false), nil
	}
	return false, fmt.Errorf("%w: empty certificate", transport.ErrPurePQRequired)
}

func verifyPurePQStaticCerts(cfg *tls.Config) error {
	if cfg == nil {
		return fmt.Errorf("%w: nil TLS config", transport.ErrPurePQRequired)
	}
	for i := range cfg.Certificates {
		ok, err := certChainIsMLDSA(&cfg.Certificates[i])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: configured certificate[%d] is not FIPS 204 ML-DSA-65 (or ML-DSA-65/87 CA)", transport.ErrPurePQRequired, i)
		}
	}
	return nil
}

func verifyProxyTLSState(st *tls.ConnectionState) error {
	if err := transport.VerifyPurePQTLSState(st); err != nil {
		return err
	}
	if st.DidResume || len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 {
		return fmt.Errorf("%w: fresh verified ML-DSA-65 mTLS peer identity required", transport.ErrPurePQRequired)
	}
	for i, cert := range st.PeerCertificates {
		if !fleetCert(cert, i > 0) {
			return fmt.Errorf("%w: peer certificate[%d] is not ML-DSA-65 leaf / ML-DSA-65/87 issuer", transport.ErrPurePQRequired, i)
		}
	}
	for ci, chain := range st.VerifiedChains {
		for i, cert := range chain {
			if !fleetCert(cert, i > 0) {
				return fmt.Errorf("%w: verified chain[%d][%d] is not ML-DSA-65 leaf / ML-DSA-65/87 issuer", transport.ErrPurePQRequired, ci, i)
			}
		}
	}
	return nil
}

// BuildZAPServerTLSConfig builds a strict Pure-PQ mTLS 1.3 server *tls.Config
// from ZAP_TLS_* paths (MLKEM1024 + ML-DSA-65 leaf + ML-DSA-65/87 CA +
// RequireAndVerifyClientCert). Fails closed if cert, key, or CA are missing,
// invalid, or non-ML-DSA-65 — zero hybrid, one-way, or plaintext fallback.
func BuildZAPServerTLSConfig(cfg Config) (*tls.Config, error) {
	if strings.TrimSpace(cfg.ZAPTLSCert) == "" || strings.TrimSpace(cfg.ZAPTLSKey) == "" {
		return nil, fmt.Errorf("%w: ZAP_TLS_CERT and ZAP_TLS_KEY are required for Pure-PQ mTLS ZAP listener", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.ZAPTLSCA) == "" {
		return nil, fmt.Errorf("%w: %w: ZAP_TLS_CA is required for Pure-PQ mTLS ZAP listener (one-way TLS forbidden)", ErrInvalidConfig, transport.ErrPurePQRequired)
	}
	cert, err := tls.LoadX509KeyPair(cfg.ZAPTLSCert, cfg.ZAPTLSKey)
	if err != nil {
		return nil, fmt.Errorf("%w: load ZAP_TLS_CERT/KEY: %v", ErrInvalidConfig, err)
	}
	certMLDSA, err := certChainIsMLDSA(&cert)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect ZAP_TLS_CERT: %v", ErrInvalidConfig, err)
	}
	if !certMLDSA {
		return nil, fmt.Errorf("%w: %w: ZAP_TLS_CERT must use FIPS 204 ML-DSA-65 leaf / ML-DSA-65/87 issuer", ErrInvalidConfig, transport.ErrPurePQRequired)
	}
	pool, caMLDSA, err := loadCertPoolWithPQCheck(cfg.ZAPTLSCA)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: load ZAP_TLS_CA: %v", ErrInvalidConfig, transport.ErrPurePQRequired, err)
	}
	if !caMLDSA {
		return nil, fmt.Errorf("%w: %w: ZAP_TLS_CA must use FIPS 204 ML-DSA-65/87 CA certificates", ErrInvalidConfig, transport.ErrPurePQRequired)
	}
	base := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	if err := enforceFleetIdentity(base, true); err != nil {
		return nil, fmt.Errorf("%w: %w: ZAP: %v", ErrInvalidConfig, transport.ErrPurePQRequired, err)
	}
	return transport.PurePQTLSConfig(base), nil
}

// BuildZAPBackendTLSConfig loads the proxy's dedicated zap_fdw client identity.
// The server name is a verification target only. Dialing always uses the literal loopback address.
func BuildZAPBackendTLSConfig(cfg Config) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(cfg.ZAPBackendTLSCert, cfg.ZAPBackendTLSKey)
	if err != nil {
		return nil, fmt.Errorf("%w: load ZAP_BACKEND_TLS_CERT/KEY: %v", ErrInvalidConfig, err)
	}
	pool, pq, err := loadCertPoolWithPQCheck(cfg.ZAPBackendTLSCA)
	if err != nil || !pq {
		return nil, fmt.Errorf("%w: %w: ZAP_BACKEND_TLS_CA requires ML-DSA-65/87 trust", ErrInvalidConfig, transport.ErrPurePQRequired)
	}
	return strictBackendTLS(&tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, ServerName: cfg.ZAPBackendServerName})
}

func strictBackendTLS(base *tls.Config) (*tls.Config, error) {
	if base == nil || strings.TrimSpace(base.ServerName) == "" {
		return nil, fmt.Errorf("%w: backend requires a verified server name and client TLS", ErrInvalidConfig)
	}
	c := base.Clone()
	if err := enforceFleetIdentity(c, false); err != nil {
		return nil, fmt.Errorf("%w: %w: backend: %v", ErrInvalidConfig, transport.ErrPurePQRequired, err)
	}
	leaf, err := x509.ParseCertificate(c.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		allowed := false
		for _, use := range leaf.ExtKeyUsage {
			if use == x509.ExtKeyUsageClientAuth || use == x509.ExtKeyUsageAny {
				allowed = true
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: backend identity lacks client auth usage", ErrInvalidConfig)
		}
	}
	c.Certificates = []tls.Certificate{c.Certificates[0]}
	c.Certificates[0].Leaf = leaf
	// Preserve selection callbacks without allowing a different identity on this hop.
	if selectCert := c.GetClientCertificate; selectCert != nil {
		c.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := selectCert(req)
			if err != nil {
				return nil, err
			}
			if cert == nil || len(cert.Certificate) == 0 || !bytes.Equal(cert.Certificate[0], leaf.Raw) {
				return nil, fmt.Errorf("%w: unexpected backend client certificate", transport.ErrPurePQRequired)
			}
			return cert, nil
		}
	}
	return transport.PurePQTLSConfig(c), nil
}

// Require a certificate request on every fresh connection. TLS client handshakes
// can otherwise succeed against one-way TLS despite a configured client identity.
func handshakeBackend(ctx context.Context, raw net.Conn, base *tls.Config) (*tls.Conn, error) {
	conn := tls.Client(raw, base)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if len(state.LocalCertificate) == 0 || !bytes.Equal(state.LocalCertificate[0], base.Certificates[0].Certificate[0]) {
		return nil, fmt.Errorf("%w: missing expected backend client identity", transport.ErrPurePQRequired)
	}
	if err := verifyProxyTLSState(&state); err != nil {
		return nil, err
	}
	return conn, nil
}

// PQZAPProxy terminates unconditional strict Pure-PQ mTLS 1.3 ZAP
// (MLKEM1024 + ML-DSA-65 via zap-proto.io/go/transport.WrapPurePQListener),
// enforces Quasar write-fencing fail-closed, and proxies full-duplex ZAP frames
// to the local loopback zap_fdw listener.
type PQZAPProxy struct {
	cfg    PQZAPConfig
	ln     net.Listener
	logger *slog.Logger

	startOnce sync.Once
	stopOnce  sync.Once
	stopCh    chan struct{}
	acceptWG  sync.WaitGroup
	connWG    sync.WaitGroup

	mu      sync.Mutex
	closing bool
	active  map[net.Conn]struct{}
}

// NewPQZAPProxy binds the TCP listener and unconditionally wraps it with
// transport.WrapPurePQListener enforcing Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65).
// Fails fast if TLS materials, ClientCAs, or write authorizer are missing or
// non-ML-DSA-65 — zero hybrid, one-way, or plaintext fallback.
func NewPQZAPProxy(cfg PQZAPConfig) (*PQZAPProxy, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, fmt.Errorf("%w: PQ ZAP listen address is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.BackendAddr) == "" {
		cfg.BackendAddr = defaultZAPBackendAddr
	}
	cfg.BackendAddr = stripZAPScheme(cfg.BackendAddr)
	if cfg.TLSConfig == nil || (len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetCertificate == nil) {
		return nil, fmt.Errorf("%w: PQ ZAP listener requires a Pure-PQ ML-DSA-65 TLS server certificate (zero plaintext fallback)", ErrInvalidConfig)
	}
	if cfg.TLSConfig.ClientCAs == nil {
		return nil, fmt.Errorf("%w: %w: PQ ZAP listener requires ClientCAs for mutual Pure-PQ TLS (one-way TLS forbidden)", ErrInvalidConfig, transport.ErrPurePQRequired)
	}
	if cfg.Authorizer == nil {
		return nil, fmt.Errorf("%w: PQ ZAP listener requires a Quasar write authorizer", ErrInvalidConfig)
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultZAPHandshakeTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultZAPBackendDialTimeout
	}
	if cfg.FenceCheckInterval <= 0 {
		cfg.FenceCheckInterval = defaultZAPFenceCheckInterval
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if err := verifyPurePQStaticCerts(cfg.TLSConfig); err != nil {
		return nil, fmt.Errorf("sqlha: %w", err)
	}

	tlsCfg := cfg.TLSConfig.Clone()
	tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	if err := enforceFleetIdentity(tlsCfg, true); err != nil {
		return nil, fmt.Errorf("sqlha: %w: %v", transport.ErrPurePQRequired, err)
	}
	if !fleetLoopbackBackend(cfg.BackendAddr) {
		return nil, fmt.Errorf("%w: backend must be numeric loopback with a port", ErrInvalidConfig)
	}
	backendTLS, err := strictBackendTLS(cfg.BackendTLSConfig)
	if err != nil {
		return nil, err
	}
	listenerLeaf, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	if bytes.Equal(listenerLeaf.RawSubjectPublicKeyInfo, backendTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo) {
		return nil, fmt.Errorf("%w: backend client must use a separate key from the listener", ErrInvalidConfig)
	}
	cfg.BackendTLSConfig = backendTLS
	prevVerify := tlsCfg.VerifyConnection
	auth := cfg.Authorizer
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !isWriteAuthorized(auth) {
			return ErrWriteNotAuthorized
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}

	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("sqlha: listen PQ ZAP %s: %w", cfg.ListenAddr, err)
	}

	wrappedLn := transport.WrapPurePQListener(rawLn, tlsCfg)

	return &PQZAPProxy{
		cfg:    cfg,
		ln:     wrappedLn,
		logger: logger,
		stopCh: make(chan struct{}),
		active: make(map[net.Conn]struct{}),
	}, nil
}

// PurePQ reports whether the proxy enforces 100% pure post-quantum mTLS 1.3
// (MLKEM1024 + ML-DSA-65). Always true.
func (p *PQZAPProxy) PurePQ() bool {
	return true
}

// Addr returns the bound listener address (useful when listening on ":0").
func (p *PQZAPProxy) Addr() net.Addr {
	return p.ln.Addr()
}

// Start begins accepting Pure-PQ mTLS ZAP connections and watching Quasar write-fencing state.
func (p *PQZAPProxy) Start() {
	p.startOnce.Do(func() {
		p.logger.Info("serving strict Pure-PQ mTLS 1.3 ZAP proxy",
			"mode", "Pure-PQ mTLS 1.3 + MLKEM1024 + ML-DSA-65",
			"listen", p.ln.Addr().String(),
			"backend", p.cfg.BackendAddr,
		)
		p.acceptWG.Add(2)
		go p.acceptLoop()
		go p.fenceWatchLoop()
	})
}

// Shutdown stops accepting new ZAP connections and drains in-flight connections
// cleanly until ctx expires, at which point remaining connections are closed.
func (p *PQZAPProxy) Shutdown(ctx context.Context) error {
	var closeErr error
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.closing = true
		p.mu.Unlock()
		close(p.stopCh)
		closeErr = p.ln.Close()
	})

	p.acceptWG.Wait()

	drained := make(chan struct{})
	go func() {
		p.connWG.Wait()
		close(drained)
	}()

	select {
	case <-drained:
		return closeErr
	case <-ctx.Done():
		p.closeActiveConns()
		<-drained
		if closeErr != nil {
			return closeErr
		}
		return ctx.Err()
	}
}

// Close immediately closes the listener and all active proxied connections.
func (p *PQZAPProxy) Close() error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := p.Shutdown(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (p *PQZAPProxy) acceptLoop() {
	defer p.acceptWG.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.stopCh:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			p.logger.Warn("PQ ZAP accept error", "err", err)
			continue
		}

		p.connWG.Add(1)
		go p.handleConn(conn)
	}
}

func (p *PQZAPProxy) fenceWatchLoop() {
	defer p.acceptWG.Done()
	ticker := time.NewTicker(p.cfg.FenceCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			if !isWriteAuthorized(p.cfg.Authorizer) {
				p.closeActiveConns()
			}
		}
	}
}

func (p *PQZAPProxy) handleConn(conn net.Conn) {
	defer p.connWG.Done()
	defer conn.Close()

	// Quasar write-fencing gate (pre-handshake): fail closed immediately on
	// standby or demoted members before spending CPU on TLS handshake or
	// touching the local zap_fdw backend.
	if !isWriteAuthorized(p.cfg.Authorizer) {
		p.logger.Debug("rejected ZAP connection: node not Quasar-authorized primary",
			"remote", conn.RemoteAddr().String(),
			"role", p.cfg.Authorizer.Status().Role,
		)
		return
	}

	tc, ok := conn.(*tls.Conn)
	if !ok {
		p.logger.Warn("rejected non-TLS ZAP connection (fail-closed)")
		return
	}

	hsCtx, cancel := context.WithTimeout(context.Background(), p.cfg.HandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hsCtx); err != nil {
		p.logger.Debug("PQ ZAP TLS handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		return
	}

	// Explicit post-handshake Pure-PQ mTLS verification on every accepted connection.
	st := tc.ConnectionState()
	if err := verifyProxyTLSState(&st); err != nil {
		p.logger.Warn("rejected ZAP connection failing Pure-PQ mTLS verification",
			"remote", conn.RemoteAddr().String(), "err", err)
		return
	}

	// Re-verify Quasar write authorization after handshake to eliminate TOCTOU.
	if !p.trackConn(tc) {
		return
	}
	defer p.untrackConn(tc)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), p.cfg.DialTimeout)
	backend, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", p.cfg.BackendAddr)
	dialCancel()
	if err != nil {
		p.logger.Warn("failed to dial local zap_fdw backend", "backend", p.cfg.BackendAddr, "err", err)
		return
	}
	defer backend.Close()

	if !p.trackConn(backend) {
		return
	}
	defer p.untrackConn(backend)

	// Track the raw socket first so fencing and forced shutdown interrupt TLS too.
	backendCtx, cancelBackend := context.WithTimeout(context.Background(), p.cfg.HandshakeTimeout)
	secure, err := handshakeBackend(backendCtx, backend, p.cfg.BackendTLSConfig)
	cancelBackend()
	if err != nil {
		p.logger.Warn("zap_fdw Pure-PQ mTLS handshake failed", "err", err)
		return
	}
	defer secure.Close()
	if !isWriteAuthorized(p.cfg.Authorizer) {
		return
	}
	proxyFullDuplex(tc, secure)
}

func (p *PQZAPProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || !isWriteAuthorized(p.cfg.Authorizer) {
		return false
	}
	p.active[c] = struct{}{}
	return true
}

func (p *PQZAPProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.active, c)
	p.mu.Unlock()
}

func (p *PQZAPProxy) closeActiveConns() {
	p.mu.Lock()
	if len(p.active) == 0 {
		p.mu.Unlock()
		return
	}
	conns := make([]net.Conn, 0, len(p.active))
	for c := range p.active {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func isWriteAuthorized(auth WriteAuthorizer) bool {
	if auth == nil {
		return false
	}
	st := auth.Status()
	return st.Role == RolePrimary && st.WriteAuthorized
}

type writeCloser interface {
	CloseWrite() error
}

func proxyFullDuplex(client *tls.Conn, backend net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if _, err := io.Copy(backend, client); err != nil {
			_ = backend.Close()
			_ = client.Close()
			return
		}
		if wc, ok := backend.(writeCloser); ok {
			_ = wc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		if _, err := io.Copy(client, backend); err != nil {
			_ = client.Close()
			_ = backend.Close()
			return
		}
		_ = client.CloseWrite()
	}()

	wg.Wait()
}
