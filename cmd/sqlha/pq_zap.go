// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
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

// PQZAPConfig configures the strict Post-Quantum ZAP proxy listener.
type PQZAPConfig struct {
	ListenAddr         string
	BackendAddr        string
	TLSConfig          *tls.Config
	Authorizer         WriteAuthorizer
	HandshakeTimeout   time.Duration
	DialTimeout        time.Duration
	FenceCheckInterval time.Duration
	Logger             *slog.Logger
}

// BuildZAPServerTLSConfig builds a strict Post-Quantum server *tls.Config
// (TLS 1.3 + X25519MLKEM768 only) from SQL_ZAP_TLS_* paths. It fails closed if
// cert/key are missing or invalid — zero plaintext fallback.
func BuildZAPServerTLSConfig(cfg Config) (*tls.Config, error) {
	if strings.TrimSpace(cfg.ZAPTLSCert) == "" || strings.TrimSpace(cfg.ZAPTLSKey) == "" {
		return nil, fmt.Errorf("%w: SQL_ZAP_TLS_CERT and SQL_ZAP_TLS_KEY are required for PQ ZAP listener", ErrInvalidConfig)
	}
	cert, err := tls.LoadX509KeyPair(cfg.ZAPTLSCert, cfg.ZAPTLSKey)
	if err != nil {
		return nil, fmt.Errorf("%w: load SQL_ZAP_TLS_CERT/KEY: %v", ErrInvalidConfig, err)
	}
	base := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}
	if strings.TrimSpace(cfg.ZAPTLSCA) != "" {
		pool, err := loadCertPool(cfg.ZAPTLSCA)
		if err != nil {
			return nil, fmt.Errorf("%w: load SQL_ZAP_TLS_CA: %v", ErrInvalidConfig, err)
		}
		base.ClientCAs = pool
		if cfg.ZAPRequireClientCert {
			base.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			base.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if cfg.ZAPRequireClientCert {
		return nil, fmt.Errorf("%w: SQL_ZAP_REQUIRE_CLIENT_CERT=true requires SQL_ZAP_TLS_CA", ErrInvalidConfig)
	}
	return transport.PQTLSConfig(base), nil
}

// PQZAPProxy terminates strict Post-Quantum ZAP TLS (TLS 1.3 + X25519MLKEM768
// via zap-proto.io/go/transport.WrapPQListener), enforces Quasar write-fencing
// fail-closed, and proxies full-duplex ZAP frames to the local loopback zap_fdw
// listener.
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

// NewPQZAPProxy binds the TCP listener and wraps it with transport.WrapPQListener
// pinned strictly to TLS 1.3 + X25519MLKEM768. Fails fast if TLS materials or
// write authorizer are missing — zero plaintext fallback.
func NewPQZAPProxy(cfg PQZAPConfig) (*PQZAPProxy, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, fmt.Errorf("%w: PQ ZAP listen address is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.BackendAddr) == "" {
		cfg.BackendAddr = defaultZAPBackendAddr
	}
	if cfg.TLSConfig == nil || (len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetCertificate == nil) {
		return nil, fmt.Errorf("%w: PQ ZAP listener requires a TLS server certificate (zero plaintext fallback)", ErrInvalidConfig)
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

	tlsCfg := cfg.TLSConfig.Clone()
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

	return &PQZAPProxy{
		cfg:    cfg,
		ln:     transport.WrapPQListener(rawLn, tlsCfg),
		logger: logger,
		stopCh: make(chan struct{}),
		active: make(map[net.Conn]struct{}),
	}, nil
}

// Addr returns the bound listener address (useful when listening on ":0").
func (p *PQZAPProxy) Addr() net.Addr {
	return p.ln.Addr()
}

// Start begins accepting PQ ZAP connections and watching Quasar write-fencing state.
func (p *PQZAPProxy) Start() {
	p.startOnce.Do(func() {
		p.logger.Info("serving strict PQ ZAP proxy (TLS 1.3 + X25519MLKEM768)",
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

	// Explicit post-handshake PQ verification on every accepted connection.
	st := tc.ConnectionState()
	if err := transport.VerifyPQTLSState(&st); err != nil {
		p.logger.Warn("rejected ZAP connection failing PQ TLS verification",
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

	proxyFullDuplex(tc, backend)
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
