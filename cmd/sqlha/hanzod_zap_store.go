// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/ha/lease"
	"zap-proto.io/go/transport"
)

// Native hanzod Pure-PQ binary ZAP lease wire constants (1-to-1 with
// hanzod daemon/src/ha/quasar_zap.rs and kv/cmd/kvha/hanzod_zap_store.go).
const (
	zapOpLeaseGet        uint16 = 0x40
	zapOpLeaseGetResp    uint16 = 0x41
	zapOpLeaseCreate     uint16 = 0x42
	zapOpLeaseCreateResp uint16 = 0x43
	zapOpLeaseCAS        uint16 = 0x44
	zapOpLeaseCASResp    uint16 = 0x45

	zapLeaseErrOK          uint8 = 0
	zapLeaseErrConflict    uint8 = 1
	zapLeaseErrStaleEpoch  uint8 = 2
	zapLeaseErrInvalidKey  uint8 = 3
	zapLeaseErrUnavailable uint8 = 4
	zapLeaseErrMalformed   uint8 = 5

	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2
	zapMaxFrameSize             = 4 * 1024 * 1024

	defaultZAPService      = "sql"
	defaultZAPRPCTimeout   = 3 * time.Second
	defaultZAPPort         = "9182"
	defaultPQTLSServerName = "hanzo-pq-zap.internal"
)

var (
	// ErrPQConfigRequired is returned fail-closed when Pure-PQ mTLS 1.3
	// configuration is required but TLS materials are missing.
	ErrPQConfigRequired = errors.New("sqlha/zap: post-quantum TLS configuration is required (fail-closed)")

	// ErrNonPQCertificate is returned fail-closed when a certificate or CA is
	// not FIPS 204 ML-DSA-65 (or ML-DSA-65/87 CA).
	ErrNonPQCertificate = errors.New("sqlha/zap: peer TLS certificate is not FIPS 204 ML-DSA")

	// ErrHAHTTPForbidden is returned fail-closed when an http:// or https://
	// HA endpoint is configured instead of native Pure-PQ ZAP (:9182).
	ErrHAHTTPForbidden = errors.New("sqlha/zap: http(s):// HA lease transport is forbidden; use native Pure-PQ ZAP (zap+pq://host:9182)")

	// ErrHAPlainZAPForbidden is returned fail-closed when a plaintext zap://
	// HA endpoint is configured instead of zap+pq://.
	ErrHAPlainZAPForbidden = errors.New("sqlha/zap: plaintext zap:// HA endpoint is forbidden; use zap+pq://host:9182")

	// ErrHALegacyPortForbidden is returned fail-closed when a legacy etcd/kine
	// (:2379) or HTTP HA (:9183) port is configured instead of native ZAP (:9182).
	ErrHALegacyPortForbidden = errors.New("sqlha/zap: legacy :2379/:9183 HA port is forbidden; use native Pure-PQ ZAP (:9182)")
)

// HanzodZAPStoreConfig configures a native Pure-PQ binary ZAP (:9182) lease
// store speaking directly to hanzod's Quasar HA lease plane (opcodes 0x40-0x45,
// zero etcd/kine, zero gRPC).
type HanzodZAPStoreConfig struct {
	Endpoints  []string
	Service    string
	NodeID     string
	TLSConfig  *tls.Config
	RequirePQ  bool
	PurePQ     bool
	RPCTimeout time.Duration
}

// HanzodZAPStore implements hanzo.ai/ha/lease.Store over persistent pooled
// Pure-PQ mTLS 1.3 binary ZAP connections to hanzod (:9182).
type HanzodZAPStore struct {
	endpoints []string
	service   string
	nodeID    string
	timeout   time.Duration
	tlsCfg    *tls.Config

	mu     sync.Mutex
	idx    int
	corrID atomic.Uint32

	connMu   sync.Mutex
	conn     net.Conn
	connAddr string
	closed   bool
}

var _ lease.Store = (*HanzodZAPStore)(nil)

// normalizeZAPEndpoint validates and normalizes a native Pure-PQ ZAP (:9182)
// HA endpoint (zap+pq://host:port, zap+purepq://host:port, or bare host[:port]).
// Fails closed on http(s)://, plaintext zap://, legacy :2379/:9183 ports, and
// unknown schemes.
func normalizeZAPEndpoint(raw string) (string, error) {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return "", nil
	}
	low := strings.ToLower(ep)
	switch {
	case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"):
		return "", fmt.Errorf("%w: %q", ErrHAHTTPForbidden, raw)
	case strings.HasPrefix(low, "zap://"):
		return "", fmt.Errorf("%w: %q", ErrHAPlainZAPForbidden, raw)
	case strings.HasPrefix(low, "zap+purepq://"):
		ep = ep[len("zap+purepq://"):]
	case strings.HasPrefix(low, "zap+pq://"):
		ep = ep[len("zap+pq://"):]
	case strings.Contains(ep, "://"):
		return "", fmt.Errorf("%w: unsupported HA endpoint scheme %q (want zap+pq://host:9182)", ErrInvalidConfig, raw)
	}
	ep = strings.TrimRight(strings.TrimSpace(ep), "/")
	if ep == "" || strings.ContainsAny(ep, "/?#@") {
		return "", fmt.Errorf("%w: invalid HA ZAP endpoint %q", ErrInvalidConfig, raw)
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		if strings.HasPrefix(ep, "[") && strings.HasSuffix(ep, "]") {
			host = ep[1 : len(ep)-1]
			port = defaultZAPPort
		} else if !strings.Contains(ep, ":") {
			host = ep
			port = defaultZAPPort
		} else {
			return "", fmt.Errorf("%w: invalid HA ZAP endpoint %q: %v", ErrInvalidConfig, raw, err)
		}
	}
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return "", fmt.Errorf("%w: empty host in HA ZAP endpoint %q", ErrInvalidConfig, raw)
	}
	if port == "" {
		port = defaultZAPPort
	}
	if port == "2379" || port == "9183" {
		return "", fmt.Errorf("%w: %q", ErrHALegacyPortForbidden, raw)
	}
	pnum, err := strconv.Atoi(port)
	if err != nil || pnum <= 0 || pnum > 65535 {
		return "", fmt.Errorf("%w: invalid port in HA ZAP endpoint %q", ErrInvalidConfig, raw)
	}
	return net.JoinHostPort(host, port), nil
}

func defaultSQLZAPNodeID() string {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) != "" {
		return "sql-ha-" + strings.TrimSpace(host)
	}
	return "sql-ha"
}

// NewHanzodZAPStore constructs a fail-closed Pure-PQ binary ZAP lease store.
func NewHanzodZAPStore(cfg HanzodZAPStoreConfig) (*HanzodZAPStore, error) {
	var eps []string
	for _, raw := range cfg.Endpoints {
		norm, err := normalizeZAPEndpoint(raw)
		if err != nil {
			return nil, err
		}
		if norm != "" {
			eps = append(eps, norm)
		}
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("%w: no hanzod ZAP endpoints configured", lease.ErrInvalidConfig)
	}
	if cfg.TLSConfig == nil {
		return nil, fmt.Errorf("%w: %w: Pure-PQ mTLS 1.3 TLSConfig is required for native ZAP lease store", ErrInvalidConfig, ErrPQConfigRequired)
	}
	strictTLS := cfg.TLSConfig.Clone()
	if err := enforceFleetIdentity(strictTLS, false); err != nil {
		return nil, fmt.Errorf("%w: %w: %w", transport.ErrPurePQRequired, ErrNonPQCertificate, err)
	}
	zapTLS := transport.PurePQTLSConfig(strictTLS)
	if zapTLS.ServerName == "" {
		zapTLS.ServerName = defaultPQTLSServerName
	}

	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = defaultZAPRPCTimeout
	}
	service := strings.TrimSpace(cfg.Service)
	if service == "" {
		service = defaultZAPService
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = defaultSQLZAPNodeID()
	}

	return &HanzodZAPStore{
		endpoints: eps,
		service:   service,
		nodeID:    nodeID,
		timeout:   timeout,
		tlsCfg:    zapTLS,
	}, nil
}

// TLSConfig returns a clone of the enforced Pure-PQ mTLS 1.3 client TLS config.
func (s *HanzodZAPStore) TLSConfig() *tls.Config {
	if s.tlsCfg == nil {
		return nil
	}
	return s.tlsCfg.Clone()
}

// Endpoints returns the normalized native ZAP endpoint list.
func (s *HanzodZAPStore) Endpoints() []string {
	return append([]string(nil), s.endpoints...)
}

// Close closes any active persistent Pure-PQ ZAP connection.
func (s *HanzodZAPStore) Close() error {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.closed = true
	return s.closeConnLocked()
}

func (s *HanzodZAPStore) closeConnLocked() error {
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	s.connAddr = ""
	return err
}

func (s *HanzodZAPStore) orderedEndpoints() []string {
	s.mu.Lock()
	start := s.idx % len(s.endpoints)
	s.mu.Unlock()
	out := make([]string, len(s.endpoints))
	for i := range s.endpoints {
		out[i] = s.endpoints[(start+i)%len(s.endpoints)]
	}
	return out
}

func (s *HanzodZAPStore) advanceEndpoint() {
	s.mu.Lock()
	s.idx = (s.idx + 1) % len(s.endpoints)
	s.mu.Unlock()
}

type zapLeaseWireResp struct {
	OK      bool
	Exists  bool
	ErrCode uint8
	ModRev  int64
	Value   []byte
	Err     string
}

func (s *HanzodZAPStore) dialConnLocked(ctx context.Context, addr string) (net.Conn, error) {
	if s.closed {
		return nil, errors.New("sqlha/zap: store closed")
	}
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.timeout, KeepAlive: 30 * time.Second},
		Config:    s.tlsCfg.Clone(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial Pure-PQ ZAP: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	if err := zapWriteLEFrame(conn, zapEncodeNodeIDHandshake(s.nodeID)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write ZAP handshake: %w", err)
	}
	peerHS, err := zapReadLEFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ZAP handshake: %w", err)
	}
	if _, ok := zapDecodeNodeIDHandshake(peerHS); !ok {
		_ = conn.Close()
		return nil, errors.New("invalid ZAP peer handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *HanzodZAPStore) exchangeLocked(ctx context.Context, conn net.Conn, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	corrID := s.corrID.Add(1)
	frame := zapWrapCorrelated(corrID, zapReqFlagReq, zapEncodeRaw(reqOp, payload))
	if err := zapWriteLEFrame(conn, frame); err != nil {
		return zapLeaseWireResp{}, fmt.Errorf("write ZAP lease req 0x%x: %w", reqOp, err)
	}
	for {
		raw, err := zapReadLEFrame(conn)
		if err != nil {
			return zapLeaseWireResp{}, fmt.Errorf("read ZAP lease resp: %w", err)
		}
		gotCorr, flag, inner, ok := zapUnwrapCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, rpay, ok := zapDecodeRaw(inner)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed ZAP frame")
		}
		if op != expectedRespOp {
			return zapLeaseWireResp{}, fmt.Errorf("unexpected ZAP resp op 0x%x (want 0x%x)", op, expectedRespOp)
		}
		parsed, ok := zapDecodeLeaseResp(rpay)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed binary lease resp")
		}
		return parsed, nil
	}
}

func (s *HanzodZAPStore) doSingle(ctx context.Context, addr string, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		reused := false
		if s.conn == nil || s.connAddr != addr {
			_ = s.closeConnLocked()
			conn, err := s.dialConnLocked(ctx, addr)
			if err != nil {
				return zapLeaseWireResp{}, err
			}
			s.conn = conn
			s.connAddr = addr
		} else {
			reused = true
		}

		resp, err := s.exchangeLocked(ctx, s.conn, reqOp, expectedRespOp, payload)
		if err == nil {
			return resp, nil
		}
		_ = s.closeConnLocked()
		if !reused || ctx.Err() != nil {
			return zapLeaseWireResp{}, err
		}
	}
	return zapLeaseWireResp{}, errors.New("sqlha/zap: lease RPC failed after reconnect")
}

func (s *HanzodZAPStore) roundTrip(ctx context.Context, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return zapLeaseWireResp{}, ctx.Err()
		}
		resp, err := s.doSingle(ctx, ep, reqOp, expectedRespOp, payload)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", ep, err)
			s.advanceEndpoint()
			continue
		}
		if !resp.OK && resp.ErrCode == zapLeaseErrUnavailable {
			lastErr = fmt.Errorf("%s: unavailable: %s", ep, resp.Err)
			s.advanceEndpoint()
			continue
		}
		if resp.OK || resp.ErrCode == zapLeaseErrConflict || resp.ErrCode == zapLeaseErrStaleEpoch {
			return resp, nil
		}
		return resp, fmt.Errorf("sqlha/zap op 0x%x failed (code=%d): %s", reqOp, resp.ErrCode, resp.Err)
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return zapLeaseWireResp{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

func decodeZAPLeaseRecord(resp zapLeaseWireResp) (lease.Record, error) {
	if !resp.Exists || len(resp.Value) == 0 || string(resp.Value) == "null" {
		return lease.Record{Exists: false, ModRev: resp.ModRev}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(resp.Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("sqlha/zap decode lease: %w", err)
	}
	// Bridge top-level "arch" emitted by hanzod's HaWriterLease into wl.Payload
	// when Payload does not already carry arch metadata.
	if LeaseArch(wl) == "" {
		var raw struct {
			Arch string `json:"arch"`
		}
		if err := json.Unmarshal(resp.Value, &raw); err == nil {
			if arch := NormalizeArch(raw.Arch); arch != "" {
				wl.Payload = EncodeLeasePayload(arch)
			}
		}
	}
	return lease.Record{
		Lease:  wl,
		ModRev: resp.ModRev,
		Exists: true,
	}, nil
}

func encodeZAPLeaseValue(next lease.WriterLease) ([]byte, error) {
	arch := LeaseArch(next)
	if arch == "" {
		return json.Marshal(next)
	}
	// Emit both canonical WriterLease fields (including payload) and top-level "arch"
	// so hanzod (HaWriterLease.arch) and hanzo-sql-ha (LeaseArch) interoperate directly.
	wire := struct {
		lease.WriterLease
		Arch string `json:"arch,omitempty"`
	}{
		WriterLease: next,
		Arch:        arch,
	}
	return json.Marshal(wire)
}

// Get reads the current lease record over native Pure-PQ binary ZAP (:9182).
func (s *HanzodZAPStore) Get(ctx context.Context, key string) (lease.Record, error) {
	resp, err := s.roundTrip(ctx, zapOpLeaseGet, zapOpLeaseGetResp, zapEncodeLeaseGetReq(key))
	if err != nil {
		return lease.Record{}, err
	}
	return decodeZAPLeaseRecord(resp)
}

// Create atomically creates key if absent over native Pure-PQ binary ZAP (:9182).
func (s *HanzodZAPStore) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	if next.Epoch == 0 || strings.TrimSpace(next.Node) == "" {
		return false, lease.Record{}, fmt.Errorf("%w: positive epoch and node required", lease.ErrInvalidConfig)
	}
	val, err := encodeZAPLeaseValue(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	resp, err := s.roundTrip(ctx, zapOpLeaseCreate, zapOpLeaseCreateResp, zapEncodeLeaseCreateReq(key, s.service, val))
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, err := decodeZAPLeaseRecord(resp)
	if err != nil {
		return false, lease.Record{}, err
	}
	return resp.OK, rec, nil
}

// CompareAndSwap atomically updates key if ModRev matches over native Pure-PQ binary ZAP (:9182).
func (s *HanzodZAPStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	if next.Epoch == 0 || strings.TrimSpace(next.Node) == "" {
		return false, lease.Record{}, fmt.Errorf("%w: positive epoch and node required", lease.ErrInvalidConfig)
	}
	val, err := encodeZAPLeaseValue(next)
	if err != nil {
		return false, lease.Record{}, err
	}
	resp, err := s.roundTrip(ctx, zapOpLeaseCAS, zapOpLeaseCASResp, zapEncodeLeaseCASReq(key, expectedModRev, s.service, val))
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, err := decodeZAPLeaseRecord(resp)
	if err != nil {
		return false, lease.Record{}, err
	}
	return resp.OK, rec, nil
}

func zapEncodeLeaseGetReq(key string) []byte {
	out := make([]byte, 2+len(key))
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(key)))
	copy(out[2:], key)
	return out
}

func zapEncodeLeaseCreateReq(key, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func zapEncodeLeaseCASReq(key string, expectedModRev int64, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+8+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint64(out[pos:pos+8], uint64(expectedModRev))
	pos += 8
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func zapDecodeLeaseResp(raw []byte) (zapLeaseWireResp, bool) {
	if len(raw) < 15 {
		return zapLeaseWireResp{}, false
	}
	okVal := raw[0] != 0
	exists := raw[1] != 0
	errCode := raw[2]
	modRev := int64(binary.LittleEndian.Uint64(raw[3:11]))
	vlen := int(binary.LittleEndian.Uint32(raw[11:15]))
	pos := 15
	if vlen < 0 || len(raw) < pos+vlen+2 {
		return zapLeaseWireResp{}, false
	}
	val := make([]byte, vlen)
	copy(val, raw[pos:pos+vlen])
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return zapLeaseWireResp{}, false
	}
	return zapLeaseWireResp{
		OK:      okVal,
		Exists:  exists,
		ErrCode: errCode,
		ModRev:  modRev,
		Value:   val,
		Err:     string(raw[pos : pos+elen]),
	}, true
}

func zapWriteLEFrame(w io.Writer, frame []byte) error {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

func zapReadLEFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || int(n) > zapMaxFrameSize {
		return nil, fmt.Errorf("invalid ZAP frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func zapEncodeNodeIDHandshake(nodeID string) []byte {
	n := len(nodeID)
	if n > zapMaxNodeIDLen {
		n = zapMaxNodeIDLen
	}
	buf := make([]byte, zapHeaderSize+64)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	copy(buf[zapHeaderSize:zapHeaderSize+n], nodeID[:n])
	binary.LittleEndian.PutUint32(buf[zapHeaderSize+zapMaxNodeIDLen:zapHeaderSize+64], uint32(n))
	return buf
}

func zapDecodeNodeIDHandshake(raw []byte) (string, bool) {
	if len(raw) < zapHeaderSize+64 || string(raw[0:4]) != "ZAP\x00" {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return "", false
	}
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize || totalSz > len(raw) || rootOff+64 > totalSz {
		return "", false
	}
	idLen := int(binary.LittleEndian.Uint32(raw[rootOff+zapMaxNodeIDLen : rootOff+64]))
	if idLen == 0 || idLen > zapMaxNodeIDLen {
		return "", false
	}
	return string(raw[rootOff : rootOff+idLen]), true
}

func zapEncodeRaw(op uint16, payload []byte) []byte {
	total := zapHeaderSize + 8 + len(payload)
	buf := make([]byte, total)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], op<<8)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	if len(payload) > 0 {
		binary.LittleEndian.PutUint32(buf[zapHeaderSize:zapHeaderSize+4], 8)
		binary.LittleEndian.PutUint32(buf[zapHeaderSize+4:zapHeaderSize+8], uint32(len(payload)))
		copy(buf[zapHeaderSize+8:], payload)
	}
	return buf
}

func zapDecodeRaw(raw []byte) (uint16, []byte, bool) {
	if len(raw) < zapHeaderSize+8 || string(raw[0:4]) != "ZAP\x00" {
		return 0, nil, false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return 0, nil, false
	}
	flags := binary.LittleEndian.Uint16(raw[6:8])
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize+8 || totalSz > len(raw) || rootOff+8 > totalSz {
		return 0, nil, false
	}
	op := flags >> 8
	relOff := int(int32(binary.LittleEndian.Uint32(raw[rootOff : rootOff+4])))
	length := int(binary.LittleEndian.Uint32(raw[rootOff+4 : rootOff+8]))
	if length == 0 {
		return op, nil, true
	}
	start := rootOff + relOff
	end := start + length
	if start < zapHeaderSize || end > totalSz {
		return 0, nil, false
	}
	out := make([]byte, length)
	copy(out, raw[start:end])
	return op, out, true
}

func zapWrapCorrelated(corrID, flag uint32, zapMsg []byte) []byte {
	out := make([]byte, zapCorrelatedHdrSize+len(zapMsg))
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)
	copy(out[zapCorrelatedHdrSize:], zapMsg)
	return out
}

func zapUnwrapCorrelated(frame []byte) (uint32, uint32, []byte, bool) {
	if len(frame) < zapCorrelatedHdrSize+zapHeaderSize {
		return 0, 0, nil, false
	}
	flag := binary.LittleEndian.Uint32(frame[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, nil, false
	}
	if string(frame[8:12]) != "ZAP\x00" {
		return 0, 0, nil, false
	}
	corrID := binary.LittleEndian.Uint32(frame[0:4])
	return corrID, flag, frame[zapCorrelatedHdrSize:], true
}
