// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"zap-proto.io/go/transport"
)

// Native Binary SQL ZAP opcodes — exact lockstep with contrib/zap_fdw/zap_protocol.h.
// Zero HTTP, zero JSON, unconditional Pure-PQ mTLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA).
const (
	ZapSQLMagic           = "ZAP\x00"
	ZapSQLHeaderSize      = 16
	ZapSQLRootOffset      = 16
	ZapSQLMaxFrame        = 64 << 20
	ZapSQLBinReqSlotSize  = 32
	ZapSQLBinRespSlotSize = 48

	ZapOpSQLQuery    uint16 = 0x10
	ZapOpSQLExec     uint16 = 0x11
	ZapOpSQLBegin    uint16 = 0x12
	ZapOpSQLCommit   uint16 = 0x13
	ZapOpSQLRollback uint16 = 0x14
	ZapOpSQLPing     uint16 = 0x15
	ZapOpSQLResp     uint16 = 0x1F

	ZapSQLFlagReadOnly uint32 = 1 << 0
	ZapSQLIsoShift     uint32 = 1
)

// SQLIsolation selects a PostgreSQL transaction isolation level in binary ZAP.
type SQLIsolation uint32

const (
	SQLIsoReadCommitted  SQLIsolation = 0
	SQLIsoRepeatableRead SQLIsolation = 1
	SQLIsoSerializable   SQLIsolation = 2
)

// SQLArg is one typed binary SQL parameter ($1, $2, ...).
// OID == 0 defaults to PostgreSQL TEXTOID (25) on the server.
type SQLArg struct {
	Null  bool
	OID   uint32
	Value []byte
}

// TextArg constructs a non-null text parameter.
func TextArg(s string) SQLArg { return SQLArg{Value: []byte(s)} }

// NullArg constructs a SQL NULL parameter.
func NullArg() SQLArg { return SQLArg{Null: true} }

// SQLColumn describes one column returned by ZAP_OP_SQL_QUERY.
type SQLColumn struct {
	OID  uint32
	Name string
}

// SQLCell holds one column value in a result row.
type SQLCell struct {
	Null  bool
	Value []byte
}

// SQLResultSet holds decoded binary columns and rows from ZAP_OP_SQL_QUERY.
type SQLResultSet struct {
	Columns []SQLColumn
	Rows    [][]SQLCell
}

// SQLZAPError is a structured PostgreSQL error returned in ZAP_OP_SQL_RESP.
type SQLZAPError struct {
	Status   uint32
	SQLState string
	Message  string
}

func (e *SQLZAPError) Error() string {
	if e.SQLState != "" {
		return fmt.Sprintf("sql zap: status %d (%s): %s", e.Status, e.SQLState, e.Message)
	}
	return fmt.Sprintf("sql zap: status %d: %s", e.Status, e.Message)
}

// SQLBinClientConfig configures a Pure-PQ mTLS 1.3 binary SQL ZAP client.
type SQLBinClientConfig struct {
	Addr        string
	TLSConfig   *tls.Config
	CertFile    string
	KeyFile     string
	CAFile      string
	ServerName  string
	DialTimeout time.Duration
	OpTimeout   time.Duration
}

// SQLBinClient speaks native binary SQL ZAP opcodes (0x10..0x1F) directly to
// hanzoai/sql's zap_fdw (:9651) over Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA).
type SQLBinClient struct {
	addr        string
	tlsCfg      *tls.Config
	dialTimeout time.Duration
	opTimeout   time.Duration
}

// NewSQLBinClient builds a fail-closed Pure-PQ mTLS 1.3 binary SQL ZAP client.
func NewSQLBinClient(cfg SQLBinClientConfig) (*SQLBinClient, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		return nil, fmt.Errorf("%w: sql zap addr is required", ErrInvalidConfig)
	}
	base := cfg.TLSConfig.Clone()
	if base == nil {
		base = &tls.Config{}
	}
	if cfg.CAFile != "" && base.RootCAs == nil {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("%w: read CA %s: %v", transport.ErrPurePQRequired, cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%w: invalid CA PEM in %s", transport.ErrPurePQRequired, cfg.CAFile)
		}
		base.RootCAs = pool
	}
	if cfg.CertFile != "" && len(base.Certificates) == 0 {
		pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("%w: load client keypair: %v", transport.ErrPurePQRequired, err)
		}
		base.Certificates = []tls.Certificate{pair}
	}
	if len(base.Certificates) == 0 || base.RootCAs == nil {
		return nil, fmt.Errorf("%w: client certificate and RootCAs required for Pure-PQ mTLS SQL ZAP", transport.ErrPurePQRequired)
	}
	if base.ServerName == "" {
		if cfg.ServerName != "" {
			base.ServerName = cfg.ServerName
		} else if host, _, err := net.SplitHostPort(cfg.Addr); err == nil && host != "" {
			base.ServerName = host
		}
	}
	pqTLS := transport.PurePQTLSConfig(base)

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	opTimeout := cfg.OpTimeout
	if opTimeout <= 0 {
		opTimeout = 30 * time.Second
	}
	return &SQLBinClient{
		addr:        cfg.Addr,
		tlsCfg:      pqTLS,
		dialTimeout: dialTimeout,
		opTimeout:   opTimeout,
	}, nil
}

func (c *SQLBinClient) dialPurePQ(ctx context.Context) (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: c.dialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	tc := tls.Client(raw, c.tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

// EncodeSQLBinRequest encodes one length-prefixed native binary SQL ZAP frame.
func EncodeSQLBinRequest(op uint16, flags uint32, sql, searchPath string, args []SQLArg) []byte {
	var argsBuf []byte
	for _, a := range args {
		var hdr [9]byte
		if a.Null {
			hdr[0] = 1
		}
		binary.LittleEndian.PutUint32(hdr[1:5], a.OID)
		if !a.Null {
			binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(a.Value)))
		}
		argsBuf = append(argsBuf, hdr[:]...)
		if !a.Null && len(a.Value) > 0 {
			argsBuf = append(argsBuf, a.Value...)
		}
	}

	tailStart := ZapSQLRootOffset + ZapSQLBinReqSlotSize
	frameLen := tailStart + len(sql) + len(argsBuf) + len(searchPath)
	out := make([]byte, 4+frameLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(frameLen))
	f := out[4:]

	copy(f[0:4], ZapSQLMagic)
	binary.LittleEndian.PutUint16(f[4:6], 1)
	binary.LittleEndian.PutUint16(f[6:8], op<<8)
	binary.LittleEndian.PutUint32(f[8:12], ZapSQLRootOffset)
	binary.LittleEndian.PutUint32(f[12:16], uint32(frameLen))

	root := ZapSQLRootOffset
	binary.LittleEndian.PutUint32(f[root+0:root+4], flags)
	binary.LittleEndian.PutUint32(f[root+4:root+8], uint32(len(args)))

	cursor := tailStart
	writeSlot := func(slotOff int, data []byte) {
		if len(data) == 0 {
			return
		}
		slot := root + slotOff
		binary.LittleEndian.PutUint32(f[slot:slot+4], uint32(cursor-slot))
		binary.LittleEndian.PutUint32(f[slot+4:slot+8], uint32(len(data)))
		copy(f[cursor:], data)
		cursor += len(data)
	}

	writeSlot(8, []byte(sql))
	writeSlot(16, argsBuf)
	writeSlot(24, []byte(searchPath))
	return out
}

type sqlBinResp struct {
	status   uint32
	ncols    uint32
	rows     uint64
	sqlstate string
	meta     []byte
	data     []byte
}

func readSQLBinResponse(r io.Reader) (*sqlBinResp, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n < ZapSQLHeaderSize+ZapSQLBinRespSlotSize || n > ZapSQLMaxFrame {
		return nil, fmt.Errorf("sql zap: invalid response frame length %d", n)
	}
	f := make([]byte, n)
	if _, err := io.ReadFull(r, f); err != nil {
		return nil, err
	}
	if string(f[0:4]) != ZapSQLMagic {
		return nil, fmt.Errorf("sql zap: invalid magic %q", f[0:4])
	}
	if op := binary.LittleEndian.Uint16(f[6:8]) >> 8; op != ZapOpSQLResp {
		return nil, fmt.Errorf("sql zap: unexpected response opcode 0x%02x", op)
	}
	root := binary.LittleEndian.Uint32(f[8:12])
	size := binary.LittleEndian.Uint32(f[12:16])
	if size > n || root+ZapSQLBinRespSlotSize > size {
		return nil, fmt.Errorf("sql zap: malformed response frame (root=%d size=%d)", root, size)
	}

	readVar := func(off uint32) ([]byte, error) {
		slot := root + off
		rel := binary.LittleEndian.Uint32(f[slot : slot+4])
		if rel == 0 {
			return nil, nil
		}
		vlen := binary.LittleEndian.Uint32(f[slot+4 : slot+8])
		abs := slot + rel
		if abs < ZapSQLHeaderSize || abs+vlen > size {
			return nil, fmt.Errorf("sql zap: field at %d out of bounds", off)
		}
		return f[abs : abs+vlen], nil
	}

	stBytes, err := readVar(16)
	if err != nil {
		return nil, err
	}
	metaBytes, err := readVar(24)
	if err != nil {
		return nil, err
	}
	dataBytes, err := readVar(32)
	if err != nil {
		return nil, err
	}

	return &sqlBinResp{
		status:   binary.LittleEndian.Uint32(f[root+0 : root+4]),
		ncols:    binary.LittleEndian.Uint32(f[root+4 : root+8]),
		rows:     binary.LittleEndian.Uint64(f[root+8 : root+16]),
		sqlstate: string(stBytes),
		meta:     metaBytes,
		data:     dataBytes,
	}, nil
}

func decodeSQLResultSet(resp *sqlBinResp) (*SQLResultSet, error) {
	if resp.status != 0 {
		return nil, &SQLZAPError{
			Status:   resp.status,
			SQLState: resp.sqlstate,
			Message:  string(resp.meta),
		}
	}
	rs := &SQLResultSet{
		Columns: make([]SQLColumn, 0, resp.ncols),
		Rows:    make([][]SQLCell, 0, resp.rows),
	}
	pos := 0
	for i := uint32(0); i < resp.ncols; i++ {
		if pos+6 > len(resp.meta) {
			return nil, errors.New("sql zap: truncated column metadata")
		}
		oid := binary.LittleEndian.Uint32(resp.meta[pos : pos+4])
		nlen := int(binary.LittleEndian.Uint16(resp.meta[pos+4 : pos+6]))
		pos += 6
		if pos+nlen > len(resp.meta) {
			return nil, errors.New("sql zap: truncated column name")
		}
		rs.Columns = append(rs.Columns, SQLColumn{
			OID:  oid,
			Name: string(resp.meta[pos : pos+nlen]),
		})
		pos += nlen
	}

	rpos := 0
	for r := uint64(0); r < resp.rows; r++ {
		row := make([]SQLCell, resp.ncols)
		for col := uint32(0); col < resp.ncols; col++ {
			if rpos >= len(resp.data) {
				return nil, errors.New("sql zap: truncated row cell")
			}
			isNull := resp.data[rpos] != 0
			rpos++
			if isNull {
				row[col] = SQLCell{Null: true}
				continue
			}
			if rpos+4 > len(resp.data) {
				return nil, errors.New("sql zap: truncated cell length")
			}
			vlen := int(binary.LittleEndian.Uint32(resp.data[rpos : rpos+4]))
			rpos += 4
			if rpos+vlen > len(resp.data) {
				return nil, errors.New("sql zap: truncated cell data")
			}
			val := make([]byte, vlen)
			copy(val, resp.data[rpos:rpos+vlen])
			rpos += vlen
			row[col] = SQLCell{Value: val}
		}
		rs.Rows = append(rs.Rows, row)
	}
	return rs, nil
}

func (c *SQLBinClient) exchange(ctx context.Context, conn *tls.Conn, frame []byte) (*sqlBinResp, error) {
	deadline, has := ctx.Deadline()
	if !has {
		deadline = time.Now().Add(c.opTimeout)
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	return readSQLBinResponse(conn)
}

func (c *SQLBinClient) roundTrip(ctx context.Context, frame []byte) (*sqlBinResp, error) {
	conn, err := c.dialPurePQ(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return c.exchange(ctx, conn, frame)
}

// Ping verifies server reachability and recovery status over Pure-PQ mTLS 1.3.
func (c *SQLBinClient) Ping(ctx context.Context) (version string, inRecovery bool, err error) {
	resp, err := c.roundTrip(ctx, EncodeSQLBinRequest(ZapOpSQLPing, 0, "", "", nil))
	if err != nil {
		return "", false, err
	}
	if resp.status != 0 {
		return "", false, &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return resp.sqlstate, resp.rows != 0, nil
}

// Query executes a parameterized SQL query over native binary ZAP.
func (c *SQLBinClient) Query(ctx context.Context, sql, searchPath string, readOnly bool, args ...SQLArg) (*SQLResultSet, error) {
	var flags uint32
	if readOnly {
		flags |= ZapSQLFlagReadOnly
	}
	resp, err := c.roundTrip(ctx, EncodeSQLBinRequest(ZapOpSQLQuery, flags, sql, searchPath, args))
	if err != nil {
		return nil, err
	}
	return decodeSQLResultSet(resp)
}

// Exec executes a parameterized DML/DDL statement over native binary ZAP.
func (c *SQLBinClient) Exec(ctx context.Context, sql, searchPath string, args ...SQLArg) (uint64, error) {
	resp, err := c.roundTrip(ctx, EncodeSQLBinRequest(ZapOpSQLExec, 0, sql, searchPath, args))
	if err != nil {
		return 0, err
	}
	if resp.status != 0 {
		return 0, &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return resp.rows, nil
}

// SQLBinTx holds an open Pure-PQ mTLS 1.3 binary ZAP transaction connection.
type SQLBinTx struct {
	c    *SQLBinClient
	mu   sync.Mutex
	conn *tls.Conn
	done bool
}

// Begin opens a pinned Pure-PQ mTLS 1.3 binary ZAP transaction.
func (c *SQLBinClient) Begin(ctx context.Context, iso SQLIsolation) (*SQLBinTx, error) {
	conn, err := c.dialPurePQ(ctx)
	if err != nil {
		return nil, err
	}
	flags := uint32(iso) << ZapSQLIsoShift
	resp, err := c.exchange(ctx, conn, EncodeSQLBinRequest(ZapOpSQLBegin, flags, "", "", nil))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.status != 0 {
		_ = conn.Close()
		return nil, &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return &SQLBinTx{c: c, conn: conn}, nil
}

func (tx *SQLBinTx) Query(ctx context.Context, sql, searchPath string, readOnly bool, args ...SQLArg) (*SQLResultSet, error) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.done || tx.conn == nil {
		return nil, errors.New("sql zap: transaction closed")
	}
	var flags uint32
	if readOnly {
		flags |= ZapSQLFlagReadOnly
	}
	resp, err := tx.c.exchange(ctx, tx.conn, EncodeSQLBinRequest(ZapOpSQLQuery, flags, sql, searchPath, args))
	if err != nil {
		return nil, err
	}
	return decodeSQLResultSet(resp)
}

func (tx *SQLBinTx) Exec(ctx context.Context, sql, searchPath string, args ...SQLArg) (uint64, error) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.done || tx.conn == nil {
		return 0, errors.New("sql zap: transaction closed")
	}
	resp, err := tx.c.exchange(ctx, tx.conn, EncodeSQLBinRequest(ZapOpSQLExec, 0, sql, searchPath, args))
	if err != nil {
		return 0, err
	}
	if resp.status != 0 {
		return 0, &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return resp.rows, nil
}

func (tx *SQLBinTx) Commit(ctx context.Context) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.done || tx.conn == nil {
		return errors.New("sql zap: transaction closed")
	}
	defer func() {
		tx.done = true
		_ = tx.conn.Close()
		tx.conn = nil
	}()
	resp, err := tx.c.exchange(ctx, tx.conn, EncodeSQLBinRequest(ZapOpSQLCommit, 0, "", "", nil))
	if err != nil {
		return err
	}
	if resp.status != 0 {
		return &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return nil
}

func (tx *SQLBinTx) Rollback(ctx context.Context) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.done || tx.conn == nil {
		return nil
	}
	defer func() {
		tx.done = true
		_ = tx.conn.Close()
		tx.conn = nil
	}()
	resp, err := tx.c.exchange(ctx, tx.conn, EncodeSQLBinRequest(ZapOpSQLRollback, 0, "", "", nil))
	if err != nil {
		return err
	}
	if resp.status != 0 {
		return &SQLZAPError{Status: resp.status, SQLState: resp.sqlstate, Message: string(resp.meta)}
	}
	return nil
}
