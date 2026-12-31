package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	verifyBucket = "zap+pq://s3.zt:18901/hanzo-sql-backups"
	verifyPrefix = "wal-pg19"
	verifyMount  = "/var/lib/postgresql/data/.wal-archive-creds"
	walSize      = 16 << 20
	walBlock     = 8192
	walPerLog    = 1 << 32 / walSize
)

// Only the two read methods are available to the verifier.
type archiveReader interface {
	Head(context.Context, string) (objectInfo, error)
	getAtMost(context.Context, string, int64) ([]byte, error)
}

type walWindow struct {
	timeline            uint32
	first, last, system uint64
}

func decodeSegment(s string) (uint32, uint64, error) {
	if len(s) != 24 || s != strings.ToUpper(s) {
		return 0, 0, errors.New("expected a 24-digit uppercase WAL filename")
	}
	var raw [12]byte
	if _, err := hex.Decode(raw[:], []byte(s)); err != nil {
		return 0, 0, errors.New("invalid WAL filename")
	}
	tli, log, segment := binary.BigEndian.Uint32(raw[:4]), binary.BigEndian.Uint32(raw[4:8]), binary.BigEndian.Uint32(raw[8:])
	if tli == 0 || segment >= walPerLog {
		return 0, 0, errors.New("invalid timeline or segment index")
	}
	return tli, uint64(log)*walPerLog + uint64(segment), nil
}

func parseWindow(args []string) (walWindow, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "first segment")
	end := fs.String("through", "", "last segment inclusive")
	system := fs.String("system-id", "", "expected PostgreSQL system identifier")
	bucket := fs.String("bucket", verifyBucket, "fixed backup service")
	prefix := fs.String("prefix", verifyPrefix, "PG19 WAL namespace")
	creds := fs.String("creds", verifyMount, "mounted S3 identity")
	bundle := fs.String("pq-tls-dir", defaultPQTLSPath, "mounted TLS bundle")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return walWindow{}, errors.New("usage: verify --from WAL --through WAL --system-id DECIMAL")
	}
	if *bucket != verifyBucket || *prefix != verifyPrefix || *creds != verifyMount || *bundle != defaultPQTLSPath {
		return walWindow{}, errors.New("verify requires the canonical PG19 destination and mounted identity")
	}
	id, err := strconv.ParseUint(*system, 10, 64)
	if err != nil || id == 0 {
		return walWindow{}, errors.New("expected nonzero decimal --system-id")
	}
	tli, a, err := decodeSegment(*from)
	if err != nil {
		return walWindow{}, err
	}
	endTLI, b, err := decodeSegment(*end)
	if err != nil {
		return walWindow{}, err
	}
	if tli != endTLI || a > b {
		return walWindow{}, errors.New("expected an ordered range on one timeline")
	}
	return walWindow{tli, a, b, id}, nil
}

// Never merge inherited AWS settings with the mounted identity. A missing or
// incomplete file is an error even if the process environment is privileged.
func mountedCreds(r io.Reader) (s3Creds, error) {
	var creds s3Creds
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(body) > limit {
		return creds, errors.New("invalid mounted archive identity")
	}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		var field *string
		switch strings.TrimSpace(k) {
		case "AWS_ACCESS_KEY_ID", "S3_ACCESS_KEY":
			field = &creds.AccessKey
		case "AWS_SECRET_ACCESS_KEY", "S3_SECRET_KEY":
			field = &creds.SecretKey
		case "AWS_SESSION_TOKEN", "S3_SESSION_TOKEN":
			field = &creds.SessionToken
		default:
			continue
		}
		if *field != "" {
			return s3Creds{}, errors.New("ambiguous mounted archive identity")
		}
		*field = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	if creds.AccessKey == "" || creds.SecretKey == "" {
		return s3Creds{}, errors.New("incomplete mounted archive identity")
	}
	return creds, nil
}

func cmdVerify(args []string) error {
	window, err := parseWindow(args)
	if err != nil {
		return err
	}
	f, err := os.Open(verifyMount)
	if err != nil {
		return errors.New("mounted archive identity unavailable")
	}
	creds, err := mountedCreds(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	ctx := context.Background()
	store, err := openObjectStore(ctx, verifyBucket, creds, pqTLSOptions{Dir: defaultPQTLSPath, ServerName: defaultPQTLSServerName})
	if err != nil {
		return errors.New("cannot establish verified Pure-PQ S3 session")
	}
	defer store.Close()
	if err := verifyWindow(ctx, store, window); err != nil {
		return err
	}
	fmt.Printf("verified %d segments %s through %s (%d bytes each)\n", window.last-window.first+1, window.name(window.first), window.name(window.last), walSize)
	return nil
}

func (w walWindow) name(n uint64) string {
	return fmt.Sprintf("%08X%08X%08X", w.timeline, n/walPerLog, n%walPerLog)
}

func verifyWindow(ctx context.Context, store archiveReader, w walWindow) error {
	for n := w.first; n <= w.last; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := w.name(n)
		if err := verifySegment(ctx, store, w, n); err != nil {
			return fmt.Errorf("segment %s after %d verified: %w", name, n-w.first, err)
		}
	}
	return nil
}

func readWALObject(ctx context.Context, store archiveReader, key string, limit int64) ([]byte, error) {
	info, err := store.Head(ctx, key)
	if err != nil {
		return nil, archiveReadError(err)
	}
	if info.Size <= 0 || info.Size > limit || info.Key != key {
		return nil, errors.New("unexpected object metadata")
	}
	data, err := store.getAtMost(ctx, key, info.Size)
	if err != nil {
		return nil, archiveReadError(err)
	}
	if int64(len(data)) != info.Size {
		return nil, errors.New("object size differs from HEAD")
	}
	return data, nil
}

// Transport errors may contain untrusted server-provided text.
func archiveReadError(err error) error {
	if errors.Is(err, errObjectNotFound) {
		return errors.New("missing archive object")
	}
	return errors.New("archive read failed")
}

func verifySegment(ctx context.Context, store archiveReader, w walWindow, n uint64) error {
	key := objectKey(verifyPrefix, w.name(n)+".gz")
	meta, err := readWALObject(ctx, store, key+".sha256", 512)
	if err != nil {
		return fmt.Errorf("checksum sidecar: %w", err)
	}
	fields := strings.Fields(string(meta))
	if len(fields) != 3 || fields[2] != strconv.Itoa(walSize) {
		return errors.New("invalid checksum sidecar or declared WAL length")
	}
	var compressed, raw [sha256.Size]byte
	for i, dst := range []*[sha256.Size]byte{&compressed, &raw} {
		if len(fields[i]) != sha256.Size*2 {
			return errors.New("invalid checksum length")
		}
		if _, err := hex.Decode(dst[:], []byte(fields[i])); err != nil {
			return errors.New("invalid checksum encoding")
		}
	}
	data, err := readWALObject(ctx, store, key, walSize+1<<20)
	if err != nil {
		return fmt.Errorf("gzip object: %w", err)
	}
	if sha256.Sum256(data) != compressed {
		return errors.New("compressed SHA-256 mismatch")
	}
	src := bytes.NewReader(data)
	z, err := gzip.NewReader(src)
	if err != nil {
		return errors.New("invalid gzip header")
	}
	defer z.Close()
	z.Multistream(false)
	var header [40]byte
	if _, err := io.ReadFull(z, header[:]); err != nil {
		return errors.New("incomplete WAL long header")
	}
	h := sha256.New()
	h.Write(header[:])
	count, err := io.Copy(h, io.LimitReader(z, walSize-int64(len(header))+1))
	if err != nil || count != walSize-int64(len(header)) || src.Len() != 0 {
		return errors.New("invalid gzip stream or WAL size")
	}
	if !bytes.Equal(h.Sum(nil), raw[:]) {
		return errors.New("raw WAL SHA-256 mismatch")
	}
	// PostgreSQL 19 src/include/access/xlog_internal.h, little-endian
	// amd64/arm64 XLogLongPageHeaderData. A matching hash alone cannot
	// detect a segment and matching sidecar filed under the wrong name.
	le := binary.LittleEndian
	flags := le.Uint16(header[2:])
	if le.Uint16(header[:]) != 0xD122 || flags&2 == 0 || flags&^7 != 0 || le.Uint32(header[32:]) != walSize || le.Uint32(header[36:]) != walBlock {
		return errors.New("unexpected PostgreSQL 19 long header or geometry")
	}
	if le.Uint32(header[4:]) != w.timeline || le.Uint64(header[8:]) != n*walSize {
		return errors.New("timeline or segment start LSN mismatch")
	}
	if le.Uint64(header[24:]) != w.system {
		return errors.New("PostgreSQL system identifier mismatch")
	}
	return nil
}
