package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	zap "zap-proto.io/go"
	"zap-proto.io/go/rpc"
	"zap-proto.io/go/transport"
)

type verifyFixture map[string][]byte

func (m verifyFixture) Head(_ context.Context, key string) (objectInfo, error) {
	b, ok := m[key]
	if !ok {
		return objectInfo{}, errObjectNotFound
	}
	return objectInfo{Key: key, Size: int64(len(b))}, nil
}
func (m verifyFixture) getAtMost(_ context.Context, key string, _ int64) ([]byte, error) {
	return m[key], nil
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func synth(t *testing.T, w walWindow, n uint64, size int64) verifyFixture {
	t.Helper()
	var header [40]byte
	le := binary.LittleEndian
	le.PutUint16(header[:], 0xD122)
	le.PutUint16(header[2:], 2)
	le.PutUint32(header[4:], w.timeline)
	le.PutUint64(header[8:], n*walSize)
	le.PutUint64(header[24:], w.system)
	le.PutUint32(header[32:], walSize)
	le.PutUint32(header[36:], walBlock)
	var buf bytes.Buffer
	writer, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	src := io.MultiReader(bytes.NewReader(header[:]), zeros{})
	if _, err = io.CopyN(io.MultiWriter(writer, h), src, size); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	key := objectKey(verifyPrefix, w.name(n)+".gz")
	return verifyFixture{key: buf.Bytes(), key + ".sha256": []byte(fmt.Sprintf("%x %x %d\n", sha256.Sum256(buf.Bytes()), h.Sum(nil), walSize))}
}

const firstSegment = "0000000E000000B100000054"
const endSegment = "0000000E000000B100000068"

func windowArgs() []string {
	return []string{"--from", firstSegment, "--through", endSegment, "--system-id", "1234"}
}

func TestVerifyParameters(t *testing.T) {
	w, err := parseWindow(windowArgs())
	if err != nil || w.last-w.first+1 != 21 || w.timeline != 14 || w.first*walSize != 0xB154000000 || w.name(w.last) != endSegment {
		t.Fatalf("range %+v: %v", w, err)
	}
	if w.name(w.first+172) != "0000000E000000B200000000" {
		t.Fatal("log rollover")
	}
	for _, pair := range [][2]string{
		{"--from", "0000000E000000B100000100"}, {"--from", strings.ToLower(firstSegment)}, {"--through", "0000000F000000B100000068"}, {"--through", "0000000E000000B100000053"},
		{"--system-id", "0"}, {"--system-id", "bad"}, {"--bucket", "zap+pq://example.invalid:18901/hanzo-sql-backups"}, {"--bucket", "http://s3.zt:9005/hanzo-sql-backups"}, {"--prefix", "other"}, {"--creds", "/tmp/other"}, {"--pq-tls-dir", "/tmp/other"}, {"--pq-tls-server-name", "example.invalid"},
	} {
		if _, err := parseWindow(append(windowArgs(), pair[:]...)); err == nil {
			t.Errorf("accepted %s", pair[0])
		}
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "synthetic")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
	t.Setenv("AWS_SESSION_TOKEN", "synthetic")
	if _, err := mountedCreds(strings.NewReader("AWS_ACCESS_KEY_ID=fixture")); err == nil {
		t.Fatal("inherited credentials")
	}
	c, err := mountedCreds(strings.NewReader("S3_ACCESS_KEY=fixture\nS3_SECRET_KEY='mock'\n"))
	if err != nil || c.SessionToken != "" || c.AccessKey != "fixture" || c.SecretKey != "mock" {
		t.Fatal("incorrect mounted credentials")
	}
}

func TestVerifyWindow(t *testing.T) {
	w, _ := parseWindow(windowArgs())
	w.last = w.first
	ctx := t.Context()
	key := verifyPrefix + "/" + firstSegment + ".gz"
	side := key + ".sha256"
	check := func(m verifyFixture, w walWindow, want string) {
		t.Helper()
		err := verifyWindow(ctx, m, w)
		if want == "" && err == nil {
			return
		}
		if want == "" || err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q got %v", want, err)
		}
	}
	m := synth(t, w, w.first, walSize)
	check(m, w, "")
	other := w
	other.system++
	check(m, other, "system identifier")
	other = w
	other.timeline++
	alt := verifyPrefix + "/" + other.name(other.first) + ".gz"
	check(verifyFixture{alt: m[key], alt + ".sha256": m[side]}, other, "timeline")
	other = w
	other.first++
	other.last++
	alt = verifyPrefix + "/" + other.name(other.first) + ".gz"
	check(verifyFixture{alt: m[key], alt + ".sha256": m[side]}, other, "LSN")
	check(verifyFixture{key: m[key]}, w, "checksum sidecar: missing")
	check(verifyFixture{side: m[side]}, w, "gzip object: missing")
	check(verifyFixture{key: m[key], side: []byte("foo bar")}, w, "invalid checksum sidecar")
	fields := strings.Fields(string(m[side]))
	check(verifyFixture{key: m[key], side: []byte(fields[0] + " " + fields[1] + " 45")}, w, "declared WAL length")
	check(verifyFixture{key: m[key], side: []byte(fields[0] + " " + strings.Repeat("0", 64) + " 16777216")}, w, "raw WAL SHA")
	for _, size := range []int64{walSize - 1, walSize + 1} {
		check(synth(t, w, w.first, size), w, "WAL size")
	}
	w.last = w.first + 2
	check(m, w, "0000000E000000B100000055 after 1 verified")
	w.last = w.first
	m[key][len(m[key])-8] ^= 1
	check(m, w, "compressed SHA")
	m[side] = []byte(fmt.Sprintf("%x %s %d", sha256.Sum256(m[key]), fields[1], walSize))
	check(m, w, "invalid gzip")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := verifyWindow(cancelled, m, w); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if strings.Contains(archiveReadError(errors.New("private")).Error(), "private") {
		t.Fatal("backend error exposed")
	}
}

func TestVerifyOnlyUsesPurePQReads(t *testing.T) {
	w, _ := parseWindow([]string{"--from", "0000000E000000B1000000FF", "--through", "0000000E000000B200000000", "--system-id", "1234"})
	pki := mintTestMLDSA65PKI(t, defaultPQTLSServerName)
	bundle := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, pki.caPEM)
	creds := s3Creds{AccessKey: "fixture", SecretKey: "synthetic"}
	fake := newFakeZAPS3Server(creds, 2)
	const bucket = "hanzo-sql-backups"
	fake.objs[bucket] = map[string]*fakeZAPS3Object{}
	for n := w.first; n <= w.last; n++ {
		for key, data := range synth(t, w, n, walSize) {
			fake.objs[bucket][key] = &fakeZAPS3Object{data: data}
		}
	}
	var reads atomic.Int32
	srv, err := transport.ListenPurePQ("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.caPool, ClientAuth: tls.RequireAndVerifyClientCert}, func(envelope []byte) ([]byte, error) {
		call, e := rpc.ParseRequest(envelope)
		if e != nil {
			return nil, e
		}
		if call.Method != zapS3GetObjectOrdinal && call.Method != zapS3StatObjectOrdinal {
			t.Error("unexpected operation")
			return nil, errors.New("only reads allowed")
		}
		if call.Method == zapS3GetObjectOrdinal {
			msg, err := zap.Parse(call.Payload)
			if err != nil {
				return nil, err
			}
			r := msg.Root()
			expected := len(fake.objs[bucket][r.Text(zapGetReqKeyOff)].data)
			if !r.Bool(64) || r.Int64(56) != int64(expected) || r.Bool(65) {
				t.Error("invalid S3 read bound")
			}
		}
		reads.Add(1)
		return fake.dispatch(envelope)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	store, err := openObjectStore(t.Context(), "zap+pq://"+srv.Addr().String()+"/"+bucket, creds, pqTLSOptions{Dir: bundle.dir, ServerName: defaultPQTLSServerName})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := verifyWindow(t.Context(), store, w); err != nil {
		t.Fatal(err)
	}
	if reads.Load() != 8 {
		t.Fatal("expected exactly four reads per segment")
	}
}

func TestGetObjectLayout(t *testing.T) {
	// HanzoS3Object service offsets at 2e772a7eeeec. The shorter legacy
	// root would put bucket text where these options are now decoded.
	m, err := zap.Parse(encodeZAPGetObjectRequest("hanzo-sql-backups", "wal-pg19/example.gz", 0))
	if err != nil {
		t.Fatal(err)
	}
	r := m.Root()
	if r.Text(0) != "hanzo-sql-backups" || r.Text(8) != "wal-pg19/example.gz" || r.Int64(56) != 0 || r.Bool(64) || r.Bool(65) {
		t.Fatal("legacy GET must default all new range options to zero")
	}
}

func TestVerifyTwentyOneSegments(t *testing.T) {
	w, err := parseWindow(windowArgs())
	if err != nil {
		t.Fatal(err)
	}
	m := verifyFixture{}
	for n := w.first; n <= w.last; n++ {
		for key, data := range synth(t, w, n, walSize) {
			m[key] = data
		}
	}
	if err := verifyWindow(t.Context(), m, w); err != nil {
		t.Fatal(err)
	}
	delete(m, verifyPrefix+"/"+endSegment+".gz")
	if err := verifyWindow(t.Context(), m, w); err == nil || !strings.Contains(err.Error(), endSegment+" after 20 verified") {
		t.Fatal("last segment was not required")
	}
}
