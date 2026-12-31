package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	zap "zap-proto.io/go"
	"zap-proto.io/go/rpc"
	"zap-proto.io/go/transport"
)

type pqBundleFiles struct {
	dir      string
	certFile string
	keyFile  string
	caFile   string
}

type pqTestPKI struct {
	serverCert tls.Certificate
	clientCert tls.Certificate
	caCert     *x509.Certificate
	caPool     *x509.CertPool
	caPEM      []byte
	cliCertPEM []byte
	cliKeyPEM  []byte
}

func mintTestMLDSA65PKI(t *testing.T, serverName string) pqTestPKI {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 CA key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-wal-archive-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ML-DSA-65 CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ML-DSA-65 CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	mintLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate ML-DSA-65 leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{cn, "localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create ML-DSA-65 leaf cert: %v", err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse ML-DSA-65 leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal ML-DSA-65 key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, certPEM, keyPEM
	}

	srvCert, _, _ := mintLeaf(2, serverName, x509.ExtKeyUsageServerAuth)
	cliCert, cliCertPEM, cliKeyPEM := mintLeaf(3, "wal-archive-client.internal", x509.ExtKeyUsageClientAuth)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pqTestPKI{
		serverCert: srvCert,
		clientCert: cliCert,
		caCert:     caCert,
		caPool:     pool,
		caPEM:      caPEM,
		cliCertPEM: cliCertPEM,
		cliKeyPEM:  cliKeyPEM,
	}
}

func writePQBundle(t *testing.T, certPEM, keyPEM, caPEM []byte) pqBundleFiles {
	t.Helper()
	dir := t.TempDir()
	bf := pqBundleFiles{
		dir:      dir,
		certFile: filepath.Join(dir, "tls.crt"),
		keyFile:  filepath.Join(dir, "tls.key"),
		caFile:   filepath.Join(dir, "ca.crt"),
	}
	if certPEM != nil {
		if err := os.WriteFile(bf.certFile, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if keyPEM != nil {
		if err := os.WriteFile(bf.keyFile, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if caPEM != nil {
		if err := os.WriteFile(bf.caFile, caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return bf
}

func mintClassicalP256Cert(t *testing.T, cn string) (tls.Certificate, []byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256 key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{cn, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("p256 cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse p256 cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal p256 key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, certPEM, keyPEM, pool
}

// fakeZAPS3Object implements hanzoai/s3's :18901 HanzoS3Object ZAP RPC wire protocol.
type fakeZAPS3Object struct {
	data        []byte
	contentType string
	meta        map[string]string
	modTime     time.Time
}

type fakeZAPS3Server struct {
	mu           sync.Mutex
	objs         map[string]map[string]*fakeZAPS3Object // bucket -> key -> object
	wantCreds    s3Creds
	maxListPage  int
	listCalls    int
	lastAuthSeen s3Creds
}

func newFakeZAPS3Server(wantCreds s3Creds, maxListPage int) *fakeZAPS3Server {
	return &fakeZAPS3Server{
		objs:        map[string]map[string]*fakeZAPS3Object{},
		wantCreds:   wantCreds,
		maxListPage: maxListPage,
	}
}

func (f *fakeZAPS3Server) setModTime(bucket, key string, mod time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.objs[bucket]; b != nil {
		if o := b[key]; o != nil {
			o.modTime = mod
		}
	}
}

func (f *fakeZAPS3Server) getObject(bucket, key string) (*fakeZAPS3Object, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.objs[bucket]; b != nil {
		o, ok := b[key]
		return o, ok
	}
	return nil, false
}

func (f *fakeZAPS3Server) dispatch(envelope []byte) ([]byte, error) {
	call, err := rpc.ParseRequest(envelope)
	if err != nil {
		return nil, err
	}

	var gotCreds s3Creds
	if len(call.Cap) > 0 {
		m, err := zap.Parse(call.Cap)
		if err != nil {
			return rpc.BuildResponse(rpc.StatusForbidden, call.PromiseID, []byte("[S3:AccessDenied] malformed capability")), nil
		}
		r := m.Root()
		gotCreds.AccessKey = strings.Clone(r.Text(zapAuthCapAccessKeyOff))
		gotCreds.SecretKey = strings.Clone(r.Text(zapAuthCapSecretKeyOff))
		gotCreds.SessionToken = strings.Clone(r.Text(zapAuthCapSessionTokenOff))
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAuthSeen = gotCreds
	if f.wantCreds.AccessKey != "" {
		if gotCreds.AccessKey != f.wantCreds.AccessKey ||
			gotCreds.SecretKey != f.wantCreds.SecretKey ||
			(f.wantCreds.SessionToken != "" && gotCreds.SessionToken != f.wantCreds.SessionToken) {
			return rpc.BuildResponse(rpc.StatusForbidden, call.PromiseID, []byte("[S3:AccessDenied] invalid credentials")), nil
		}
	}

	m, err := zap.Parse(call.Payload)
	if err != nil {
		return rpc.BuildResponse(rpc.StatusBadRequest, call.PromiseID, []byte("[S3:InvalidArgument] bad payload")), nil
	}
	r := m.Root()

	switch call.Method {
	case zapS3PutObjectOrdinal:
		bucket := strings.Clone(r.Text(zapPutReqBucketOff))
		key := strings.Clone(r.Text(zapPutReqKeyOff))
		raw := r.Bytes(zapPutReqDataOff)
		data := append([]byte(nil), raw...)
		ct := strings.Clone(r.Text(zapPutReqContentTypeOff))
		ml := r.List(zapPutReqMetadataOff)
		meta := map[string]string{}
		for i := 0; i < ml.Length(); i++ {
			e := ml.ObjectAt(i)
			meta[strings.Clone(e.Text(zapMetaKeyOff))] = strings.Clone(e.Text(zapMetaValueOff))
		}
		if f.objs[bucket] == nil {
			f.objs[bucket] = map[string]*fakeZAPS3Object{}
		}
		now := time.Now().UTC()
		f.objs[bucket][key] = &fakeZAPS3Object{
			data:        data,
			contentType: ct,
			meta:        meta,
			modTime:     now,
		}
		b := zap.NewBuilder(128)
		ob := b.StartObject(zapPutRespSize)
		ob.SetText(zapPutRespEtagOff, "test-etag")
		ob.SetInt64(zapPutRespSizeOff, int64(len(data)))
		ob.SetInt64(zapPutRespLastModifiedUnixOff, now.Unix())
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3StatObjectOrdinal:
		bucket := r.Text(zapStatReqBucketOff)
		key := r.Text(zapStatReqKeyOff)
		obj, ok := f.objs[bucket][key]
		if !ok {
			return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, []byte("[S3:NoSuchKey] not found")), nil
		}
		b := zap.NewBuilder(len(key) + 128)
		ob := b.StartObject(zapStatRespSize)
		ob.SetText(zapStatRespKeyOff, key)
		ob.SetText(zapStatRespEtagOff, "test-etag")
		ob.SetText(zapStatRespContentTypeOff, obj.contentType)
		ob.SetInt64(zapStatRespSizeOff, int64(len(obj.data)))
		ob.SetInt64(zapStatRespLastModifiedUnixOff, obj.modTime.Unix())
		writeZAPMetadataList(b, ob, zapStatRespMetadataOff, obj.meta)
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3GetObjectOrdinal:
		bucket := r.Text(zapGetReqBucketOff)
		key := r.Text(zapGetReqKeyOff)
		obj, ok := f.objs[bucket][key]
		if !ok {
			return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, []byte("[S3:NoSuchKey] not found")), nil
		}
		b := zap.NewBuilder(len(obj.data) + 256)
		ob := b.StartObject(zapGetRespSize)
		ob.SetBytes(zapGetRespDataOff, obj.data)
		ob.SetText(zapGetRespContentTypeOff, obj.contentType)
		ob.SetText(zapGetRespEtagOff, "test-etag")
		ob.SetInt64(zapGetRespSizeOff, int64(len(obj.data)))
		ob.SetInt64(zapGetRespLastModifiedUnixOff, obj.modTime.Unix())
		writeZAPMetadataList(b, ob, zapGetRespMetadataOff, obj.meta)
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3DeleteObjectOrdinal:
		bucket := r.Text(zapDeleteReqBucketOff)
		key := r.Text(zapDeleteReqKeyOff)
		deleted := false
		if f.objs[bucket] != nil {
			if _, ok := f.objs[bucket][key]; ok {
				delete(f.objs[bucket], key)
				deleted = true
			}
		}
		b := zap.NewBuilder(64)
		ob := b.StartObject(zapDeleteRespSize)
		ob.SetBool(zapDeleteRespDeletedOff, deleted)
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3ListObjectsOrdinal:
		f.listCalls++
		bucket := r.Text(zapListReqBucketOff)
		prefix := r.Text(zapListReqPrefixOff)
		marker := r.Text(zapListReqMarkerOff)
		maxKeys := int(r.Uint32(zapListReqMaxKeysOff))
		if maxKeys <= 0 {
			maxKeys = 1000
		}
		if f.maxListPage > 0 && maxKeys > f.maxListPage {
			maxKeys = f.maxListPage
		}
		var keys []string
		for k := range f.objs[bucket] {
			if strings.HasPrefix(k, prefix) && (marker == "" || k > marker) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		truncated := false
		nextMarker := ""
		if len(keys) > maxKeys {
			keys = keys[:maxKeys]
			truncated = true
			nextMarker = keys[len(keys)-1]
		}
		b := zap.NewBuilder(len(keys)*128 + 128)
		ob := b.StartObject(zapListRespSize)
		if len(keys) > 0 {
			lb := b.StartList(0)
			for _, k := range keys {
				obj := f.objs[bucket][k]
				ib := zap.NewBuilder(len(k) + 128)
				iob := ib.StartObject(zapObjInfoSize)
				iob.SetText(zapObjInfoKeyOff, k)
				iob.SetText(zapObjInfoEtagOff, "test-etag")
				iob.SetText(zapObjInfoContentTypeOff, obj.contentType)
				iob.SetInt64(zapObjInfoSizeOff, int64(len(obj.data)))
				iob.SetInt64(zapObjInfoLastModifiedUnixOff, obj.modTime.Unix())
				iob.SetList(zapObjInfoMetadataOff, 0, 0)
				iob.FinishAsRoot()
				lb.AddObjectBytes(ib.Finish())
			}
			ob.SetList(zapListRespObjectsOff, lb.FinishOffset(), len(keys))
		} else {
			ob.SetList(zapListRespObjectsOff, 0, 0)
		}
		ob.SetList(zapListRespCommonPrefixesOff, 0, 0)
		ob.SetText(zapListRespNextMarkerOff, nextMarker)
		ob.SetBool(zapListRespIsTruncatedOff, truncated)
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	default:
		return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, nil), nil
	}
}

func TestParseBucketTarget(t *testing.T) {
	cases := []struct {
		raw       string
		wantAddr  string
		wantBkt   string
		wantPref  string
		wantErr   bool
		wantPureP bool
	}{
		{
			raw:      "zap+pq://s3.hanzo.svc:18901/hanzo-sql-backups",
			wantAddr: "s3.hanzo.svc:18901",
			wantBkt:  "hanzo-sql-backups",
		},
		{
			raw:      "zap+pq://s3-ha.hanzo.svc:18901/hanzo-sql-backups",
			wantAddr: "s3-ha.hanzo.svc:18901",
			wantBkt:  "hanzo-sql-backups",
		},
		{
			raw:      "zap+pq://s3.zt/hanzo-sql-backups",
			wantAddr: "s3.zt:18901",
			wantBkt:  "hanzo-sql-backups",
		},
		{
			raw:      "zap+purepq://s3.zt:18901/hanzo-sql-backups/cluster-a",
			wantAddr: "s3.zt:18901",
			wantBkt:  "hanzo-sql-backups",
			wantPref: "cluster-a",
		},
		{
			raw:       "http://s3-ha.hanzo.svc:9005/hanzo-sql-backups",
			wantErr:   true,
			wantPureP: true,
		},
		{
			raw:       "https://s3.hanzo.ai/hanzo-sql-backups",
			wantErr:   true,
			wantPureP: true,
		},
		{
			raw:       "zap://s3.hanzo.svc:18901/hanzo-sql-backups",
			wantErr:   true,
			wantPureP: true,
		},
		{
			raw:       "s3://hanzo-sql-backups",
			wantErr:   true,
			wantPureP: true,
		},
		{
			raw:       "",
			wantErr:   true,
			wantPureP: true,
		},
		{
			raw:     "zap+pq://s3.hanzo.svc:18901/",
			wantErr: true,
		},
		{
			raw:     "zap+pq:///hanzo-sql-backups",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		got, err := parseBucketTarget(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseBucketTarget(%q) succeeded (%+v), want error", tc.raw, got)
			}
			if tc.wantPureP && !errors.Is(err, transport.ErrPurePQRequired) {
				t.Errorf("parseBucketTarget(%q) err = %v, want ErrPurePQRequired", tc.raw, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseBucketTarget(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.addr != tc.wantAddr || got.bucket != tc.wantBkt || got.keyPrefix != tc.wantPref {
			t.Errorf("parseBucketTarget(%q) = %+v, want addr=%q bucket=%q prefix=%q",
				tc.raw, got, tc.wantAddr, tc.wantBkt, tc.wantPref)
		}
	}
}

func TestPurePQZAP_PutGetHeadDeleteList_AndWALLifecycle(t *testing.T) {
	pki := mintTestMLDSA65PKI(t, defaultPQTLSServerName)
	bundle := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, pki.caPEM)
	creds := s3Creds{
		AccessKey:    "AK_WAL_TEST",
		SecretKey:    "SK_WAL_TEST",
		SessionToken: "ST_WAL_TEST",
	}

	fake := newFakeZAPS3Server(creds, 2) // force multi-page ListObjects pagination
	srv, err := transport.ListenPurePQ("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, fake.dispatch)
	if err != nil {
		t.Fatalf("ListenPurePQ: %v", err)
	}
	defer srv.Close()

	bucketURL := fmt.Sprintf("zap+pq://%s/hanzo-sql-backups", srv.Addr().String())
	tlsOpts := pqTLSOptions{Dir: bundle.dir}
	ctx := context.Background()

	// 1. Direct Pure-PQ ZAP PUT / HEAD / GET / LIST (paginated) / DELETE round-trip.
	store, err := openObjectStore(ctx, bucketURL, creds, tlsOpts)
	if err != nil {
		t.Fatalf("openObjectStore(zap+pq): %v", err)
	}
	defer store.Close()

	zstore, ok := store.(*zapPQObjectStore)
	if !ok {
		t.Fatalf("expected *zapPQObjectStore, got %T", store)
	}
	if err := transport.VerifyPurePQTLSState(zstore.conn.TLS()); err != nil {
		t.Fatalf("VerifyPurePQTLSState: %v", err)
	}
	if st := zstore.conn.TLS(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 || len(st.LocalCertificate) == 0 {
		t.Fatalf("unexpected TLS state: version=0x%x curve=%v localCerts=%d", st.Version, st.CurveID, len(st.LocalCertificate))
	}

	// Head on missing key yields errObjectNotFound.
	if _, err := store.Head(ctx, "wal/missing.gz"); !errors.Is(err, errObjectNotFound) {
		t.Fatalf("Head(missing) = %v, want errObjectNotFound", err)
	}

	// Put 5 keys to exercise paginated ListObjects (page size = 2 -> 3 RPC pages).
	for i := 1; i <= 5; i++ {
		key := fmt.Sprintf("direct/obj-%02d.bin", i)
		payload := []byte(fmt.Sprintf("pure-pq-zap-payload-%02d", i))
		if err := store.Put(ctx, key, payload, "application/octet-stream", map[string]string{"Sha256": fmt.Sprintf("sum-%02d", i)}); err != nil {
			t.Fatalf("Put(%s): %v", key, err)
		}
		info, err := store.Head(ctx, key)
		if err != nil || info.Size != int64(len(payload)) {
			t.Fatalf("Head(%s) = (%+v, %v), want size=%d", key, info, err, len(payload))
		}
		got, err := store.Get(ctx, key)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Get(%s) = (%q, %v), want %q", key, got, err, payload)
		}
	}

	// Verify AuthCapability and metadata arrived on server.
	if obj, ok := fake.getObject("hanzo-sql-backups", "direct/obj-01.bin"); !ok || obj.meta["sha256"] != "sum-01" {
		t.Fatalf("server object/metadata mismatch: ok=%v obj=%+v", ok, obj)
	}
	listed, err := store.List(ctx, "direct/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 5 {
		t.Fatalf("List returned %d items, want 5", len(listed))
	}
	if fake.listCalls < 3 {
		t.Fatalf("expected >=3 paginated ListObjects calls, got %d", fake.listCalls)
	}

	// Delete and confirm gone via Head and Get.
	if err := store.Delete(ctx, "direct/obj-03.bin"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Head(ctx, "direct/obj-03.bin"); !errors.Is(err, errObjectNotFound) {
		t.Fatalf("Head after Delete = %v, want errObjectNotFound", err)
	}
	if _, err := store.Get(ctx, "direct/obj-03.bin"); !errors.Is(err, errObjectNotFound) {
		t.Fatalf("Get after Delete = %v, want errObjectNotFound", err)
	}

	// 2. End-to-end WAL archive / idempotency / divergence / restore / prune over Pure-PQ ZAP.
	workDir := t.TempDir()
	credsFile := filepath.Join(workDir, "s3.creds")
	if err := os.WriteFile(credsFile, []byte("AWS_ACCESS_KEY_ID=AK_WAL_TEST\nAWS_SECRET_ACCESS_KEY=SK_WAL_TEST\nAWS_SESSION_TOKEN=ST_WAL_TEST\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statusFile := filepath.Join(workDir, "status.json")

	seg1 := "000000010000000000000010"
	seg1Src := filepath.Join(workDir, seg1)
	seg1Data := bytes.Repeat([]byte("PURE-PQ-ZAP-WAL-SEGMENT-1-"), 4096)
	if err := os.WriteFile(seg1Src, seg1Data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cmdArchive([]string{
		"--src", seg1Src,
		"--name", seg1,
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--status", statusFile,
		"--pq-tls-dir", bundle.dir,
	}); err != nil {
		t.Fatalf("cmdArchive initial: %v", err)
	}
	// Idempotent re-archive of identical segment succeeds.
	if err := cmdArchive([]string{
		"--src", seg1Src,
		"--name", seg1,
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--pq-tls-dir", bundle.dir,
	}); err != nil {
		t.Fatalf("cmdArchive idempotent: %v", err)
	}
	// Divergent segment with same name fails loudly.
	altSrc := filepath.Join(workDir, "alt")
	if err := os.WriteFile(altSrc, []byte("divergent-wal-timeline"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdArchive([]string{
		"--src", altSrc,
		"--name", seg1,
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--pq-tls-dir", bundle.dir,
	}); err == nil {
		t.Fatal("expected divergent WAL archive over zap+pq to fail, got nil")
	}

	// Restore verifies compressed + uncompressed SHA-256 and reproduces exact bytes.
	dst := filepath.Join(workDir, "restored", seg1)
	if err := cmdRestore([]string{
		"--name", seg1,
		"--dest", dst,
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--pq-tls-dir", bundle.dir,
	}); err != nil {
		t.Fatalf("cmdRestore: %v", err)
	}
	gotData, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(gotData, seg1Data) {
		t.Fatalf("restored WAL mismatch: err=%v len=%d want=%d", err, len(gotData), len(seg1Data))
	}

	// Restore of missing segment returns not-found error.
	if err := cmdRestore([]string{
		"--name", "0000000100000000000000FF",
		"--dest", filepath.Join(workDir, "missing"),
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--pq-tls-dir", bundle.dir,
	}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("cmdRestore(missing) = %v, want not found", err)
	}

	// Archive 2 more segments, backdate seg1, and verify cmdPrune deletes only aged objects beyond minKeep.
	for _, name := range []string{"000000010000000000000011", "000000010000000000000012"} {
		p := filepath.Join(workDir, name)
		if err := os.WriteFile(p, []byte("wal-data-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := archiveSegmentWithStore(ctx, store, p, name, "wal"); err != nil {
			t.Fatalf("archive %s: %v", name, err)
		}
	}
	oldTime := time.Now().UTC().Add(-30 * 24 * time.Hour)
	fake.setModTime("hanzo-sql-backups", "wal/"+seg1+".gz", oldTime)
	fake.setModTime("hanzo-sql-backups", "wal/"+seg1+".gz.sha256", oldTime)

	if err := cmdPrune([]string{
		"--bucket", bucketURL,
		"--prefix", "wal",
		"--creds", credsFile,
		"--retain-days", "14",
		"--min-keep", "4",
		"--pq-tls-dir", bundle.dir,
	}); err != nil {
		t.Fatalf("cmdPrune: %v", err)
	}
	if _, ok := fake.getObject("hanzo-sql-backups", "wal/"+seg1+".gz"); ok {
		t.Fatal("expected old segment to be pruned")
	}
	if _, ok := fake.getObject("hanzo-sql-backups", "wal/"+seg1+".gz.sha256"); ok {
		t.Fatal("expected old sidecar to be pruned")
	}
	if _, ok := fake.getObject("hanzo-sql-backups", "wal/000000010000000000000012.gz"); !ok {
		t.Fatal("expected newest segment to be retained")
	}

	// Bad credentials rejected by server IAM check.
	badStore, err := openObjectStore(ctx, bucketURL, s3Creds{AccessKey: "AK_WAL_TEST", SecretKey: "WRONG"}, tlsOpts)
	if err != nil {
		t.Fatalf("openObjectStore with bad creds: %v", err)
	}
	defer badStore.Close()
	if _, err := badStore.List(ctx, "wal/"); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("List with bad creds = %v, want AccessDenied", err)
	}
}

func TestPurePQZAP_FailClosed_MissingBundleAndClassicalCerts(t *testing.T) {
	pki := mintTestMLDSA65PKI(t, defaultPQTLSServerName)
	_, p256CertPEM, p256KeyPEM, _ := mintClassicalP256Cert(t, defaultPQTLSServerName)

	// 1. Missing directory / missing bundle files fail closed.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := loadPurePQTLSConfig(pqTLSOptions{Dir: missingDir}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("loadPurePQTLSConfig(missing dir) = %v, want ErrPurePQRequired", err)
	}
	// Missing ca.crt fails closed.
	noCA := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, nil)
	if _, err := loadPurePQTLSConfig(pqTLSOptions{Dir: noCA.dir}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("loadPurePQTLSConfig(missing ca.crt) = %v, want ErrPurePQRequired", err)
	}
	// Empty ca.crt fails closed.
	emptyCA := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, []byte(""))
	if _, err := loadPurePQTLSConfig(pqTLSOptions{Dir: emptyCA.dir}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("loadPurePQTLSConfig(empty ca.crt) = %v, want ErrPurePQRequired", err)
	}

	// 2. Classical P-256 client cert with ML-DSA CA fails closed upfront.
	classicalClient := writePQBundle(t, p256CertPEM, p256KeyPEM, pki.caPEM)
	if _, err := loadPurePQTLSConfig(pqTLSOptions{Dir: classicalClient.dir}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("loadPurePQTLSConfig(P-256 client cert) = %v, want ErrPurePQRequired", err)
	}

	// 3. Classical P-256 CA with ML-DSA client cert fails closed upfront.
	classicalCA := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, p256CertPEM)
	if _, err := loadPurePQTLSConfig(pqTLSOptions{Dir: classicalCA.dir}); !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("loadPurePQTLSConfig(P-256 CA) = %v, want ErrPurePQRequired", err)
	}
}

func TestPurePQZAP_FailClosed_ServerDowngradeAndNonMTLS(t *testing.T) {
	pki := mintTestMLDSA65PKI(t, defaultPQTLSServerName)
	bundle := writePQBundle(t, pki.cliCertPEM, pki.cliKeyPEM, pki.caPEM)
	p256Cert, _, _, _ := mintClassicalP256Cert(t, defaultPQTLSServerName)
	fake := newFakeZAPS3Server(s3Creds{}, 0)

	startRawTLSServer := func(t *testing.T, cfg *tls.Config) string {
		t.Helper()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if tc, ok := conn.(*tls.Conn); ok {
						_ = tc.Handshake()
					}
					_, _ = conn.Read(make([]byte, 1))
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Server downgrading key exchange to classical P-256, X25519, or hybrid X25519MLKEM768 is rejected.
	for _, curve := range []tls.CurveID{tls.CurveP256, tls.X25519, tls.X25519MLKEM768} {
		addr := startRawTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{pki.serverCert},
			ClientCAs:        pki.caPool,
			ClientAuth:       tls.RequireAndVerifyClientCert,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
		})
		if st, err := openObjectStore(ctx, "zap+pq://"+addr+"/hanzo-sql-backups", s3Creds{}, pqTLSOptions{Dir: bundle.dir}); err == nil {
			_ = st.Close()
			t.Fatalf("expected zap+pq client to reject server curve %v, but succeeded", curve)
		}
	}

	// 2. Server presenting classical ECDSA P-256 certificate is rejected.
	p256Addr := startRawTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{p256Cert},
		ClientCAs:        pki.caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	if st, err := openObjectStore(ctx, "zap+pq://"+p256Addr+"/hanzo-sql-backups", s3Creds{}, pqTLSOptions{Dir: bundle.dir}); err == nil {
		_ = st.Close()
		t.Fatal("expected zap+pq client to reject server presenting P-256 cert")
	}

	// 3. Server skipping mTLS (one-way TLS without requesting client cert) is rejected fail-closed.
	oneWaySrv, err := transport.ListenPurePQ("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.NoClientCert,
	}, fake.dispatch)
	if err != nil {
		t.Fatalf("ListenPurePQ(one-way): %v", err)
	}
	defer oneWaySrv.Close()

	if st, err := openObjectStore(ctx, "zap+pq://"+oneWaySrv.Addr().String()+"/hanzo-sql-backups", s3Creds{}, pqTLSOptions{Dir: bundle.dir}); err == nil {
		_ = st.Close()
		t.Fatal("expected zap+pq client to reject one-way TLS server (mTLS required)")
	} else if !errors.Is(err, transport.ErrPurePQRequired) {
		t.Fatalf("one-way TLS error = %v, want ErrPurePQRequired", err)
	}
}

func TestNonZAPSchemesRejected_HTTPAndHTTPS(t *testing.T) {
	workDir := t.TempDir()
	seg := "000000010000000000000099"
	src := filepath.Join(workDir, seg)
	if err := os.WriteFile(src, []byte("wal-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(workDir, "restored", seg)

	forbidden := []string{
		"http://s3-ha.hanzo.svc:9005/hanzo-sql-backups",
		"https://s3.hanzo.ai/hanzo-sql-backups",
		"zap://s3.hanzo.svc:18901/hanzo-sql-backups",
		"s3://hanzo-sql-backups",
	}
	for _, bucketURL := range forbidden {
		statusFile := filepath.Join(workDir, "status.json")
		_ = os.Remove(statusFile)

		err := cmdArchive([]string{"--src", src, "--name", seg, "--bucket", bucketURL, "--prefix", "wal", "--status", statusFile})
		if !errors.Is(err, transport.ErrPurePQRequired) {
			t.Fatalf("cmdArchive(%q) = %v, want ErrPurePQRequired", bucketURL, err)
		}
		if st := loadStatus(statusFile); st.ConsecutiveFailures != 1 || st.LastError == "" {
			t.Fatalf("cmdArchive(%q) did not record failure status: %+v", bucketURL, st)
		}

		err = cmdRestore([]string{"--name", seg, "--dest", dst, "--bucket", bucketURL, "--prefix", "wal"})
		if !errors.Is(err, transport.ErrPurePQRequired) {
			t.Fatalf("cmdRestore(%q) = %v, want ErrPurePQRequired", bucketURL, err)
		}

		err = cmdPrune([]string{"--bucket", bucketURL, "--prefix", "wal"})
		if !errors.Is(err, transport.ErrPurePQRequired) {
			t.Fatalf("cmdPrune(%q) = %v, want ErrPurePQRequired", bucketURL, err)
		}
	}
}
