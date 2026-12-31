package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	zap "zap-proto.io/go"
	"zap-proto.io/go/rpc"
	"zap-proto.io/go/transport"
)

const (
	defaultBucketURL       = "zap+pq://s3.hanzo.svc:18901/hanzo-sql-backups"
	defaultZAPS3Port       = "18901"
	defaultPQTLSPath       = "/etc/hanzo/pq-zap-tls"
	defaultPQTLSServerName = "hanzo-pq-zap.internal"
	defaultZAPRPCTimeout   = 30 * time.Second
)

// HanzoS3Object ZAP RPC method ordinals (matches hanzoai/s3 s3/wire/object/service_zap.go).
const (
	zapS3GetObjectOrdinal    uint32 = 1
	zapS3PutObjectOrdinal    uint32 = 2
	zapS3StatObjectOrdinal   uint32 = 7
	zapS3DeleteObjectOrdinal uint32 = 8
	zapS3ListObjectsOrdinal  uint32 = 9
)

// HanzoS3Object zero-copy ZAP message layouts (byte-identical to hanzoai/s3 s3/wire/object/messages_zap.go).
const (
	zapAuthCapAccessKeyOff    = 0
	zapAuthCapSecretKeyOff    = 8
	zapAuthCapSessionTokenOff = 16
	zapAuthCapSize            = 24

	zapMetaKeyOff   = 0
	zapMetaValueOff = 8
	zapMetaSize     = 16

	zapObjInfoKeyOff              = 0
	zapObjInfoEtagOff             = 8
	zapObjInfoContentTypeOff      = 16
	zapObjInfoCacheControlOff     = 24
	zapObjInfoSizeOff             = 32
	zapObjInfoLastModifiedUnixOff = 40
	zapObjInfoMetadataOff         = 48
	zapObjInfoSize                = 56

	zapGetReqBucketOff      = 0
	zapGetReqKeyOff         = 8
	zapGetReqRangeStartOff  = 16
	zapGetReqRangeEndOff    = 24
	zapGetReqHasRangeOff    = 32
	zapGetReqIfMatchOff     = 40
	zapGetReqIfNoneMatchOff = 48
	zapGetReqMaxBytesOff    = 56
	zapGetReqHasMaxBytesOff = 64
	zapGetReqSize           = 72

	zapGetRespDataOff              = 0
	zapGetRespContentTypeOff       = 8
	zapGetRespEtagOff              = 16
	zapGetRespCacheControlOff      = 24
	zapGetRespSizeOff              = 32
	zapGetRespLastModifiedUnixOff  = 40
	zapGetRespMetadataOff          = 48
	zapGetRespContentRangeStartOff = 56
	zapGetRespContentRangeEndOff   = 64
	zapGetRespIsPartialOff         = 72
	zapGetRespSize                 = 80

	zapPutReqBucketOff       = 0
	zapPutReqKeyOff          = 8
	zapPutReqDataOff         = 16
	zapPutReqContentTypeOff  = 24
	zapPutReqCacheControlOff = 32
	zapPutReqMetadataOff     = 40
	zapPutReqIfMatchOff      = 48
	zapPutReqIfNoneMatchOff  = 56
	zapPutReqSize            = 64

	zapPutRespEtagOff             = 0
	zapPutRespSizeOff             = 8
	zapPutRespLastModifiedUnixOff = 16
	zapPutRespSize                = 24

	zapStatReqBucketOff = 0
	zapStatReqKeyOff    = 8
	zapStatReqSize      = 16

	zapStatRespKeyOff              = 0
	zapStatRespEtagOff             = 8
	zapStatRespContentTypeOff      = 16
	zapStatRespCacheControlOff     = 24
	zapStatRespSizeOff             = 32
	zapStatRespLastModifiedUnixOff = 40
	zapStatRespMetadataOff         = 48
	zapStatRespSize                = 56

	zapDeleteReqBucketOff = 0
	zapDeleteReqKeyOff    = 8
	zapDeleteReqSize      = 16

	zapDeleteRespDeletedOff = 0
	zapDeleteRespSize       = 8

	zapListReqBucketOff    = 0
	zapListReqPrefixOff    = 8
	zapListReqDelimiterOff = 16
	zapListReqMarkerOff    = 24
	zapListReqMaxKeysOff   = 32
	zapListReqSize         = 40

	zapListRespObjectsOff        = 0
	zapListRespCommonPrefixesOff = 8
	zapListRespNextMarkerOff     = 16
	zapListRespIsTruncatedOff    = 24
	zapListRespSize              = 32
)

var errObjectNotFound = errors.New("object not found")

type objectInfo struct {
	Key          string
	Size         int64
	LastModified time.Time
}

type objectStore interface {
	getAtMost(context.Context, string, int64) ([]byte, error)
	Head(ctx context.Context, key string) (objectInfo, error)
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, data []byte, contentType string, meta map[string]string) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]objectInfo, error)
	Close() error
}

type pqTLSOptions struct {
	Dir        string
	CertFile   string
	KeyFile    string
	CAFile     string
	ServerName string
}

func bindPQTLSFlags(fs *flag.FlagSet, opts *pqTLSOptions) {
	fs.StringVar(&opts.Dir, "pq-tls-dir", "", "directory containing Pure-PQ mTLS bundle {tls.crt,tls.key,ca.crt} (default HANZO_PQ_TLS_DIR or /etc/hanzo/pq-zap-tls)")
	fs.StringVar(&opts.CertFile, "pq-tls-cert", "", "Pure-PQ ML-DSA client certificate PEM path (default HANZO_ZAP_TLS_CERT or <pq-tls-dir>/tls.crt)")
	fs.StringVar(&opts.KeyFile, "pq-tls-key", "", "Pure-PQ ML-DSA client private key PEM path (default HANZO_ZAP_TLS_KEY or <pq-tls-dir>/tls.key)")
	fs.StringVar(&opts.CAFile, "pq-tls-ca", "", "Pure-PQ ML-DSA CA bundle PEM path (default HANZO_ZAP_TLS_CA or <pq-tls-dir>/ca.crt)")
	fs.StringVar(&opts.ServerName, "pq-tls-server-name", "", "Pure-PQ TLS ServerName (default HANZO_ZAP_TLS_SERVER_NAME or hanzo-pq-zap.internal)")
}

func resolvePQTLSOptions(opts pqTLSOptions) pqTLSOptions {
	explicitDir := strings.TrimSpace(opts.Dir)
	effectiveDir := explicitDir
	if effectiveDir == "" {
		if envDir := strings.TrimSpace(os.Getenv("HANZO_PQ_TLS_DIR")); envDir != "" {
			effectiveDir = envDir
		} else {
			effectiveDir = defaultPQTLSPath
		}
	}
	resolveFile := func(explicit, envKey, filename string) string {
		if explicit = strings.TrimSpace(explicit); explicit != "" {
			return explicit
		}
		if explicitDir != "" {
			return filepath.Join(explicitDir, filename)
		}
		if envVal := strings.TrimSpace(os.Getenv(envKey)); envVal != "" {
			return envVal
		}
		return filepath.Join(effectiveDir, filename)
	}
	serverName := strings.TrimSpace(opts.ServerName)
	if serverName == "" {
		serverName = strings.TrimSpace(os.Getenv("HANZO_ZAP_TLS_SERVER_NAME"))
	}
	if serverName == "" {
		serverName = defaultPQTLSServerName
	}
	return pqTLSOptions{
		Dir:        effectiveDir,
		CertFile:   resolveFile(opts.CertFile, "HANZO_ZAP_TLS_CERT", "tls.crt"),
		KeyFile:    resolveFile(opts.KeyFile, "HANZO_ZAP_TLS_KEY", "tls.key"),
		CAFile:     resolveFile(opts.CAFile, "HANZO_ZAP_TLS_CA", "ca.crt"),
		ServerName: serverName,
	}
}

// loadPurePQTLSConfig loads and validates a fail-closed Pure-PQ mTLS 1.3 client
// config (TLS 1.3 + MLKEM1024 + FIPS 204 ML-DSA client and CA certificates).
// Missing bundles, classical certs/CAs, or downgrade attempts are rejected.
func loadPurePQTLSConfig(opts pqTLSOptions) (*tls.Config, error) {
	resolved := resolvePQTLSOptions(opts)
	cert, err := tls.LoadX509KeyPair(resolved.CertFile, resolved.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: load client keypair (%s, %s): %v", transport.ErrPurePQRequired, resolved.CertFile, resolved.KeyFile, err)
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: empty client certificate chain in %s", transport.ErrPurePQRequired, resolved.CertFile)
	}
	for i, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: parse client cert[%d] in %s: %v", transport.ErrPurePQRequired, i, resolved.CertFile, err)
		}
		if !transport.IsPQCert(parsed) {
			return nil, fmt.Errorf("%w: client cert[%d] in %s uses %v/%v, want FIPS 204 ML-DSA",
				transport.ErrPurePQRequired, i, resolved.CertFile, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
		}
	}

	caPEM, err := os.ReadFile(resolved.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read CA bundle %s: %v", transport.ErrPurePQRequired, resolved.CAFile, err)
	}
	pool := x509.NewCertPool()
	rest := caPEM
	caCount := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("%w: invalid PEM in CA bundle %s", transport.ErrPurePQRequired, resolved.CAFile)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		caCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse CA cert in %s: %v", transport.ErrPurePQRequired, resolved.CAFile, err)
		}
		if !transport.IsPQCert(caCert) {
			return nil, fmt.Errorf("%w: CA cert in %s uses %v/%v, want FIPS 204 ML-DSA",
				transport.ErrPurePQRequired, resolved.CAFile, caCert.PublicKeyAlgorithm, caCert.SignatureAlgorithm)
		}
		pool.AddCert(caCert)
		caCount++
	}
	if caCount == 0 {
		return nil, fmt.Errorf("%w: empty CA bundle %s", transport.ErrPurePQRequired, resolved.CAFile)
	}

	base := &tls.Config{
		ServerName:             resolved.ServerName,
		Certificates:           []tls.Certificate{cert},
		RootCAs:                pool,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.DidResume || len(cs.VerifiedChains) == 0 {
				return fmt.Errorf("%w: fresh verified peer chain required", transport.ErrPurePQRequired)
			}
			return transport.VerifyPurePQTLSState(&cs)
		},
	}
	return transport.PurePQTLSConfig(base), nil
}

type bucketTarget struct {
	addr      string
	bucket    string
	keyPrefix string
	rawURL    string
}

func parseBucketTarget(rawURL string) (bucketTarget, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return bucketTarget{}, fmt.Errorf("%w: empty bucket URL; use zap+pq://<host>:18901/<bucket>", transport.ErrPurePQRequired)
	}
	u, err := url.Parse(trimmedURL)
	if err != nil {
		return bucketTarget{}, fmt.Errorf("parse bucket URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "zap+pq", "zap+purepq":
		if u.Host == "" {
			return bucketTarget{}, fmt.Errorf("zap+pq bucket URL %q missing host", rawURL)
		}
		addr := u.Host
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(u.Hostname(), defaultZAPS3Port)
		}
		trimmed := strings.Trim(u.Path, "/")
		if trimmed == "" {
			return bucketTarget{}, fmt.Errorf("zap+pq bucket URL %q missing bucket name in path", rawURL)
		}
		bucket, subPrefix, _ := strings.Cut(trimmed, "/")
		return bucketTarget{
			addr:      addr,
			bucket:    bucket,
			keyPrefix: strings.Trim(subPrefix, "/"),
			rawURL:    trimmedURL,
		}, nil
	case "http", "https":
		return bucketTarget{}, fmt.Errorf("%w: non-ZAP %s:// bucket URL %q is forbidden; use zap+pq://<host>:18901/<bucket>", transport.ErrPurePQRequired, scheme, rawURL)
	case "zap":
		return bucketTarget{}, fmt.Errorf("%w: plaintext zap:// scheme is forbidden; use zap+pq://<host>:18901/<bucket>", transport.ErrPurePQRequired)
	default:
		return bucketTarget{}, fmt.Errorf("%w: unsupported bucket URL scheme %q (expected zap+pq://<host>:18901/<bucket>)", transport.ErrPurePQRequired, u.Scheme)
	}
}

func openObjectStore(ctx context.Context, bucketURL string, creds s3Creds, tlsOpts pqTLSOptions) (objectStore, error) {
	target, err := parseBucketTarget(bucketURL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := loadPurePQTLSConfig(tlsOpts)
	if err != nil {
		return nil, err
	}
	return dialZAPPQObjectStore(ctx, target, creds, tlsCfg)
}

func dialZAPPQObjectStore(ctx context.Context, target bucketTarget, creds s3Creds, tlsCfg *tls.Config) (*zapPQObjectStore, error) {
	if tlsCfg == nil {
		return nil, fmt.Errorf("%w: nil Pure-PQ TLS config", transport.ErrPurePQRequired)
	}
	dialCtx := ctx
	if dialCtx == nil {
		dialCtx = context.Background()
	}
	if _, hasDeadline := dialCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(dialCtx, defaultZAPRPCTimeout)
		defer cancel()
	}

	conn, err := transport.DialContextPurePQ(dialCtx, "tcp", target.addr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("dial zap+pq %s: %w", target.addr, err)
	}
	st := conn.TLS()
	if err := transport.VerifyPurePQTLSState(st); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("verify Pure-PQ mTLS state for %s: %w", target.addr, err)
	}
	if st == nil || len(st.LocalCertificate) == 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: server %s did not authenticate client ML-DSA certificate (mTLS required)", transport.ErrPurePQRequired, target.addr)
	}

	var authCap []byte
	if creds.AccessKey != "" || creds.SecretKey != "" || creds.SessionToken != "" {
		authCap = encodeZAPAuthCapability(creds)
	}
	return &zapPQObjectStore{
		conn:      conn,
		bucket:    target.bucket,
		keyPrefix: target.keyPrefix,
		authCap:   authCap,
	}, nil
}

type zapPQObjectStore struct {
	mu        sync.Mutex
	conn      transport.Conn
	bucket    string
	keyPrefix string
	authCap   []byte
}

func (s *zapPQObjectStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

func (s *zapPQObjectStore) fullKey(key string) string {
	k := strings.TrimLeft(key, "/")
	if s.keyPrefix == "" {
		return k
	}
	if k == "" {
		return s.keyPrefix
	}
	return s.keyPrefix + "/" + k
}

func (s *zapPQObjectStore) stripBasePrefix(key string) string {
	if s.keyPrefix == "" {
		return key
	}
	return strings.TrimPrefix(key, s.keyPrefix+"/")
}

func (s *zapPQObjectStore) call(ctx context.Context, method uint32, name string, payload []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultZAPRPCTimeout)
		defer cancel()
	}
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn == nil {
		return nil, errors.New("zap+pq object store closed")
	}

	env := rpc.BuildRequest(rpc.Call{
		Method:    method,
		PromiseID: conn.NextPromiseID(),
		Target:    rpc.NoTarget,
		Cap:       s.authCap,
		Payload:   payload,
	})
	resp, err := conn.CallContext(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("HanzoS3Object.%s: %w", name, err)
	}
	if resp.Status == rpc.StatusOK {
		return resp.Body, nil
	}
	bodyStr := strings.TrimSpace(string(resp.Body))
	if resp.Status == rpc.StatusNotFound ||
		strings.HasPrefix(bodyStr, "[S3:NoSuchKey]") ||
		strings.HasPrefix(bodyStr, "[S3:NoSuchBucket]") {
		return nil, fmt.Errorf("%w: HanzoS3Object.%s: %s", errObjectNotFound, name, bodyStr)
	}
	return nil, fmt.Errorf("HanzoS3Object.%s: status %d: %s", name, resp.Status, bodyStr)
}

func (s *zapPQObjectStore) Head(ctx context.Context, key string) (objectInfo, error) {
	req := encodeZAPStatObjectRequest(s.bucket, s.fullKey(key))
	body, err := s.call(ctx, zapS3StatObjectOrdinal, "StatObject", req)
	if err != nil {
		return objectInfo{}, err
	}
	info, err := decodeZAPStatObjectResponse(body)
	if err != nil {
		return objectInfo{}, fmt.Errorf("decode StatObjectResponse: %w", err)
	}
	info.Key = s.stripBasePrefix(info.Key)
	return info, nil
}

func (s *zapPQObjectStore) Get(ctx context.Context, key string) ([]byte, error) {
	return s.getAtMost(ctx, key, 0)
}

func (s *zapPQObjectStore) getAtMost(ctx context.Context, key string, limit int64) ([]byte, error) {
	req := encodeZAPGetObjectRequest(s.bucket, s.fullKey(key), limit)
	body, err := s.call(ctx, zapS3GetObjectOrdinal, "GetObject", req)
	if err != nil {
		return nil, err
	}
	data, err := decodeZAPGetObjectResponse(body)
	if err != nil {
		return nil, fmt.Errorf("decode GetObjectResponse: %w", err)
	}
	return data, nil
}

func (s *zapPQObjectStore) Put(ctx context.Context, key string, data []byte, contentType string, meta map[string]string) error {
	req := encodeZAPPutObjectRequest(s.bucket, s.fullKey(key), data, contentType, meta)
	body, err := s.call(ctx, zapS3PutObjectOrdinal, "PutObject", req)
	if err != nil {
		return err
	}
	if _, err := zap.Parse(body); err != nil {
		return fmt.Errorf("decode PutObjectResponse: %w", err)
	}
	return nil
}

func (s *zapPQObjectStore) Delete(ctx context.Context, key string) error {
	req := encodeZAPDeleteObjectRequest(s.bucket, s.fullKey(key))
	body, err := s.call(ctx, zapS3DeleteObjectOrdinal, "DeleteObject", req)
	if err != nil {
		return err
	}
	if _, err := zap.Parse(body); err != nil {
		return fmt.Errorf("decode DeleteObjectResponse: %w", err)
	}
	return nil
}

func (s *zapPQObjectStore) List(ctx context.Context, prefix string) ([]objectInfo, error) {
	fullPrefix := s.fullKey(prefix)
	if prefix != "" && strings.HasSuffix(prefix, "/") && !strings.HasSuffix(fullPrefix, "/") {
		fullPrefix += "/"
	}
	var out []objectInfo
	marker := ""
	for {
		req := encodeZAPListObjectsRequest(s.bucket, fullPrefix, "", marker, 1000)
		body, err := s.call(ctx, zapS3ListObjectsOrdinal, "ListObjects", req)
		if err != nil {
			return nil, err
		}
		page, nextMarker, truncated, err := decodeZAPListObjectsResponse(body)
		if err != nil {
			return nil, fmt.Errorf("decode ListObjectsResponse: %w", err)
		}
		for _, item := range page {
			item.Key = s.stripBasePrefix(item.Key)
			out = append(out, item)
		}
		if !truncated || nextMarker == "" || nextMarker == marker {
			break
		}
		marker = nextMarker
	}
	return out, nil
}

// --- Zero-copy ZAP wire codecs matching hanzoai/s3 s3/wire/object/messages_zap.go ---

func encodeZAPAuthCapability(creds s3Creds) []byte {
	b := zap.NewBuilder(len(creds.AccessKey) + len(creds.SecretKey) + len(creds.SessionToken) + 96)
	ob := b.StartObject(zapAuthCapSize)
	ob.SetText(zapAuthCapAccessKeyOff, creds.AccessKey)
	ob.SetText(zapAuthCapSecretKeyOff, creds.SecretKey)
	ob.SetText(zapAuthCapSessionTokenOff, creds.SessionToken)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPMetadataEntry(k, v string) []byte {
	b := zap.NewBuilder(len(k) + len(v) + 64)
	ob := b.StartObject(zapMetaSize)
	ob.SetText(zapMetaKeyOff, k)
	ob.SetText(zapMetaValueOff, v)
	ob.FinishAsRoot()
	return b.Finish()
}

func writeZAPMetadataList(b *zap.Builder, ob *zap.ObjectBuilder, fieldOff int, meta map[string]string) {
	if len(meta) == 0 {
		ob.SetList(fieldOff, 0, 0)
		return
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lb := b.StartList(0)
	for _, k := range keys {
		lb.AddObjectBytes(encodeZAPMetadataEntry(strings.ToLower(k), meta[k]))
	}
	ob.SetList(fieldOff, lb.FinishOffset(), len(keys))
}

func encodeZAPGetObjectRequest(bucket, key string, limit int64) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + 128)
	ob := b.StartObject(zapGetReqSize)
	ob.SetText(zapGetReqBucketOff, bucket)
	ob.SetText(zapGetReqKeyOff, key)
	// Keep the full fixed section even on unbounded legacy reads. Otherwise
	// newer servers would interpret the bucket text as request options.
	if limit > 0 {
		ob.SetInt64(zapGetReqMaxBytesOff, limit)
		ob.SetBool(zapGetReqHasMaxBytesOff, true)
	}
	ob.FinishAsRoot()
	return b.Finish()
}

func decodeZAPGetObjectResponse(body []byte) ([]byte, error) {
	m, err := zap.Parse(body)
	if err != nil {
		return nil, err
	}
	raw := m.Root().Bytes(zapGetRespDataOff)
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

func encodeZAPPutObjectRequest(bucket, key string, data []byte, contentType string, meta map[string]string) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + len(data) + len(contentType) + 256)
	ob := b.StartObject(zapPutReqSize)
	ob.SetText(zapPutReqBucketOff, bucket)
	ob.SetText(zapPutReqKeyOff, key)
	ob.SetBytes(zapPutReqDataOff, data)
	ob.SetText(zapPutReqContentTypeOff, contentType)
	writeZAPMetadataList(b, ob, zapPutReqMetadataOff, meta)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPStatObjectRequest(bucket, key string) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + 64)
	ob := b.StartObject(zapStatReqSize)
	ob.SetText(zapStatReqBucketOff, bucket)
	ob.SetText(zapStatReqKeyOff, key)
	ob.FinishAsRoot()
	return b.Finish()
}

func decodeZAPStatObjectResponse(body []byte) (objectInfo, error) {
	m, err := zap.Parse(body)
	if err != nil {
		return objectInfo{}, err
	}
	r := m.Root()
	var mod time.Time
	if ts := r.Int64(zapStatRespLastModifiedUnixOff); ts > 0 {
		mod = time.Unix(ts, 0).UTC()
	}
	return objectInfo{
		Key:          strings.Clone(r.Text(zapStatRespKeyOff)),
		Size:         r.Int64(zapStatRespSizeOff),
		LastModified: mod,
	}, nil
}

func encodeZAPDeleteObjectRequest(bucket, key string) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + 64)
	ob := b.StartObject(zapDeleteReqSize)
	ob.SetText(zapDeleteReqBucketOff, bucket)
	ob.SetText(zapDeleteReqKeyOff, key)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPListObjectsRequest(bucket, prefix, delimiter, marker string, maxKeys uint32) []byte {
	b := zap.NewBuilder(len(bucket) + len(prefix) + len(delimiter) + len(marker) + 128)
	ob := b.StartObject(zapListReqSize)
	ob.SetText(zapListReqBucketOff, bucket)
	ob.SetText(zapListReqPrefixOff, prefix)
	ob.SetText(zapListReqDelimiterOff, delimiter)
	ob.SetText(zapListReqMarkerOff, marker)
	ob.SetUint32(zapListReqMaxKeysOff, maxKeys)
	ob.FinishAsRoot()
	return b.Finish()
}

func decodeZAPListObjectsResponse(body []byte) ([]objectInfo, string, bool, error) {
	m, err := zap.Parse(body)
	if err != nil {
		return nil, "", false, err
	}
	r := m.Root()
	ol := r.List(zapListRespObjectsOff)
	out := make([]objectInfo, 0, ol.Length())
	for i := 0; i < ol.Length(); i++ {
		o := ol.ObjectAt(i)
		var mod time.Time
		if ts := o.Int64(zapObjInfoLastModifiedUnixOff); ts > 0 {
			mod = time.Unix(ts, 0).UTC()
		}
		out = append(out, objectInfo{
			Key:          strings.Clone(o.Text(zapObjInfoKeyOff)),
			Size:         o.Int64(zapObjInfoSizeOff),
			LastModified: mod,
		})
	}
	return out, strings.Clone(r.Text(zapListRespNextMarkerOff)), r.Bool(zapListRespIsTruncatedOff), nil
}
