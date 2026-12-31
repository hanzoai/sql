package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type archiveStatus struct {
	LastOKSegment       string `json:"last_ok_segment"`
	LastOKAt            string `json:"last_ok_at"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastError           string `json:"last_error,omitempty"`
	LastErrorAt         string `json:"last_error_at,omitempty"`
	TotalArchived       int64  `json:"total_archived"`
}

type s3Creds struct {
	AccessKey    string
	SecretKey    string
	SessionToken string
	Region       string
}

func loadCreds(path string) s3Creds {
	c := s3Creds{
		AccessKey:    strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID")),
		SecretKey:    strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY")),
		SessionToken: strings.TrimSpace(os.Getenv("AWS_SESSION_TOKEN")),
		Region:       strings.TrimSpace(os.Getenv("AWS_REGION")),
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
				switch k {
				case "AWS_ACCESS_KEY_ID", "S3_ACCESS_KEY":
					c.AccessKey = v
				case "AWS_SECRET_ACCESS_KEY", "S3_SECRET_KEY":
					c.SecretKey = v
				case "AWS_SESSION_TOKEN", "S3_SESSION_TOKEN":
					c.SessionToken = v
				case "AWS_REGION":
					if v != "" {
						c.Region = v
					}
				}
			}
		}
	}
	return c
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: hanzo-wal-archive <archive|restore|verify|prune> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "archive":
		err = cmdArchive(args)
	case "restore":
		err = cmdRestore(args)
	case "verify":
		err = cmdVerify(args)
	case "prune":
		err = cmdPrune(args)
	default:
		err = fmt.Errorf("unknown subcommand %q", sub)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "hanzo-wal-archive %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func objectKey(prefix, key string) string {
	p := strings.Trim(prefix, "/")
	k := strings.TrimLeft(key, "/")
	if p == "" {
		return k
	}
	return p + "/" + k
}

func loadStatus(path string) archiveStatus {
	var st archiveStatus
	if path == "" {
		return st
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func saveStatus(path string, st archiveStatus) {
	if path == "" {
		return
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, path)
	}
}

func recordArchiveResult(statusPath, seg string, err error) {
	if statusPath == "" {
		return
	}
	st := loadStatus(statusPath)
	now := time.Now().UTC().Format(time.RFC3339)
	if err == nil {
		st.LastOKSegment = seg
		st.LastOKAt = now
		st.ConsecutiveFailures = 0
		st.LastError = ""
		st.TotalArchived++
	} else {
		st.ConsecutiveFailures++
		st.LastError = err.Error()
		st.LastErrorAt = now
	}
	saveStatus(statusPath, st)
}

func cmdArchive(args []string) error {
	fs := flag.NewFlagSet("archive", flag.ContinueOnError)
	src := fs.String("src", "", "path to WAL file (%p)")
	name := fs.String("name", "", "WAL filename (%f)")
	bucket := fs.String("bucket", defaultBucketURL, "Pure-PQ ZAP S3 bucket URL (zap+pq://host:18901/bucket)")
	prefix := fs.String("prefix", "wal", "key prefix inside bucket")
	credsFile := fs.String("creds", "", "optional path to KEY=VALUE S3 credentials file")
	statusPath := fs.String("status", "", "optional JSON status file for monitoring")
	var tlsOpts pqTLSOptions
	bindPQTLSFlags(fs, &tlsOpts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *src == "" || *name == "" {
		return errors.New("--src and --name are required")
	}
	ctx := context.Background()
	store, err := openObjectStore(ctx, *bucket, loadCreds(*credsFile), tlsOpts)
	if err != nil {
		recordArchiveResult(*statusPath, *name, err)
		return err
	}
	defer func() { _ = store.Close() }()
	err = archiveSegmentWithStore(ctx, store, *src, *name, *prefix)
	recordArchiveResult(*statusPath, *name, err)
	return err
}

func archiveSegmentWithStore(ctx context.Context, store objectStore, src, name, prefix string) error {
	rawBytes, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	rawSum := sha256.Sum256(rawBytes)
	rawHex := hex.EncodeToString(rawSum[:])

	var gzBuf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err := gzw.Write(rawBytes); err != nil {
		return err
	}
	if err := gzw.Close(); err != nil {
		return err
	}
	gzBytes := gzBuf.Bytes()
	gzSum := sha256.Sum256(gzBytes)
	gzHex := hex.EncodeToString(gzSum[:])

	segKey := objectKey(prefix, name+".gz")
	metaKey := objectKey(prefix, name+".gz.sha256")
	sidecar := fmt.Sprintf("%s %s %d\n", gzHex, rawHex, len(rawBytes))

	// Idempotency check: if segment + sidecar already exist with matching raw SHA-256,
	// return success without overwriting; if raw SHA-256 differs, fail loudly!
	if _, herr := store.Head(ctx, segKey); herr == nil {
		if mb, merr := store.Get(ctx, metaKey); merr == nil {
			fields := strings.Fields(string(mb))
			if len(fields) >= 2 {
				if fields[1] == rawHex {
					return nil
				}
				return fmt.Errorf("divergent WAL already archived for %s: remote_raw=%s local_raw=%s", name, fields[1], rawHex)
			}
		}
	}

	// Upload compressed WAL segment.
	meta := map[string]string{
		"Sha256":     gzHex,
		"Raw-Sha256": rawHex,
	}
	if err := store.Put(ctx, segKey, gzBytes, "application/gzip", meta); err != nil {
		return err
	}

	// Upload checksum sidecar.
	if err := store.Put(ctx, metaKey, []byte(sidecar), "text/plain", nil); err != nil {
		return err
	}

	// Verify upload via HEAD length match before acknowledging to PostgreSQL.
	info, err := store.Head(ctx, segKey)
	if err != nil {
		return fmt.Errorf("verify head %s: %w", segKey, err)
	}
	if info.Size != int64(len(gzBytes)) {
		return fmt.Errorf("verify head %s: len=%d want=%d", segKey, info.Size, len(gzBytes))
	}
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	name := fs.String("name", "", "WAL filename (%f)")
	dest := fs.String("dest", "", "destination path (%p)")
	bucket := fs.String("bucket", defaultBucketURL, "Pure-PQ ZAP S3 bucket URL (zap+pq://host:18901/bucket)")
	prefix := fs.String("prefix", "wal", "key prefix inside bucket")
	credsFile := fs.String("creds", "", "optional path to KEY=VALUE S3 credentials file")
	var tlsOpts pqTLSOptions
	bindPQTLSFlags(fs, &tlsOpts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *dest == "" {
		return errors.New("--name and --dest are required")
	}
	ctx := context.Background()
	store, err := openObjectStore(ctx, *bucket, loadCreds(*credsFile), tlsOpts)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	return restoreSegmentWithStore(ctx, store, *name, *dest, *prefix)
}

func restoreSegmentWithStore(ctx context.Context, store objectStore, name, dest, prefix string) error {
	segKey := objectKey(prefix, name+".gz")
	metaKey := objectKey(prefix, name+".gz.sha256")

	gzBytes, err := store.Get(ctx, segKey)
	if err != nil {
		if errors.Is(err, errObjectNotFound) {
			return fmt.Errorf("not found: %s", name)
		}
		return err
	}

	var wantGz, wantRaw string
	var wantLen int64 = -1
	if mb, merr := store.Get(ctx, metaKey); merr == nil {
		fields := strings.Fields(string(mb))
		if len(fields) >= 2 {
			wantGz, wantRaw = fields[0], fields[1]
		}
		if len(fields) >= 3 {
			if n, perr := strconv.ParseInt(fields[2], 10, 64); perr == nil {
				wantLen = n
			}
		}
	}
	if wantGz != "" {
		gotGz := sha256.Sum256(gzBytes)
		if hex.EncodeToString(gotGz[:]) != wantGz {
			return fmt.Errorf("compressed checksum mismatch for %s", name)
		}
	}

	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return fmt.Errorf("gunzip %s: %w", name, err)
	}
	rawBytes, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		return fmt.Errorf("decompress %s: %w", name, err)
	}
	if wantLen >= 0 && int64(len(rawBytes)) != wantLen {
		return fmt.Errorf("size mismatch for %s: got %d want %d", name, len(rawBytes), wantLen)
	}
	if wantRaw != "" {
		gotRaw := sha256.Sum256(rawBytes)
		if hex.EncodeToString(gotRaw[:]) != wantRaw {
			return fmt.Errorf("uncompressed checksum mismatch for %s", name)
		}
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	tmp := dest + ".restore.tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(rawBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func cmdPrune(args []string) error {
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	bucket := fs.String("bucket", defaultBucketURL, "Pure-PQ ZAP S3 bucket URL (zap+pq://host:18901/bucket)")
	prefix := fs.String("prefix", "wal", "key prefix inside bucket")
	credsFile := fs.String("creds", "", "optional path to KEY=VALUE S3 credentials file")
	retainDays := fs.Int("retain-days", 14, "delete WAL archives older than this many days")
	minKeep := fs.Int("min-keep", 128, "always keep at least this many newest WAL objects")
	var tlsOpts pqTLSOptions
	bindPQTLSFlags(fs, &tlsOpts)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	store, err := openObjectStore(ctx, *bucket, loadCreds(*credsFile), tlsOpts)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	deleted, err := pruneSegmentsWithStore(ctx, store, *prefix, time.Duration(*retainDays)*24*time.Hour, *minKeep)
	if err != nil {
		return err
	}
	fmt.Printf("pruned=%d\n", deleted)
	return nil
}

func pruneSegmentsWithStore(ctx context.Context, store objectStore, prefix string, maxAge time.Duration, minKeep int) (int, error) {
	p := strings.Trim(prefix, "/")
	if p != "" {
		p += "/"
	}
	all, err := store.List(ctx, p)
	if err != nil {
		return 0, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastModified.Before(all[j].LastModified) })
	cutoff := time.Now().UTC().Add(-maxAge)
	deleted := 0
	keepFrom := len(all) - minKeep
	if keepFrom < 0 {
		keepFrom = 0
	}
	for i := 0; i < keepFrom; i++ {
		if all[i].LastModified.IsZero() || !all[i].LastModified.Before(cutoff) {
			continue
		}
		if err := store.Delete(ctx, all[i].Key); err == nil {
			deleted++
		}
	}
	return deleted, nil
}
