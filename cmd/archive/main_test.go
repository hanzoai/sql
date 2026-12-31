package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestObjectKey(t *testing.T) {
	if got := objectKey("/wal-pg19/", "/00000001.gz"); got != "wal-pg19/00000001.gz" {
		t.Fatalf("objectKey = %q, want wal-pg19/00000001.gz", got)
	}
	if got := objectKey("", "/00000001.gz"); got != "00000001.gz" {
		t.Fatalf("objectKey(empty prefix) = %q, want 00000001.gz", got)
	}
}

func TestLoadCredsAndStatusLifecycle(t *testing.T) {
	dir := t.TempDir()
	credsPath := filepath.Join(dir, "creds.env")
	content := "# comment\nS3_ACCESS_KEY='AK_FILE'\nS3_SECRET_KEY=\"SK_FILE\"\nS3_SESSION_TOKEN=ST_FILE\nAWS_REGION=us-west-2\n"
	if err := os.WriteFile(credsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "AK_ENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SK_ENV")

	creds := loadCreds(credsPath)
	if creds.AccessKey != "AK_FILE" || creds.SecretKey != "SK_FILE" || creds.SessionToken != "ST_FILE" || creds.Region != "us-west-2" {
		t.Fatalf("unexpected creds: %+v", creds)
	}

	statusPath := filepath.Join(dir, "status.json")
	recordArchiveResult(statusPath, "000000010000000000000001", errors.New("boom"))
	st := loadStatus(statusPath)
	if st.ConsecutiveFailures != 1 || st.LastError != "boom" || st.TotalArchived != 0 {
		t.Fatalf("unexpected failure status: %+v", st)
	}

	recordArchiveResult(statusPath, "000000010000000000000001", nil)
	st = loadStatus(statusPath)
	if st.ConsecutiveFailures != 0 || st.LastError != "" || st.TotalArchived != 1 || st.LastOKSegment != "000000010000000000000001" {
		t.Fatalf("unexpected ok status: %+v", st)
	}
}
