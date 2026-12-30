// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "github.com/lib/pq"

	"hanzo.ai/ha/adapters"
)

type staticPrimaryAuthorizer struct{}

func (staticPrimaryAuthorizer) Status() SupervisorStatus {
	return SupervisorStatus{Role: RolePrimary, WriteAuthorized: true}
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := LoadConfigFromEnv(os.Getenv, os.Environ())
	if err != nil {
		logger.Error("configuration error", "err", err)
		os.Exit(1)
	}

	if cfg.ZAPProxyOnly {
		zapTLS, err := BuildZAPServerTLSConfig(cfg)
		if err != nil {
			logger.Error("PQ ZAP TLS configuration error", "err", err)
			os.Exit(1)
		}
		backendTLS, err := BuildZAPBackendTLSConfig(cfg)
		if err != nil {
			logger.Error("PQ ZAP backend TLS configuration error", "err", err)
			os.Exit(1)
		}
		zapProxy, err := NewPQZAPProxy(PQZAPConfig{
			ListenAddr:       cfg.ZAPPQListen,
			BackendAddr:      cfg.ZAPBackendAddr,
			TLSConfig:        zapTLS,
			BackendTLSConfig: backendTLS,
			Authorizer:       staticPrimaryAuthorizer{},
			Logger:           logger,
		})
		if err != nil {
			logger.Error("failed to bind PQ ZAP listener", "err", err)
			os.Exit(1)
		}
		logger.Info("starting hanzo-sql-ha standalone Pure-PQ ZAP proxy",
			"listen", cfg.ZAPPQListen,
			"backend", cfg.ZAPBackendAddr,
			"pure_pq", cfg.ZAPPurePQ,
			"require_client_cert", cfg.ZAPRequireClientCert,
		)
		zapProxy.Start()
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := zapProxy.Shutdown(shutCtx); err != nil {
			logger.Warn("PQ ZAP proxy shutdown error", "err", err)
		}
		return
	}

	haCfg, err := BuildHanzodZAPConfig(cfg)
	if err != nil {
		logger.Error("native ZAP HA PQ-TLS configuration error", "err", err)
		os.Exit(1)
	}

	store, err := NewHanzodZAPStore(haCfg)
	if err != nil {
		logger.Error("failed to initialize native Pure-PQ ZAP HA lease store", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	logger.Info("starting hanzo-sql-ha supervisor (native Quasar consensus over Pure-PQ ZAP)",
		"node", cfg.NodeID,
		"arch", cfg.Arch,
		"domain", cfg.Domain,
		"advertise", cfg.AdvertiseAddr,
		"data_dir", cfg.DataDir,
		"ha_transport", "zap+purepq",
		"ha_endpoints", store.Endpoints(),
		"ha_require_pq", haCfg.RequirePQ,
		"ha_pure_pq", haCfg.PurePQ,
		"ha_tls", haCfg.TLSConfig != nil,
		"lease_key", cfg.LeaseKey,
		"lease_ttl", cfg.LeaseTTL.String(),
		"renew_interval", cfg.RenewInterval.String(),
		"takeover", cfg.Takeover,
		"durability", cfg.Durability,
		"logical_publication", cfg.LogicalPublication,
		"zap_pq_listen", cfg.ZAPPQListen,
		"zap_pure_pq", cfg.ZAPPurePQ,
	)

	sqlExec := newSQLDBExecutor(cfg)
	defer sqlExec.Close()

	logicalCtrl := newPGLogicalReplicationController(cfg, logger)
	defer logicalCtrl.Close()

	proc := newOSProcessController(cfg, logger)

	sup, err := NewSupervisor(cfg, store, sqlExec, proc, SupervisorOptions{
		LogicalRepl: logicalCtrl,
		Logger:      logger,
	})
	if err != nil {
		logger.Error("failed to initialize supervisor", "err", err)
		os.Exit(1)
	}

	var zapProxy *PQZAPProxy
	if cfg.ZAPPQListen != "" {
		zapTLS, err := BuildZAPServerTLSConfig(cfg)
		if err != nil {
			logger.Error("PQ ZAP TLS configuration error", "err", err)
			os.Exit(1)
		}
		backendTLS, err := BuildZAPBackendTLSConfig(cfg)
		if err != nil {
			logger.Error("PQ ZAP backend TLS configuration error", "err", err)
			os.Exit(1)
		}
		zapProxy, err = NewPQZAPProxy(PQZAPConfig{
			ListenAddr:       cfg.ZAPPQListen,
			BackendAddr:      cfg.ZAPBackendAddr,
			TLSConfig:        zapTLS,
			BackendTLSConfig: backendTLS,
			Authorizer:       sup,
			Logger:           logger,
		})
		if err != nil {
			logger.Error("failed to bind PQ ZAP listener", "err", err)
			os.Exit(1)
		}
		zapProxy.Start()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := zapProxy.Shutdown(shutCtx); err != nil {
				logger.Warn("PQ ZAP proxy shutdown error", "err", err)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var httpSrv *http.Server
	if cfg.HealthAddr != "" {
		httpSrv = startHealthServer(cfg.HealthAddr, sup, logger)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
	}

	if err := sup.Run(ctx); err != nil {
		logger.Error("supervisor exited with error", "err", err)
		os.Exit(1)
	}
}

func startHealthServer(addr string, sup *Supervisor, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/primary", func(w http.ResponseWriter, _ *http.Request) {
		st := sup.Status()
		if st.Role == RolePrimary && st.WriteAuthorized {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("primary\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "not primary (role=%s)\n", st.Role)
	})
	mux.HandleFunc("/replica", func(w http.ResponseWriter, _ *http.Request) {
		st := sup.Status()
		if st.Role == RoleStandby || st.Role == RoleLogicalStandby {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "replica (%s)\n", st.Role)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "not replica (role=%s)\n", st.Role)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		st := sup.Status()
		if st.Role == RolePrimary || st.Role == RoleStandby || st.Role == RoleLogicalStandby {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "ok (%s)\n", st.Role)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "unhealthy (role=%s)\n", st.Role)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sup.Status())
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		logger.Info("serving HA probe endpoints", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HA probe HTTP server failed", "err", err)
		}
	}()
	return srv
}

// sqlDBExecutor implements adapters.SQLExecutor over a local lib/pq *sql.DB connection.
type sqlDBExecutor struct {
	dsn string

	mu sync.Mutex
	db *sql.DB
}

func newSQLDBExecutor(cfg Config) *sqlDBExecutor {
	parts := []string{
		fmt.Sprintf("host=%s", escapeConnInfoValue(cfg.SocketDir)),
		fmt.Sprintf("port=%d", cfg.Port),
		fmt.Sprintf("user=%s", escapeConnInfoValue(cfg.User)),
		fmt.Sprintf("dbname=%s", escapeConnInfoValue(cfg.DB)),
		"sslmode=disable",
		fmt.Sprintf("application_name=%s", escapeConnInfoValue(cfg.FencedAppName())),
		"connect_timeout=5",
	}
	if cfg.Password != "" {
		parts = append(parts, fmt.Sprintf("password=%s", escapeConnInfoValue(cfg.Password)))
	}
	return &sqlDBExecutor{dsn: strings.Join(parts, " ")}
}

func (e *sqlDBExecutor) getDB() (*sql.DB, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.db != nil {
		return e.db, nil
	}
	db, err := sql.Open("postgres", e.dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	e.db = db
	return db, nil
}

func (e *sqlDBExecutor) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.db != nil {
		_ = e.db.Close()
		e.db = nil
	}
}

func (e *sqlDBExecutor) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	db, err := e.getDB()
	if err != nil {
		return nil, err
	}
	return db.ExecContext(ctx, query, args...)
}

func (e *sqlDBExecutor) QueryRowContext(ctx context.Context, query string, args ...any) adapters.SQLRow {
	db, err := e.getDB()
	if err != nil {
		return errSQLRow{err: err}
	}
	return db.QueryRowContext(ctx, query, args...)
}

type errSQLRow struct{ err error }

func (r errSQLRow) Scan(...any) error { return r.err }

// osProcessController manages local Hanzo SQL binaries (sqld, sql-initdb, sql-basebackup, sql-ctl, sql-rewind).
type osProcessController struct {
	cfg    Config
	logger *slog.Logger

	mu               sync.Mutex
	cmd              *exec.Cmd
	done             chan struct{}
	pendingConnInfo  string
	pendingAsStandby bool
}

func newOSProcessController(cfg Config, logger *slog.Logger) *osProcessController {
	return &osProcessController{
		cfg:    cfg,
		logger: logger,
	}
}

func (p *osProcessController) IsRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.cmd.Process == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *osProcessController) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.cmd != nil {
		select {
		case <-p.done:
			p.cmd = nil
		default:
			p.mu.Unlock()
			return nil
		}
	}
	pendingStandby := p.pendingAsStandby
	pendingConn := p.pendingConnInfo
	p.mu.Unlock()

	if err := os.MkdirAll(p.cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	pgVersionFile := filepath.Join(p.cfg.DataDir, "PG_VERSION")
	if _, err := os.Stat(pgVersionFile); errors.Is(err, os.ErrNotExist) {
		if pendingStandby && pendingConn != "" {
			if err := p.runBaseBackup(ctx, pendingConn); err != nil {
				return err
			}
		} else {
			if err := p.runInitDB(ctx); err != nil {
				return err
			}
		}
	}

	if pendingStandby && pendingConn != "" {
		if err := p.writeStandbyFiles(pendingConn); err != nil {
			return err
		}
	}

	sqlBin := resolveSQLBin("sqld", "postgres")
	cmd := exec.Command(sqlBin, "-D", p.cfg.DataDir, "-c", "config_file="+p.cfg.ConfigFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", sqlBin, err)
	}

	done := make(chan struct{})
	p.mu.Lock()
	p.cmd = cmd
	p.done = done
	p.mu.Unlock()

	go func() {
		if err := cmd.Wait(); err != nil {
			p.logger.Warn("sqld process exited", "err", err)
		}
		close(done)
	}()

	return p.waitReady(ctx, done)
}

func (p *osProcessController) Stop(ctx context.Context) error {
	sqlCtl := resolveSQLBin("sql-ctl", "hanzo-sql-ctl", "pg_ctl")
	stopCmd := exec.CommandContext(ctx, sqlCtl, "-D", p.cfg.DataDir, "-m", "fast", "-w", "stop")
	stopCmd.Stdout = os.Stdout
	stopCmd.Stderr = os.Stderr
	_ = stopCmd.Run()

	p.mu.Lock()
	done := p.done
	cmd := p.cmd
	p.mu.Unlock()

	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGKILL)
			}
		case <-time.After(15 * time.Second):
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGKILL)
			}
		}
	}

	p.mu.Lock()
	p.cmd = nil
	p.done = nil
	p.mu.Unlock()
	return nil
}

func (p *osProcessController) Promote(ctx context.Context) error {
	sqlCtl := resolveSQLBin("sql-ctl", "hanzo-sql-ctl", "pg_ctl")
	cmd := exec.CommandContext(ctx, sqlCtl, "-D", p.cfg.DataDir, "-w", "promote")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sql-ctl promote failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *osProcessController) Rewind(ctx context.Context, sourceConnInfo string) error {
	sqlRewind := resolveSQLBin("sql-rewind", "hanzo-sql-rewind", "pg_rewind")
	cmd := exec.CommandContext(ctx, sqlRewind,
		"--target-pgdata="+p.cfg.DataDir,
		"--source-server="+sourceConnInfo,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sql-rewind failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *osProcessController) ConfigureStandby(_ context.Context, primaryConnInfo string) error {
	p.mu.Lock()
	p.pendingAsStandby = true
	p.pendingConnInfo = primaryConnInfo
	p.mu.Unlock()

	if _, err := os.Stat(filepath.Join(p.cfg.DataDir, "PG_VERSION")); err == nil {
		return p.writeStandbyFiles(primaryConnInfo)
	}
	return nil
}

func (p *osProcessController) ClearStandby(_ context.Context) error {
	p.mu.Lock()
	p.pendingAsStandby = false
	p.pendingConnInfo = ""
	p.mu.Unlock()

	signalFile := filepath.Join(p.cfg.DataDir, "standby.signal")
	if err := os.Remove(signalFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (p *osProcessController) writeStandbyFiles(primaryConnInfo string) error {
	signalFile := filepath.Join(p.cfg.DataDir, "standby.signal")
	if err := os.WriteFile(signalFile, []byte{}, 0o600); err != nil {
		return fmt.Errorf("write standby.signal: %w", err)
	}
	autoConf := filepath.Join(p.cfg.DataDir, "postgresql.auto.conf")
	var kept []string
	if f, err := os.Open(autoConf); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "primary_conninfo") {
				continue
			}
			kept = append(kept, line)
		}
		_ = f.Close()
	}
	escaped := strings.ReplaceAll(primaryConnInfo, "'", "''")
	kept = append(kept, fmt.Sprintf("primary_conninfo = '%s'", escaped))
	tmp := autoConf + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		return fmt.Errorf("write postgresql.auto.conf: %w", err)
	}
	return os.Rename(tmp, autoConf)
}

func (p *osProcessController) runInitDB(ctx context.Context) error {
	sqlInit := resolveSQLBin("sql-initdb", "hanzo-sql-init", "initdb")
	args := []string{
		"-D", p.cfg.DataDir,
		"-U", p.cfg.User,
		"--encoding=UTF8",
		"--data-checksums",
		"--auth-local=trust",
		"--auth-host=scram-sha-256",
	}
	var pwFile string
	if p.cfg.Password != "" {
		f, err := os.CreateTemp("", "sqlha-pw-*")
		if err != nil {
			return err
		}
		pwFile = f.Name()
		defer os.Remove(pwFile)
		if _, err := f.WriteString(p.cfg.Password + "\n"); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
		args = append(args, "--pwfile="+pwFile)
	}
	cmd := exec.CommandContext(ctx, sqlInit, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sql-initdb failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *osProcessController) runBaseBackup(ctx context.Context, primaryConnInfo string) error {
	sqlBackup := resolveSQLBin("sql-basebackup", "hanzo-sql-backup", "pg_basebackup")
	cmd := exec.CommandContext(ctx, sqlBackup,
		"-D", p.cfg.DataDir,
		"-d", primaryConnInfo,
		"-Fp", "-Xs", "-P", "-R",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sql-basebackup failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *osProcessController) waitReady(ctx context.Context, done <-chan struct{}) error {
	sqlReady := resolveSQLBin("sql-isready", "hanzo-sql-ready", "pg_isready")
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return errors.New("sqld exited before becoming ready")
		default:
		}
		cmd := exec.CommandContext(ctx, sqlReady, "-h", p.cfg.SocketDir, "-p", fmt.Sprintf("%d", p.cfg.Port), "-U", p.cfg.User)
		if cmd.Run() == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("timed out waiting for sqld to become ready")
}

func resolveSQLBin(names ...string) string {
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return names[len(names)-1]
}
