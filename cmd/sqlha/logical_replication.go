// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	defaultLogicalPublication = "hanzo_lr"
	defaultLogicalSeqRefresh  = 30 * time.Second
)

// ReplicationMode identifies how a standby follows the Quasar-authoritative primary.
type ReplicationMode string

const (
	ReplicationModePhysical ReplicationMode = "physical"
	ReplicationModeLogical  ReplicationMode = "logical"
)

var (
	// ErrCrossArchPhysicalForbidden is returned fail-closed if any physical replication
	// operation (sql_basebackup, sql_rewind, standby.signal / primary_conninfo) is
	// attempted when primary.Arch != local.Arch.
	ErrCrossArchPhysicalForbidden = errors.New("sqlha: cross-architecture physical replication (sql_basebackup/sql_rewind/standby.signal) is forbidden")

	// ErrLogicalReplicationRequired is returned when a cross-architecture standby
	// cannot configure logical replication because no controller is wired.
	ErrLogicalReplicationRequired = errors.New("sqlha: cross-architecture standby requires logical replication controller")

	// ErrLogicalTLSRequired is returned fail-closed when Pure-PQ TLS 1.3 parameters
	// required for cross-architecture logical replication are missing.
	ErrLogicalTLSRequired = errors.New("sqlha: logical replication requires Pure-PQ TLS 1.3 (sslmode=verify-full, sslrootcert, ssl_min_protocol_version=TLSv1.3)")

	validPGIdentRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// LogicalStatus summarizes active logical replication subscriptions and lag on a
// cross-architecture logical standby.
type LogicalStatus struct {
	LagBytes            int64
	ReceivedLSN         string
	ActiveSubscriptions int
	Databases           []string
}

// LogicalReplicationController manages PostgreSQL 19.0 logical replication for
// mixed-architecture clusters (arm64 <-> amd64) over strict Pure-PQ TLS 1.3.
type LogicalReplicationController interface {
	// EnsurePrimaryPublications verifies wal_level=logical, enforces REPLICA IDENTITY FULL
	// on all PK-less user tables, and ensures PUBLICATION <pubName> FOR ALL TABLES, ALL SEQUENCES
	// exists on every non-template database.
	EnsurePrimaryPublications(ctx context.Context, pubName string) ([]string, error)

	// EnsureStandbySubscriptions ensures an enabled subscription exists on every non-template
	// database pointing at primaryAddr over Pure-PQ TLS 1.3.
	EnsureStandbySubscriptions(ctx context.Context, primaryAddr string, pubName string) ([]string, error)

	// RefreshSequences runs PG 19.0 ALTER SUBSCRIPTION ... REFRESH SEQUENCES across active
	// logical standby subscriptions.
	RefreshSequences(ctx context.Context) error

	// LogicalLag reports aggregate logical replication lag in bytes and latest received LSN
	// from pg_stat_subscription.
	LogicalLag(ctx context.Context) (LogicalStatus, error)

	// PromoteLogicalStandby performs final best-effort sequence sync and cleanly disables
	// and drops all inbound logical subscriptions so the node can take writes as primary.
	PromoteLogicalStandby(ctx context.Context) error
}

// ValidatePGIdentifier validates a lowercase PostgreSQL identifier (publication/subscription name).
func ValidatePGIdentifier(name string) error {
	if !validPGIdentRe.MatchString(name) {
		return fmt.Errorf("%w: invalid PostgreSQL identifier %q (want ^[a-z_][a-z0-9_]{0,62}$)", ErrInvalidConfig, name)
	}
	return nil
}

// BuildLogicalReplicationConnInfo builds a strict Pure-PQ TLS 1.3 libpq connection
// string for cross-architecture logical replication subscriptions.
// Fails closed if sslrootcert is missing.
func BuildLogicalReplicationConnInfo(cfg Config, primaryAddr, dbName string) (string, error) {
	caPath := strings.TrimSpace(cfg.LogicalTLSCA)
	if caPath == "" {
		caPath = strings.TrimSpace(cfg.HATLSCA)
	}
	if caPath == "" {
		caPath = strings.TrimSpace(cfg.ZAPTLSCA)
	}
	if caPath == "" {
		return "", fmt.Errorf("%w: sslrootcert path is empty", ErrLogicalTLSRequired)
	}
	if strings.TrimSpace(primaryAddr) == "" {
		return "", fmt.Errorf("%w: primary address is empty", ErrInvalidConfig)
	}
	if strings.TrimSpace(dbName) == "" {
		dbName = cfg.DB
	}

	host, port := splitHostPort(primaryAddr, defaultSQLPort)
	parts := []string{
		fmt.Sprintf("host=%s", escapeConnInfoValue(host)),
		fmt.Sprintf("port=%d", port),
		fmt.Sprintf("dbname=%s", escapeConnInfoValue(dbName)),
		fmt.Sprintf("user=%s", escapeConnInfoValue(cfg.ReplicationUser)),
	}
	if cfg.ReplicationPassword != "" {
		parts = append(parts, fmt.Sprintf("password=%s", escapeConnInfoValue(cfg.ReplicationPassword)))
	}
	parts = append(parts,
		"sslmode=verify-full",
		fmt.Sprintf("sslrootcert=%s", escapeConnInfoValue(caPath)),
		"ssl_min_protocol_version=TLSv1.3",
	)
	certPath := strings.TrimSpace(cfg.LogicalTLSCert)
	keyPath := strings.TrimSpace(cfg.LogicalTLSKey)
	if certPath == "" && keyPath == "" {
		certPath = strings.TrimSpace(cfg.HATLSCert)
		keyPath = strings.TrimSpace(cfg.HATLSKey)
	}
	if certPath != "" && keyPath != "" {
		parts = append(parts,
			fmt.Sprintf("sslcert=%s", escapeConnInfoValue(certPath)),
			fmt.Sprintf("sslkey=%s", escapeConnInfoValue(keyPath)),
		)
	}
	parts = append(parts,
		fmt.Sprintf("application_name=%s", escapeConnInfoValue("hanzo-lr:"+cfg.NodeID)),
		"connect_timeout=5",
		"keepalives=1",
		"keepalives_idle=10",
		"keepalives_interval=5",
		"keepalives_count=3",
	)
	return strings.Join(parts, " "), nil
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func quotePGLiteral(lit string) string {
	return `'` + strings.ReplaceAll(lit, `'`, `''`) + `'`
}

func logicalSubscriptionName(pubName, dbName string) string {
	var b strings.Builder
	b.WriteString(pubName)
	b.WriteByte('_')
	for _, r := range strings.ToLower(dbName) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

// pgLogicalReplicationController is the native Go PostgreSQL 19.0 logical replication
// controller using database/sql + github.com/lib/pq over the local admin socket.
type pgLogicalReplicationController struct {
	cfg    Config
	logger *slog.Logger

	mu      sync.Mutex
	dbs     map[string]*sql.DB
	pubName string
}

func newPGLogicalReplicationController(cfg Config, logger *slog.Logger) *pgLogicalReplicationController {
	pub := strings.TrimSpace(cfg.LogicalPublication)
	if pub == "" {
		pub = defaultLogicalPublication
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &pgLogicalReplicationController{
		cfg:     cfg,
		logger:  logger,
		dbs:     make(map[string]*sql.DB),
		pubName: pub,
	}
}

func (c *pgLogicalReplicationController) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, db := range c.dbs {
		_ = db.Close()
		delete(c.dbs, k)
	}
}

func (c *pgLogicalReplicationController) getDB(dbName string) (*sql.DB, error) {
	if strings.TrimSpace(dbName) == "" {
		dbName = c.cfg.DB
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if db, ok := c.dbs[dbName]; ok {
		return db, nil
	}
	parts := []string{
		fmt.Sprintf("host=%s", escapeConnInfoValue(c.cfg.SocketDir)),
		fmt.Sprintf("port=%d", c.cfg.Port),
		fmt.Sprintf("user=%s", escapeConnInfoValue(c.cfg.User)),
		fmt.Sprintf("dbname=%s", escapeConnInfoValue(dbName)),
		"sslmode=disable",
		fmt.Sprintf("application_name=%s", escapeConnInfoValue(c.cfg.FencedAppName())),
		"connect_timeout=5",
	}
	if c.cfg.Password != "" {
		parts = append(parts, fmt.Sprintf("password=%s", escapeConnInfoValue(c.cfg.Password)))
	}
	db, err := sql.Open("postgres", strings.Join(parts, " "))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	c.dbs[dbName] = db
	return db, nil
}

func (c *pgLogicalReplicationController) listNonTemplateDatabases(ctx context.Context) ([]string, error) {
	db, err := c.getDB(c.cfg.DB)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT datname
		FROM pg_database
		WHERE NOT datistemplate AND datallowconn
		ORDER BY datname
	`)
	if err != nil {
		return nil, fmt.Errorf("sqlha/lr: list non-template databases: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (c *pgLogicalReplicationController) EnsurePrimaryPublications(ctx context.Context, pubName string) ([]string, error) {
	if strings.TrimSpace(pubName) == "" {
		pubName = c.pubName
	}
	if err := ValidatePGIdentifier(pubName); err != nil {
		return nil, err
	}

	adminDB, err := c.getDB(c.cfg.DB)
	if err != nil {
		return nil, err
	}
	var walLevel string
	if err := adminDB.QueryRowContext(ctx, "SHOW wal_level").Scan(&walLevel); err != nil {
		return nil, fmt.Errorf("sqlha/lr: query wal_level: %w", err)
	}
	if strings.ToLower(strings.TrimSpace(walLevel)) != "logical" {
		if _, err := adminDB.ExecContext(ctx, "ALTER SYSTEM SET wal_level = 'logical'"); err != nil {
			return nil, fmt.Errorf("sqlha/lr: ALTER SYSTEM SET wal_level='logical': %w", err)
		}
		var reloaded bool
		_ = adminDB.QueryRowContext(ctx, sqlReloadConf).Scan(&reloaded)
		_ = adminDB.QueryRowContext(ctx, "SHOW wal_level").Scan(&walLevel)
		if strings.ToLower(strings.TrimSpace(walLevel)) != "logical" {
			return nil, fmt.Errorf("sqlha/lr: wal_level is %q after ALTER SYSTEM; restart required to activate logical replication", walLevel)
		}
	}

	dbs, err := c.listNonTemplateDatabases(ctx)
	if err != nil {
		return nil, err
	}

	pubIdent := quotePGIdent(pubName)
	for _, dbName := range dbs {
		db, err := c.getDB(dbName)
		if err != nil {
			return nil, fmt.Errorf("sqlha/lr: connect db %q: %w", dbName, err)
		}

		// 1. Enforce REPLICA IDENTITY FULL on every user heap table lacking a primary key.
		pkLessRows, err := db.QueryContext(ctx, `
			SELECT quote_ident(n.nspname) || '.' || quote_ident(c.relname)
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind = 'r'
			  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
			  AND n.nspname NOT LIKE 'pg_temp_%'
			  AND n.nspname NOT LIKE 'pg_toast_temp_%'
			  AND c.relreplident <> 'f'
			  AND NOT EXISTS (
			      SELECT 1 FROM pg_index i
			      WHERE i.indrelid = c.oid AND i.indisprimary
			  )
			ORDER BY 1
		`)
		if err != nil {
			return nil, fmt.Errorf("sqlha/lr: list PK-less tables in %q: %w", dbName, err)
		}
		var pkLessTables []string
		for pkLessRows.Next() {
			var tbl string
			if err := pkLessRows.Scan(&tbl); err != nil {
				_ = pkLessRows.Close()
				return nil, err
			}
			pkLessTables = append(pkLessTables, tbl)
		}
		if err := pkLessRows.Err(); err != nil {
			_ = pkLessRows.Close()
			return nil, err
		}
		_ = pkLessRows.Close()

		for _, tbl := range pkLessTables {
			if _, err := db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s REPLICA IDENTITY FULL", tbl)); err != nil {
				return nil, fmt.Errorf("sqlha/lr: set REPLICA IDENTITY FULL on %s.%s: %w", dbName, tbl, err)
			}
		}

		// 2. Ensure PG 19.0 PUBLICATION <pubName> FOR ALL TABLES, ALL SEQUENCES.
		var allTables, allSeqs bool
		err = db.QueryRowContext(ctx,
			"SELECT puballtables, puballsequences FROM pg_publication WHERE pubname = $1",
			pubName,
		).Scan(&allTables, &allSeqs)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			createSQL := fmt.Sprintf("CREATE PUBLICATION %s FOR ALL TABLES, ALL SEQUENCES", pubIdent)
			if _, err := db.ExecContext(ctx, createSQL); err != nil {
				return nil, fmt.Errorf("sqlha/lr: create publication %q in %q: %w", pubName, dbName, err)
			}
		case err != nil:
			return nil, fmt.Errorf("sqlha/lr: inspect publication %q in %q: %w", pubName, dbName, err)
		case !allTables || !allSeqs:
			alterSQL := fmt.Sprintf("ALTER PUBLICATION %s SET ALL TABLES, ALL SEQUENCES", pubIdent)
			if _, err := db.ExecContext(ctx, alterSQL); err != nil {
				return nil, fmt.Errorf("sqlha/lr: upgrade publication %q to ALL TABLES, ALL SEQUENCES in %q: %w", pubName, dbName, err)
			}
		}
	}
	return dbs, nil
}

func (c *pgLogicalReplicationController) EnsureStandbySubscriptions(ctx context.Context, primaryAddr string, pubName string) ([]string, error) {
	if strings.TrimSpace(pubName) == "" {
		pubName = c.pubName
	}
	if err := ValidatePGIdentifier(pubName); err != nil {
		return nil, err
	}

	dbs, err := c.listNonTemplateDatabases(ctx)
	if err != nil {
		return nil, err
	}

	pubIdent := quotePGIdent(pubName)
	for _, dbName := range dbs {
		connInfo, err := BuildLogicalReplicationConnInfo(c.cfg, primaryAddr, dbName)
		if err != nil {
			return nil, err
		}
		subName := logicalSubscriptionName(pubName, dbName)
		subIdent := quotePGIdent(subName)
		db, err := c.getDB(dbName)
		if err != nil {
			return nil, fmt.Errorf("sqlha/lr: connect local db %q: %w", dbName, err)
		}

		var existingConn string
		var enabled bool
		err = db.QueryRowContext(ctx, `
			SELECT s.subconninfo, s.subenabled
			FROM pg_subscription s
			JOIN pg_database d ON d.oid = s.subdbid
			WHERE d.datname = current_database() AND s.subname = $1
		`, subName).Scan(&existingConn, &enabled)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			createSQL := fmt.Sprintf(
				"CREATE SUBSCRIPTION %s CONNECTION %s PUBLICATION %s WITH (copy_data = true, create_slot = true, enabled = true, streaming = parallel)",
				subIdent, quotePGLiteral(connInfo), pubIdent,
			)
			if _, err := db.ExecContext(ctx, createSQL); err != nil {
				return nil, fmt.Errorf("sqlha/lr: create subscription %q in %q: %w", subName, dbName, err)
			}
		case err != nil:
			return nil, fmt.Errorf("sqlha/lr: query subscription %q in %q: %w", subName, dbName, err)
		default:
			if existingConn != connInfo {
				alterConnSQL := fmt.Sprintf("ALTER SUBSCRIPTION %s CONNECTION %s", subIdent, quotePGLiteral(connInfo))
				if _, err := db.ExecContext(ctx, alterConnSQL); err != nil {
					return nil, fmt.Errorf("sqlha/lr: update subscription %q conninfo in %q: %w", subName, dbName, err)
				}
				refreshSQL := fmt.Sprintf("ALTER SUBSCRIPTION %s REFRESH PUBLICATION WITH (copy_data = false)", subIdent)
				if _, err := db.ExecContext(ctx, refreshSQL); err != nil {
					return nil, fmt.Errorf("sqlha/lr: refresh subscription %q in %q: %w", subName, dbName, err)
				}
			}
			if !enabled {
				if _, err := db.ExecContext(ctx, fmt.Sprintf("ALTER SUBSCRIPTION %s ENABLE", subIdent)); err != nil {
					return nil, fmt.Errorf("sqlha/lr: enable subscription %q in %q: %w", subName, dbName, err)
				}
			}
		}
	}
	return dbs, nil
}

type managedSubscription struct {
	DBName  string
	SubName string
}

func (c *pgLogicalReplicationController) listManagedSubscriptions(ctx context.Context) ([]managedSubscription, error) {
	adminDB, err := c.getDB(c.cfg.DB)
	if err != nil {
		return nil, err
	}
	rows, err := adminDB.QueryContext(ctx, `
		SELECT d.datname, s.subname
		FROM pg_subscription s
		JOIN pg_database d ON d.oid = s.subdbid
		WHERE s.subname LIKE $1
		ORDER BY d.datname, s.subname
	`, c.pubName+"_%")
	if err != nil {
		return nil, fmt.Errorf("sqlha/lr: list subscriptions: %w", err)
	}
	defer rows.Close()
	var subs []managedSubscription
	for rows.Next() {
		var m managedSubscription
		if err := rows.Scan(&m.DBName, &m.SubName); err != nil {
			return nil, err
		}
		subs = append(subs, m)
	}
	return subs, rows.Err()
}

func (c *pgLogicalReplicationController) RefreshSequences(ctx context.Context) error {
	subs, err := c.listManagedSubscriptions(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, sub := range subs {
		db, err := c.getDB(sub.DBName)
		if err != nil {
			errs = append(errs, fmt.Errorf("connect %q: %w", sub.DBName, err))
			continue
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("ALTER SUBSCRIPTION %s REFRESH SEQUENCES", quotePGIdent(sub.SubName))); err != nil {
			errs = append(errs, fmt.Errorf("refresh sequences %s.%s: %w", sub.DBName, sub.SubName, err))
		}
	}
	return errors.Join(errs...)
}

func (c *pgLogicalReplicationController) LogicalLag(ctx context.Context) (LogicalStatus, error) {
	adminDB, err := c.getDB(c.cfg.DB)
	if err != nil {
		return LogicalStatus{}, err
	}
	var active int
	var lagBytes int64
	var receivedLSN string
	err = adminDB.QueryRowContext(ctx, `
		SELECT
			COALESCE(COUNT(DISTINCT subname) FILTER (WHERE pid IS NOT NULL), 0)::integer,
			COALESCE(SUM(GREATEST(0, COALESCE(pg_wal_lsn_diff(received_lsn, latest_end_lsn), 0)))::bigint, 0),
			COALESCE(MAX(GREATEST(COALESCE(latest_end_lsn, '0/0'::pg_lsn), COALESCE(received_lsn, '0/0'::pg_lsn)))::text, '0/0')
		FROM pg_stat_subscription
		WHERE subname LIKE $1
		  AND relid IS NULL
	`, c.pubName+"_%").Scan(&active, &lagBytes, &receivedLSN)
	if err != nil {
		return LogicalStatus{}, fmt.Errorf("sqlha/lr: query pg_stat_subscription lag: %w", err)
	}
	subs, _ := c.listManagedSubscriptions(ctx)
	var dbs []string
	seen := make(map[string]struct{}, len(subs))
	for _, s := range subs {
		if _, ok := seen[s.DBName]; !ok {
			seen[s.DBName] = struct{}{}
			dbs = append(dbs, s.DBName)
		}
	}
	return LogicalStatus{
		LagBytes:            lagBytes,
		ReceivedLSN:         receivedLSN,
		ActiveSubscriptions: active,
		Databases:           dbs,
	}, nil
}

func (c *pgLogicalReplicationController) PromoteLogicalStandby(ctx context.Context) error {
	subs, err := c.listManagedSubscriptions(ctx)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		db, err := c.getDB(sub.DBName)
		if err != nil {
			return fmt.Errorf("sqlha/lr: connect %q for promote: %w", sub.DBName, err)
		}
		subIdent := quotePGIdent(sub.SubName)
		// Best-effort final sequence refresh if the old primary is still reachable.
		refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if _, rerr := db.ExecContext(refreshCtx, fmt.Sprintf("ALTER SUBSCRIPTION %s REFRESH SEQUENCES", subIdent)); rerr != nil {
			c.logger.Warn("best-effort final sequence refresh skipped during logical promotion",
				"db", sub.DBName, "sub", sub.SubName, "err", rerr)
		}
		cancel()

		if _, err := db.ExecContext(ctx, fmt.Sprintf("ALTER SUBSCRIPTION %s DISABLE", subIdent)); err != nil {
			return fmt.Errorf("sqlha/lr: disable subscription %s.%s: %w", sub.DBName, sub.SubName, err)
		}
		// Detach remote replication slot before DROP SUBSCRIPTION so promotion never blocks
		// when the former cross-arch primary is dead or partitioned.
		if _, err := db.ExecContext(ctx, fmt.Sprintf("ALTER SUBSCRIPTION %s SET (slot_name = NONE)", subIdent)); err != nil {
			return fmt.Errorf("sqlha/lr: detach slot on subscription %s.%s: %w", sub.DBName, sub.SubName, err)
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("DROP SUBSCRIPTION IF EXISTS %s", subIdent)); err != nil {
			return fmt.Errorf("sqlha/lr: drop subscription %s.%s: %w", sub.DBName, sub.SubName, err)
		}
	}
	return nil
}
