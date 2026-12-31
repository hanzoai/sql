// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha/adapters"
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
	AppliedLSN          string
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

	// LogicalLag reports the slowest durable origin and the largest observed gap.
	// Unknown progress has lag -1 and no applied LSN.
	LogicalLag(ctx context.Context) (LogicalStatus, error)

	// CheckLogicalStandby verifies initial copy and sequence readiness before a lease bid.
	CheckLogicalStandby(ctx context.Context, databases []string) error

	// PromoteLogicalStandby detaches the checked subscriptions after winning the lease.
	PromoteLogicalStandby(ctx context.Context, databases []string) error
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

// Slots share one namespace on the publisher. Two subscribers must never
// consume the same slot, even when their local subscription names match.
// Hash the full names before PostgreSQL folds or truncates identifiers.
func logicalSlotName(pubName, dbName, nodeID string) string {
	sum := sha256.Sum256([]byte(pubName + "\x00" + dbName + "\x00" + nodeID))
	return fmt.Sprintf("hanzo_lr_%x", sum[:16])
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
		var enabled, managed bool
		err = db.QueryRowContext(ctx, `
			SELECT s.subconninfo, s.subenabled, s.subpublications = ARRAY[$2]::text[]
			FROM pg_subscription s
			JOIN pg_database d ON d.oid = s.subdbid
			WHERE d.datname = current_database() AND s.subname = $1
		`, subName, pubName).Scan(&existingConn, &enabled, &managed)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			createSQL := fmt.Sprintf(
				"CREATE SUBSCRIPTION %s CONNECTION %s PUBLICATION %s WITH (slot_name = %s, copy_data = true, create_slot = true, enabled = true, streaming = parallel)",
				subIdent, quotePGLiteral(connInfo), pubIdent, quotePGLiteral(logicalSlotName(pubName, dbName, c.cfg.NodeID)),
			)
			if _, err := db.ExecContext(ctx, createSQL); err != nil {
				return nil, fmt.Errorf("sqlha/lr: create subscription %q in %q: %w", subName, dbName, err)
			}
		case err != nil:
			return nil, fmt.Errorf("sqlha/lr: query subscription %q in %q: %w", subName, dbName, err)
		case !managed:
			return nil, fmt.Errorf("sqlha/lr: subscription name already in use in %q", dbName)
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
		WHERE s.subpublications = ARRAY[$1]::text[]
		ORDER BY d.datname, s.subname
	`, c.pubName)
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
		if m.SubName == logicalSubscriptionName(c.pubName, m.DBName) {
			subs = append(subs, m)
		}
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

// The receiver can advance ahead of replay. An origin is usable only after
// its local commit is flushed. A missing subscription must leave a row.
const logicalProgressSQL = `
	SELECT d.datname, COALESCE(s.subname::text, ''),
	       CASE WHEN s.subenabled AND s.subslotname IS NOT NULL
	                  AND s.subskiplsn = '0/0'::pg_lsn
	                  AND a.pid IS NOT NULL AND a.received_lsn IS NOT NULL AND a.latest_end_lsn IS NOT NULL
	                  AND a.last_msg_receipt_time BETWEEN statement_timestamp() - interval '30 seconds' AND statement_timestamp()
	                  AND o.remote_lsn > '0/0'::pg_lsn AND o.local_lsn > '0/0'::pg_lsn
	                  AND o.local_lsn <= pg_current_wal_flush_lsn()
	                  AND NOT EXISTS (SELECT FROM pg_catalog.pg_stat_subscription t
	                                  WHERE t.subid = s.oid AND t.relid IS NOT NULL)
	            THEN o.remote_lsn::text ELSE '' END,
	       GREATEST(0, GREATEST(a.received_lsn, a.latest_end_lsn) - o.remote_lsn)::bigint
	FROM pg_catalog.pg_database d
	LEFT JOIN pg_catalog.pg_subscription s ON s.subdbid = d.oid AND s.subpublications = ARRAY[$1]::text[]
	LEFT JOIN pg_catalog.pg_stat_subscription a ON a.subid = s.oid AND a.worker_type = 'apply'
	LEFT JOIN pg_catalog.pg_replication_origin_status o ON o.external_id = 'pg_' || s.oid::text
	WHERE NOT d.datistemplate AND d.datallowconn
	ORDER BY d.datname, s.subname`

type logicalProgress struct {
	database, subscription, applied string
	gap                             int64
}

func summarizeProgress(pub string, rows []logicalProgress) LogicalStatus {
	status := LogicalStatus{LagBytes: -1}
	var slowest uint64
	for _, row := range rows {
		if row.database == "" || len(status.Databases) > 0 && status.Databases[len(status.Databases)-1] == row.database {
			return LogicalStatus{LagBytes: -1}
		}
		status.Databases = append(status.Databases, row.database)
		lsn, err := adapters.ParsePGWALSN(row.applied)
		if err != nil || lsn == 0 || row.gap < 0 || row.subscription != logicalSubscriptionName(pub, row.database) {
			continue
		}
		status.ActiveSubscriptions++
		if slowest == 0 || lsn < slowest {
			slowest, status.AppliedLSN = lsn, row.applied
		}
		status.LagBytes = max(status.LagBytes, row.gap)
	}
	if status.ActiveSubscriptions != len(rows) {
		status.AppliedLSN, status.LagBytes = "", -1
	}
	return status
}

func (c *pgLogicalReplicationController) LogicalLag(ctx context.Context) (LogicalStatus, error) {
	db, err := c.getDB(c.cfg.DB)
	if err != nil {
		return LogicalStatus{LagBytes: -1}, err
	}
	rows, err := db.QueryContext(ctx, logicalProgressSQL, c.pubName)
	if err != nil {
		return LogicalStatus{LagBytes: -1}, fmt.Errorf("sqlha/lr: read apply progress: %w", err)
	}
	defer rows.Close()
	var progress []logicalProgress
	for rows.Next() {
		var p logicalProgress
		if err := rows.Scan(&p.database, &p.subscription, &p.applied, &p.gap); err != nil {
			return LogicalStatus{LagBytes: -1}, err
		}
		progress = append(progress, p)
	}
	if err := rows.Err(); err != nil {
		return LogicalStatus{LagBytes: -1}, err
	}
	return summarizeProgress(c.pubName, progress), nil
}

// pg_subscription_rel belongs to one database. Check every database before
// detaching any of them, including copies waiting for a worker.
func (c *pgLogicalReplicationController) CheckLogicalStandby(ctx context.Context, databases []string) error {
	if len(databases) == 0 {
		return errors.New("sqlha/lr: no databases to validate")
	}
	for _, name := range databases {
		db, err := c.getDB(name)
		if err != nil {
			return err
		}
		var ready bool
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT FROM pg_catalog.pg_subscription s
				JOIN pg_catalog.pg_database d ON d.oid = s.subdbid
				WHERE d.datname = current_database() AND s.subname = $1 AND s.subenabled
				  AND s.subpublications = ARRAY[$2]::text[]
				  AND NOT EXISTS (SELECT FROM pg_catalog.pg_subscription_rel r
				                  WHERE r.srsubid = s.oid AND r.srsubstate <> 'r')
			)`, logicalSubscriptionName(c.pubName, name), c.pubName).Scan(&ready)
		if err != nil {
			return fmt.Errorf("sqlha/lr: check subscription in %q: %w", name, err)
		}
		if !ready {
			return fmt.Errorf("sqlha/lr: subscription in %q is missing or still copying", name)
		}
	}
	return nil
}

func (c *pgLogicalReplicationController) PromoteLogicalStandby(ctx context.Context, databases []string) error {
	subs, err := c.listManagedSubscriptions(ctx)
	if err != nil {
		return err
	}
	if len(subs) == 0 || len(subs) != len(databases) {
		return errors.New("sqlha/lr: subscription count changed before promotion")
	}
	for i, sub := range subs {
		if sub.DBName != databases[i] {
			return errors.New("sqlha/lr: database set changed before promotion")
		}
	}
	for _, sub := range subs {
		db, err := c.getDB(sub.DBName)
		if err != nil {
			return fmt.Errorf("sqlha/lr: connect %q for promote: %w", sub.DBName, err)
		}
		subIdent := quotePGIdent(sub.SubName)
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
