package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	_ "modernc.org/sqlite"
)

// SQLiteStorage implements Storage using SQLite
type SQLiteStorage struct {
	db       *sql.DB
	path     string // database file; the upgrade backup is written beside it
	backedUp bool   // this process already took its pre-upgrade backup

	secrets *crypto.Encryptor // opens sealed secrets; see SetEncryptor
}

// schemaBusyRetryFor bounds how long startup waits out another process that
// holds the database (typically one upgrading it at the same moment).
var schemaBusyRetryFor = 2 * time.Minute

// vacuumInto writes the backup; a variable so a test can make it fail.
var vacuumInto = func(db *sql.DB, path string) error {
	_, err := db.Exec(`VACUUM INTO ?`, path)
	return err
}

// NewSQLiteStorage creates a new SQLite-backed storage
func NewSQLiteStorage(path string) (*SQLiteStorage, error) {
	// Enable foreign keys, WAL mode, and busy timeout for better concurrency
	// _busy_timeout=5000 waits up to 5 seconds when the database is locked
	dsn := path + "?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	// Limit connections to 1 for SQLite (it handles concurrency via locking)
	db.SetMaxOpenConns(1)

	// Test connection. Opening an older database switches it to WAL, which
	// needs the lock too, so this waits out a concurrent start the same way.
	if err := retryBusy(db.Ping); err != nil {
		return nil, fmt.Errorf("failed to ping sqlite database: %w", err)
	}

	ss := &SQLiteStorage{db: db, path: path}

	// Initialize schema
	if err := retryBusy(ss.initSchema); err != nil {
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	return ss, nil
}

func (ss *SQLiteStorage) Close() error {
	return ss.db.Close()
}

// retryBusy runs fn, retrying while another process holds the database.
// Two signers starting at once on an older database both try to upgrade it;
// one gets SQLITE_BUSY mid-upgrade (busy_timeout does not cover a read
// transaction that must become a write one). Every upgrade step is one
// transaction and safe to repeat, and a retry re-checks what is still needed,
// so the second process ends up finding the first one's work done.
func retryBusy(fn func() error) error {
	deadline := time.Now().Add(schemaBusyRetryFor)
	wait := 50 * time.Millisecond
	for {
		err := fn()
		if err == nil || !isSQLiteBusy(err) || time.Now().After(deadline) {
			return err
		}
		slog.Info("sqlite: database busy during startup, retrying", "error", err, "wait", wait)
		time.Sleep(wait)
		if wait < time.Second {
			wait *= 2
		}
	}
}

func isSQLiteBusy(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

func (ss *SQLiteStorage) initSchema() error {
	// SQLite schema - uses TEXT for timestamps and JSON for arrays
	schema := `
	-- Web accounts for authentication
	CREATE TABLE IF NOT EXISTS signer_web_accounts (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		email TEXT,
		password_hash TEXT NOT NULL,
		mfa_enabled INTEGER NOT NULL DEFAULT 0,
		mfa_secret TEXT,
		backup_codes TEXT,  -- JSON array
		backup_codes_used INTEGER DEFAULT 0,
		mfa_last_step INTEGER DEFAULT 0,
		sessions_ended_at TEXT,
		failed_login_attempts INTEGER DEFAULT 0,
		locked_until TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		last_login_at TEXT,
		last_login_ip TEXT,
		signed_out_at TEXT
	);

	-- Web sessions
	CREATE TABLE IF NOT EXISTS signer_web_sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		token TEXT NOT NULL,
		vault_token TEXT,
		user_agent TEXT,
		ip_address TEXT,
		remember_device INTEGER NOT NULL DEFAULT 0,
		last_activity TEXT,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		vault_token_dead_at TEXT,
		vault_token_lease_end TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_user ON signer_web_sessions(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_expires ON signer_web_sessions(expires_at);
	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_user_expires ON signer_web_sessions(user_id, expires_at);

	-- Keys table
	CREATE TABLE IF NOT EXISTS signer_keys (
		id TEXT PRIMARY KEY,
		name TEXT,
		pubkey TEXT UNIQUE NOT NULL,
		key_type TEXT NOT NULL DEFAULT 'local',
		encrypted_nsec TEXT,
		encryption_method TEXT DEFAULT 'local',
		-- Ciphertext retained by the last login re-wrap; see the Postgres schema.
		encrypted_nsec_prev TEXT,
		bunker_uri TEXT,
		upstream_pubkey TEXT,
		require_approval INTEGER NOT NULL DEFAULT 0,
		disposable_mode INTEGER NOT NULL DEFAULT 0,
		cover_traffic INTEGER NOT NULL DEFAULT 0,
		tor_egress INTEGER NOT NULL DEFAULT 0,
		-- The account's identity key, as an attribute rather than an inference
		-- from Name == "Primary". See storage.Key.IsPrimary.
		is_primary INTEGER NOT NULL DEFAULT 0,
		-- See storage.Key.SingleGrant. Set at creation only.
		single_grant INTEGER NOT NULL DEFAULT 0,
		relays TEXT,  -- JSON array
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		created_by TEXT,
		owner_id TEXT REFERENCES signer_web_accounts(id)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_keys_pubkey ON signer_keys(pubkey);
	CREATE INDEX IF NOT EXISTS idx_signer_keys_owner ON signer_keys(owner_id);

	-- At most one primary per owner, same guarantee as the Postgres schema.
	CREATE UNIQUE INDEX IF NOT EXISTS idx_signer_keys_one_primary
		ON signer_keys(owner_id) WHERE is_primary = 1;

	-- Permissions table.
	-- key_id here holds the KEY'S PUBKEY (see internal/api/handler.go and
	-- internal/signer/signer.go, which always populate Permission.KeyID
	-- from key.Pubkey / targetPubkey), NOT signer_keys.id -- signer_keys.id
	-- is a separate short identifier (pubkey[:16]). The FK below must
	-- therefore reference signer_keys(pubkey), which is UNIQUE NOT NULL,
	-- not signer_keys(id). Referencing (id) was a latent schema bug that
	-- went unnoticed because modernc.org/sqlite < v1.58.0 silently ignored
	-- the _foreign_keys=on DSN parameter (see NewSQLiteStorage) and never
	-- actually enforced any FK constraint; with the fixed driver every
	-- SetPermission() would otherwise fail with "FOREIGN KEY constraint
	-- failed" since key_id (a full pubkey) never matches signer_keys.id
	-- (a 16-char prefix).
	CREATE TABLE IF NOT EXISTS signer_permissions (
		key_id TEXT NOT NULL,
		user_pubkey TEXT NOT NULL,
		slot TEXT NOT NULL DEFAULT 'default',
		methods TEXT,  -- JSON array
		allowed_kinds TEXT,  -- JSON array
		expires_at TEXT,
		policy_id TEXT,
		require_approval INTEGER NOT NULL DEFAULT 0,
		app_name TEXT,
		app_url TEXT,
		app_image TEXT,
		custom_name TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		last_used_at TEXT,
		revoked_at TEXT,
		revoked_by TEXT,
		-- Copied from the key's single_grant when the grant is written (the
		-- key's flag never changes), so the index below can cover it.
		single_grant INTEGER NOT NULL DEFAULT 0,
		sliding_expiry INTEGER NOT NULL DEFAULT 0,
		session_id TEXT NOT NULL DEFAULT '',
		approved_from TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (key_id, user_pubkey),
		FOREIGN KEY (key_id) REFERENCES signer_keys(pubkey) ON DELETE CASCADE
	);

	-- One live grant per (key, slot) on a single-grant key only: a user key
	-- holds one grant per signed-in app side by side.
	DROP INDEX IF EXISTS idx_one_active_grant_per_key_slot;
	CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_single_grant_per_key_slot
		ON signer_permissions(key_id, slot) WHERE revoked_at IS NULL AND single_grant = 1;

	-- Pending requests
	CREATE TABLE IF NOT EXISTS signer_pending_requests (
		id TEXT PRIMARY KEY,
		key_pubkey TEXT NOT NULL,
		client_pubkey TEXT NOT NULL,
		method TEXT NOT NULL,
		params TEXT,  -- JSON object
		event_kind INTEGER,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		expires_at TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_pending_requests_key_pubkey ON signer_pending_requests(key_pubkey);
	CREATE INDEX IF NOT EXISTS idx_pending_requests_expires ON signer_pending_requests(expires_at);

	-- Policies
	CREATE TABLE IF NOT EXISTS signer_policies (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT,
		expires_at TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		created_by TEXT
	);

	-- Policy rules
	CREATE TABLE IF NOT EXISTS signer_policy_rules (
		id TEXT PRIMARY KEY,
		policy_id TEXT NOT NULL REFERENCES signer_policies(id) ON DELETE CASCADE,
		method TEXT NOT NULL,
		allowed_kinds TEXT,  -- JSON array
		max_usage INTEGER DEFAULT 0,
		current_usage INTEGER DEFAULT 0
	);

	CREATE INDEX IF NOT EXISTS idx_policy_rules_policy ON signer_policy_rules(policy_id);

	-- NIP-46 sessions
	CREATE TABLE IF NOT EXISTS signer_nip46_sessions (
		id TEXT PRIMARY KEY,
		key_id TEXT NOT NULL,
		client_pubkey TEXT NOT NULL,
		permissions TEXT,  -- JSON array
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		expires_at TEXT NOT NULL,
		-- vault_token (P4d) copied from the user's web session at NIP-46
		-- connect time. Required for FROST-key sign requests. NULL/empty
		-- for bunker-URI-initiated sessions where no web UI is involved.
		vault_token TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_nip46_sessions_key ON signer_nip46_sessions(key_id);
	CREATE INDEX IF NOT EXISTS idx_nip46_sessions_expires ON signer_nip46_sessions(expires_at);

	-- Tokens
	CREATE TABLE IF NOT EXISTS signer_tokens (
		id TEXT PRIMARY KEY,
		policy_id TEXT NOT NULL,
		key_id TEXT NOT NULL,
		client_name TEXT,
		created_by TEXT,
		expires_at TEXT,
		redeemed_at TEXT,
		redeemed_by TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE INDEX IF NOT EXISTS idx_tokens_key ON signer_tokens(key_id);

	-- Bunker secrets
	CREATE TABLE IF NOT EXISTS signer_bunker_secrets (
		id TEXT PRIMARY KEY,
		key_pubkey TEXT NOT NULL,
		secret TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		used_at TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_bunker_secrets_key_pubkey ON signer_bunker_secrets(key_pubkey);
	CREATE INDEX IF NOT EXISTS idx_bunker_secrets_secret ON signer_bunker_secrets(secret);

	-- Settings
	-- What outlives a deleted account: a keyed hash of each of its keys and the time, so
	-- that other apps end their sign-ins (SessionsEnded). Removed by itself.
	CREATE TABLE IF NOT EXISTS signer_ended_accounts (
		pubkey_hash TEXT PRIMARY KEY,
		ended_at BIGINT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS signer_settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	-- FROST threshold signing tables
	CREATE TABLE IF NOT EXISTS signer_frost_keys (
		id TEXT PRIMARY KEY,
		name TEXT,
		pubkey TEXT UNIQUE NOT NULL,
		threshold INTEGER NOT NULL,
		total_shares INTEGER NOT NULL,
		group_public_key BLOB NOT NULL,
		verification_shares BLOB NOT NULL,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		created_by TEXT,
		owner_id TEXT REFERENCES signer_web_accounts(id)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_frost_keys_pubkey ON signer_frost_keys(pubkey);

	CREATE TABLE IF NOT EXISTS signer_frost_shares (
		id TEXT PRIMARY KEY,
		frost_key_id TEXT NOT NULL REFERENCES signer_frost_keys(id) ON DELETE CASCADE,
		share_index INTEGER NOT NULL,
		encrypted_share BLOB,
		holder_pubkey TEXT,
		holder_bunker_uri TEXT,
		is_local INTEGER NOT NULL DEFAULT 1,
		public_share BLOB,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(frost_key_id, share_index)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_frost_shares_key ON signer_frost_shares(frost_key_id);

	-- FROST 2-of-N user-cosigner shares (docs/frost-2-of-n-design.md §3.1).
	-- Recovery materials (encrypted_user_share_at_dkg + user_verification_share)
	-- are present from the table definition forward; on older sqlite-backed
	-- dev DBs the columns are absent and existing FROST keys can't be
	-- recovered (sqlite is dev/test only; postgres handles existing rows
	-- via ALTER TABLE IF NOT EXISTS in postgres.go).
	CREATE TABLE IF NOT EXISTS signer_frost_user_shares (
		id                          TEXT PRIMARY KEY,
		key_id                      TEXT NOT NULL UNIQUE REFERENCES signer_keys(id) ON DELETE CASCADE,
		owner_id                    TEXT NOT NULL,
		share_index                 INTEGER NOT NULL,
		encrypted_share             BLOB NOT NULL,
		verification_share          BLOB NOT NULL,
		threshold                   INTEGER NOT NULL,
		total_shares                INTEGER NOT NULL,
		rotation_generation         INTEGER NOT NULL DEFAULT 0,
		created_at                  TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at                  TEXT NOT NULL DEFAULT (datetime('now')),
		encrypted_user_share_at_dkg BLOB,
		user_verification_share     TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_signer_frost_user_shares_owner ON signer_frost_user_shares(owner_id);

	-- App consent records for cross-subdomain SSO (unified-auth-design §5).
	-- app_id is the nostrconnect client pubkey from the nostrconnect:// URI.
	CREATE TABLE IF NOT EXISTS signer_account_deletion_retained (
		user_id         TEXT NOT NULL,
		object          TEXT NOT NULL,
		reason          TEXT NOT NULL DEFAULT '',
		first_failed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_attempt_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (user_id, object)
	);

	CREATE TABLE IF NOT EXISTS signer_app_consents (
		user_id     TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		app_id      TEXT NOT NULL,
		app_name    TEXT,
		approved_at TEXT NOT NULL DEFAULT (datetime('now')),
		PRIMARY KEY (user_id, app_id)
	);
	CREATE INDEX IF NOT EXISTS idx_signer_app_consents_user ON signer_app_consents(user_id);

	-- "Stay signed in" session seals (see postgres.go). Timestamps are fixed-width
	-- UTC RFC 3339 text, so string comparison orders them correctly.
	CREATE TABLE IF NOT EXISTS signer_session_seals (
		id         TEXT PRIMARY KEY,
		user_id    TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		key_id     TEXT NOT NULL REFERENCES signer_keys(id) ON DELETE CASCADE,
		pubkey     TEXT NOT NULL,
		session_id TEXT NOT NULL,
		mode       TEXT NOT NULL,
		sealed     BLOB NOT NULL,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL,
		sliding    INTEGER NOT NULL DEFAULT 0,
		UNIQUE (session_id, key_id)
	);
	CREATE INDEX IF NOT EXISTS idx_signer_session_seals_user    ON signer_session_seals(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_session_seals_expires ON signer_session_seals(expires_at);

	-- LNURL-auth linking keys (see postgres.go). Until 2026-10-16 the SQLite
	-- backend had no table and refused to store them, so Lightning login
	-- could never work on a SQLite install.
	CREATE TABLE IF NOT EXISTS signer_lightning_keys (
		id           TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		linking_key  TEXT UNIQUE NOT NULL,
		name         TEXT,
		created_at   TEXT NOT NULL,
		last_used_at TEXT,
		confirmed_at TEXT -- the owner confirmed the account at a Lightning login (see postgres.go)
	);
	CREATE INDEX IF NOT EXISTS idx_signer_lightning_keys_user ON signer_lightning_keys(user_id);

	-- In-flight LNURL-auth challenges (see postgres.go).
	CREATE TABLE IF NOT EXISTS signer_lightning_challenges (
		k1            TEXT PRIMARY KEY,
		session_id    TEXT UNIQUE NOT NULL,
		status        TEXT NOT NULL DEFAULT 'pending',
		user_id       TEXT,
		bound_user_id TEXT,
		is_link       INTEGER NOT NULL DEFAULT 0,
		linking_key   TEXT,
		expires_at    TEXT NOT NULL,
		created_at    TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_signer_lightning_challenges_expires ON signer_lightning_challenges(expires_at);
	`

	// A database made by an older version keeps its old tables: CREATE TABLE
	// IF NOT EXISTS skips them, so columns added since would be missing, and
	// the indexes below would fail on them and stop startup. Bring those tables
	// up to this schema first.
	if err := ss.upgradeTables(schema); err != nil {
		return fmt.Errorf("upgrade tables from an older version: %w", err)
	}
	_, err := ss.db.Exec(schema)
	return err
}

// upgradeTables adds to each existing table the columns the schema declares
// and the table lacks, taking each column's type, NOT NULL and default from the
// schema itself (built in a scratch in-memory database), so a column added to
// the schema later is covered without a hand-written ALTER. SQLite cannot add a
// primary-key column, or a NOT NULL one without a constant default: such a
// column is reported as an error rather than added in a weaker form.
//
// It then revokes all but the most recently used live grant per (key, slot),
// as postgres.go does, so the one-live-grant-per-slot index can be built on
// data written before slots existed. Idempotent: once the index exists there
// is never more than one live grant per slot, so later startups revoke nothing.
func (ss *SQLiteStorage) upgradeTables(schema string) error {
	want, err := schemaColumns(schema)
	if err != nil {
		return err
	}
	needed, err := ss.upgradeNeeded(schema, want)
	if err != nil {
		return err
	}
	if !needed {
		return nil
	}
	// The upgrade drops grants naming no key and retires surplus ones, which
	// cannot be undone in place: keep the database as it was first.
	if err := ss.backupBeforeUpgrade(); err != nil {
		return err
	}
	if err := ss.rebuildChangedTables(schema); err != nil {
		return err
	}
	tx, err := ss.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	keyCols, err := tableColumns(tx, "signer_keys")
	if err != nil {
		return err
	}
	backfillSingleGrant := len(keyCols) > 0 && !keyCols["single_grant"]

	for table, cols := range want {
		have, err := tableColumns(tx, table)
		if err != nil {
			return err
		}
		if len(have) == 0 {
			continue // new table: the schema creates it whole
		}
		for _, c := range cols {
			if have[c.name] {
				continue
			}
			if c.pk {
				return fmt.Errorf("%s.%s: cannot add a primary-key column to an existing table", table, c.name)
			}
			def := fmt.Sprintf("ALTER TABLE %q ADD COLUMN %q %s", table, c.name, c.typ)
			if c.notNull {
				if !c.dflt.Valid {
					return fmt.Errorf("%s.%s: NOT NULL with no default cannot be added to an existing table", table, c.name)
				}
				def += " NOT NULL"
			}
			if c.dflt.Valid {
				def += " DEFAULT " + c.dflt.String
			}
			if _, err := tx.Exec(def); err != nil {
				return fmt.Errorf("%s: %w", def, err)
			}
			slog.Info("sqlite: added column from a newer schema", "table", table, "column", c.name)
		}
	}

	if backfillSingleGrant {
		if err := backfillSingleGrantSQLite(tx); err != nil {
			return err
		}
	}

	if have, err := tableColumns(tx, "signer_permissions"); err != nil {
		return err
	} else if len(have) > 0 {
		surplus := `SELECT rowid FROM (
					SELECT rowid, ROW_NUMBER() OVER (
						PARTITION BY key_id, slot ORDER BY COALESCE(last_used_at, created_at) DESC) AS rn
					FROM signer_permissions WHERE revoked_at IS NULL AND single_grant = 1)
				WHERE rn > 1`
		if err := logGrants(tx, "sqlite upgrade: retired surplus grant (an older live grant in the same slot)",
			`SELECT key_id, slot, user_pubkey FROM signer_permissions WHERE rowid IN (`+surplus+`)`); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE signer_permissions SET revoked_at = datetime('now'), revoked_by = 'schema-migration'
			WHERE rowid IN (` + surplus + `)`); err != nil {
			return fmt.Errorf("revoke surplus grants per slot: %w", err)
		}
	}
	return tx.Commit()
}

// backfillSingleGrantSQLite runs once, when single_grant is first added: the
// fleet account's keys become single-grant, every grant copies its key's flag
// (a grant naming no key keeps the old one-per-slot rule), and a live user-key
// grant with no expiry gets a full sliding SlidingGrantTTL, so nobody is signed
// out by the upgrade. Mirrors the Postgres migration.
func backfillSingleGrantSQLite(tx *sql.Tx) error {
	now := time.Now()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE signer_keys SET single_grant = 1
			WHERE owner_id IN (SELECT id FROM signer_web_accounts WHERE username = ?)`, []any{FleetAccountUsername}},
		{`UPDATE signer_permissions SET single_grant = NOT EXISTS (
			SELECT 1 FROM signer_keys k WHERE k.pubkey = signer_permissions.key_id AND k.single_grant = 0)`, nil},
		{`UPDATE signer_permissions SET expires_at = ?, sliding_expiry = 1
			WHERE single_grant = 0 AND revoked_at IS NULL AND expires_at IS NULL`, []any{formatTime(now.Add(SlidingGrantTTL))}},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			return fmt.Errorf("backfill single_grant: %w", err)
		}
	}
	return nil
}

// rebuildChangedTables recreates each existing table whose foreign keys
// differ from the schema's: SQLite cannot ALTER a constraint, so the table is
// rebuilt from the schema's own CREATE statement and its rows copied over
// (columns both versions have; new ones take their defaults).
//
// The case this exists for: until 2026-09-03 signer_permissions.key_id
// referenced signer_keys(id), while every writer stored the key's pubkey, so
// with foreign keys on, no grant could be stored. Rows are carried over with
// key_id resolved to the key's pubkey (whether it held the id or the pubkey);
// a row naming no existing key is dropped and counted in the log.
func (ss *SQLiteStorage) rebuildChangedTables(schema string) error {
	scratch, err := scratchSchema(schema)
	if err != nil {
		return err
	}
	defer scratch.Close()
	changed, err := ss.fkChangedTables(scratch)
	if err != nil || len(changed) == 0 {
		return err
	}

	// Foreign keys must be off while a table is dropped and renamed (the
	// documented SQLite procedure); the pragma cannot change inside a
	// transaction. The pool holds one connection, so it applies to the tx.
	if _, err := ss.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	defer ss.db.Exec(`PRAGMA foreign_keys = ON`)

	tx, err := ss.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range changed {
		var create string
		if err := scratch.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&create); err != nil {
			return err
		}
		tmp := table + "__upgrade"
		i := strings.Index(create, table)
		if i < 0 {
			return fmt.Errorf("%s: table name not found in its CREATE statement", table)
		}
		if _, err := tx.Exec(create[:i] + tmp + create[i+len(table):]); err != nil {
			return fmt.Errorf("%s: create replacement: %w", table, err)
		}
		oldCols, err := tableColumns(tx, table)
		if err != nil {
			return err
		}
		newCols, err := tableColumns(tx, tmp)
		if err != nil {
			return err
		}
		type pair struct{ col, sel string }
		var pairs []pair
		for c := range newCols {
			if !oldCols[c] {
				continue
			}
			sel := fmt.Sprintf("o.%q", c)
			if table == "signer_permissions" && c == "key_id" {
				sel = `(SELECT k.pubkey FROM signer_keys k WHERE k.pubkey = o.key_id OR k.id = o.key_id LIMIT 1)`
			}
			pairs = append(pairs, pair{fmt.Sprintf("%q", c), sel})
		}
		sort.Slice(pairs, func(a, b int) bool { return pairs[a].col < pairs[b].col })
		var cols, sel []string
		for _, p := range pairs {
			cols, sel = append(cols, p.col), append(sel, p.sel)
		}
		where := ""
		if table == "signer_permissions" {
			where = ` WHERE EXISTS (SELECT 1 FROM signer_keys k WHERE k.pubkey = o.key_id OR k.id = o.key_id)`
			if err := logGrants(tx, "sqlite upgrade: dropped grant naming no key",
				`SELECT o.key_id, '', o.user_pubkey FROM signer_permissions o
				WHERE NOT EXISTS (SELECT 1 FROM signer_keys k WHERE k.pubkey = o.key_id OR k.id = o.key_id)`); err != nil {
				return err
			}
		}
		res, err := tx.Exec(fmt.Sprintf("INSERT INTO %q (%s) SELECT %s FROM %q o%s",
			tmp, strings.Join(cols, ", "), strings.Join(sel, ", "), table, where))
		if err != nil {
			return fmt.Errorf("%s: copy rows: %w", table, err)
		}
		var before int64
		if err := tx.QueryRow(fmt.Sprintf("SELECT count(*) FROM %q", table)).Scan(&before); err != nil {
			return err
		}
		copied, _ := res.RowsAffected()
		if _, err := tx.Exec(fmt.Sprintf("DROP TABLE %q", table)); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %q RENAME TO %q", tmp, table)); err != nil {
			return err
		}
		slog.Info("sqlite: rebuilt table whose foreign keys changed", "table", table,
			"rows_copied", copied, "rows_dropped", before-copied)
	}
	return tx.Commit()
}

// fkChangedTables lists the existing tables whose foreign keys differ from
// the schema (built in scratch).
func (ss *SQLiteStorage) fkChangedTables(scratch *sql.DB) ([]string, error) {
	tables, err := tableNames(scratch)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, table := range tables {
		have, err := foreignKeys(ss.db, table)
		if err != nil {
			return nil, err
		}
		if have == nil {
			continue // not in this database yet
		}
		want, err := foreignKeys(scratch, table)
		if err != nil {
			return nil, err
		}
		if have.String() != want.String() {
			changed = append(changed, table)
		}
	}
	return changed, nil
}

// upgradeNeeded: an existing table lacks a column or has other foreign keys
// than the schema, or a slot holds more than one live grant. A database this
// version made, or already upgraded, needs nothing, so no backup is taken.
func (ss *SQLiteStorage) upgradeNeeded(schema string, want map[string][]schemaColumn) (bool, error) {
	for table, cols := range want {
		have, err := tableColumns(ss.db, table)
		if err != nil {
			return false, err
		}
		if len(have) == 0 {
			continue
		}
		for _, c := range cols {
			if !have[c.name] {
				return true, nil
			}
		}
	}
	scratch, err := scratchSchema(schema)
	if err != nil {
		return false, err
	}
	defer scratch.Close()
	if changed, err := ss.fkChangedTables(scratch); err != nil || len(changed) > 0 {
		return len(changed) > 0, err
	}
	if have, err := tableColumns(ss.db, "signer_permissions"); err != nil || len(have) == 0 {
		return false, err
	}
	var surplus int
	err = ss.db.QueryRow(`SELECT count(*) FROM (SELECT 1 FROM signer_permissions WHERE revoked_at IS NULL
		GROUP BY key_id, slot HAVING count(*) > 1)`).Scan(&surplus)
	return surplus > 0, err
}

// backupBeforeUpgrade copies the database beside itself, as it is before the
// upgrade, with VACUUM INTO (a consistent copy of the open database). An
// in-memory database has no file to keep and is not copied. If the copy
// fails the upgrade does not run.
func (ss *SQLiteStorage) backupBeforeUpgrade() error {
	if ss.backedUp || ss.path == "" || ss.path == ":memory:" || strings.HasPrefix(ss.path, "file::memory:") {
		return nil // a retried start keeps its first backup: the database as it was
	}
	// Nanoseconds in the name: a start that fails after the backup and is
	// retried at once must not find its own earlier backup in the way
	// (VACUUM INTO refuses an existing file, which would block startup).
	backup := ss.path + ".pre-upgrade-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".bak"
	if err := vacuumInto(ss.db, backup); err != nil {
		// A failed copy (a full disk) can leave a partial or empty file that
		// looks like a backup. Remove it so nobody restores from it.
		if rmErr := os.Remove(backup); rmErr != nil && !os.IsNotExist(rmErr) {
			slog.Warn("sqlite upgrade: could not remove the failed backup", "backup", backup, "error", rmErr)
		}
		return fmt.Errorf("back up the database before upgrading it (to %s): %w", backup, err)
	}
	ss.backedUp = true
	slog.Info("sqlite upgrade: database backed up before upgrading", "backup", backup)
	return nil
}

// logGrants logs one line per grant query returns (key, slot, client), so
// anything the upgrade drops or retires can be found and restored from the
// backup.
func logGrants(q queryer, msg, query string) error {
	rows, err := q.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, slot, client string
		if err := rows.Scan(&key, &slot, &client); err != nil {
			return err
		}
		slog.Warn(msg, "key_id", key, "slot", slot, "client_pubkey", client)
	}
	return rows.Err()
}

type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

type schemaColumn struct {
	name, typ string
	notNull   bool
	dflt      sql.NullString
	pk        bool
}

// schemaColumns builds schema in a scratch in-memory database and returns each
// table's columns in declaration order.
func schemaColumns(schema string) (map[string][]schemaColumn, error) {
	scratch, err := scratchSchema(schema)
	if err != nil {
		return nil, err
	}
	defer scratch.Close()
	tables, err := tableNames(scratch)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]schemaColumn, len(tables))
	for _, table := range tables {
		info, err := scratch.Query(fmt.Sprintf("PRAGMA table_info(%q)", table))
		if err != nil {
			return nil, err
		}
		for info.Next() {
			var cid, notNull, pk int
			var c schemaColumn
			if err := info.Scan(&cid, &c.name, &c.typ, &notNull, &c.dflt, &pk); err != nil {
				info.Close()
				return nil, err
			}
			c.notNull, c.pk = notNull == 1, pk > 0
			out[table] = append(out[table], c)
		}
		info.Close()
	}
	return out, nil
}

// scratchSchema builds schema in a fresh in-memory database.
func scratchSchema(schema string) (*sql.DB, error) {
	scratch, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	scratch.SetMaxOpenConns(1) // one connection: each one has its own :memory: database
	if _, err := scratch.Exec(schema); err != nil {
		scratch.Close()
		return nil, fmt.Errorf("build schema in scratch database: %w", err)
	}
	return scratch, nil
}

func tableNames(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// fkSet is a table's foreign keys as sorted "from->table(to) on-delete" lines.
type fkSet []string

func (f fkSet) String() string { return strings.Join(f, "; ") }

// foreignKeys returns table's foreign keys, or nil if the table does not exist.
func foreignKeys(db *sql.DB, table string) (fkSet, error) {
	var exists int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return nil, nil
	}
	rows, err := db.Query(fmt.Sprintf("PRAGMA foreign_key_list(%q)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := fkSet{}
	for rows.Next() {
		var id, seq int
		var ref, from string
		var to sql.NullString
		var onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &ref, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s->%s(%s) on delete %s", from, ref, to.String, onDelete))
	}
	sort.Strings(out)
	return out, rows.Err()
}

// tableColumns returns the column names table has now; empty if it does not exist.
func tableColumns(q queryer, table string) (map[string]bool, error) {
	rows, err := q.Query(fmt.Sprintf("PRAGMA table_info(%q)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		have[name] = true
	}
	return have, rows.Err()
}

// Helper functions for JSON encoding/decoding arrays
func jsonArrayToStrings(data string) []string {
	if data == "" || data == "null" {
		return nil
	}
	var result []string
	if err := json.Unmarshal([]byte(data), &result); err != nil {
		return nil
	}
	return result
}

func stringsToJSONArray(arr []string) string {
	if arr == nil {
		return "[]"
	}
	data, _ := json.Marshal(arr)
	return string(data)
}

func jsonArrayToInts(data string) []int {
	if data == "" || data == "null" {
		return nil
	}
	var result []int
	if err := json.Unmarshal([]byte(data), &result); err != nil {
		return nil
	}
	return result
}

func intsToJSONArray(arr []int) string {
	if arr == nil {
		return "[]"
	}
	data, _ := json.Marshal(arr)
	return string(data)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	// Try multiple formats
	formats := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
	}
	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// Key management

func (ss *SQLiteStorage) CreateKey(ctx context.Context, key *Key) error {
	keyType := key.KeyType
	if keyType == "" {
		keyType = KeyTypeLocal
	}
	encryptionMethod := key.EncryptionMethod
	if encryptionMethod == "" {
		encryptionMethod = "local"
	}

	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_keys (id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, single_grant)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		key.ID, nullStr(key.Name), key.Pubkey, keyType, nullStr(key.EncryptedNsec), encryptionMethod,
		nullStr(SealSecret(ss.secrets, SecretBunkerURI, key.ID, key.BunkerURI)), nullStr(key.UpstreamPubkey), boolToInt(key.RequireApproval),
		boolToInt(key.DisposableMode), boolToInt(key.CoverTraffic), boolToInt(key.TorEgress),
		stringsToJSONArray(key.Relays), formatTime(key.CreatedAt), nullStr(key.CreatedBy), nullStr(key.OwnerID), boolToInt(key.SingleGrant))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrKeyExists
		}
		return err
	}
	return nil
}

func (ss *SQLiteStorage) GetKey(ctx context.Context, id string) (*Key, error) {
	key := &Key{}
	var name, encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerID, relays, createdAt, createdBy sql.NullString
	var requireApproval, disposableMode, coverTraffic, torEgress int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE id = ?`, id).
		Scan(&key.ID, &name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&requireApproval, &disposableMode, &coverTraffic, &torEgress, &relays, &createdAt, &createdBy, &ownerID, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	if name.Valid {
		key.Name = name.String
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	} else {
		key.EncryptionMethod = "local"
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ss.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerID.Valid {
		key.OwnerID = ownerID.String
	}
	if relays.Valid {
		key.Relays = jsonArrayToStrings(relays.String)
	}
	if createdAt.Valid {
		key.CreatedAt = parseTime(createdAt.String)
	}
	if createdBy.Valid {
		key.CreatedBy = createdBy.String
	}
	key.RequireApproval = requireApproval != 0
	key.DisposableMode = disposableMode != 0
	key.CoverTraffic = coverTraffic != 0
	key.TorEgress = torEgress != 0

	return key, nil
}

func (ss *SQLiteStorage) GetKeyByPubkey(ctx context.Context, pubkey string) (*Key, error) {
	key := &Key{}
	var name, encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerID, relays, createdAt, createdBy sql.NullString
	var requireApproval, disposableMode, coverTraffic, torEgress int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE pubkey = ?`, pubkey).
		Scan(&key.ID, &name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&requireApproval, &disposableMode, &coverTraffic, &torEgress, &relays, &createdAt, &createdBy, &ownerID, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	if name.Valid {
		key.Name = name.String
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	} else {
		key.EncryptionMethod = "local"
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ss.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerID.Valid {
		key.OwnerID = ownerID.String
	}
	if relays.Valid {
		key.Relays = jsonArrayToStrings(relays.String)
	}
	if createdAt.Valid {
		key.CreatedAt = parseTime(createdAt.String)
	}
	if createdBy.Valid {
		key.CreatedBy = createdBy.String
	}
	key.RequireApproval = requireApproval != 0
	key.DisposableMode = disposableMode != 0
	key.CoverTraffic = coverTraffic != 0
	key.TorEgress = torEgress != 0

	return key, nil
}

func (ss *SQLiteStorage) GetKeyByName(ctx context.Context, name string) (*Key, error) {
	key := &Key{}
	var keyName, encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerID, relays, createdAt, createdBy sql.NullString
	var requireApproval, disposableMode, coverTraffic, torEgress int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE name = ?`, name).
		Scan(&key.ID, &keyName, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&requireApproval, &disposableMode, &coverTraffic, &torEgress, &relays, &createdAt, &createdBy, &ownerID, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	if keyName.Valid {
		key.Name = keyName.String
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	} else {
		key.EncryptionMethod = "local"
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ss.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerID.Valid {
		key.OwnerID = ownerID.String
	}
	if relays.Valid {
		key.Relays = jsonArrayToStrings(relays.String)
	}
	if createdAt.Valid {
		key.CreatedAt = parseTime(createdAt.String)
	}
	if createdBy.Valid {
		key.CreatedBy = createdBy.String
	}
	key.RequireApproval = requireApproval != 0
	key.DisposableMode = disposableMode != 0
	key.CoverTraffic = coverTraffic != 0
	key.TorEgress = torEgress != 0

	return key, nil
}

func (ss *SQLiteStorage) ListKeys(ctx context.Context, ownerID string) ([]*Key, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE owner_id = ? ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanKeys(rows)
}

func (ss *SQLiteStorage) ListAllKeys(ctx context.Context) ([]*Key, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanKeys(rows)
}

func (ss *SQLiteStorage) scanKeys(rows *sql.Rows) ([]*Key, error) {
	var keys []*Key
	for rows.Next() {
		key := &Key{}
		var name, encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerID, relays, createdAt, createdBy sql.NullString
		var requireApproval, disposableMode, coverTraffic, torEgress int

		if err := rows.Scan(&key.ID, &name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&requireApproval, &disposableMode, &coverTraffic, &torEgress, &relays, &createdAt, &createdBy, &ownerID, &key.IsPrimary, &key.SingleGrant); err != nil {
			return nil, err
		}

		if name.Valid {
			key.Name = name.String
		}
		if encryptedNsec.Valid {
			key.EncryptedNsec = encryptedNsec.String
		}
		if encryptionMethod.Valid {
			key.EncryptionMethod = encryptionMethod.String
		} else {
			key.EncryptionMethod = "local"
		}
		if bunkerURI.Valid {
			key.BunkerURI = OpenSecret(ss.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
		}
		if upstreamPubkey.Valid {
			key.UpstreamPubkey = upstreamPubkey.String
		}
		if ownerID.Valid {
			key.OwnerID = ownerID.String
		}
		if relays.Valid {
			key.Relays = jsonArrayToStrings(relays.String)
		}
		if createdAt.Valid {
			key.CreatedAt = parseTime(createdAt.String)
		}
		if createdBy.Valid {
			key.CreatedBy = createdBy.String
		}
		key.RequireApproval = requireApproval != 0
		key.DisposableMode = disposableMode != 0
		key.CoverTraffic = coverTraffic != 0
		key.TorEgress = torEgress != 0

		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (ss *SQLiteStorage) UpdateKey(ctx context.Context, key *Key) error {
	result, err := ss.db.ExecContext(ctx, `
		UPDATE signer_keys SET name = ?, require_approval = ?, disposable_mode = ?, cover_traffic = ?, tor_egress = ?, relays = ?,
			key_type = ?, bunker_uri = ?, upstream_pubkey = ?
		WHERE id = ?`,
		nullStr(key.Name), boolToInt(key.RequireApproval), boolToInt(key.DisposableMode), boolToInt(key.CoverTraffic), boolToInt(key.TorEgress), stringsToJSONArray(key.Relays),
		key.KeyType, nullStr(SealSecret(ss.secrets, SecretBunkerURI, key.ID, key.BunkerURI)), nullStr(key.UpstreamPubkey), key.ID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrKeyNotFound
	}
	return nil
}

func (ss *SQLiteStorage) UpdateKeyEncryption(ctx context.Context, keyID, encryptedNsec, encryptionMethod string) error {
	result, err := ss.db.ExecContext(ctx, `
		UPDATE signer_keys SET encrypted_nsec = ?, encryption_method = ?, encrypted_nsec_prev = NULL
		WHERE id = ?`,
		encryptedNsec, encryptionMethod, keyID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrKeyNotFound
	}
	return nil
}

// RewrapKeyCiphertext swaps in a new ciphertext only if the key still holds
// expectedOld, retaining expectedOld in encrypted_nsec_prev in the same UPDATE.
func (ss *SQLiteStorage) RewrapKeyCiphertext(ctx context.Context, keyID, expectedOld, newCiphertext, encryptionMethod string) error {
	result, err := ss.db.ExecContext(ctx, `
		UPDATE signer_keys
		SET encrypted_nsec_prev = ?, encrypted_nsec = ?, encryption_method = ?
		WHERE id = ? AND encrypted_nsec = ?`,
		expectedOld, newCiphertext, encryptionMethod, keyID, expectedOld)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 1 {
		return nil
	}
	var one int
	switch err := ss.db.QueryRowContext(ctx, `SELECT 1 FROM signer_keys WHERE id = ?`, keyID).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return ErrKeyNotFound
	case err != nil:
		return err
	}
	return ErrCiphertextChanged
}

// GetKeyPrevCiphertext returns the ciphertext RewrapKeyCiphertext retained, or "".
func (ss *SQLiteStorage) GetKeyPrevCiphertext(ctx context.Context, keyID string) (string, error) {
	var prev sql.NullString
	err := ss.db.QueryRowContext(ctx, `SELECT encrypted_nsec_prev FROM signer_keys WHERE id = ?`, keyID).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrKeyNotFound
	}
	if err != nil {
		return "", err
	}
	return prev.String, nil
}

func (ss *SQLiteStorage) DeleteKey(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrKeyNotFound
	}
	return nil
}

// SetPrimaryKey makes keyID the owner's identity key, atomically.
// Mirrors the Postgres implementation: clear then set, inside one transaction,
// with ownership enforced in the UPDATE rather than by a prior read.
func (ss *SQLiteStorage) SetPrimaryKey(ctx context.Context, ownerID, keyID string) error {
	tx, err := ss.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE signer_keys SET is_primary = 0 WHERE owner_id = ? AND is_primary = 1`, ownerID); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE signer_keys SET is_primary = 1 WHERE id = ? AND owner_id = ?`, keyID, ownerID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrKeyNotFound
	}
	return tx.Commit()
}

// Helper functions
func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func boolPtrToInt(b *bool) int {
	if b == nil || !*b {
		return 0
	}
	return 1
}

func intToBoolPtr(i int) *bool {
	b := i != 0
	return &b
}

// Permission management

func (ss *SQLiteStorage) SetPermission(ctx context.Context, perm *Permission) error {
	return ss.setPermission(ctx, perm, true)
}

func (ss *SQLiteStorage) SetPermissionIfSlotFree(ctx context.Context, perm *Permission) error {
	return ss.setPermission(ctx, perm, false)
}

// setPermission: with displaceLive false, only lapsed grants of other clients
// are displaced, and a live one makes the insert hit the one-live-grant-per-slot
// index, which is reported as ErrSlotOccupied. A concurrent winner is caught the
// same way: the index check waits for its transaction and then fails.
func (ss *SQLiteStorage) setPermission(ctx context.Context, perm *Permission, displaceLive bool) error {
	if perm.Slot == "" {
		perm.Slot = SlotDefault
	}
	if err := ValidateSlot(perm.Slot); err != nil {
		return err
	}

	if perm.CreatedAt.IsZero() {
		perm.CreatedAt = time.Now()
	}

	// Read outside the transaction: the flag never changes after creation,
	// and a write-first transaction is what keeps concurrent writers queued.
	// A key that is not found keeps the one-grant rule (the insert then fails
	// on the foreign key anyway).
	single := true
	if err := ss.db.QueryRowContext(ctx, `SELECT single_grant FROM signer_keys WHERE pubkey = ?`, perm.KeyID).Scan(&single); err != nil && err != sql.ErrNoRows {
		return err
	}
	if !single {
		defaultSlidingExpiry(perm, time.Now())
	}

	// The displacement and the new grant happen in one transaction so there
	// is never a window with two live grants or zero.
	tx, err := ss.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Displace all other active grants on this key in the SAME slot. A user
	// key displaces nothing: it holds one grant per app.
	if single {
		_, err = tx.ExecContext(ctx, `
		UPDATE signer_permissions
		SET revoked_at = datetime('now'), revoked_by = ?
		WHERE key_id = ? AND user_pubkey != ? AND slot = ? AND revoked_at IS NULL
		  AND (? OR (expires_at IS NOT NULL AND datetime(expires_at) <= datetime('now')))`,
			perm.UserPubkey, perm.KeyID, perm.UserPubkey, perm.Slot, displaceLive)
		if err != nil {
			return err
		}
	}

	// Upsert the new (or returning) client's grant. A revoked row for
	// this same client is cleared back to active.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO signer_permissions (key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval, app_name, app_url, app_image, custom_name, created_at, last_used_at, revoked_at, revoked_by, single_grant, sliding_expiry, session_id, approved_from)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)
		ON CONFLICT (key_id, user_pubkey) DO UPDATE SET
			slot = excluded.slot,
			single_grant = excluded.single_grant,
			sliding_expiry = excluded.sliding_expiry,
			session_id = excluded.session_id,
			approved_from = excluded.approved_from,
			methods = excluded.methods,
			allowed_kinds = excluded.allowed_kinds,
			expires_at = excluded.expires_at,
			policy_id = excluded.policy_id,
			require_approval = excluded.require_approval,
			app_name = COALESCE(excluded.app_name, signer_permissions.app_name),
			app_url = COALESCE(excluded.app_url, signer_permissions.app_url),
			app_image = COALESCE(excluded.app_image, signer_permissions.app_image),
			custom_name = COALESCE(excluded.custom_name, signer_permissions.custom_name),
			revoked_at = NULL,
			revoked_by = NULL`,
		perm.KeyID, perm.UserPubkey, perm.Slot, stringsToJSONArray(perm.Methods), intsToJSONArray(perm.AllowedKinds),
		nullTimeStr(perm.ExpiresAt), nullStr(perm.PolicyID), boolPtrToInt(perm.RequireApproval),
		nullStr(perm.AppName), nullStr(perm.AppURL), nullStr(perm.AppImage), nullStr(perm.CustomName),
		formatTime(perm.CreatedAt), nullTimeStr(perm.LastUsedAt), boolToInt(single), boolToInt(perm.SlidingExpiry), perm.SessionID, perm.ApprovedFrom)
	if err != nil {
		if !displaceLive && strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrSlotOccupied
		}
		return err
	}

	return tx.Commit()
}

func (ss *SQLiteStorage) GetPermission(ctx context.Context, keyID, userPubkey string) (*Permission, error) {
	perm := &Permission{}
	var expiresAt, lastUsedAt, policyID, appName, appURL, appImage, customName, methods, allowedKinds, createdAt sql.NullString
	var requireApproval int

	err := ss.db.QueryRowContext(ctx, `
		SELECT key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval, app_name, app_url, app_image, custom_name, created_at, last_used_at, sliding_expiry, session_id, approved_from
		FROM signer_permissions WHERE key_id = ? AND user_pubkey = ? AND revoked_at IS NULL`, keyID, userPubkey).
		Scan(&perm.KeyID, &perm.UserPubkey, &perm.Slot, &methods, &allowedKinds, &expiresAt, &policyID, &requireApproval,
			&appName, &appURL, &appImage, &customName, &createdAt, &lastUsedAt, &perm.SlidingExpiry, &perm.SessionID, &perm.ApprovedFrom)
	if err == sql.ErrNoRows {
		return nil, ErrNotAuthorized
	}
	if err != nil {
		return nil, err
	}

	if methods.Valid {
		perm.Methods = jsonArrayToStrings(methods.String)
	}
	if allowedKinds.Valid {
		perm.AllowedKinds = jsonArrayToInts(allowedKinds.String)
	}
	if expiresAt.Valid {
		t := parseTime(expiresAt.String)
		perm.ExpiresAt = &t
		// An expired permission is not a permission. This backend used to
		// read expires_at, store it on the struct and then hand the
		// permission back anyway, so expiry was decorative here while both
		// the Postgres and in-memory backends enforced it. Production runs
		// Postgres, so this was latent rather than live — but a scoped,
		// expiring NIP-46 grant is only worth minting if every backend
		// honours the expiry.
		//
		// parseTime returns the zero time for anything it cannot parse, so
		// the IsZero guard keeps an unreadable timestamp from silently
		// revoking a permission that was never given one.
		if !t.IsZero() && time.Now().After(t) {
			return nil, ErrPermissionExpired
		}
	}
	if policyID.Valid {
		perm.PolicyID = policyID.String
	}
	perm.RequireApproval = intToBoolPtr(requireApproval)
	if appName.Valid {
		perm.AppName = appName.String
	}
	if appURL.Valid {
		perm.AppURL = appURL.String
	}
	if appImage.Valid {
		perm.AppImage = appImage.String
	}
	if customName.Valid {
		perm.CustomName = customName.String
	}
	if createdAt.Valid {
		perm.CreatedAt = parseTime(createdAt.String)
	}
	if lastUsedAt.Valid {
		t := parseTime(lastUsedAt.String)
		perm.LastUsedAt = &t
	}

	return perm, nil
}

func (ss *SQLiteStorage) ListPermissions(ctx context.Context, keyID string) ([]*Permission, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval, app_name, app_url, app_image, custom_name, created_at, last_used_at, sliding_expiry, session_id, approved_from
		FROM signer_permissions WHERE key_id = ? AND revoked_at IS NULL`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []*Permission
	for rows.Next() {
		perm := &Permission{}
		var expiresAt, lastUsedAt, policyID, appName, appURL, appImage, customName, methods, allowedKinds, createdAt sql.NullString
		var requireApproval int

		if err := rows.Scan(&perm.KeyID, &perm.UserPubkey, &perm.Slot, &methods, &allowedKinds, &expiresAt, &policyID, &requireApproval,
			&appName, &appURL, &appImage, &customName, &createdAt, &lastUsedAt, &perm.SlidingExpiry, &perm.SessionID, &perm.ApprovedFrom); err != nil {
			return nil, err
		}

		if methods.Valid {
			perm.Methods = jsonArrayToStrings(methods.String)
		}
		if allowedKinds.Valid {
			perm.AllowedKinds = jsonArrayToInts(allowedKinds.String)
		}
		if expiresAt.Valid {
			t := parseTime(expiresAt.String)
			perm.ExpiresAt = &t
		}
		if policyID.Valid {
			perm.PolicyID = policyID.String
		}
		perm.RequireApproval = intToBoolPtr(requireApproval)
		if appName.Valid {
			perm.AppName = appName.String
		}
		if appURL.Valid {
			perm.AppURL = appURL.String
		}
		if appImage.Valid {
			perm.AppImage = appImage.String
		}
		if customName.Valid {
			perm.CustomName = customName.String
		}
		if createdAt.Valid {
			perm.CreatedAt = parseTime(createdAt.String)
		}
		if lastUsedAt.Valid {
			t := parseTime(lastUsedAt.String)
			perm.LastUsedAt = &t
		}

		perms = append(perms, perm)
	}
	return perms, rows.Err()
}

func (ss *SQLiteStorage) DeletePermission(ctx context.Context, keyID, userPubkey string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_permissions WHERE key_id = ? AND user_pubkey = ?`, keyID, userPubkey)
	return err
}

// UpdatePermissionLastUsed also slides a sliding grant's expiry, in the same
// write, under the rule in slideDue.
func (ss *SQLiteStorage) UpdatePermissionLastUsed(ctx context.Context, keyID, userPubkey string) error {
	now := time.Now()
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_permissions SET last_used_at = ?,
			expires_at = CASE WHEN sliding_expiry = 1 AND revoked_at IS NULL
				AND datetime(expires_at) > datetime(?) AND datetime(expires_at) < datetime(?)
				THEN ? ELSE expires_at END
		WHERE key_id = ? AND user_pubkey = ?`,
		formatTime(now), formatTime(now), formatTime(now.Add(SlidingGrantTTL-SlidingGrantRefreshEvery)),
		formatTime(now.Add(SlidingGrantTTL)), keyID, userPubkey)
	return err
}

func (ss *SQLiteStorage) RenewPermission(ctx context.Context, keyID, userPubkey string, expiresAt time.Time) error {
	perm, err := ss.GetPermission(ctx, keyID, userPubkey)
	if err != nil || perm == nil || perm.ExpiresAt == nil || !time.Now().Before(*perm.ExpiresAt) {
		return ErrPermissionExpired
	}
	t := expiresAt
	_, err = ss.db.ExecContext(ctx, `
		UPDATE signer_permissions SET expires_at = ? WHERE key_id = ? AND user_pubkey = ? AND revoked_at IS NULL`,
		nullTimeStr(&t), keyID, userPubkey)
	return err
}

func (ss *SQLiteStorage) UpdatePermissionName(ctx context.Context, keyID, userPubkey, customName string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_permissions SET custom_name = ? WHERE key_id = ? AND user_pubkey = ?`,
		customName, keyID, userPubkey)
	return err
}

func nullTimeStr(t *time.Time) interface{} {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

// Session management

func (ss *SQLiteStorage) CreateUserSession(ctx context.Context, session *UserSession) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_web_sessions (id, user_id, token, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		session.ID, session.UserID, session.Token, nullStr(SealSecret(ss.secrets, SecretWebSession, session.ID, session.VaultToken)),
		session.UserAgent, session.IPAddress, boolToInt(session.RememberDevice),
		nullTimeStr(session.LastActivity), formatTime(session.ExpiresAt), formatTime(session.CreatedAt))
	return err
}

func (ss *SQLiteStorage) GetUserSession(ctx context.Context, id string) (*UserSession, error) {
	session := &UserSession{}
	var vaultToken, lastActivity, expiresAt, createdAt, vaultDeadAt, vaultLeaseEnd sql.NullString
	var rememberDevice int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, user_id, token, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at, vault_token_dead_at, vault_token_lease_end
		FROM signer_web_sessions WHERE id = ?`, id).
		Scan(&session.ID, &session.UserID, &session.Token, &vaultToken,
			&session.UserAgent, &session.IPAddress, &rememberDevice, &lastActivity, &expiresAt, &createdAt, &vaultDeadAt, &vaultLeaseEnd)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}

	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ss.secrets, SecretWebSession, session.ID, vaultToken.String)
	}
	session.RememberDevice = rememberDevice != 0
	if lastActivity.Valid {
		t := parseTime(lastActivity.String)
		session.LastActivity = &t
	}
	if expiresAt.Valid {
		session.ExpiresAt = parseTime(expiresAt.String)
	}
	if createdAt.Valid {
		session.CreatedAt = parseTime(createdAt.String)
	}
	if vaultLeaseEnd.Valid {
		t := parseTime(vaultLeaseEnd.String)
		session.VaultTokenLeaseEnd = &t
	}
	if vaultDeadAt.Valid {
		t := parseTime(vaultDeadAt.String)
		session.VaultTokenDeadAt = &t
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionNotFound
	}

	return session, nil
}

func (ss *SQLiteStorage) ListUserSessions(ctx context.Context, userID string) ([]*UserSession, error) {
	now := time.Now()
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, user_id, token, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at, vault_token_dead_at, vault_token_lease_end
		FROM signer_web_sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`,
		userID, formatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []*UserSession
	for rows.Next() {
		session := &UserSession{}
		var vaultToken, lastActivity, expiresAt, createdAt, vaultDeadAt, vaultLeaseEnd sql.NullString
		var rememberDevice int

		if err := rows.Scan(&session.ID, &session.UserID, &session.Token, &vaultToken,
			&session.UserAgent, &session.IPAddress, &rememberDevice, &lastActivity, &expiresAt, &createdAt, &vaultDeadAt, &vaultLeaseEnd); err != nil {
			return nil, err
		}

		if vaultToken.Valid {
			session.VaultToken = OpenSecret(ss.secrets, SecretWebSession, session.ID, vaultToken.String)
		}
		session.RememberDevice = rememberDevice != 0
		if lastActivity.Valid {
			t := parseTime(lastActivity.String)
			session.LastActivity = &t
		}
		if expiresAt.Valid {
			session.ExpiresAt = parseTime(expiresAt.String)
		}
		if createdAt.Valid {
			session.CreatedAt = parseTime(createdAt.String)
		}
		if vaultLeaseEnd.Valid {
			t := parseTime(vaultLeaseEnd.String)
			session.VaultTokenLeaseEnd = &t
		}
		if vaultDeadAt.Valid {
			t := parseTime(vaultDeadAt.String)
			session.VaultTokenDeadAt = &t
		}

		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (ss *SQLiteStorage) GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*UserSession, error) {
	session := &UserSession{}
	var vaultToken, lastActivity, expiresAt, createdAt sql.NullString
	var rememberDevice int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, user_id, token, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at
		FROM signer_web_sessions
		WHERE user_id = ? AND expires_at > ? AND vault_token IS NOT NULL AND vault_token != ''
		ORDER BY created_at DESC LIMIT 1`,
		userID, formatTime(time.Now())).
		Scan(&session.ID, &session.UserID, &session.Token, &vaultToken,
			&session.UserAgent, &session.IPAddress, &rememberDevice, &lastActivity, &expiresAt, &createdAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ss.secrets, SecretWebSession, session.ID, vaultToken.String)
	}
	session.RememberDevice = rememberDevice != 0
	if lastActivity.Valid {
		t := parseTime(lastActivity.String)
		session.LastActivity = &t
	}
	if expiresAt.Valid {
		session.ExpiresAt = parseTime(expiresAt.String)
	}
	if createdAt.Valid {
		session.CreatedAt = parseTime(createdAt.String)
	}
	return session, nil
}

func (ss *SQLiteStorage) DeleteUserSession(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE id = ?`, id)
	return err
}

func (ss *SQLiteStorage) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE user_id = ?`, userID)
	return err
}

func (ss *SQLiteStorage) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE expires_at < ?`, formatTime(time.Now()))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// User management

func (ss *SQLiteStorage) CreateUser(ctx context.Context, user *User) error {
	backupCodes, _ := json.Marshal(user.BackupCodes)

	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_web_accounts (id, username, email, password_hash, mfa_enabled, mfa_secret, backup_codes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		user.ID, user.Username, nullStr(user.Email), user.PasswordHash,
		boolToInt(user.MFAEnabled), nullStr(SealSecret(ss.secrets, SecretMFA, user.ID, user.MFASecret)), string(backupCodes), formatTime(user.CreatedAt))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return errors.New("user already exists")
		}
		return err
	}
	return nil
}

func (ss *SQLiteStorage) GetUser(ctx context.Context, id string) (*User, error) {
	user := &User{}
	var email, mfaSecret, lockedUntil, lastLoginAt, lastLoginIP, backupCodes, createdAt sql.NullString
	var mfaEnabled, failedAttempts, backupCodesUsed int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, backup_codes, backup_codes_used,
		       failed_login_attempts, locked_until, created_at, last_login_at, last_login_ip
		FROM signer_web_accounts WHERE id = ?`, id).
		Scan(&user.ID, &user.Username, &email, &user.PasswordHash, &mfaEnabled, &mfaSecret, &backupCodes, &backupCodesUsed,
			&failedAttempts, &lockedUntil, &createdAt, &lastLoginAt, &lastLoginIP)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	if email.Valid {
		user.Email = email.String
	}
	user.MFAEnabled = mfaEnabled != 0
	if mfaSecret.Valid {
		user.MFASecret = OpenSecret(ss.secrets, SecretMFA, user.ID, mfaSecret.String)
	}
	if backupCodes.Valid {
		json.Unmarshal([]byte(backupCodes.String), &user.BackupCodes)
	}
	user.BackupCodesUsed = backupCodesUsed
	user.FailedLoginAttempts = failedAttempts
	if lockedUntil.Valid {
		t := parseTime(lockedUntil.String)
		user.LockedUntil = &t
	}
	if createdAt.Valid {
		user.CreatedAt = parseTime(createdAt.String)
	}
	if lastLoginAt.Valid {
		t := parseTime(lastLoginAt.String)
		user.LastLoginAt = &t
	}
	if lastLoginIP.Valid {
		user.LastLoginIP = lastLoginIP.String
	}

	return user, nil
}

func (ss *SQLiteStorage) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	user := &User{}
	var email, mfaSecret, lockedUntil, lastLoginAt, lastLoginIP, backupCodes, createdAt sql.NullString
	var mfaEnabled, failedAttempts, backupCodesUsed int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, backup_codes, backup_codes_used,
		       failed_login_attempts, locked_until, created_at, last_login_at, last_login_ip
		FROM signer_web_accounts WHERE username = ?`, username).
		Scan(&user.ID, &user.Username, &email, &user.PasswordHash, &mfaEnabled, &mfaSecret, &backupCodes, &backupCodesUsed,
			&failedAttempts, &lockedUntil, &createdAt, &lastLoginAt, &lastLoginIP)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	if email.Valid {
		user.Email = email.String
	}
	user.MFAEnabled = mfaEnabled != 0
	if mfaSecret.Valid {
		user.MFASecret = OpenSecret(ss.secrets, SecretMFA, user.ID, mfaSecret.String)
	}
	if backupCodes.Valid {
		json.Unmarshal([]byte(backupCodes.String), &user.BackupCodes)
	}
	user.BackupCodesUsed = backupCodesUsed
	user.FailedLoginAttempts = failedAttempts
	if lockedUntil.Valid {
		t := parseTime(lockedUntil.String)
		user.LockedUntil = &t
	}
	if createdAt.Valid {
		user.CreatedAt = parseTime(createdAt.String)
	}
	if lastLoginAt.Valid {
		t := parseTime(lastLoginAt.String)
		user.LastLoginAt = &t
	}
	if lastLoginIP.Valid {
		user.LastLoginIP = lastLoginIP.String
	}

	return user, nil
}

func (ss *SQLiteStorage) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, backup_codes, backup_codes_used,
		       failed_login_attempts, locked_until, created_at, last_login_at, last_login_ip
		FROM signer_web_accounts ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		user := &User{}
		var email, mfaSecret, lockedUntil, lastLoginAt, lastLoginIP, backupCodes, createdAt sql.NullString
		var mfaEnabled, failedAttempts, backupCodesUsed int

		if err := rows.Scan(&user.ID, &user.Username, &email, &user.PasswordHash, &mfaEnabled, &mfaSecret, &backupCodes, &backupCodesUsed,
			&failedAttempts, &lockedUntil, &createdAt, &lastLoginAt, &lastLoginIP); err != nil {
			return nil, err
		}

		if email.Valid {
			user.Email = email.String
		}
		user.MFAEnabled = mfaEnabled != 0
		if mfaSecret.Valid {
			user.MFASecret = OpenSecret(ss.secrets, SecretMFA, user.ID, mfaSecret.String)
		}
		if backupCodes.Valid {
			json.Unmarshal([]byte(backupCodes.String), &user.BackupCodes)
		}
		user.BackupCodesUsed = backupCodesUsed
		user.FailedLoginAttempts = failedAttempts
		if lockedUntil.Valid {
			t := parseTime(lockedUntil.String)
			user.LockedUntil = &t
		}
		if createdAt.Valid {
			user.CreatedAt = parseTime(createdAt.String)
		}
		if lastLoginAt.Valid {
			t := parseTime(lastLoginAt.String)
			user.LastLoginAt = &t
		}
		if lastLoginIP.Valid {
			user.LastLoginIP = lastLoginIP.String
		}

		users = append(users, user)
	}
	return users, rows.Err()
}

func (ss *SQLiteStorage) UpdateUser(ctx context.Context, user *User) error {
	backupCodes, _ := json.Marshal(user.BackupCodes)

	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET
			email = ?, mfa_enabled = ?, mfa_secret = ?,
			backup_codes = ?, backup_codes_used = ?, failed_login_attempts = ?,
			locked_until = ?, last_login_at = ?, last_login_ip = ?
		WHERE id = ?`,
		nullStr(user.Email), boolToInt(user.MFAEnabled), nullStr(SealSecret(ss.secrets, SecretMFA, user.ID, user.MFASecret)),
		string(backupCodes), user.BackupCodesUsed, user.FailedLoginAttempts,
		nullTimeStr(user.LockedUntil), nullTimeStr(user.LastLoginAt), nullStr(user.LastLoginIP), user.ID)
	return err
}

func (ss *SQLiteStorage) UpdatePassword(ctx context.Context, userID, hash string) error {
	return ss.updateUserRow(ctx, `UPDATE signer_web_accounts SET password_hash = ? WHERE id = ?`, hash, userID)
}

func (ss *SQLiteStorage) UpdateLastLogin(ctx context.Context, userID string, at time.Time) error {
	return ss.updateUserRow(ctx, `UPDATE signer_web_accounts SET last_login_at = ? WHERE id = ?`, formatTime(at), userID)
}

func (ss *SQLiteStorage) RecordSignOut(ctx context.Context, userID string) error {
	return ss.updateUserRow(ctx, `UPDATE signer_web_accounts SET signed_out_at = ? WHERE id = ?`, formatTime(time.Now()), userID)
}

func (ss *SQLiteStorage) RecordSessionsEnded(ctx context.Context, userID string) error {
	return ss.updateUserRow(ctx, `UPDATE signer_web_accounts SET sessions_ended_at = ? WHERE id = ?`, formatTime(time.Now()), userID)
}

func (ss *SQLiteStorage) SessionsEnded(ctx context.Context, pubkey string) (at, deletedAt time.Time, err error) {
	var last sql.NullString
	var accounts int
	// Accounts here have no column for the derived key, so it is not counted.
	if err := ss.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(sessions_ended_at) FROM signer_web_accounts WHERE id IN `+ownersOf("?1"), pubkey).Scan(&accounts, &last); err != nil {
		return at, deletedAt, err
	}
	return sessionsEnded(ctx, ss.db, ss.secrets, "?1", pubkey, accounts, parseTime(last.String))
}

func (ss *SQLiteStorage) ForgetEndedAccounts(ctx context.Context, now time.Time) (int, error) {
	return forgetEndedAccounts(ctx, ss.db, "?1", now)
}

func (ss *SQLiteStorage) SignOuts(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	rows, err := ss.db.QueryContext(ctx, `SELECT id, signed_out_at FROM signer_web_accounts WHERE signed_out_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, at string
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		if t := parseTime(at); t.After(since) {
			out[id] = t
		}
	}
	return out, rows.Err()
}

func (ss *SQLiteStorage) updateUserRow(ctx context.Context, query string, args ...any) error {
	result, err := ss.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if rows, err := result.RowsAffected(); err != nil || rows > 0 {
		return err
	}
	return ErrUserNotFound
}

func (ss *SQLiteStorage) DeleteUser(ctx context.Context, id string) error {
	_, err := deleteUserTx(ctx, ss.db, ss.secrets, id, "", "?1", "signer_nip46_sessions", true)
	return err
}

func (ss *SQLiteStorage) CheckDeleteUser(ctx context.Context, id string) error {
	_, err := deleteUserTx(ctx, ss.db, ss.secrets, id, "", "?1", "signer_nip46_sessions", false)
	return err
}

func (ss *SQLiteStorage) UseMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	return useMFAStep(ctx, ss.db, `UPDATE signer_web_accounts SET mfa_last_step = ?2 WHERE id = ?1 AND COALESCE(mfa_last_step, 0) < ?2`, userID, step)
}

func (ss *SQLiteStorage) ConsumeBackupCode(ctx context.Context, userID, hashedCode string) (bool, error) {
	// backup_codes is a JSON array here, so remove the code in Go and write
	// back only if the column is unchanged (compare-and-swap), retrying once
	// if another request changed it in between.
	for attempt := 0; attempt < 3; attempt++ {
		var raw string
		if err := ss.db.QueryRowContext(ctx, `SELECT COALESCE(backup_codes, '[]') FROM signer_web_accounts WHERE id = ?`, userID).Scan(&raw); err != nil {
			if err == sql.ErrNoRows {
				return false, ErrUserNotFound
			}
			return false, err
		}
		var codes []string
		if err := json.Unmarshal([]byte(raw), &codes); err != nil {
			return false, err
		}
		idx := -1
		for i, c := range codes {
			if c == hashedCode {
				idx = i
				break
			}
		}
		if idx < 0 {
			return false, nil
		}
		next, _ := json.Marshal(append(codes[:idx:idx], codes[idx+1:]...))
		res, err := ss.db.ExecContext(ctx, `
			UPDATE signer_web_accounts SET backup_codes = ?, backup_codes_used = backup_codes_used + 1
			WHERE id = ? AND COALESCE(backup_codes, '[]') = ?`, string(next), userID, raw)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			return true, nil
		}
	}
	return false, nil
}

func (ss *SQLiteStorage) IncrementFailedLogins(ctx context.Context, userID string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET failed_login_attempts = failed_login_attempts + 1 WHERE id = ?`, userID)
	return err
}

func (ss *SQLiteStorage) ResetFailedLogins(ctx context.Context, userID string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?`, userID)
	return err
}

func (ss *SQLiteStorage) LockUser(ctx context.Context, userID string, until time.Time) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET locked_until = ? WHERE id = ?`, formatTime(until), userID)
	return err
}

// Settings

func (ss *SQLiteStorage) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := ss.db.QueryRowContext(ctx, `SELECT value FROM signer_settings WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", ErrSettingNotFound
	}
	return value, err
}

func (ss *SQLiteStorage) SetSetting(ctx context.Context, key, value string) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, formatTime(time.Now()))
	return err
}

// Pending requests

func (ss *SQLiteStorage) CreatePendingRequest(ctx context.Context, req *PendingRequest) error {
	params, _ := json.Marshal(req.Params)
	var eventKind interface{}
	if req.EventKind != nil {
		eventKind = *req.EventKind
	}
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_pending_requests (id, key_pubkey, client_pubkey, method, params, event_kind, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		req.ID, req.KeyPubkey, req.ClientPubkey, req.Method, string(params), eventKind,
		formatTime(req.CreatedAt), formatTime(req.ExpiresAt))
	return err
}

func (ss *SQLiteStorage) GetPendingRequest(ctx context.Context, id string) (*PendingRequest, error) {
	req := &PendingRequest{}
	var params, createdAt, expiresAt sql.NullString
	var eventKind sql.NullInt64

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_pubkey, client_pubkey, method, params, event_kind, created_at, expires_at
		FROM signer_pending_requests WHERE id = ?`, id).
		Scan(&req.ID, &req.KeyPubkey, &req.ClientPubkey, &req.Method, &params, &eventKind,
			&createdAt, &expiresAt)
	if err == sql.ErrNoRows {
		return nil, ErrRequestNotFound
	}
	if err != nil {
		return nil, err
	}

	if params.Valid {
		json.Unmarshal([]byte(params.String), &req.Params)
	}
	if eventKind.Valid {
		ek := int(eventKind.Int64)
		req.EventKind = &ek
	}
	if createdAt.Valid {
		req.CreatedAt = parseTime(createdAt.String)
	}
	if expiresAt.Valid {
		req.ExpiresAt = parseTime(expiresAt.String)
	}

	// Check if expired
	if time.Now().After(req.ExpiresAt) {
		return nil, ErrRequestExpired
	}

	return req, nil
}

func (ss *SQLiteStorage) ListPendingRequests(ctx context.Context, keyPubkey string) ([]*PendingRequest, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, key_pubkey, client_pubkey, method, params, event_kind, created_at, expires_at
		FROM signer_pending_requests WHERE key_pubkey = ? AND expires_at > ? ORDER BY created_at DESC`,
		keyPubkey, formatTime(time.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reqs []*PendingRequest
	for rows.Next() {
		req := &PendingRequest{}
		var params, createdAt, expiresAt sql.NullString
		var eventKind sql.NullInt64

		if err := rows.Scan(&req.ID, &req.KeyPubkey, &req.ClientPubkey, &req.Method, &params, &eventKind,
			&createdAt, &expiresAt); err != nil {
			return nil, err
		}

		if params.Valid {
			json.Unmarshal([]byte(params.String), &req.Params)
		}
		if eventKind.Valid {
			ek := int(eventKind.Int64)
			req.EventKind = &ek
		}
		if createdAt.Valid {
			req.CreatedAt = parseTime(createdAt.String)
		}
		if expiresAt.Valid {
			req.ExpiresAt = parseTime(expiresAt.String)
		}

		reqs = append(reqs, req)
	}
	return reqs, rows.Err()
}

func (ss *SQLiteStorage) DeletePendingRequest(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_pending_requests WHERE id = ?`, id)
	return err
}

func (ss *SQLiteStorage) CleanExpiredRequests(ctx context.Context) error {
	_, err := ss.db.ExecContext(ctx, `
		DELETE FROM signer_pending_requests WHERE expires_at < ?`, formatTime(time.Now()))
	return err
}

// Policy management

func (ss *SQLiteStorage) CreatePolicy(ctx context.Context, policy *Policy) error {
	tx, err := ss.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO signer_policies (id, name, description, expires_at, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`,
		policy.ID, policy.Name, nullStr(policy.Description), nullTimeStr(policy.ExpiresAt),
		formatTime(policy.CreatedAt), nullStr(policy.CreatedBy))
	if err != nil {
		return err
	}

	// Insert rules
	for _, rule := range policy.Rules {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO signer_policy_rules (id, policy_id, method, allowed_kinds, max_usage, current_usage)
			VALUES (?, ?, ?, ?, ?, ?)`,
			rule.ID, policy.ID, rule.Method, intsToJSONArray(rule.AllowedKinds), rule.MaxUsage, rule.CurrentUsage)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (ss *SQLiteStorage) GetPolicy(ctx context.Context, id string) (*Policy, error) {
	policy := &Policy{}
	var description, expiresAt, createdAt, createdBy sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, description, expires_at, created_at, created_by
		FROM signer_policies WHERE id = ?`, id).
		Scan(&policy.ID, &policy.Name, &description, &expiresAt, &createdAt, &createdBy)
	if err == sql.ErrNoRows {
		return nil, ErrPolicyNotFound
	}
	if err != nil {
		return nil, err
	}

	if description.Valid {
		policy.Description = description.String
	}
	if expiresAt.Valid {
		t := parseTime(expiresAt.String)
		policy.ExpiresAt = &t
	}
	if createdAt.Valid {
		policy.CreatedAt = parseTime(createdAt.String)
	}
	if createdBy.Valid {
		policy.CreatedBy = createdBy.String
	}

	// Check if expired
	if policy.ExpiresAt != nil && time.Now().After(*policy.ExpiresAt) {
		return nil, ErrPolicyNotFound
	}

	// Load rules
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, policy_id, method, allowed_kinds, max_usage, current_usage
		FROM signer_policy_rules WHERE policy_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		rule := &PolicyRule{}
		var allowedKinds sql.NullString

		if err := rows.Scan(&rule.ID, &rule.PolicyID, &rule.Method, &allowedKinds, &rule.MaxUsage, &rule.CurrentUsage); err != nil {
			return nil, err
		}

		if allowedKinds.Valid {
			rule.AllowedKinds = jsonArrayToInts(allowedKinds.String)
		}

		policy.Rules = append(policy.Rules, rule)
	}

	return policy, rows.Err()
}

func (ss *SQLiteStorage) ListPolicies(ctx context.Context) ([]*Policy, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, name, description, expires_at, created_at, created_by
		FROM signer_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []*Policy
	now := time.Now()
	for rows.Next() {
		policy := &Policy{}
		var description, expiresAt, createdAt, createdBy sql.NullString

		if err := rows.Scan(&policy.ID, &policy.Name, &description, &expiresAt, &createdAt, &createdBy); err != nil {
			return nil, err
		}

		if description.Valid {
			policy.Description = description.String
		}
		if expiresAt.Valid {
			t := parseTime(expiresAt.String)
			policy.ExpiresAt = &t
			// Skip expired
			if now.After(t) {
				continue
			}
		}
		if createdAt.Valid {
			policy.CreatedAt = parseTime(createdAt.String)
		}
		if createdBy.Valid {
			policy.CreatedBy = createdBy.String
		}

		policies = append(policies, policy)
	}

	// Load rules for each policy
	for _, policy := range policies {
		ruleRows, err := ss.db.QueryContext(ctx, `
			SELECT id, policy_id, method, allowed_kinds, max_usage, current_usage
			FROM signer_policy_rules WHERE policy_id = ?`, policy.ID)
		if err != nil {
			return nil, err
		}

		for ruleRows.Next() {
			rule := &PolicyRule{}
			var allowedKinds sql.NullString

			if err := ruleRows.Scan(&rule.ID, &rule.PolicyID, &rule.Method, &allowedKinds, &rule.MaxUsage, &rule.CurrentUsage); err != nil {
				ruleRows.Close()
				return nil, err
			}

			if allowedKinds.Valid {
				rule.AllowedKinds = jsonArrayToInts(allowedKinds.String)
			}

			policy.Rules = append(policy.Rules, rule)
		}
		ruleRows.Close()
	}

	return policies, rows.Err()
}

func (ss *SQLiteStorage) DeletePolicy(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_policies WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrPolicyNotFound
	}
	return nil
}

func (ss *SQLiteStorage) IncrementRuleUsage(ctx context.Context, ruleID string) error {
	result, err := ss.db.ExecContext(ctx, `
		UPDATE signer_policy_rules SET current_usage = current_usage + 1 WHERE id = ?`, ruleID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrPolicyNotFound
	}
	return nil
}

// FROST key management

func (ss *SQLiteStorage) CreateFrostKey(ctx context.Context, key *FrostKey) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_frost_keys (id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		key.ID, nullStr(key.Name), key.Pubkey, key.Threshold, key.TotalShares,
		key.GroupPublicKey, key.VerificationShares, formatTime(key.CreatedAt), nullStr(key.CreatedBy), nullStr(key.OwnerID))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrKeyExists
		}
		return err
	}
	return nil
}

func (ss *SQLiteStorage) GetFrostKey(ctx context.Context, id string) (*FrostKey, error) {
	key := &FrostKey{}
	var name, createdBy, ownerID, createdAt sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE id = ?`, id).
		Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &createdAt, &createdBy, &ownerID)
	if err == sql.ErrNoRows {
		return nil, ErrFrostKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	if name.Valid {
		key.Name = name.String
	}
	if createdBy.Valid {
		key.CreatedBy = createdBy.String
	}
	if ownerID.Valid {
		key.OwnerID = ownerID.String
	}
	if createdAt.Valid {
		key.CreatedAt = parseTime(createdAt.String)
	}

	return key, nil
}

func (ss *SQLiteStorage) GetFrostKeyByPubkey(ctx context.Context, pubkey string) (*FrostKey, error) {
	key := &FrostKey{}
	var name, createdBy, ownerID, createdAt sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE pubkey = ?`, pubkey).
		Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &createdAt, &createdBy, &ownerID)
	if err == sql.ErrNoRows {
		return nil, ErrFrostKeyNotFound
	}
	if err != nil {
		return nil, err
	}

	if name.Valid {
		key.Name = name.String
	}
	if createdBy.Valid {
		key.CreatedBy = createdBy.String
	}
	if ownerID.Valid {
		key.OwnerID = ownerID.String
	}
	if createdAt.Valid {
		key.CreatedAt = parseTime(createdAt.String)
	}

	return key, nil
}

func (ss *SQLiteStorage) ListFrostKeys(ctx context.Context) ([]*FrostKey, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanFrostKeys(rows)
}

func (ss *SQLiteStorage) ListFrostKeysByOwner(ctx context.Context, ownerID string) ([]*FrostKey, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE owner_id = ? ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanFrostKeys(rows)
}

func (ss *SQLiteStorage) scanFrostKeys(rows *sql.Rows) ([]*FrostKey, error) {
	var keys []*FrostKey
	for rows.Next() {
		key := &FrostKey{}
		var name, createdBy, ownerID, createdAt sql.NullString

		if err := rows.Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &createdAt, &createdBy, &ownerID); err != nil {
			return nil, err
		}

		if name.Valid {
			key.Name = name.String
		}
		if createdBy.Valid {
			key.CreatedBy = createdBy.String
		}
		if ownerID.Valid {
			key.OwnerID = ownerID.String
		}
		if createdAt.Valid {
			key.CreatedAt = parseTime(createdAt.String)
		}

		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (ss *SQLiteStorage) DeleteFrostKey(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_frost_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrFrostKeyNotFound
	}
	return nil
}

// FROST share management

func (ss *SQLiteStorage) CreateFrostShare(ctx context.Context, share *FrostShare) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_frost_shares (id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		share.ID, share.FrostKeyID, share.ShareIndex, share.EncryptedShare, nullStr(share.HolderPubkey),
		nullStr(SealSecret(ss.secrets, SecretShareHolder, share.ID, share.HolderBunkerURI)), boolToInt(share.IsLocal), share.PublicShare, formatTime(share.CreatedAt))
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrFrostShareExists
	}
	return err
}

func (ss *SQLiteStorage) GetFrostShare(ctx context.Context, id string) (*FrostShare, error) {
	share := &FrostShare{}
	var holderPubkey, holderBunkerURI, createdAt sql.NullString
	var isLocal int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE id = ?`, id).
		Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare, &holderPubkey,
			&holderBunkerURI, &isLocal, &share.PublicShare, &createdAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("frost share not found")
	}
	if err != nil {
		return nil, err
	}

	if holderPubkey.Valid {
		share.HolderPubkey = holderPubkey.String
	}
	if holderBunkerURI.Valid {
		share.HolderBunkerURI = OpenSecret(ss.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
	}
	share.IsLocal = isLocal != 0
	if createdAt.Valid {
		share.CreatedAt = parseTime(createdAt.String)
	}

	return share, nil
}

func (ss *SQLiteStorage) GetFrostShareByKeyAndIndex(ctx context.Context, keyID string, index int) (*FrostShare, error) {
	share := &FrostShare{}
	var holderPubkey, holderBunkerURI, createdAt sql.NullString
	var isLocal int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = ? AND share_index = ?`, keyID, index).
		Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare, &holderPubkey,
			&holderBunkerURI, &isLocal, &share.PublicShare, &createdAt)
	if err == sql.ErrNoRows {
		return nil, errors.New("frost share not found")
	}
	if err != nil {
		return nil, err
	}

	if holderPubkey.Valid {
		share.HolderPubkey = holderPubkey.String
	}
	if holderBunkerURI.Valid {
		share.HolderBunkerURI = OpenSecret(ss.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
	}
	share.IsLocal = isLocal != 0
	if createdAt.Valid {
		share.CreatedAt = parseTime(createdAt.String)
	}

	return share, nil
}

func (ss *SQLiteStorage) ListFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = ? ORDER BY share_index`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanFrostShares(rows)
}

func (ss *SQLiteStorage) ListLocalFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = ? AND is_local = 1 ORDER BY share_index`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return ss.scanFrostShares(rows)
}

func (ss *SQLiteStorage) scanFrostShares(rows *sql.Rows) ([]*FrostShare, error) {
	var shares []*FrostShare
	for rows.Next() {
		share := &FrostShare{}
		var holderPubkey, holderBunkerURI, createdAt sql.NullString
		var isLocal int

		if err := rows.Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare, &holderPubkey,
			&holderBunkerURI, &isLocal, &share.PublicShare, &createdAt); err != nil {
			return nil, err
		}

		if holderPubkey.Valid {
			share.HolderPubkey = holderPubkey.String
		}
		if holderBunkerURI.Valid {
			share.HolderBunkerURI = OpenSecret(ss.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
		}
		share.IsLocal = isLocal != 0
		if createdAt.Valid {
			share.CreatedAt = parseTime(createdAt.String)
		}

		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (ss *SQLiteStorage) DeleteFrostShare(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_frost_shares WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return errors.New("frost share not found")
	}
	return nil
}

// FROST 2-of-N user-cosigner share CRUD (docs/frost-2-of-n-design.md §3.1).

func (ss *SQLiteStorage) CreateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_frost_user_shares
			(id, key_id, owner_id, share_index, encrypted_share, verification_share,
			 threshold, total_shares, rotation_generation, created_at, updated_at,
			 encrypted_user_share_at_dkg, user_verification_share)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		share.ID, share.KeyID, share.OwnerID, share.ShareIndex,
		share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		formatTime(share.CreatedAt), formatTime(share.UpdatedAt),
		share.EncryptedUserShareAtDkg, nullStr(share.UserVerificationShareHex))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrFrostUserShareExists
		}
		return err
	}
	return nil
}

func (ss *SQLiteStorage) GetFrostUserShare(ctx context.Context, id string) (*FrostUserShare, error) {
	share := &FrostUserShare{}
	var createdAt, updatedAt string
	var userVerificationShare sql.NullString
	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE id = ?`, id).
		Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&createdAt, &updatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare)
	if err == sql.ErrNoRows {
		return nil, ErrFrostUserShareNotFound
	}
	if err != nil {
		return nil, err
	}
	share.CreatedAt = parseTime(createdAt)
	share.UpdatedAt = parseTime(updatedAt)
	if userVerificationShare.Valid {
		share.UserVerificationShareHex = userVerificationShare.String
	}
	return share, nil
}

func (ss *SQLiteStorage) GetFrostUserShareByKeyID(ctx context.Context, keyID string) (*FrostUserShare, error) {
	share := &FrostUserShare{}
	var createdAt, updatedAt string
	var userVerificationShare sql.NullString
	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE key_id = ?`, keyID).
		Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&createdAt, &updatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare)
	if err == sql.ErrNoRows {
		return nil, ErrFrostUserShareNotFound
	}
	if err != nil {
		return nil, err
	}
	share.CreatedAt = parseTime(createdAt)
	share.UpdatedAt = parseTime(updatedAt)
	if userVerificationShare.Valid {
		share.UserVerificationShareHex = userVerificationShare.String
	}
	return share, nil
}

func (ss *SQLiteStorage) ListFrostUserSharesByOwner(ctx context.Context, ownerID string) ([]*FrostUserShare, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE owner_id = ? ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var shares []*FrostUserShare
	for rows.Next() {
		share := &FrostUserShare{}
		var createdAt, updatedAt string
		var userVerificationShare sql.NullString
		if err := rows.Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&createdAt, &updatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare); err != nil {
			return nil, err
		}
		share.CreatedAt = parseTime(createdAt)
		share.UpdatedAt = parseTime(updatedAt)
		if userVerificationShare.Valid {
			share.UserVerificationShareHex = userVerificationShare.String
		}
		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (ss *SQLiteStorage) UpdateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	share.UpdatedAt = time.Now()
	result, err := ss.db.ExecContext(ctx, `
		UPDATE signer_frost_user_shares SET
			share_index = ?, encrypted_share = ?, verification_share = ?,
			threshold = ?, total_shares = ?, rotation_generation = ?, updated_at = ?,
			encrypted_user_share_at_dkg = ?, user_verification_share = ?
		WHERE id = ?`,
		share.ShareIndex, share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		formatTime(share.UpdatedAt),
		share.EncryptedUserShareAtDkg,
		nullStr(share.UserVerificationShareHex),
		share.ID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrFrostUserShareNotFound
	}
	return nil
}

func (ss *SQLiteStorage) DeleteFrostUserShare(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_frost_user_shares WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrFrostUserShareNotFound
	}
	return nil
}

// NIP-46 Session management (separate from UserSession)

func (ss *SQLiteStorage) CreateSession(ctx context.Context, session *Session) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_nip46_sessions (id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		session.ID, session.KeyID, session.ClientPubkey, stringsToJSONArray(session.Permissions),
		formatTime(session.CreatedAt), formatTime(session.ExpiresAt),
		nullStr(SealSecret(ss.secrets, SecretAppSession, session.ID, session.VaultToken)))
	return err
}

func (ss *SQLiteStorage) GetSession(ctx context.Context, id string) (*Session, error) {
	session := &Session{}
	var permissions, createdAt, expiresAt, vaultToken sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token
		FROM signer_nip46_sessions WHERE id = ?`, id).
		Scan(&session.ID, &session.KeyID, &session.ClientPubkey, &permissions, &createdAt, &expiresAt, &vaultToken)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}

	if permissions.Valid {
		session.Permissions = jsonArrayToStrings(permissions.String)
	}
	if createdAt.Valid {
		session.CreatedAt = parseTime(createdAt.String)
	}
	if expiresAt.Valid {
		session.ExpiresAt = parseTime(expiresAt.String)
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ss.secrets, SecretAppSession, session.ID, vaultToken.String)
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionNotFound
	}

	return session, nil
}

func (ss *SQLiteStorage) GetSessionByClient(ctx context.Context, keyID, clientPubkey string) (*Session, error) {
	session := &Session{}
	var permissions, createdAt, expiresAt, vaultToken sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token
		FROM signer_nip46_sessions WHERE key_id = ? AND client_pubkey = ? AND expires_at > ?`,
		keyID, clientPubkey, formatTime(time.Now())).
		Scan(&session.ID, &session.KeyID, &session.ClientPubkey, &permissions, &createdAt, &expiresAt, &vaultToken)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}

	if permissions.Valid {
		session.Permissions = jsonArrayToStrings(permissions.String)
	}
	if createdAt.Valid {
		session.CreatedAt = parseTime(createdAt.String)
	}
	if expiresAt.Valid {
		session.ExpiresAt = parseTime(expiresAt.String)
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ss.secrets, SecretAppSession, session.ID, vaultToken.String)
	}

	return session, nil
}

func (ss *SQLiteStorage) DeleteSession(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_nip46_sessions WHERE id = ?`, id)
	return err
}

func (ss *SQLiteStorage) CleanExpiredSessions(ctx context.Context) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_nip46_sessions WHERE expires_at < ?`, formatTime(time.Now()))
	return err
}

// Token management

func (ss *SQLiteStorage) CreateToken(ctx context.Context, token *Token) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_tokens (id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.PolicyID, token.KeyID, nullStr(token.ClientName), nullStr(token.CreatedBy),
		nullTimeStr(token.ExpiresAt), nullTimeStr(token.RedeemedAt), nullStr(token.RedeemedBy), formatTime(token.CreatedAt))
	return err
}

func (ss *SQLiteStorage) GetToken(ctx context.Context, id string) (*Token, error) {
	token := &Token{}
	var clientName, createdBy, expiresAt, redeemedAt, redeemedBy, createdAt sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at
		FROM signer_tokens WHERE id = ?`, id).
		Scan(&token.ID, &token.PolicyID, &token.KeyID, &clientName, &createdBy, &expiresAt, &redeemedAt, &redeemedBy, &createdAt)
	if err == sql.ErrNoRows {
		return nil, ErrTokenNotFound
	}
	if err != nil {
		return nil, err
	}

	if clientName.Valid {
		token.ClientName = clientName.String
	}
	if createdBy.Valid {
		token.CreatedBy = createdBy.String
	}
	if expiresAt.Valid {
		t := parseTime(expiresAt.String)
		token.ExpiresAt = &t
	}
	if redeemedAt.Valid {
		t := parseTime(redeemedAt.String)
		token.RedeemedAt = &t
	}
	if redeemedBy.Valid {
		token.RedeemedBy = redeemedBy.String
	}
	if createdAt.Valid {
		token.CreatedAt = parseTime(createdAt.String)
	}

	return token, nil
}

func (ss *SQLiteStorage) ListTokens(ctx context.Context, keyID string) ([]*Token, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at
		FROM signer_tokens WHERE key_id = ? ORDER BY created_at DESC`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []*Token
	for rows.Next() {
		token := &Token{}
		var clientName, createdBy, expiresAt, redeemedAt, redeemedBy, createdAt sql.NullString

		if err := rows.Scan(&token.ID, &token.PolicyID, &token.KeyID, &clientName, &createdBy, &expiresAt, &redeemedAt, &redeemedBy, &createdAt); err != nil {
			return nil, err
		}

		if clientName.Valid {
			token.ClientName = clientName.String
		}
		if createdBy.Valid {
			token.CreatedBy = createdBy.String
		}
		if expiresAt.Valid {
			t := parseTime(expiresAt.String)
			token.ExpiresAt = &t
		}
		if redeemedAt.Valid {
			t := parseTime(redeemedAt.String)
			token.RedeemedAt = &t
		}
		if redeemedBy.Valid {
			token.RedeemedBy = redeemedBy.String
		}
		if createdAt.Valid {
			token.CreatedAt = parseTime(createdAt.String)
		}

		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

func (ss *SQLiteStorage) RedeemToken(ctx context.Context, tokenID, redeemerPubkey string) (*Token, error) {
	token, err := ss.GetToken(ctx, tokenID)
	if err != nil {
		return nil, err
	}

	if token.RedeemedAt != nil {
		return nil, ErrTokenRedeemed
	}

	if token.ExpiresAt != nil && time.Now().After(*token.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	now := time.Now()
	_, err = ss.db.ExecContext(ctx, `
		UPDATE signer_tokens SET redeemed_at = ?, redeemed_by = ? WHERE id = ?`,
		formatTime(now), redeemerPubkey, tokenID)
	if err != nil {
		return nil, err
	}

	token.RedeemedAt = &now
	token.RedeemedBy = redeemerPubkey
	return token, nil
}

func (ss *SQLiteStorage) DeleteToken(ctx context.Context, id string) error {
	result, err := ss.db.ExecContext(ctx, `DELETE FROM signer_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrTokenNotFound
	}
	return nil
}

// Bunker secret management

func (ss *SQLiteStorage) CreateBunkerSecret(ctx context.Context, secret *BunkerSecret) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_bunker_secrets (id, key_pubkey, secret, expires_at, created_at, used_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		secret.ID, secret.KeyPubkey, secret.Secret, formatTime(secret.ExpiresAt), formatTime(secret.CreatedAt), nullTimeStr(secret.UsedAt))
	return err
}

func (ss *SQLiteStorage) ValidateBunkerSecret(ctx context.Context, keyPubkey, secret string) (*BunkerSecret, error) {
	bs := &BunkerSecret{}
	var expiresAt, createdAt, usedAt sql.NullString

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, key_pubkey, secret, expires_at, created_at, used_at
		FROM signer_bunker_secrets WHERE key_pubkey = ? AND secret = ?`, keyPubkey, secret).
		Scan(&bs.ID, &bs.KeyPubkey, &bs.Secret, &expiresAt, &createdAt, &usedAt)
	if err == sql.ErrNoRows {
		return nil, ErrBunkerSecretInvalid
	}
	if err != nil {
		return nil, err
	}

	if expiresAt.Valid {
		bs.ExpiresAt = parseTime(expiresAt.String)
	}
	if createdAt.Valid {
		bs.CreatedAt = parseTime(createdAt.String)
	}
	if usedAt.Valid {
		t := parseTime(usedAt.String)
		bs.UsedAt = &t
	}

	// Check if expired
	if time.Now().After(bs.ExpiresAt) {
		return nil, ErrBunkerSecretInvalid
	}

	// Check if already used
	if bs.UsedAt != nil {
		return nil, ErrBunkerSecretInvalid
	}

	// Mark as used
	now := time.Now()
	res, err := ss.db.ExecContext(ctx, `UPDATE signer_bunker_secrets SET used_at = ? WHERE id = ? AND used_at IS NULL`, formatTime(now), bs.ID)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrBunkerSecretInvalid
	}
	bs.UsedAt = &now

	return bs, nil
}

func (ss *SQLiteStorage) DeleteBunkerSecret(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE id = ?`, id)
	return err
}

func (ss *SQLiteStorage) CapUnusedBunkerSecrets(ctx context.Context, maxAge time.Duration) (int64, error) {
	rows, err := ss.db.QueryContext(ctx, `SELECT id, created_at, expires_at FROM signer_bunker_secrets WHERE used_at IS NULL`)
	if err != nil {
		return 0, err
	}
	type cap struct {
		id    string
		limit time.Time
	}
	var caps []cap
	for rows.Next() {
		var id string
		var created, expires sql.NullString
		if err := rows.Scan(&id, &created, &expires); err != nil {
			rows.Close()
			return 0, err
		}
		if limit := parseTime(created.String).Add(maxAge); parseTime(expires.String).After(limit) {
			caps = append(caps, cap{id, limit})
		}
	}
	rows.Close()
	var n int64
	for _, c := range caps {
		if _, err := ss.db.ExecContext(ctx, `UPDATE signer_bunker_secrets SET expires_at = ? WHERE id = ?`, formatTime(c.limit), c.id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (ss *SQLiteStorage) DeleteUnusedBunkerSecrets(ctx context.Context, keyPubkey string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE key_pubkey = ? AND used_at IS NULL`, keyPubkey)
	return err
}

func (ss *SQLiteStorage) CleanExpiredBunkerSecrets(ctx context.Context) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE expires_at < ?`, formatTime(time.Now()))
	return err
}

// More user management

func (ss *SQLiteStorage) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	user := &User{}
	var userEmail, mfaSecret, lockedUntil, lastLoginAt, lastLoginIP, backupCodes, createdAt sql.NullString
	var mfaEnabled, failedAttempts, backupCodesUsed int

	err := ss.db.QueryRowContext(ctx, `
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, backup_codes, backup_codes_used,
		       failed_login_attempts, locked_until, created_at, last_login_at, last_login_ip
		FROM signer_web_accounts WHERE email = ?`, email).
		Scan(&user.ID, &user.Username, &userEmail, &user.PasswordHash, &mfaEnabled, &mfaSecret, &backupCodes, &backupCodesUsed,
			&failedAttempts, &lockedUntil, &createdAt, &lastLoginAt, &lastLoginIP)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	if userEmail.Valid {
		user.Email = userEmail.String
	}
	user.MFAEnabled = mfaEnabled != 0
	if mfaSecret.Valid {
		user.MFASecret = OpenSecret(ss.secrets, SecretMFA, user.ID, mfaSecret.String)
	}
	if backupCodes.Valid {
		json.Unmarshal([]byte(backupCodes.String), &user.BackupCodes)
	}
	user.BackupCodesUsed = backupCodesUsed
	user.FailedLoginAttempts = failedAttempts
	if lockedUntil.Valid {
		t := parseTime(lockedUntil.String)
		user.LockedUntil = &t
	}
	if createdAt.Valid {
		user.CreatedAt = parseTime(createdAt.String)
	}
	if lastLoginAt.Valid {
		t := parseTime(lastLoginAt.String)
		user.LastLoginAt = &t
	}
	if lastLoginIP.Valid {
		user.LastLoginIP = lastLoginIP.String
	}

	return user, nil
}

func (ss *SQLiteStorage) GetUserByPubkey(ctx context.Context, pubkey string) (*User, error) {
	// SQLite version doesn't have pubkey column - return not found
	return nil, ErrUserNotFound
}

func (ss *SQLiteStorage) UnlockUser(ctx context.Context, userID string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET locked_until = NULL, failed_login_attempts = 0 WHERE id = ?`, userID)
	return err
}

func (ss *SQLiteStorage) UpdateUserSessionActivity(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET last_activity = ? WHERE id = ?`, formatTime(time.Now()), id)
	return err
}

func (ss *SQLiteStorage) UpdateUserSessionVaultToken(ctx context.Context, id, vaultToken string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token = ?, vault_token_dead_at = NULL, vault_token_lease_end = NULL WHERE id = ?`, nullStr(SealSecret(ss.secrets, SecretWebSession, id, vaultToken)), id)
	return err
}

func (ss *SQLiteStorage) SetUserSessionVaultLeaseEnd(ctx context.Context, id, vaultToken string, end time.Time) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token_lease_end = ? WHERE id = ? AND vault_token = ?`, formatTime(end), id, ss.storedVaultToken(ctx, id, vaultToken))
	return err
}

func (ss *SQLiteStorage) MarkUserSessionVaultDead(ctx context.Context, id, vaultToken string) error {
	_, err := ss.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token_dead_at = ? WHERE id = ? AND vault_token = ?`, formatTime(time.Now()), id, ss.storedVaultToken(ctx, id, vaultToken))
	return err
}

func (ss *SQLiteStorage) CleanExpiredUserSessions(ctx context.Context) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE expires_at < ?`, formatTime(time.Now()))
	return err
}

// Platform user (not used in SQLite mode but needed for interface)

func (ss *SQLiteStorage) EnsurePlatformUser(ctx context.Context, pubkey string) error {
	// No-op for SQLite - platform users table is not used in standalone mode
	return nil
}

func (ss *SQLiteStorage) RemovePlatformUser(ctx context.Context, pubkey string) error {
	// No-op for SQLite - platform users table is not used in standalone mode
	return nil
}

func (ss *SQLiteStorage) DeriveUserPubkey(ctx context.Context, userID string) (string, error) {
	// For SQLite/self-hosted mode: use a fixed seed - this is deterministic
	testSeed := "0000000000000000000000000000000000000000000000000000000000000000"
	return derivePubkeyFromSeed(testSeed, userID)
}

func (ss *SQLiteStorage) ListPlatformUsers(ctx context.Context, limit, offset int) ([]*PlatformUser, int, error) {
	// Not available in SQLite mode
	return nil, 0, nil
}

func (ss *SQLiteStorage) GetPlatformUserAccess(ctx context.Context, pubkey string) (*PlatformUser, error) {
	// Not available in SQLite mode
	return nil, fmt.Errorf("platform not available in SQLite storage")
}

func (ss *SQLiteStorage) GrantServiceAccess(ctx context.Context, pubkey, serviceSlug string) error {
	// No-op for SQLite
	return nil
}

func (ss *SQLiteStorage) RevokeServiceAccess(ctx context.Context, pubkey, serviceSlug string) error {
	// No-op for SQLite
	return nil
}

func (ss *SQLiteStorage) ListServices(ctx context.Context) ([]*Service, error) {
	// Not available in SQLite mode
	return nil, nil
}

// App consent management (SQLiteStorage implementation).

func (ss *SQLiteStorage) RecordAppConsent(ctx context.Context, userID, appID, appName string) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_app_consents (user_id, app_id, app_name, approved_at)
		VALUES (?, ?, ?, datetime('now'))
		ON CONFLICT(user_id, app_id) DO UPDATE
			SET app_name = excluded.app_name, approved_at = datetime('now')`,
		userID, appID, appName)
	return err
}

func (ss *SQLiteStorage) HasAppConsent(ctx context.Context, userID, appID string) (bool, error) {
	var count int
	err := ss.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM signer_app_consents WHERE user_id = ? AND app_id = ?`,
		userID, appID).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (ss *SQLiteStorage) ListAppConsents(ctx context.Context, userID string) ([]*AppConsent, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT user_id, app_id, COALESCE(app_name, ''), approved_at
		FROM signer_app_consents WHERE user_id = ? ORDER BY approved_at DESC`,
		userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AppConsent
	for rows.Next() {
		c := &AppConsent{}
		var approvedAt string
		if err := rows.Scan(&c.UserID, &c.AppID, &c.AppName, &approvedAt); err != nil {
			return nil, err
		}
		c.ApprovedAt = parseTime(approvedAt)
		result = append(result, c)
	}
	return result, rows.Err()
}

func (ss *SQLiteStorage) RevokeAppConsent(ctx context.Context, userID, appID string) error {
	result, err := ss.db.ExecContext(ctx,
		`DELETE FROM signer_app_consents WHERE user_id = ? AND app_id = ?`, userID, appID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConsentNotFound
	}
	return nil
}

func (ss *SQLiteStorage) RevokeAllAppConsents(ctx context.Context, userID string) error {
	_, err := ss.db.ExecContext(ctx,
		`DELETE FROM signer_app_consents WHERE user_id = ?`, userID)
	return err
}

// ---- Passkey / WebAuthn SQLite stubs ----
// WebAuthn passkeys require Postgres in production. These stubs satisfy the
// interface for SQLite (dev/test) but return ErrSessionNotFound / ErrUserNotFound.

func (ss *SQLiteStorage) CreatePasskeyCredential(ctx context.Context, cred *PasskeyCredential) error {
	return fmt.Errorf("passkey credentials require postgres storage")
}

func (ss *SQLiteStorage) GetPasskeyCredentialByCredentialID(ctx context.Context, credentialID []byte) (*PasskeyCredential, error) {
	return nil, ErrUserNotFound
}

func (ss *SQLiteStorage) ListPasskeyCredentials(ctx context.Context, userID string) ([]*PasskeyCredential, error) {
	return nil, nil
}

func (ss *SQLiteStorage) UpdatePasskeyCredentialUsage(ctx context.Context, credentialID []byte, signCount uint32) error {
	return fmt.Errorf("passkey credentials require postgres storage")
}

func (ss *SQLiteStorage) DeletePasskeyCredential(ctx context.Context, id string) error {
	return fmt.Errorf("passkey credentials require postgres storage")
}

func (ss *SQLiteStorage) CreateWebAuthnSession(ctx context.Context, session *WebAuthnSession) error {
	return fmt.Errorf("webauthn sessions require postgres storage")
}

func (ss *SQLiteStorage) GetWebAuthnSession(ctx context.Context, id string) (*WebAuthnSession, error) {
	return nil, ErrSessionNotFound
}

func (ss *SQLiteStorage) DeleteWebAuthnSession(ctx context.Context, id string) error {
	return nil
}

// ---- Recovery challenge SQLite stubs ----
// Recovery challenges require Postgres in production, matching the other
// short-lived ceremony state above. The stubs fail closed: CreateRecoveryChallenge
// errors rather than silently succeeding, and ConsumeRecoveryChallenge always
// reports not-found, so a SQLite deployment cannot accidentally accept a proof it
// never issued.

func (ss *SQLiteStorage) CreateRecoveryChallenge(ctx context.Context, c *RecoveryChallenge) error {
	return fmt.Errorf("recovery challenges require postgres storage")
}

func (ss *SQLiteStorage) ConsumeRecoveryChallenge(ctx context.Context, id string) (*RecoveryChallenge, error) {
	return nil, ErrChallengeNotFound
}

func (ss *SQLiteStorage) DeleteExpiredRecoveryChallenges(ctx context.Context) (int, error) {
	return 0, nil
}

// ---- Lightning key SQLite stubs ----
// Lightning key storage requires Postgres in production. These stubs satisfy
// the interface for SQLite (dev/test).

func (ss *SQLiteStorage) CreateLightningKey(ctx context.Context, key *LightningKey) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_lightning_keys (id, user_id, linking_key, name, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		key.ID, key.UserID, key.LinkingKey, nullStr(key.Name), formatTime(key.CreatedAt.UTC()))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrLightningKeyExists
		}
		return fmt.Errorf("create lightning key: %w", err)
	}
	return nil
}

func scanSQLiteLightningKey(scan func(...any) error) (*LightningKey, error) {
	k := &LightningKey{}
	var name, lastUsed, confirmed sql.NullString
	var created string
	if err := scan(&k.ID, &k.UserID, &k.LinkingKey, &name, &created, &lastUsed, &confirmed); err != nil {
		return nil, err
	}
	k.Name, k.CreatedAt = name.String, parseTime(created)
	if lastUsed.Valid && lastUsed.String != "" {
		t := parseTime(lastUsed.String)
		k.LastUsedAt = &t
	}
	if confirmed.Valid && confirmed.String != "" {
		t := parseTime(confirmed.String)
		k.ConfirmedAt = &t
	}
	return k, nil
}

func (ss *SQLiteStorage) GetLightningKeyByLinkingKey(ctx context.Context, linkingKey string) (*LightningKey, error) {
	k, err := scanSQLiteLightningKey(ss.db.QueryRowContext(ctx, `
		SELECT id, user_id, linking_key, name, created_at, last_used_at, confirmed_at
		FROM signer_lightning_keys WHERE linking_key = ?`, linkingKey).Scan)
	if err == sql.ErrNoRows {
		return nil, ErrLightningKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get lightning key: %w", err)
	}
	return k, nil
}

func (ss *SQLiteStorage) ListLightningKeys(ctx context.Context, userID string) ([]*LightningKey, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT id, user_id, linking_key, name, created_at, last_used_at, confirmed_at
		FROM signer_lightning_keys WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list lightning keys: %w", err)
	}
	defer rows.Close()
	var result []*LightningKey
	for rows.Next() {
		k, err := scanSQLiteLightningKey(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("scan lightning key: %w", err)
		}
		result = append(result, k)
	}
	return result, rows.Err()
}

func (ss *SQLiteStorage) UpdateLightningKeyLastUsed(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx,
		`UPDATE signer_lightning_keys SET last_used_at = ? WHERE id = ?`, formatTime(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("update lightning key last_used_at: %w", err)
	}
	return nil
}

// ConfirmLightningKey records the first confirmation only; confirming again
// leaves the original time.
func (ss *SQLiteStorage) ConfirmLightningKey(ctx context.Context, id string) error {
	res, err := ss.db.ExecContext(ctx,
		`UPDATE signer_lightning_keys SET confirmed_at = COALESCE(confirmed_at, ?) WHERE id = ?`,
		formatTime(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("confirm lightning key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLightningKeyNotFound
	}
	return nil
}

func (ss *SQLiteStorage) DeleteLightningKey(ctx context.Context, id string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_lightning_keys WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete lightning key: %w", err)
	}
	return nil
}

func (ss *SQLiteStorage) RecordRetainedDeletion(ctx context.Context, userID, object, reason string) error {
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_account_deletion_retained (user_id, object, reason)
		VALUES (?, ?, ?)
		ON CONFLICT (user_id, object) DO UPDATE SET reason = excluded.reason, last_attempt_at = CURRENT_TIMESTAMP`,
		userID, object, reason)
	return err
}

func (ss *SQLiteStorage) ListRetainedDeletions(ctx context.Context) ([]*RetainedDeletion, error) {
	rows, err := ss.db.QueryContext(ctx, `
		SELECT user_id, object, reason, first_failed_at, last_attempt_at
		FROM signer_account_deletion_retained ORDER BY first_failed_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RetainedDeletion
	for rows.Next() {
		r := &RetainedDeletion{}
		if err := rows.Scan(&r.UserID, &r.Object, &r.Reason, &r.FirstFailedAt, &r.LastAttemptAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (ss *SQLiteStorage) ClearRetainedDeletion(ctx context.Context, userID, object string) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_account_deletion_retained WHERE user_id = ? AND object = ?`, userID, object)
	return err
}

// ---- LNURL-auth challenges ----
//
// Times are compared with datetime() on both sides, so the stored RFC 3339
// text compares correctly whatever its zone.

func (ss *SQLiteStorage) CreateLightningChallenge(ctx context.Context, c *LightningChallenge) error {
	status := c.Status
	if status == "" {
		status = "pending"
	}
	_, err := ss.db.ExecContext(ctx, `
		INSERT INTO signer_lightning_challenges (k1, session_id, status, user_id, bound_user_id, is_link, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.K1, c.SessionID, status, nullStr(c.UserID), nullStr(c.BoundUserID), c.IsLink,
		formatTime(c.ExpiresAt.UTC()), formatTime(c.CreatedAt.UTC()))
	return err
}

func (ss *SQLiteStorage) getLightningChallenge(ctx context.Context, where string, arg string) (*LightningChallenge, error) {
	c := &LightningChallenge{}
	var userID, bound, linkingKey sql.NullString
	var expires, created string
	err := ss.db.QueryRowContext(ctx, `
		SELECT k1, session_id, status, user_id, bound_user_id, is_link, linking_key, expires_at, created_at
		FROM signer_lightning_challenges WHERE `+where+` = ? AND datetime(expires_at) > datetime('now')`, arg).
		Scan(&c.K1, &c.SessionID, &c.Status, &userID, &bound, &c.IsLink, &linkingKey, &expires, &created)
	if err == sql.ErrNoRows {
		return nil, ErrLightningChallengeNotFound
	}
	if err != nil {
		return nil, err
	}
	c.UserID, c.BoundUserID, c.LinkingKey = userID.String, bound.String, linkingKey.String
	c.ExpiresAt, c.CreatedAt = parseTime(expires), parseTime(created)
	return c, nil
}

func (ss *SQLiteStorage) GetLightningChallenge(ctx context.Context, k1 string) (*LightningChallenge, error) {
	return ss.getLightningChallenge(ctx, "k1", k1)
}

func (ss *SQLiteStorage) GetLightningChallengeBySession(ctx context.Context, sessionID string) (*LightningChallenge, error) {
	return ss.getLightningChallenge(ctx, "session_id", sessionID)
}

func (ss *SQLiteStorage) AuthenticateLightningChallenge(ctx context.Context, k1, userID, linkingKey string) error {
	res, err := ss.db.ExecContext(ctx, `
		UPDATE signer_lightning_challenges SET status = 'authenticated', user_id = ?, linking_key = ?
		WHERE k1 = ? AND status = 'pending' AND datetime(expires_at) > datetime('now')`, userID, nullStr(linkingKey), k1)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLightningChallengeNotFound
	}
	return nil
}

func (ss *SQLiteStorage) ConsumeLightningChallenge(ctx context.Context, sessionID string) (string, error) {
	var userID sql.NullString
	err := ss.db.QueryRowContext(ctx, `
		DELETE FROM signer_lightning_challenges
		WHERE session_id = ? AND status = 'authenticated' AND datetime(expires_at) > datetime('now')
		RETURNING user_id`, sessionID).Scan(&userID)
	if err == sql.ErrNoRows {
		return "", ErrLightningChallengeNotFound
	}
	return userID.String, err
}

func (ss *SQLiteStorage) CleanExpiredLightningChallenges(ctx context.Context) error {
	_, err := ss.db.ExecContext(ctx, `DELETE FROM signer_lightning_challenges WHERE datetime(expires_at) <= datetime('now')`)
	return err
}

// CompleteFrostMigration: see the Storage interface. The key row is updated
// first, conditionally on key_type = local. SQLite has no row locks: under WAL
// the first write in a transaction takes the database-wide write lock, so two
// migrations of one key serialize there and the second finds 0 rows.
func (ss *SQLiteStorage) CompleteFrostMigration(ctx context.Context, share *FrostUserShare) error {
	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now

	tx, err := ss.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE signer_keys SET key_type = ?, encrypted_nsec = '', encryption_method = 'vault', encrypted_nsec_prev = NULL
		WHERE id = ? AND key_type = ?`,
		KeyTypeFrostUser, share.KeyID, KeyTypeLocal)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var one int
		switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM signer_keys WHERE id = ?`, share.KeyID).Scan(&one); {
		case err == sql.ErrNoRows:
			return ErrKeyNotFound
		case err != nil:
			return err
		}
		return ErrFrostMigrationConflict
	}

	var one int
	switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM signer_frost_user_shares WHERE key_id = ?`, share.KeyID).Scan(&one); {
	case err == nil:
		return ErrFrostMigrationConflict
	case err != sql.ErrNoRows:
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO signer_frost_user_shares
			(id, key_id, owner_id, share_index, encrypted_share, verification_share,
			 threshold, total_shares, rotation_generation, created_at, updated_at,
			 encrypted_user_share_at_dkg, user_verification_share)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		share.ID, share.KeyID, share.OwnerID, share.ShareIndex,
		share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		formatTime(share.CreatedAt), formatTime(share.UpdatedAt),
		share.EncryptedUserShareAtDkg, nullStr(share.UserVerificationShareHex)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrFrostUserShareExists
		}
		return err
	}
	return tx.Commit()
}
