package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"github.com/lib/pq"
	"github.com/nbd-wtf/go-nostr"
)

// PostgresStorage implements Storage interface using PostgreSQL
type PostgresStorage struct {
	db *sql.DB

	secrets *crypto.Encryptor // opens sealed secrets; see SetEncryptor
}

// NewPostgresStorage creates a new PostgreSQL storage backend
func NewPostgresStorage(dsn string) (*PostgresStorage, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Test connection
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Configure connection pool
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	ps := &PostgresStorage{db: db}

	// Run migrations
	if err := ps.migrate(); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	// Backfill platform users for existing web accounts
	if err := ps.backfillPlatformUsers(context.Background()); err != nil {
		slog.Warn("failed to backfill platform users", "error", err)
		// Non-fatal - continue anyway
	}

	return ps, nil
}

// migrate runs database migrations
// Table names are prefixed with 'signer_' to avoid conflicts with the cloistr platform schema
func (ps *PostgresStorage) migrate() error {
	schema := `
	-- Created first: signer_keys.owner_id references it.
	CREATE TABLE IF NOT EXISTS signer_web_accounts (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE,
		pubkey TEXT,
		role TEXT NOT NULL DEFAULT 'user',
		password_hash TEXT NOT NULL,
		mfa_secret TEXT,
		mfa_enabled BOOLEAN DEFAULT FALSE,
		backup_codes TEXT[] DEFAULT '{}',
		backup_codes_used INTEGER DEFAULT 0,
		failed_login_attempts INTEGER DEFAULT 0,
		locked_until TIMESTAMPTZ,
		last_login_at TIMESTAMPTZ,
		last_login_ip TEXT,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	CREATE INDEX IF NOT EXISTS idx_signer_web_accounts_username ON signer_web_accounts(username);
	CREATE INDEX IF NOT EXISTS idx_signer_web_accounts_email ON signer_web_accounts(email);
	CREATE INDEX IF NOT EXISTS idx_signer_web_accounts_pubkey ON signer_web_accounts(pubkey);

	CREATE TABLE IF NOT EXISTS signer_keys (
		id TEXT PRIMARY KEY,
		name TEXT,
		pubkey TEXT UNIQUE NOT NULL,
		encrypted_nsec TEXT NOT NULL,
		require_approval BOOLEAN NOT NULL DEFAULT FALSE,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		created_by TEXT
	);

	-- Add require_approval column if it doesn't exist (migration)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS require_approval BOOLEAN NOT NULL DEFAULT FALSE;

	-- Add relays column if it doesn't exist (migration for per-key relay config)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS relays TEXT[] DEFAULT '{}';

	-- Add proxy key columns (Phase 12 - Signer Chaining)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS key_type TEXT NOT NULL DEFAULT 'local';
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS bunker_uri TEXT DEFAULT '';
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS upstream_pubkey TEXT DEFAULT '';

	-- Make encrypted_nsec nullable for proxy keys
	ALTER TABLE signer_keys ALTER COLUMN encrypted_nsec DROP NOT NULL;

	-- Add owner_id for multi-user key isolation (SECURITY FIX)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS owner_id TEXT REFERENCES signer_web_accounts(id) ON DELETE CASCADE;
	CREATE INDEX IF NOT EXISTS idx_signer_keys_owner ON signer_keys(owner_id);

	-- Add encryption_method to track local vs vault encryption (Phase: Vault Integration)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS encryption_method TEXT DEFAULT 'local';

	-- Add disposable_mode column for privacy guardrails (Phase: Privacy Architecture §3.5)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS disposable_mode BOOLEAN NOT NULL DEFAULT FALSE;

	-- Add cover_traffic column for presence-masking decoys (Phase: Privacy Architecture §3.11)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS cover_traffic BOOLEAN NOT NULL DEFAULT FALSE;

	-- Add tor_egress column for per-key Tor routing (Phase: Privacy Architecture §3.10)
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS tor_egress BOOLEAN NOT NULL DEFAULT FALSE;

	-- The account's identity key, as an attribute rather than an inference.
	-- Previously this was "the key whose name happens to be 'Primary'", so
	-- renaming a key silently moved both the platform identity and the nsec
	-- recovery anchor, and two keys could claim it at once.
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS is_primary BOOLEAN NOT NULL DEFAULT FALSE;

	-- The ciphertext a key held before its last login re-wrap (pbk: -> pbk2:),
	-- kept so an unreadable replacement never costs the only readable copy.
	-- Cleared whenever the wrapping secret changes (UpdateKeyEncryption).
	ALTER TABLE signer_keys ADD COLUMN IF NOT EXISTS encrypted_nsec_prev TEXT;

	-- At most one primary per owner. Partial, so the many non-primary keys do
	-- not collide with each other on a plain UNIQUE.
	CREATE UNIQUE INDEX IF NOT EXISTS idx_signer_keys_one_primary
		ON signer_keys(owner_id) WHERE is_primary;

	-- Backfill, preserving exactly what resolveSigningPubkey used to compute:
	-- the key named 'Primary', else the owner's oldest key. Runs only for
	-- owners that have no primary yet, so it is idempotent and never overrides
	-- a choice the user has since made.
	WITH ranked AS (
		SELECT id, owner_id,
		       ROW_NUMBER() OVER (
		           PARTITION BY owner_id
		           ORDER BY (name = 'Primary') DESC, created_at ASC
		       ) AS rn
		FROM signer_keys
		WHERE owner_id IS NOT NULL
		  AND owner_id NOT IN (SELECT owner_id FROM signer_keys WHERE is_primary AND owner_id IS NOT NULL)
	)
	UPDATE signer_keys k SET is_primary = TRUE
	FROM ranked r WHERE k.id = r.id AND r.rn = 1;

	CREATE INDEX IF NOT EXISTS idx_signer_keys_pubkey ON signer_keys(pubkey);
	CREATE INDEX IF NOT EXISTS idx_signer_keys_name ON signer_keys(name);

	CREATE TABLE IF NOT EXISTS signer_permissions (
		key_id TEXT NOT NULL,
		user_pubkey TEXT NOT NULL,
		methods TEXT[] NOT NULL DEFAULT '{}',
		allowed_kinds INTEGER[] DEFAULT '{}',
		expires_at TIMESTAMPTZ,
		policy_id TEXT,
		require_approval BOOLEAN,
		PRIMARY KEY (key_id, user_pubkey)
	);

	-- Add require_approval column if it doesn't exist (migration)
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS require_approval BOOLEAN;

	-- Add app metadata columns (migration for grouped apps UI)
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS app_name TEXT;
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS app_url TEXT;
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS app_image TEXT;
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

	-- Add custom_name column for user-defined session labels
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS custom_name TEXT;

	-- Add delegate_pubkey column for tracking original requester in proxy chains (Phase 12)
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS delegate_pubkey TEXT;

	-- Grant takeover audit: when a new client connects to a role key, the old
	-- grant is displaced (not deleted). revoked_at records the moment, revoked_by
	-- records who displaced it. A natural expiry has revoked_at NULL and
	-- expires_at in the past; a displacement has both filled.
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS revoked_by TEXT;

	CREATE INDEX IF NOT EXISTS idx_signer_permissions_key_id ON signer_permissions(key_id);

	-- Grants per key (see storage.Key.SingleGrant). A user key holds one grant
	-- per signed-in app; only a single_grant key (the fleet's role keys) keeps
	-- one live grant per slot. signer_permissions.single_grant copies the key's
	-- flag (which never changes) so the unique index below can cover it.
	--
	-- The backfill runs ONCE, in the startup that adds the column: this schema
	-- runs on every start, and re-running it would re-flag keys and re-extend
	-- expiries. The advisory lock makes a second replica starting at the same
	-- moment wait, then see the column and skip.
	DO $$
	BEGIN
		PERFORM pg_advisory_xact_lock(hashtextextended('signer-migrate-single-grant', 0));
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_schema = current_schema() AND table_name = 'signer_keys' AND column_name = 'single_grant') THEN
			ALTER TABLE signer_keys ADD COLUMN single_grant BOOLEAN NOT NULL DEFAULT FALSE;
			ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS single_grant BOOLEAN NOT NULL DEFAULT FALSE;
			ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS sliding_expiry BOOLEAN NOT NULL DEFAULT FALSE;
			-- The fleet account's existing keys keep the one-grant rule.
			UPDATE signer_keys SET single_grant = TRUE
			WHERE owner_id IN (SELECT id FROM signer_web_accounts WHERE username = 'arbiter-fleet');
			-- A grant naming no key keeps the old rule too.
			UPDATE signer_permissions p SET single_grant = NOT EXISTS (
				SELECT 1 FROM signer_keys k WHERE k.pubkey = p.key_id AND NOT k.single_grant);
			-- Live user-key grants with no expiry get a full sliding 30 days, so
			-- nobody is signed out by the deploy.
			UPDATE signer_permissions SET expires_at = NOW() + INTERVAL '30 days', sliding_expiry = TRUE
			WHERE NOT single_grant AND revoked_at IS NULL AND expires_at IS NULL;
		END IF;
	END $$;

	-- Slotted grants: one active grant per (key_id, slot). Existing rows
	-- default to 'default'. Added before the cleanup below so the cleanup
	-- can partition on it.
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS slot TEXT NOT NULL DEFAULT 'default';

	-- Before creating the one-active-grant constraint, revoke all but the
	-- most recently used grant per (key, slot) (migration for existing data).
	-- This runs on every startup, so it MUST partition by slot: partitioning
	-- by key alone revoked the second slot's grant on every restart.
	WITH ranked AS (
		SELECT key_id, user_pubkey,
		       ROW_NUMBER() OVER (PARTITION BY key_id, slot ORDER BY COALESCE(last_used_at, created_at) DESC) as rn
		FROM signer_permissions WHERE revoked_at IS NULL AND single_grant
	)
	UPDATE signer_permissions SET revoked_at = NOW(), revoked_by = 'schema-migration'
	FROM ranked
	WHERE signer_permissions.key_id = ranked.key_id
	  AND signer_permissions.user_pubkey = ranked.user_pubkey
	  AND ranked.rn > 1;

	-- One active grant per (key_id, slot), enforced at the database level.
	-- The partial index covers only non-revoked rows, so displaced grants
	-- (revoked_at IS NOT NULL) do not count. The old per-key index is replaced.
	-- Single-grant keys only; the per-(key, slot) index before it covered every key.
	DROP INDEX IF EXISTS idx_one_active_grant_per_key;
	DROP INDEX IF EXISTS idx_one_active_grant_per_key_slot;
	CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_single_grant_per_key_slot
		ON signer_permissions(key_id, slot) WHERE revoked_at IS NULL AND single_grant;

	CREATE TABLE IF NOT EXISTS signer_sessions (
		id TEXT PRIMARY KEY,
		key_id TEXT NOT NULL,
		client_pubkey TEXT NOT NULL,
		permissions TEXT[] NOT NULL DEFAULT '{}',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMPTZ NOT NULL,
		UNIQUE (key_id, client_pubkey)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_sessions_key_client ON signer_sessions(key_id, client_pubkey);
	CREATE INDEX IF NOT EXISTS idx_signer_sessions_expires ON signer_sessions(expires_at);

	CREATE TABLE IF NOT EXISTS signer_policies (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT,
		expires_at TIMESTAMPTZ,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		created_by TEXT
	);

	CREATE TABLE IF NOT EXISTS signer_policy_rules (
		id TEXT PRIMARY KEY,
		policy_id TEXT NOT NULL REFERENCES signer_policies(id) ON DELETE CASCADE,
		method TEXT NOT NULL,
		allowed_kinds INTEGER[] DEFAULT '{}',
		max_usage INTEGER DEFAULT 0,
		current_usage INTEGER DEFAULT 0
	);

	CREATE INDEX IF NOT EXISTS idx_signer_policy_rules_policy ON signer_policy_rules(policy_id);

	CREATE TABLE IF NOT EXISTS signer_tokens (
		id TEXT PRIMARY KEY,
		policy_id TEXT NOT NULL,
		key_id TEXT NOT NULL,
		client_name TEXT,
		created_by TEXT,
		expires_at TIMESTAMPTZ,
		redeemed_at TIMESTAMPTZ,
		redeemed_by TEXT,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	CREATE INDEX IF NOT EXISTS idx_signer_tokens_key_id ON signer_tokens(key_id);

	CREATE TABLE IF NOT EXISTS signer_pending_requests (
		id TEXT PRIMARY KEY,
		key_pubkey TEXT NOT NULL,
		client_pubkey TEXT NOT NULL,
		method TEXT NOT NULL,
		params JSONB,
		event_kind INTEGER,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	CREATE INDEX IF NOT EXISTS idx_signer_pending_requests_key ON signer_pending_requests(key_pubkey);
	CREATE INDEX IF NOT EXISTS idx_signer_pending_requests_expires ON signer_pending_requests(expires_at);

	CREATE TABLE IF NOT EXISTS signer_web_sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		token_hash TEXT,
		user_agent TEXT,
		ip_address TEXT,
		remember_device BOOLEAN NOT NULL DEFAULT FALSE,
		last_activity TIMESTAMPTZ,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	-- Add remember_device and last_activity columns if they don't exist (migration)
	ALTER TABLE signer_web_sessions ADD COLUMN IF NOT EXISTS remember_device BOOLEAN NOT NULL DEFAULT FALSE;
	ALTER TABLE signer_web_sessions ADD COLUMN IF NOT EXISTS last_activity TIMESTAMPTZ;
	-- Add vault_token column for per-user Vault encryption (encrypted at rest)
	ALTER TABLE signer_web_sessions ADD COLUMN IF NOT EXISTS vault_token TEXT;
	ALTER TABLE signer_web_sessions ADD COLUMN IF NOT EXISTS vault_token_dead_at TIMESTAMPTZ;
	ALTER TABLE signer_web_sessions ADD COLUMN IF NOT EXISTS vault_token_lease_end TIMESTAMPTZ;
	-- When the user last signed out everywhere; every replica reads it.
	ALTER TABLE signer_web_accounts ADD COLUMN IF NOT EXISTS signed_out_at TIMESTAMPTZ;
	ALTER TABLE signer_web_accounts ADD COLUMN IF NOT EXISTS sessions_ended_at TIMESTAMPTZ;
	ALTER TABLE signer_web_accounts ADD COLUMN IF NOT EXISTS mfa_last_step BIGINT NOT NULL DEFAULT 0;
	-- The web sign-in a grant belongs to, and the page it was approved on.
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE signer_permissions ADD COLUMN IF NOT EXISTS approved_from TEXT NOT NULL DEFAULT '';

	-- P4d: vault_token on NIP-46 sessions (populated at web-UI connect
	-- time), required for FROST-key cosign dispatch. NULL for
	-- bunker-URI-initiated sessions where no web UI is involved.
	ALTER TABLE signer_sessions ADD COLUMN IF NOT EXISTS vault_token TEXT;

	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_user ON signer_web_sessions(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_expires ON signer_web_sessions(expires_at);
	CREATE INDEX IF NOT EXISTS idx_signer_web_sessions_user_expires ON signer_web_sessions(user_id, expires_at);

	CREATE TABLE IF NOT EXISTS signer_bunker_secrets (
		id TEXT PRIMARY KEY,
		key_pubkey TEXT NOT NULL,
		secret TEXT NOT NULL UNIQUE,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		used_at TIMESTAMPTZ
	);

	CREATE INDEX IF NOT EXISTS idx_signer_bunker_secrets_key_pubkey ON signer_bunker_secrets(key_pubkey);
	CREATE INDEX IF NOT EXISTS idx_signer_bunker_secrets_secret ON signer_bunker_secrets(secret);
	CREATE INDEX IF NOT EXISTS idx_signer_bunker_secrets_expires ON signer_bunker_secrets(expires_at);

	-- What outlives a deleted account: a keyed hash of each of its keys and the time, so
	-- that other apps end their sign-ins (SessionsEnded). Removed by itself.
	CREATE TABLE IF NOT EXISTS signer_ended_accounts (
		pubkey_hash TEXT PRIMARY KEY,
		ended_at BIGINT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS signer_settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	-- FROST threshold signing tables
	CREATE TABLE IF NOT EXISTS signer_frost_keys (
		id TEXT PRIMARY KEY,
		name TEXT,
		pubkey TEXT UNIQUE NOT NULL,
		threshold INTEGER NOT NULL,
		total_shares INTEGER NOT NULL,
		group_public_key BYTEA NOT NULL,
		verification_shares BYTEA NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		created_by TEXT,
		owner_id TEXT REFERENCES signer_web_accounts(id)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_frost_keys_pubkey ON signer_frost_keys(pubkey);

	-- Migration: Add owner_id column if it doesn't exist
	ALTER TABLE signer_frost_keys ADD COLUMN IF NOT EXISTS owner_id TEXT REFERENCES signer_web_accounts(id);

	CREATE TABLE IF NOT EXISTS signer_frost_shares (
		id TEXT PRIMARY KEY,
		frost_key_id TEXT NOT NULL REFERENCES signer_frost_keys(id) ON DELETE CASCADE,
		share_index INTEGER NOT NULL,
		encrypted_share BYTEA,
		holder_pubkey TEXT,
		holder_bunker_uri TEXT,
		is_local BOOLEAN NOT NULL DEFAULT TRUE,
		public_share BYTEA,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		UNIQUE(frost_key_id, share_index)
	);

	CREATE INDEX IF NOT EXISTS idx_signer_frost_shares_key ON signer_frost_shares(frost_key_id);

	-- FROST 2-of-N user-cosigner shares. One signer-held share per FROST-user Key.
	-- See docs/frost-2-of-n-design.md §3.1.
	CREATE TABLE IF NOT EXISTS signer_frost_user_shares (
		id                  TEXT PRIMARY KEY,
		key_id              TEXT NOT NULL UNIQUE REFERENCES signer_keys(id) ON DELETE CASCADE,
		owner_id            TEXT NOT NULL,
		share_index         INTEGER NOT NULL,
		encrypted_share     BYTEA NOT NULL,
		verification_share  BYTEA NOT NULL,
		threshold           INTEGER NOT NULL,
		total_shares        INTEGER NOT NULL,
		rotation_generation INTEGER NOT NULL DEFAULT 0,
		created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_signer_frost_user_shares_owner ON signer_frost_user_shares(owner_id);

	-- Recovery materials added in P3e-b. NULL on older rows; populated at
	-- finalize for keys created from this commit forward. See
	-- docs/frost-2-of-n-design.md §6.4.
	ALTER TABLE signer_frost_user_shares
		ADD COLUMN IF NOT EXISTS encrypted_user_share_at_dkg BYTEA;
	ALTER TABLE signer_frost_user_shares
		ADD COLUMN IF NOT EXISTS user_verification_share TEXT;

	-- App consent records for cross-subdomain SSO (unified-auth-design §5).
	-- app_id is the nostrconnect client pubkey from the nostrconnect:// URI.
	-- First-time connections require user consent; subsequent ones auto-approve.
	-- Account-deletion objects not yet deleted (e.g. a Vault transit key the
	-- signer may not delete yet). No FK: the account row is already gone.
	CREATE TABLE IF NOT EXISTS signer_account_deletion_retained (
		user_id         TEXT NOT NULL,
		object          TEXT NOT NULL,
		reason          TEXT NOT NULL DEFAULT '',
		first_failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		last_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		PRIMARY KEY (user_id, object)
	);

	CREATE TABLE IF NOT EXISTS signer_app_consents (
		user_id     TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		app_id      TEXT NOT NULL,
		app_name    TEXT,
		approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		PRIMARY KEY (user_id, app_id)
	);
	CREATE INDEX IF NOT EXISTS idx_signer_app_consents_user ON signer_app_consents(user_id);

	-- WebAuthn / passkey credential storage (IdP-foundation passkeys).
	-- All passkeys are issued under RPID "cloistr.xyz" so they are usable
	-- from every *.cloistr.xyz origin without re-registering.
	CREATE TABLE IF NOT EXISTS signer_passkey_credentials (
		id           TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		credential_id BYTEA NOT NULL UNIQUE,
		public_key   BYTEA NOT NULL,
		aaguid       BYTEA,
		sign_count   BIGINT NOT NULL DEFAULT 0,
		transport    TEXT[],
		name         TEXT,
		created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		last_used_at TIMESTAMPTZ
	);
	CREATE INDEX IF NOT EXISTS idx_signer_passkey_creds_user    ON signer_passkey_credentials(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_passkey_creds_credid  ON signer_passkey_credentials(credential_id);

	-- Temporary ceremony state for WebAuthn registration and discoverable login.
	-- Rows expire in 5 minutes; no background sweeper is required because we
	-- check expires_at on read and delete on use.
	CREATE TABLE IF NOT EXISTS signer_webauthn_sessions (
		id         TEXT PRIMARY KEY,
		user_id    TEXT,                        -- NULL for discoverable login sessions
		data       BYTEA NOT NULL,              -- gob-encoded webauthn.SessionData
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_signer_webauthn_sessions_user    ON signer_webauthn_sessions(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_webauthn_sessions_expires ON signer_webauthn_sessions(expires_at);

	-- Account-recovery challenges. The primary key IS the challenge value, so a
	-- caller cannot present one it was never issued. used_at makes consumption
	-- single-use; the row is kept after use (rather than deleted) so a replay is
	-- rejected rather than looking like an unknown nonce.
	CREATE TABLE IF NOT EXISTS signer_recovery_challenges (
		id         TEXT PRIMARY KEY,
		user_id    TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		used_at    TIMESTAMPTZ
	);
	CREATE INDEX IF NOT EXISTS idx_signer_recovery_challenges_user    ON signer_recovery_challenges(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_recovery_challenges_expires ON signer_recovery_challenges(expires_at);

	-- LNURL-auth (LUD-04) linking keys. One row per wallet↔user binding.
	-- linking_key is the 33-byte compressed secp256k1 pubkey hex derived by
	-- the wallet deterministically from this domain per LUD-04 §4.
	CREATE TABLE IF NOT EXISTS signer_lightning_keys (
		id           TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		linking_key  TEXT UNIQUE NOT NULL,
		name         TEXT,
		created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		last_used_at TIMESTAMPTZ
	);
	CREATE INDEX IF NOT EXISTS idx_signer_lightning_keys_user        ON signer_lightning_keys(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_lightning_keys_linking_key ON signer_lightning_keys(linking_key);

	-- In-flight LNURL-auth challenges. Stored here, not in a pod's memory: the
	-- challenge, the wallet callback and the status poll each reach whichever
	-- replica the load balancer picks.
	CREATE TABLE IF NOT EXISTS signer_lightning_challenges (
		k1            TEXT PRIMARY KEY,
		session_id    TEXT UNIQUE NOT NULL,
		status        TEXT NOT NULL DEFAULT 'pending',
		user_id       TEXT,
		bound_user_id TEXT,
		is_link       BOOLEAN NOT NULL DEFAULT FALSE,
		expires_at    TIMESTAMPTZ NOT NULL,
		created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_signer_lightning_challenges_expires ON signer_lightning_challenges(expires_at);

	-- Lightning login confirmation (link-mode login CSRF defence): a key is
	-- unconfirmed until its owner confirms, at a login, that the account it
	-- opens is theirs; the challenge records which key signed it.
	ALTER TABLE signer_lightning_keys       ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ;
	ALTER TABLE signer_lightning_challenges ADD COLUMN IF NOT EXISTS linking_key  TEXT;

	-- "Stay signed in" session seals: a sealed copy of a decrypted user key, so any
	-- replica can restore it after a deploy. sealed is opaque (internal/seal); it
	-- cannot be opened from the DB alone. Deleting the key or the account drops it.
	CREATE TABLE IF NOT EXISTS signer_session_seals (
		id         TEXT PRIMARY KEY,
		user_id    TEXT NOT NULL REFERENCES signer_web_accounts(id) ON DELETE CASCADE,
		key_id     TEXT NOT NULL REFERENCES signer_keys(id) ON DELETE CASCADE,
		pubkey     TEXT NOT NULL,
		session_id TEXT NOT NULL,
		mode       TEXT NOT NULL,
		sealed     BYTEA NOT NULL,
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		sliding    BOOLEAN NOT NULL DEFAULT FALSE,
		UNIQUE (session_id, key_id)
	);
	CREATE INDEX IF NOT EXISTS idx_signer_session_seals_user    ON signer_session_seals(user_id);
	CREATE INDEX IF NOT EXISTS idx_signer_session_seals_expires ON signer_session_seals(expires_at);
	`

	_, err := ps.db.Exec(schema)
	return err
}

// Key management

func (ps *PostgresStorage) CreateKey(ctx context.Context, key *Key) error {
	// Ensure the pubkey exists in the platform users table
	// The signer is a FREE service, so we just ensure the user exists
	if err := ps.EnsurePlatformUser(ctx, key.Pubkey); err != nil {
		// Log but don't fail - platform table might not exist in standalone mode
		// The signer should work independently of the platform
	}

	// Default to local key type if not specified
	keyType := key.KeyType
	if keyType == "" {
		keyType = KeyTypeLocal
	}

	// Default to local encryption method if not specified
	encryptionMethod := key.EncryptionMethod
	if encryptionMethod == "" {
		encryptionMethod = "local"
	}

	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_keys (id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, relays, created_at, created_by, owner_id, single_grant)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		key.ID, key.Name, key.Pubkey, keyType, nullString(key.EncryptedNsec), encryptionMethod, nullString(SealSecret(ps.secrets, SecretBunkerURI, key.ID, key.BunkerURI)),
		nullString(key.UpstreamPubkey), pq.Array(key.Relays), key.CreatedAt, key.CreatedBy, nullString(key.OwnerID), key.SingleGrant)
	if err != nil {
		if isDuplicateError(err) {
			return ErrKeyExists
		}
		return err
	}
	return nil
}

func (ps *PostgresStorage) GetKey(ctx context.Context, id string) (*Key, error) {
	key := &Key{}
	var encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerIDNull sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE id = $1`, id).
		Scan(&key.ID, &key.Name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&key.RequireApproval, &key.DisposableMode, &key.CoverTraffic, &key.TorEgress, pq.Array(&key.Relays), &key.CreatedAt, &key.CreatedBy, &ownerIDNull, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ps.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerIDNull.Valid {
		key.OwnerID = ownerIDNull.String
	}
	return key, nil
}

func (ps *PostgresStorage) GetKeyByPubkey(ctx context.Context, pubkey string) (*Key, error) {
	key := &Key{}
	var encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerIDNull sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE pubkey = $1`, pubkey).
		Scan(&key.ID, &key.Name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&key.RequireApproval, &key.DisposableMode, &key.CoverTraffic, &key.TorEgress, pq.Array(&key.Relays), &key.CreatedAt, &key.CreatedBy, &ownerIDNull, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ps.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerIDNull.Valid {
		key.OwnerID = ownerIDNull.String
	}
	return key, nil
}

func (ps *PostgresStorage) GetKeyByName(ctx context.Context, name string) (*Key, error) {
	key := &Key{}
	var encryptedNsec, encryptionMethod, bunkerURI, upstreamPubkey, ownerIDNull sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, encryption_method, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, is_primary, single_grant
		FROM signer_keys WHERE name = $1`, name).
		Scan(&key.ID, &key.Name, &key.Pubkey, &key.KeyType, &encryptedNsec, &encryptionMethod, &bunkerURI, &upstreamPubkey,
			&key.RequireApproval, &key.DisposableMode, &key.CoverTraffic, &key.TorEgress, pq.Array(&key.Relays), &key.CreatedAt, &key.CreatedBy, &ownerIDNull, &key.IsPrimary, &key.SingleGrant)
	if err == sql.ErrNoRows {
		return nil, ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	if encryptedNsec.Valid {
		key.EncryptedNsec = encryptedNsec.String
	}
	if encryptionMethod.Valid {
		key.EncryptionMethod = encryptionMethod.String
	}
	if bunkerURI.Valid {
		key.BunkerURI = OpenSecret(ps.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
	}
	if upstreamPubkey.Valid {
		key.UpstreamPubkey = upstreamPubkey.String
	}
	if ownerIDNull.Valid {
		key.OwnerID = ownerIDNull.String
	}
	return key, nil
}

func (ps *PostgresStorage) ListKeys(ctx context.Context, ownerID string) ([]*Key, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, encryption_method, is_primary, single_grant
		FROM signer_keys WHERE owner_id = $1 ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*Key
	for rows.Next() {
		key := &Key{}
		var encryptedNsec, bunkerURI, upstreamPubkey, ownerIDNull, encryptionMethod sql.NullString
		if err := rows.Scan(&key.ID, &key.Name, &key.Pubkey, &key.KeyType, &encryptedNsec, &bunkerURI, &upstreamPubkey,
			&key.RequireApproval, &key.DisposableMode, &key.CoverTraffic, &key.TorEgress, pq.Array(&key.Relays), &key.CreatedAt, &key.CreatedBy, &ownerIDNull, &encryptionMethod, &key.IsPrimary, &key.SingleGrant); err != nil {
			return nil, err
		}
		if encryptedNsec.Valid {
			key.EncryptedNsec = encryptedNsec.String
		}
		if bunkerURI.Valid {
			key.BunkerURI = OpenSecret(ps.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
		}
		if upstreamPubkey.Valid {
			key.UpstreamPubkey = upstreamPubkey.String
		}
		if ownerIDNull.Valid {
			key.OwnerID = ownerIDNull.String
		}
		if encryptionMethod.Valid {
			key.EncryptionMethod = encryptionMethod.String
		} else {
			key.EncryptionMethod = "local"
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (ps *PostgresStorage) ListAllKeys(ctx context.Context) ([]*Key, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, name, pubkey, key_type, encrypted_nsec, bunker_uri, upstream_pubkey, require_approval, disposable_mode, cover_traffic, tor_egress, relays, created_at, created_by, owner_id, encryption_method, is_primary, single_grant
		FROM signer_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*Key
	for rows.Next() {
		key := &Key{}
		var encryptedNsec, bunkerURI, upstreamPubkey, ownerIDNull, encryptionMethod sql.NullString
		if err := rows.Scan(&key.ID, &key.Name, &key.Pubkey, &key.KeyType, &encryptedNsec, &bunkerURI, &upstreamPubkey,
			&key.RequireApproval, &key.DisposableMode, &key.CoverTraffic, &key.TorEgress, pq.Array(&key.Relays), &key.CreatedAt, &key.CreatedBy, &ownerIDNull, &encryptionMethod, &key.IsPrimary, &key.SingleGrant); err != nil {
			return nil, err
		}
		if encryptedNsec.Valid {
			key.EncryptedNsec = encryptedNsec.String
		}
		if bunkerURI.Valid {
			key.BunkerURI = OpenSecret(ps.secrets, SecretBunkerURI, key.ID, bunkerURI.String)
		}
		if upstreamPubkey.Valid {
			key.UpstreamPubkey = upstreamPubkey.String
		}
		if ownerIDNull.Valid {
			key.OwnerID = ownerIDNull.String
		}
		if encryptionMethod.Valid {
			key.EncryptionMethod = encryptionMethod.String
		} else {
			key.EncryptionMethod = "local"
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (ps *PostgresStorage) UpdateKey(ctx context.Context, key *Key) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_keys SET name = $1, require_approval = $2, disposable_mode = $3, cover_traffic = $4, tor_egress = $5, relays = $6,
			key_type = $7, bunker_uri = $8, upstream_pubkey = $9
		WHERE id = $10`,
		key.Name, key.RequireApproval, key.DisposableMode, key.CoverTraffic, key.TorEgress, pq.Array(key.Relays),
		key.KeyType, nullString(SealSecret(ps.secrets, SecretBunkerURI, key.ID, key.BunkerURI)), nullString(key.UpstreamPubkey), key.ID)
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

// UpdateKeyEncryption updates only the encryption-related fields of a key (for migration)
func (ps *PostgresStorage) UpdateKeyEncryption(ctx context.Context, keyID, encryptedNsec, encryptionMethod string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_keys SET encrypted_nsec = $1, encryption_method = $2, encrypted_nsec_prev = NULL
		WHERE id = $3`,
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
func (ps *PostgresStorage) RewrapKeyCiphertext(ctx context.Context, keyID, expectedOld, newCiphertext, encryptionMethod string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_keys
		SET encrypted_nsec_prev = $1, encrypted_nsec = $2, encryption_method = $3
		WHERE id = $4 AND encrypted_nsec = $5`,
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
	switch err := ps.db.QueryRowContext(ctx, `SELECT 1 FROM signer_keys WHERE id = $1`, keyID).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return ErrKeyNotFound
	case err != nil:
		return err
	}
	return ErrCiphertextChanged
}

// GetKeyPrevCiphertext returns the ciphertext RewrapKeyCiphertext retained, or "".
func (ps *PostgresStorage) GetKeyPrevCiphertext(ctx context.Context, keyID string) (string, error) {
	var prev sql.NullString
	err := ps.db.QueryRowContext(ctx, `SELECT encrypted_nsec_prev FROM signer_keys WHERE id = $1`, keyID).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrKeyNotFound
	}
	if err != nil {
		return "", err
	}
	return prev.String, nil
}

func (ps *PostgresStorage) DeleteKey(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_keys WHERE id = $1`, id)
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
	// Also delete related permissions
	_, _ = ps.db.ExecContext(ctx, `DELETE FROM signer_permissions WHERE key_id = $1`, id)
	return nil
}

// SetPrimaryKey makes keyID the owner's identity key, atomically.
//
// Clearing runs before setting, in one transaction, because the partial unique
// index allows only one primary per owner -- doing it the other way round would
// collide with the outgoing primary. Ownership is checked in the UPDATE itself
// rather than with a prior read, so a caller cannot promote a key belonging to
// somebody else even if they guess its id.
func (ps *PostgresStorage) SetPrimaryKey(ctx context.Context, ownerID, keyID string) error {
	tx, err := ps.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE signer_keys SET is_primary = FALSE WHERE owner_id = $1 AND is_primary`, ownerID); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE signer_keys SET is_primary = TRUE WHERE id = $1 AND owner_id = $2`, keyID, ownerID)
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

// Permission management

func (ps *PostgresStorage) SetPermission(ctx context.Context, perm *Permission) error {
	return ps.setPermission(ctx, perm, true)
}

func (ps *PostgresStorage) SetPermissionIfSlotFree(ctx context.Context, perm *Permission) error {
	return ps.setPermission(ctx, perm, false)
}

// setPermission: with displaceLive false, only lapsed grants of other clients
// are displaced, and a live one makes the insert hit the one-live-grant-per-slot
// index, which is reported as ErrSlotOccupied. A concurrent winner is caught the
// same way: the index check waits for its transaction and then fails.
func (ps *PostgresStorage) setPermission(ctx context.Context, perm *Permission, displaceLive bool) error {
	if perm.Slot == "" {
		perm.Slot = SlotDefault
	}
	if err := ValidateSlot(perm.Slot); err != nil {
		return err
	}

	// Set created_at if not set
	if perm.CreatedAt.IsZero() {
		perm.CreatedAt = time.Now()
	}

	// The flag never changes after creation, so it is read before the
	// transaction. A key that is not found keeps the one-grant rule.
	single := true
	if err := ps.db.QueryRowContext(ctx, `SELECT single_grant FROM signer_keys WHERE pubkey = $1`, perm.KeyID).Scan(&single); err != nil && err != sql.ErrNoRows {
		return err
	}
	if !single {
		defaultSlidingExpiry(perm, time.Now())
	}

	// The displacement and the new grant happen in one transaction so there
	// is never a window with two live grants or zero.
	tx, err := ps.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Writers to one (key, slot) take turns. Without this, a writer whose
	// displace step waited on another's transaction cannot see the grant that
	// transaction inserted, and its own insert then breaks the one-live-grant
	// index (concurrent sign-ins got a 500). The lock is released at commit.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1 || '/' || $2, 0))`, perm.KeyID, perm.Slot); err != nil {
		return err
	}

	// Displace other active grants on this key in the SAME slot. A user key
	// displaces nothing: it holds one grant per app.
	if single {
		_, err = tx.ExecContext(ctx, `
		UPDATE signer_permissions
		SET revoked_at = NOW(), revoked_by = $2
		WHERE key_id = $1 AND user_pubkey != $2 AND slot = $3 AND revoked_at IS NULL
		  AND ($4 OR (expires_at IS NOT NULL AND expires_at <= NOW()))`,
			perm.KeyID, perm.UserPubkey, perm.Slot, displaceLive)
		if err != nil {
			return err
		}
	}

	// Upsert the new (or returning) client's grant. A revoked row for
	// this same client is cleared back to active.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO signer_permissions (key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval, app_name, app_url, app_image, custom_name, created_at, last_used_at, revoked_at, revoked_by, single_grant, sliding_expiry, session_id, approved_from)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, NULL, $15, $16, $17, $18)
		ON CONFLICT (key_id, user_pubkey) DO UPDATE SET
			slot = EXCLUDED.slot,
			single_grant = EXCLUDED.single_grant,
			sliding_expiry = EXCLUDED.sliding_expiry,
			session_id = EXCLUDED.session_id,
			approved_from = EXCLUDED.approved_from,
			methods = EXCLUDED.methods,
			allowed_kinds = EXCLUDED.allowed_kinds,
			expires_at = EXCLUDED.expires_at,
			policy_id = EXCLUDED.policy_id,
			require_approval = EXCLUDED.require_approval,
			app_name = COALESCE(EXCLUDED.app_name, signer_permissions.app_name),
			app_url = COALESCE(EXCLUDED.app_url, signer_permissions.app_url),
			app_image = COALESCE(EXCLUDED.app_image, signer_permissions.app_image),
			custom_name = COALESCE(EXCLUDED.custom_name, signer_permissions.custom_name),
			revoked_at = NULL,
			revoked_by = NULL`,
		perm.KeyID, perm.UserPubkey, perm.Slot, pq.Array(perm.Methods), intArrayToInt64(perm.AllowedKinds), perm.ExpiresAt, perm.PolicyID, perm.RequireApproval,
		nullString(perm.AppName), nullString(perm.AppURL), nullString(perm.AppImage), nullString(perm.CustomName), perm.CreatedAt, perm.LastUsedAt,
		single, perm.SlidingExpiry, perm.SessionID, perm.ApprovedFrom)
	if err != nil {
		if !displaceLive && isDuplicateError(err) {
			return ErrSlotOccupied
		}
		return err
	}

	return tx.Commit()
}

func (ps *PostgresStorage) GetPermission(ctx context.Context, keyID, userPubkey string) (*Permission, error) {
	perm := &Permission{}
	var expiresAt, lastUsedAt sql.NullTime
	var policyID, appName, appURL, appImage, customName sql.NullString
	var allowedKinds pq.Int64Array
	var requireApproval sql.NullBool
	err := ps.db.QueryRowContext(ctx, `
		SELECT key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval,
		       app_name, app_url, app_image, custom_name, created_at, last_used_at, sliding_expiry, session_id, approved_from
		FROM signer_permissions WHERE key_id = $1 AND user_pubkey = $2 AND revoked_at IS NULL`, keyID, userPubkey).
		Scan(&perm.KeyID, &perm.UserPubkey, &perm.Slot, pq.Array(&perm.Methods), &allowedKinds, &expiresAt, &policyID, &requireApproval,
			&appName, &appURL, &appImage, &customName, &perm.CreatedAt, &lastUsedAt, &perm.SlidingExpiry, &perm.SessionID, &perm.ApprovedFrom)
	if err == sql.ErrNoRows {
		return nil, ErrNotAuthorized
	}
	if err != nil {
		return nil, err
	}

	perm.AllowedKinds = int64ArrayToInt(allowedKinds)
	if expiresAt.Valid {
		perm.ExpiresAt = &expiresAt.Time
		if time.Now().After(*perm.ExpiresAt) {
			return nil, ErrPermissionExpired
		}
	}
	if policyID.Valid {
		perm.PolicyID = policyID.String
	}
	if requireApproval.Valid {
		perm.RequireApproval = &requireApproval.Bool
	}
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
	if lastUsedAt.Valid {
		perm.LastUsedAt = &lastUsedAt.Time
	}
	return perm, nil
}

func (ps *PostgresStorage) ListPermissions(ctx context.Context, keyID string) ([]*Permission, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT key_id, user_pubkey, slot, methods, allowed_kinds, expires_at, policy_id, require_approval,
		       app_name, app_url, app_image, custom_name, created_at, last_used_at, sliding_expiry, session_id, approved_from
		FROM signer_permissions WHERE key_id = $1 AND revoked_at IS NULL`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []*Permission
	for rows.Next() {
		perm := &Permission{}
		var expiresAt, lastUsedAt sql.NullTime
		var policyID, appName, appURL, appImage, customName sql.NullString
		var allowedKinds pq.Int64Array
		var requireApproval sql.NullBool
		if err := rows.Scan(&perm.KeyID, &perm.UserPubkey, &perm.Slot, pq.Array(&perm.Methods), &allowedKinds, &expiresAt, &policyID, &requireApproval,
			&appName, &appURL, &appImage, &customName, &perm.CreatedAt, &lastUsedAt, &perm.SlidingExpiry, &perm.SessionID, &perm.ApprovedFrom); err != nil {
			return nil, err
		}
		perm.AllowedKinds = int64ArrayToInt(allowedKinds)
		if expiresAt.Valid {
			perm.ExpiresAt = &expiresAt.Time
		}
		if policyID.Valid {
			perm.PolicyID = policyID.String
		}
		if requireApproval.Valid {
			perm.RequireApproval = &requireApproval.Bool
		}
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
		if lastUsedAt.Valid {
			perm.LastUsedAt = &lastUsedAt.Time
		}
		perms = append(perms, perm)
	}
	return perms, rows.Err()
}

func (ps *PostgresStorage) DeletePermission(ctx context.Context, keyID, userPubkey string) error {
	_, err := ps.db.ExecContext(ctx, `
		DELETE FROM signer_permissions WHERE key_id = $1 AND user_pubkey = $2`, keyID, userPubkey)
	return err
}

// UpdatePermissionLastUsed also slides a sliding grant's expiry, in the same
// write, under the rule in slideDue.
func (ps *PostgresStorage) UpdatePermissionLastUsed(ctx context.Context, keyID, userPubkey string) error {
	now := time.Now()
	_, err := ps.db.ExecContext(ctx, `
		UPDATE signer_permissions SET last_used_at = $3,
			expires_at = CASE WHEN sliding_expiry AND revoked_at IS NULL AND expires_at > $3 AND expires_at < $4
				THEN $5 ELSE expires_at END
		WHERE key_id = $1 AND user_pubkey = $2`,
		keyID, userPubkey, now, now.Add(SlidingGrantTTL-SlidingGrantRefreshEvery), now.Add(SlidingGrantTTL))
	return err
}

// RenewPermission: the live/revoked/has-expiry checks are in the WHERE clause so
// the rule is enforced atomically by the database, not by a read-then-write.
func (ps *PostgresStorage) RenewPermission(ctx context.Context, keyID, userPubkey string, expiresAt time.Time) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_permissions SET expires_at = $3
		WHERE key_id = $1 AND user_pubkey = $2
		  AND revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at > NOW()`,
		keyID, userPubkey, expiresAt)
	if err != nil {
		return err
	}
	if rows, _ := result.RowsAffected(); rows == 0 {
		return ErrPermissionExpired
	}
	return nil
}

func (ps *PostgresStorage) UpdatePermissionName(ctx context.Context, keyID, userPubkey, customName string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_permissions SET custom_name = $3 WHERE key_id = $1 AND user_pubkey = $2`, keyID, userPubkey, nullString(customName))
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return ErrKeyNotFound
	}
	return nil
}

// Session management

func (ps *PostgresStorage) CreateSession(ctx context.Context, session *Session) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_sessions (id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (key_id, client_pubkey) DO UPDATE SET
			id = EXCLUDED.id,
			permissions = EXCLUDED.permissions,
			created_at = EXCLUDED.created_at,
			expires_at = EXCLUDED.expires_at,
			vault_token = EXCLUDED.vault_token`,
		session.ID, session.KeyID, session.ClientPubkey, pq.Array(session.Permissions), session.CreatedAt, session.ExpiresAt,
		nullString(SealSecret(ps.secrets, SecretAppSession, session.ID, session.VaultToken)))
	return err
}

func (ps *PostgresStorage) GetSession(ctx context.Context, id string) (*Session, error) {
	session := &Session{}
	var vaultToken sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token
		FROM signer_sessions WHERE id = $1 AND expires_at > NOW()`, id).
		Scan(&session.ID, &session.KeyID, &session.ClientPubkey, pq.Array(&session.Permissions), &session.CreatedAt, &session.ExpiresAt, &vaultToken)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ps.secrets, SecretAppSession, session.ID, vaultToken.String)
	}
	return session, nil
}

func (ps *PostgresStorage) GetSessionByClient(ctx context.Context, keyID, clientPubkey string) (*Session, error) {
	session := &Session{}
	var vaultToken sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_id, client_pubkey, permissions, created_at, expires_at, vault_token
		FROM signer_sessions WHERE key_id = $1 AND client_pubkey = $2 AND expires_at > NOW()`, keyID, clientPubkey).
		Scan(&session.ID, &session.KeyID, &session.ClientPubkey, pq.Array(&session.Permissions), &session.CreatedAt, &session.ExpiresAt, &vaultToken)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ps.secrets, SecretAppSession, session.ID, vaultToken.String)
	}
	return session, nil
}

func (ps *PostgresStorage) DeleteSession(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_sessions WHERE id = $1`, id)
	return err
}

func (ps *PostgresStorage) CleanExpiredSessions(ctx context.Context) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_sessions WHERE expires_at < NOW()`)
	return err
}

// Policy management

func (ps *PostgresStorage) CreatePolicy(ctx context.Context, policy *Policy) error {
	tx, err := ps.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO signer_policies (id, name, description, expires_at, created_at, created_by)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		policy.ID, policy.Name, policy.Description, policy.ExpiresAt, policy.CreatedAt, policy.CreatedBy)
	if err != nil {
		return err
	}

	for _, rule := range policy.Rules {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO signer_policy_rules (id, policy_id, method, allowed_kinds, max_usage, current_usage)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			rule.ID, policy.ID, rule.Method, intArrayToInt64(rule.AllowedKinds), rule.MaxUsage, rule.CurrentUsage)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (ps *PostgresStorage) GetPolicy(ctx context.Context, id string) (*Policy, error) {
	policy := &Policy{}
	var expiresAt sql.NullTime
	var description, createdBy sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, description, expires_at, created_at, created_by
		FROM signer_policies WHERE id = $1`, id).
		Scan(&policy.ID, &policy.Name, &description, &expiresAt, &policy.CreatedAt, &createdBy)
	if err == sql.ErrNoRows {
		return nil, ErrPolicyNotFound
	}
	if err != nil {
		return nil, err
	}

	if expiresAt.Valid {
		policy.ExpiresAt = &expiresAt.Time
		if time.Now().After(*policy.ExpiresAt) {
			return nil, ErrPolicyNotFound
		}
	}
	if description.Valid {
		policy.Description = description.String
	}
	if createdBy.Valid {
		policy.CreatedBy = createdBy.String
	}

	// Load rules
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, policy_id, method, allowed_kinds, max_usage, current_usage
		FROM signer_policy_rules WHERE policy_id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		rule := &PolicyRule{}
		var allowedKinds pq.Int64Array
		if err := rows.Scan(&rule.ID, &rule.PolicyID, &rule.Method, &allowedKinds, &rule.MaxUsage, &rule.CurrentUsage); err != nil {
			return nil, err
		}
		rule.AllowedKinds = int64ArrayToInt(allowedKinds)
		policy.Rules = append(policy.Rules, rule)
	}

	return policy, rows.Err()
}

func (ps *PostgresStorage) ListPolicies(ctx context.Context) ([]*Policy, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, name, description, expires_at, created_at, created_by
		FROM signer_policies WHERE expires_at IS NULL OR expires_at > NOW()
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []*Policy
	for rows.Next() {
		policy := &Policy{}
		var expiresAt sql.NullTime
		var description, createdBy sql.NullString
		if err := rows.Scan(&policy.ID, &policy.Name, &description, &expiresAt, &policy.CreatedAt, &createdBy); err != nil {
			return nil, err
		}
		if expiresAt.Valid {
			policy.ExpiresAt = &expiresAt.Time
		}
		if description.Valid {
			policy.Description = description.String
		}
		if createdBy.Valid {
			policy.CreatedBy = createdBy.String
		}
		policies = append(policies, policy)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Load rules for each policy
	for _, policy := range policies {
		ruleRows, err := ps.db.QueryContext(ctx, `
			SELECT id, policy_id, method, allowed_kinds, max_usage, current_usage
			FROM signer_policy_rules WHERE policy_id = $1`, policy.ID)
		if err != nil {
			return nil, err
		}
		for ruleRows.Next() {
			rule := &PolicyRule{}
			var allowedKinds pq.Int64Array
			if err := ruleRows.Scan(&rule.ID, &rule.PolicyID, &rule.Method, &allowedKinds, &rule.MaxUsage, &rule.CurrentUsage); err != nil {
				ruleRows.Close()
				return nil, err
			}
			rule.AllowedKinds = int64ArrayToInt(allowedKinds)
			policy.Rules = append(policy.Rules, rule)
		}
		ruleRows.Close()
	}

	return policies, nil
}

func (ps *PostgresStorage) DeletePolicy(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_policies WHERE id = $1`, id)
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

func (ps *PostgresStorage) IncrementRuleUsage(ctx context.Context, ruleID string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_policy_rules SET current_usage = current_usage + 1 WHERE id = $1`, ruleID)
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

// Token management

func (ps *PostgresStorage) CreateToken(ctx context.Context, token *Token) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_tokens (id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		token.ID, token.PolicyID, token.KeyID, token.ClientName, token.CreatedBy,
		token.ExpiresAt, token.RedeemedAt, token.RedeemedBy, token.CreatedAt)
	return err
}

func (ps *PostgresStorage) GetToken(ctx context.Context, id string) (*Token, error) {
	token := &Token{}
	var clientName, createdBy, redeemedBy sql.NullString
	var expiresAt, redeemedAt sql.NullTime
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at
		FROM signer_tokens WHERE id = $1`, id).
		Scan(&token.ID, &token.PolicyID, &token.KeyID, &clientName, &createdBy,
			&expiresAt, &redeemedAt, &redeemedBy, &token.CreatedAt)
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
		token.ExpiresAt = &expiresAt.Time
	}
	if redeemedAt.Valid {
		token.RedeemedAt = &redeemedAt.Time
	}
	if redeemedBy.Valid {
		token.RedeemedBy = redeemedBy.String
	}
	return token, nil
}

func (ps *PostgresStorage) ListTokens(ctx context.Context, keyID string) ([]*Token, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, policy_id, key_id, client_name, created_by, expires_at, redeemed_at, redeemed_by, created_at
		FROM signer_tokens WHERE key_id = $1 ORDER BY created_at DESC`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []*Token
	for rows.Next() {
		token := &Token{}
		var clientName, createdBy, redeemedBy sql.NullString
		var expiresAt, redeemedAt sql.NullTime
		if err := rows.Scan(&token.ID, &token.PolicyID, &token.KeyID, &clientName, &createdBy,
			&expiresAt, &redeemedAt, &redeemedBy, &token.CreatedAt); err != nil {
			return nil, err
		}
		if clientName.Valid {
			token.ClientName = clientName.String
		}
		if createdBy.Valid {
			token.CreatedBy = createdBy.String
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if redeemedAt.Valid {
			token.RedeemedAt = &redeemedAt.Time
		}
		if redeemedBy.Valid {
			token.RedeemedBy = redeemedBy.String
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

func (ps *PostgresStorage) RedeemToken(ctx context.Context, tokenID, redeemerPubkey string) (*Token, error) {
	token, err := ps.GetToken(ctx, tokenID)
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
	_, err = ps.db.ExecContext(ctx, `
		UPDATE signer_tokens SET redeemed_at = $1, redeemed_by = $2 WHERE id = $3`,
		now, redeemerPubkey, tokenID)
	if err != nil {
		return nil, err
	}

	token.RedeemedAt = &now
	token.RedeemedBy = redeemerPubkey
	return token, nil
}

func (ps *PostgresStorage) DeleteToken(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_tokens WHERE id = $1`, id)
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

// Pending request management

func (ps *PostgresStorage) CreatePendingRequest(ctx context.Context, req *PendingRequest) error {
	paramsJSON, err := json.Marshal(req.Params)
	if err != nil {
		return err
	}
	_, err = ps.db.ExecContext(ctx, `
		INSERT INTO signer_pending_requests (id, key_pubkey, client_pubkey, method, params, event_kind, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		req.ID, req.KeyPubkey, req.ClientPubkey, req.Method, paramsJSON, req.EventKind, req.ExpiresAt, req.CreatedAt)
	return err
}

func (ps *PostgresStorage) GetPendingRequest(ctx context.Context, id string) (*PendingRequest, error) {
	req := &PendingRequest{}
	var paramsJSON []byte
	var eventKind sql.NullInt64
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_pubkey, client_pubkey, method, params, event_kind, expires_at, created_at
		FROM signer_pending_requests WHERE id = $1 AND expires_at > NOW()`, id).
		Scan(&req.ID, &req.KeyPubkey, &req.ClientPubkey, &req.Method, &paramsJSON, &eventKind, &req.ExpiresAt, &req.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrRequestNotFound
	}
	if err != nil {
		return nil, err
	}

	if paramsJSON != nil {
		if err := json.Unmarshal(paramsJSON, &req.Params); err != nil {
			return nil, err
		}
	}
	if eventKind.Valid {
		kind := int(eventKind.Int64)
		req.EventKind = &kind
	}
	return req, nil
}

func (ps *PostgresStorage) ListPendingRequests(ctx context.Context, keyPubkey string) ([]*PendingRequest, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, key_pubkey, client_pubkey, method, params, event_kind, expires_at, created_at
		FROM signer_pending_requests WHERE key_pubkey = $1 AND expires_at > NOW()
		ORDER BY created_at DESC`, keyPubkey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var requests []*PendingRequest
	for rows.Next() {
		req := &PendingRequest{}
		var paramsJSON []byte
		var eventKind sql.NullInt64
		if err := rows.Scan(&req.ID, &req.KeyPubkey, &req.ClientPubkey, &req.Method, &paramsJSON, &eventKind, &req.ExpiresAt, &req.CreatedAt); err != nil {
			return nil, err
		}
		if paramsJSON != nil {
			if err := json.Unmarshal(paramsJSON, &req.Params); err != nil {
				return nil, err
			}
		}
		if eventKind.Valid {
			kind := int(eventKind.Int64)
			req.EventKind = &kind
		}
		requests = append(requests, req)
	}
	return requests, rows.Err()
}

func (ps *PostgresStorage) DeletePendingRequest(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_pending_requests WHERE id = $1`, id)
	return err
}

func (ps *PostgresStorage) CleanExpiredRequests(ctx context.Context) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_pending_requests WHERE expires_at < NOW()`)
	return err
}

// User management

func (ps *PostgresStorage) CreateUser(ctx context.Context, user *User) error {
	if user.Role == "" {
		user.Role = "user"
	}
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_web_accounts (id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		user.ID, user.Username, nullString(user.Email), nullString(user.Pubkey), user.Role,
		user.PasswordHash, nullString(SealSecret(ps.secrets, SecretMFA, user.ID, user.MFASecret)),
		user.MFAEnabled, pq.Array(user.BackupCodes), user.BackupCodesUsed, user.FailedLoginAttempts,
		user.LockedUntil, user.LastLoginAt, nullString(user.LastLoginIP), user.CreatedAt, user.UpdatedAt)
	if err != nil {
		if isDuplicateError(err) {
			return ErrUserExists
		}
		return err
	}
	return nil
}

func (ps *PostgresStorage) GetUser(ctx context.Context, id string) (*User, error) {
	return ps.scanUser(ps.db.QueryRowContext(ctx, `
		SELECT id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at
		FROM signer_web_accounts WHERE id = $1`, id))
}

func (ps *PostgresStorage) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return ps.scanUser(ps.db.QueryRowContext(ctx, `
		SELECT id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at
		FROM signer_web_accounts WHERE username = $1`, username))
}

func (ps *PostgresStorage) GetUserByPubkey(ctx context.Context, pubkey string) (*User, error) {
	return ps.scanUser(ps.db.QueryRowContext(ctx, `
		SELECT id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at
		FROM signer_web_accounts WHERE pubkey = $1`, pubkey))
}

func (ps *PostgresStorage) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	return ps.scanUser(ps.db.QueryRowContext(ctx, `
		SELECT id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at
		FROM signer_web_accounts WHERE email = $1`, email))
}

func (ps *PostgresStorage) scanUser(row *sql.Row) (*User, error) {
	user := &User{}
	var email, pubkey, mfaSecret, lastLoginIP sql.NullString
	var lockedUntil, lastLoginAt sql.NullTime
	err := row.Scan(&user.ID, &user.Username, &email, &pubkey, &user.Role, &user.PasswordHash, &mfaSecret,
		&user.MFAEnabled, pq.Array(&user.BackupCodes), &user.BackupCodesUsed, &user.FailedLoginAttempts,
		&lockedUntil, &lastLoginAt, &lastLoginIP, &user.CreatedAt, &user.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	if email.Valid {
		user.Email = email.String
	}
	if pubkey.Valid {
		user.Pubkey = pubkey.String
	}
	if mfaSecret.Valid {
		user.MFASecret = OpenSecret(ps.secrets, SecretMFA, user.ID, mfaSecret.String)
	}
	if lastLoginIP.Valid {
		user.LastLoginIP = lastLoginIP.String
	}
	if lockedUntil.Valid {
		user.LockedUntil = &lockedUntil.Time
	}
	if lastLoginAt.Valid {
		user.LastLoginAt = &lastLoginAt.Time
	}
	return user, nil
}

func (ps *PostgresStorage) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, username, email, pubkey, role, password_hash, mfa_secret, mfa_enabled, backup_codes, backup_codes_used,
			failed_login_attempts, locked_until, last_login_at, last_login_ip, created_at, updated_at
		FROM signer_web_accounts ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		user := &User{}
		var email, pubkey, mfaSecret, lastLoginIP sql.NullString
		var lockedUntil, lastLoginAt sql.NullTime
		if err := rows.Scan(&user.ID, &user.Username, &email, &pubkey, &user.Role, &user.PasswordHash, &mfaSecret,
			&user.MFAEnabled, pq.Array(&user.BackupCodes), &user.BackupCodesUsed, &user.FailedLoginAttempts,
			&lockedUntil, &lastLoginAt, &lastLoginIP, &user.CreatedAt, &user.UpdatedAt); err != nil {
			return nil, err
		}
		if email.Valid {
			user.Email = email.String
		}
		if pubkey.Valid {
			user.Pubkey = pubkey.String
		}
		if mfaSecret.Valid {
			user.MFASecret = OpenSecret(ps.secrets, SecretMFA, user.ID, mfaSecret.String)
		}
		if lastLoginIP.Valid {
			user.LastLoginIP = lastLoginIP.String
		}
		if lockedUntil.Valid {
			user.LockedUntil = &lockedUntil.Time
		}
		if lastLoginAt.Valid {
			user.LastLoginAt = &lastLoginAt.Time
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (ps *PostgresStorage) UpdateUser(ctx context.Context, user *User) error {
	user.UpdatedAt = time.Now()
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET username = $1, email = $2, pubkey = $3, role = $4, mfa_secret = $5, mfa_enabled = $6,
			backup_codes = $7, backup_codes_used = $8, failed_login_attempts = $9, locked_until = $10,
			last_login_at = $11, last_login_ip = $12, updated_at = $13
		WHERE id = $14`,
		user.Username, nullString(user.Email), nullString(user.Pubkey), user.Role,
		nullString(SealSecret(ps.secrets, SecretMFA, user.ID, user.MFASecret)),
		user.MFAEnabled, pq.Array(user.BackupCodes), user.BackupCodesUsed, user.FailedLoginAttempts,
		user.LockedUntil, user.LastLoginAt, nullString(user.LastLoginIP), user.UpdatedAt, user.ID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (ps *PostgresStorage) UpdatePassword(ctx context.Context, userID, hash string) error {
	return ps.updateUserRow(ctx, `UPDATE signer_web_accounts SET password_hash = $1, updated_at = NOW() WHERE id = $2`, hash, userID)
}

func (ps *PostgresStorage) UpdateLastLogin(ctx context.Context, userID string, at time.Time) error {
	return ps.updateUserRow(ctx, `UPDATE signer_web_accounts SET last_login_at = $1 WHERE id = $2`, at, userID)
}

func (ps *PostgresStorage) RecordSignOut(ctx context.Context, userID string) error {
	return ps.updateUserRow(ctx, `UPDATE signer_web_accounts SET signed_out_at = $1 WHERE id = $2`, time.Now(), userID)
}

func (ps *PostgresStorage) RecordSessionsEnded(ctx context.Context, userID string) error {
	return ps.updateUserRow(ctx, `UPDATE signer_web_accounts SET sessions_ended_at = $1 WHERE id = $2`, time.Now(), userID)
}

func (ps *PostgresStorage) SessionsEnded(ctx context.Context, pubkey string) (at, deletedAt time.Time, err error) {
	var last sql.NullTime
	var accounts int
	derived, err := derivedOwner(ctx, ps.db, "$1", pubkey, ps.DeriveUserPubkey)
	if err != nil {
		return at, deletedAt, err
	}
	if err := ps.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(sessions_ended_at) FROM signer_web_accounts WHERE id = $2 OR id IN `+ownersOf("$1"), pubkey, derived).Scan(&accounts, &last); err != nil {
		return at, deletedAt, err
	}
	return sessionsEnded(ctx, ps.db, ps.secrets, "$1", pubkey, accounts, last.Time)
}

func (ps *PostgresStorage) ForgetEndedAccounts(ctx context.Context, now time.Time) (int, error) {
	return forgetEndedAccounts(ctx, ps.db, "$1", now)
}

func (ps *PostgresStorage) SignOuts(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	rows, err := ps.db.QueryContext(ctx, `SELECT id, signed_out_at FROM signer_web_accounts WHERE signed_out_at > $1`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

func (ps *PostgresStorage) updateUserRow(ctx context.Context, query string, args ...any) error {
	result, err := ps.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if rows, err := result.RowsAffected(); err != nil || rows > 0 {
		return err
	}
	return ErrUserNotFound
}

func (ps *PostgresStorage) DeleteUser(ctx context.Context, id string) error {
	derived, err := ps.DeriveUserPubkey(ctx, id)
	if err != nil {
		return err
	}
	found, err := deleteUserTx(ctx, ps.db, ps.secrets, id, derived, "$1", "signer_sessions", true)
	if err == nil && !found {
		return ErrUserNotFound
	}
	return err
}

func (ps *PostgresStorage) CheckDeleteUser(ctx context.Context, id string) error {
	derived, err := ps.DeriveUserPubkey(ctx, id)
	if err != nil {
		return err
	}
	_, err = deleteUserTx(ctx, ps.db, ps.secrets, id, derived, "$1", "signer_sessions", false)
	return err
}

func (ps *PostgresStorage) UseMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	return useMFAStep(ctx, ps.db, `UPDATE signer_web_accounts SET mfa_last_step = $2 WHERE id = $1 AND mfa_last_step < $2`, userID, step)
}

// useMFAStep checks and records in one statement, so of two at once one matches no row.
func useMFAStep(ctx context.Context, db *sql.DB, update, userID string, step int64) (bool, error) {
	result, err := db.ExecContext(ctx, update, userID, step)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (ps *PostgresStorage) ConsumeBackupCode(ctx context.Context, userID, hashedCode string) (bool, error) {
	// One atomic statement: only the backup-code columns change, and only if
	// the code is still stored, so a concurrent consume of the same code
	// matches no row.
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts
		SET backup_codes = array_remove(backup_codes, $2), backup_codes_used = backup_codes_used + 1, updated_at = NOW()
		WHERE id = $1 AND $2 = ANY(backup_codes)`, userID, hashedCode)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}

func (ps *PostgresStorage) IncrementFailedLogins(ctx context.Context, userID string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET failed_login_attempts = failed_login_attempts + 1, updated_at = NOW()
		WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (ps *PostgresStorage) ResetFailedLogins(ctx context.Context, userID string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET failed_login_attempts = 0, updated_at = NOW()
		WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (ps *PostgresStorage) LockUser(ctx context.Context, userID string, until time.Time) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET locked_until = $1, updated_at = NOW()
		WHERE id = $2`, until, userID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (ps *PostgresStorage) UnlockUser(ctx context.Context, userID string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_accounts SET locked_until = NULL, failed_login_attempts = 0, updated_at = NOW()
		WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrUserNotFound
	}
	return nil
}

// User session management

func (ps *PostgresStorage) CreateUserSession(ctx context.Context, session *UserSession) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_web_sessions (id, user_id, token_hash, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		session.ID, session.UserID, nullString(session.Token), nullString(SealSecret(ps.secrets, SecretWebSession, session.ID, session.VaultToken)), nullString(session.UserAgent),
		nullString(session.IPAddress), session.RememberDevice, session.LastActivity, session.ExpiresAt, session.CreatedAt)
	return err
}

func (ps *PostgresStorage) GetUserSession(ctx context.Context, id string) (*UserSession, error) {
	session := &UserSession{}
	var tokenHash, vaultToken, userAgent, ipAddress sql.NullString
	var lastActivity, vaultDeadAt, vaultLeaseEnd sql.NullTime
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at, vault_token_dead_at, vault_token_lease_end
		FROM signer_web_sessions WHERE id = $1 AND expires_at > NOW()`, id).
		Scan(&session.ID, &session.UserID, &tokenHash, &vaultToken, &userAgent, &ipAddress, &session.RememberDevice, &lastActivity, &session.ExpiresAt, &session.CreatedAt, &vaultDeadAt, &vaultLeaseEnd)
	if err == sql.ErrNoRows {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}

	if tokenHash.Valid {
		session.Token = tokenHash.String
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ps.secrets, SecretWebSession, session.ID, vaultToken.String)
	}
	if userAgent.Valid {
		session.UserAgent = userAgent.String
	}
	if ipAddress.Valid {
		session.IPAddress = ipAddress.String
	}
	if lastActivity.Valid {
		session.LastActivity = &lastActivity.Time
	}
	if vaultLeaseEnd.Valid {
		session.VaultTokenLeaseEnd = &vaultLeaseEnd.Time
	}
	if vaultDeadAt.Valid {
		session.VaultTokenDeadAt = &vaultDeadAt.Time
	}
	return session, nil
}

func (ps *PostgresStorage) ListUserSessions(ctx context.Context, userID string) ([]*UserSession, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, user_id, token_hash, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at, vault_token_dead_at, vault_token_lease_end
		FROM signer_web_sessions WHERE user_id = $1 AND expires_at > NOW()
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []*UserSession
	for rows.Next() {
		session := &UserSession{}
		var tokenHash, vaultToken, userAgent, ipAddress sql.NullString
		var lastActivity, vaultDeadAt, vaultLeaseEnd sql.NullTime
		if err := rows.Scan(&session.ID, &session.UserID, &tokenHash, &vaultToken, &userAgent, &ipAddress, &session.RememberDevice, &lastActivity, &session.ExpiresAt, &session.CreatedAt, &vaultDeadAt, &vaultLeaseEnd); err != nil {
			return nil, err
		}
		if tokenHash.Valid {
			session.Token = tokenHash.String
		}
		if vaultToken.Valid {
			session.VaultToken = OpenSecret(ps.secrets, SecretWebSession, session.ID, vaultToken.String)
		}
		if userAgent.Valid {
			session.UserAgent = userAgent.String
		}
		if ipAddress.Valid {
			session.IPAddress = ipAddress.String
		}
		if lastActivity.Valid {
			session.LastActivity = &lastActivity.Time
		}
		if vaultLeaseEnd.Valid {
			session.VaultTokenLeaseEnd = &vaultLeaseEnd.Time
		}
		if vaultDeadAt.Valid {
			session.VaultTokenDeadAt = &vaultDeadAt.Time
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (ps *PostgresStorage) GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*UserSession, error) {
	session := &UserSession{}
	var tokenHash, vaultToken, userAgent, ipAddress sql.NullString
	var lastActivity sql.NullTime
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, vault_token, user_agent, ip_address, remember_device, last_activity, expires_at, created_at
		FROM signer_web_sessions
		WHERE user_id = $1 AND expires_at > NOW() AND vault_token IS NOT NULL AND vault_token != ''
		ORDER BY created_at DESC LIMIT 1`, userID).
		Scan(&session.ID, &session.UserID, &tokenHash, &vaultToken, &userAgent, &ipAddress, &session.RememberDevice, &lastActivity, &session.ExpiresAt, &session.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if tokenHash.Valid {
		session.Token = tokenHash.String
	}
	if vaultToken.Valid {
		session.VaultToken = OpenSecret(ps.secrets, SecretWebSession, session.ID, vaultToken.String)
	}
	if userAgent.Valid {
		session.UserAgent = userAgent.String
	}
	if ipAddress.Valid {
		session.IPAddress = ipAddress.String
	}
	if lastActivity.Valid {
		session.LastActivity = &lastActivity.Time
	}
	return session, nil
}

func (ps *PostgresStorage) UpdateUserSessionActivity(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET last_activity = NOW() WHERE id = $1 AND expires_at > NOW()`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (ps *PostgresStorage) UpdateUserSessionVaultToken(ctx context.Context, id, vaultToken string) error {
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token = $1, vault_token_dead_at = NULL, vault_token_lease_end = NULL WHERE id = $2 AND expires_at > NOW()`, SealSecret(ps.secrets, SecretWebSession, id, vaultToken), id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (ps *PostgresStorage) SetUserSessionVaultLeaseEnd(ctx context.Context, id, vaultToken string, end time.Time) error {
	_, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token_lease_end = $1 WHERE id = $2 AND vault_token = $3`, end, id, ps.storedVaultToken(ctx, id, vaultToken))
	return err
}

func (ps *PostgresStorage) MarkUserSessionVaultDead(ctx context.Context, id, vaultToken string) error {
	_, err := ps.db.ExecContext(ctx, `
		UPDATE signer_web_sessions SET vault_token_dead_at = NOW() WHERE id = $1 AND vault_token = $2`, id, ps.storedVaultToken(ctx, id, vaultToken))
	return err
}

func (ps *PostgresStorage) DeleteUserSession(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE id = $1`, id)
	return err
}

func (ps *PostgresStorage) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE user_id = $1`, userID)
	return err
}

func (ps *PostgresStorage) CleanExpiredUserSessions(ctx context.Context) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_web_sessions WHERE expires_at < NOW()`)
	return err
}

// Bunker secret management

func (ps *PostgresStorage) CreateBunkerSecret(ctx context.Context, secret *BunkerSecret) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_bunker_secrets (id, key_pubkey, secret, expires_at, created_at, used_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		secret.ID, secret.KeyPubkey, secret.Secret, secret.ExpiresAt, secret.CreatedAt, secret.UsedAt)
	return err
}

func (ps *PostgresStorage) ValidateBunkerSecret(ctx context.Context, keyPubkey, secret string) (*BunkerSecret, error) {
	bs := &BunkerSecret{}
	var usedAt sql.NullTime
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_pubkey, secret, expires_at, created_at, used_at
		FROM signer_bunker_secrets WHERE secret = $1 AND key_pubkey = $2`, secret, keyPubkey).
		Scan(&bs.ID, &bs.KeyPubkey, &bs.Secret, &bs.ExpiresAt, &bs.CreatedAt, &usedAt)
	if err == sql.ErrNoRows {
		return nil, ErrBunkerSecretInvalid
	}
	if err != nil {
		return nil, err
	}

	// Check if expired
	if time.Now().After(bs.ExpiresAt) {
		// Clean up expired secret
		_, _ = ps.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE id = $1`, bs.ID)
		return nil, ErrBunkerSecretInvalid
	}

	// Check if already used
	if usedAt.Valid {
		return nil, ErrBunkerSecretInvalid
	}

	// Mark as used
	now := time.Now()
	// Only the first connect wins: the row is claimed only while unused, so two
	// presenting the same secret at once cannot both get the grant.
	res, err := ps.db.ExecContext(ctx, `UPDATE signer_bunker_secrets SET used_at = $1 WHERE id = $2 AND used_at IS NULL`, now, bs.ID)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, ErrBunkerSecretInvalid
	}

	bs.UsedAt = &now
	return bs, nil
}

func (ps *PostgresStorage) DeleteBunkerSecret(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE id = $1`, id)
	return err
}

func (ps *PostgresStorage) CapUnusedBunkerSecrets(ctx context.Context, maxAge time.Duration) (int64, error) {
	res, err := ps.db.ExecContext(ctx, `
		UPDATE signer_bunker_secrets
		SET expires_at = created_at + make_interval(secs => $1)
		WHERE used_at IS NULL AND expires_at > created_at + make_interval(secs => $1)`, maxAge.Seconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (ps *PostgresStorage) DeleteUnusedBunkerSecrets(ctx context.Context, keyPubkey string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE key_pubkey = $1 AND used_at IS NULL`, keyPubkey)
	return err
}

func (ps *PostgresStorage) CleanExpiredBunkerSecrets(ctx context.Context) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_bunker_secrets WHERE expires_at < NOW()`)
	return err
}

// EnsurePlatformUser upserts a pubkey into the platform users table.
// This integrates with the cloistr platform's unified user management.
// The signer is a FREE service, so we just ensure the user exists - no access checks needed.
func (ps *PostgresStorage) EnsurePlatformUser(ctx context.Context, pubkey string) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO users (pubkey, enabled, created_at, updated_at)
		VALUES ($1, TRUE, NOW(), NOW())
		ON CONFLICT (pubkey) DO NOTHING`,
		pubkey)
	return err
}

// RemovePlatformUser de-registers a pubkey from the platform users table.
// Guarded: it will not delete a pubkey that still holds service access grants,
// so it can only ever remove an orphan identity (the retired HKDF-derived
// platform pubkey), never an active cross-service user.
func (ps *PostgresStorage) RemovePlatformUser(ctx context.Context, pubkey string) error {
	_, err := ps.db.ExecContext(ctx, `
		DELETE FROM users
		WHERE pubkey = $1
		  AND NOT EXISTS (
		    SELECT 1 FROM user_service_access WHERE pubkey = $1
		  )`,
		pubkey)
	return err
}

// GrantServiceAccess grants a user access to a service in the platform.
// Used when a user signs up for a service.
func (ps *PostgresStorage) GrantServiceAccess(ctx context.Context, pubkey string, serviceSlug string) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO user_service_access (pubkey, service_id, enabled, created_at)
		SELECT $1, id, TRUE, NOW()
		FROM services WHERE slug = $2
		ON CONFLICT (pubkey, service_id) DO UPDATE SET enabled = TRUE`,
		pubkey, serviceSlug)
	return err
}

// RevokeServiceAccess revokes a user's access to a service in the platform.
func (ps *PostgresStorage) RevokeServiceAccess(ctx context.Context, pubkey string, serviceSlug string) error {
	_, err := ps.db.ExecContext(ctx, `
		UPDATE user_service_access usa
		SET enabled = FALSE
		FROM services s
		WHERE usa.service_id = s.id
		  AND usa.pubkey = $1
		  AND s.slug = $2`,
		pubkey, serviceSlug)
	return err
}

// ListPlatformUsers returns all platform users with their service access.
// Returns users, total count, and error.
func (ps *PostgresStorage) ListPlatformUsers(ctx context.Context, limit, offset int) ([]*PlatformUser, int, error) {
	// Get total count
	var total int
	err := ps.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count users: %w", err)
	}

	// Get users with pagination
	rows, err := ps.db.QueryContext(ctx, `
		SELECT pubkey, enabled, created_at, updated_at
		FROM users
		ORDER BY created_at DESC
		LIMIT $1 OFFSET $2`,
		limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	var users []*PlatformUser
	for rows.Next() {
		user := &PlatformUser{}
		if err := rows.Scan(&user.Pubkey, &user.Enabled, &user.CreatedAt, &user.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("failed to scan user: %w", err)
		}
		users = append(users, user)
	}

	// Get service access for each user
	for _, user := range users {
		services, err := ps.getUserServices(ctx, user.Pubkey)
		if err != nil {
			slog.Warn("failed to get user services", "pubkey", shorten.ID(user.Pubkey), "error", err)
			continue
		}
		user.Services = services
	}

	return users, total, nil
}

// getUserServices returns service access for a user
func (ps *PostgresStorage) getUserServices(ctx context.Context, pubkey string) ([]ServiceAccess, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT s.id, s.slug, s.name, usa.enabled, usa.created_at
		FROM user_service_access usa
		JOIN services s ON usa.service_id = s.id
		WHERE usa.pubkey = $1
		ORDER BY s.name`,
		pubkey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var services []ServiceAccess
	for rows.Next() {
		var sa ServiceAccess
		if err := rows.Scan(&sa.ServiceID, &sa.ServiceSlug, &sa.ServiceName, &sa.Enabled, &sa.CreatedAt); err != nil {
			return nil, err
		}
		services = append(services, sa)
	}

	return services, nil
}

// GetPlatformUserAccess returns a single platform user with service access
func (ps *PostgresStorage) GetPlatformUserAccess(ctx context.Context, pubkey string) (*PlatformUser, error) {
	user := &PlatformUser{}
	err := ps.db.QueryRowContext(ctx, `
		SELECT pubkey, enabled, created_at, updated_at
		FROM users
		WHERE pubkey = $1`,
		pubkey).Scan(&user.Pubkey, &user.Enabled, &user.CreatedAt, &user.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("user not found")
		}
		return nil, fmt.Errorf("failed to query user: %w", err)
	}

	services, err := ps.getUserServices(ctx, pubkey)
	if err != nil {
		return nil, fmt.Errorf("failed to get user services: %w", err)
	}
	user.Services = services

	return user, nil
}

// ListServices returns all available services in the platform
func (ps *PostgresStorage) ListServices(ctx context.Context) ([]*Service, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, slug, name, COALESCE(description, ''), is_free
		FROM services
		ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("failed to query services: %w", err)
	}
	defer rows.Close()

	var services []*Service
	for rows.Next() {
		s := &Service{}
		if err := rows.Scan(&s.ID, &s.Slug, &s.Name, &s.Description, &s.IsFree); err != nil {
			return nil, fmt.Errorf("failed to scan service: %w", err)
		}
		services = append(services, s)
	}

	return services, nil
}

// getPlatformIdentitySeed returns the seed used for deriving user identity keys.
// Creates the seed on first access (stored in signer_settings).
func (ps *PostgresStorage) getPlatformIdentitySeed(ctx context.Context) (string, error) {
	const seedKey = platformIdentitySeedKey

	// Try to get existing seed
	var seed string
	err := ps.db.QueryRowContext(ctx,
		`SELECT value FROM signer_settings WHERE key = $1`, seedKey).Scan(&seed)
	if err == nil {
		return seed, nil
	}
	if err != sql.ErrNoRows {
		return "", fmt.Errorf("failed to query seed: %w", err)
	}

	// Generate new seed (32 bytes, hex-encoded)
	seedBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, seedBytes); err != nil {
		return "", fmt.Errorf("failed to generate seed: %w", err)
	}
	seed = hex.EncodeToString(seedBytes)

	// Store it (race-safe: ON CONFLICT returns existing value)
	err = ps.db.QueryRowContext(ctx, `
		INSERT INTO signer_settings (key, value, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET key = signer_settings.key
		RETURNING value`, seedKey, seed).Scan(&seed)
	if err != nil {
		return "", fmt.Errorf("failed to store seed: %w", err)
	}

	slog.Info("platform identity seed initialized")
	return seed, nil
}

// DeriveUserPubkey deterministically derives a pubkey for a user ID.
// Same user ID always produces the same pubkey.
func (ps *PostgresStorage) DeriveUserPubkey(ctx context.Context, userID string) (string, error) {
	seed, err := ps.getPlatformIdentitySeed(ctx)
	if err != nil {
		return "", err
	}

	return platformPubkey(seed, userID)
}

// platformIdentitySeedKey is the signer_settings row that holds the seed.
const platformIdentitySeedKey = "platform_identity_seed"

// platformPubkey is the pubkey the signer derives for an account.
func platformPubkey(seed, userID string) (string, error) {
	privateKey, err := crypto.DeriveNostrKey(seed, userID, "cloistr-platform-identity")
	if err != nil {
		return "", fmt.Errorf("key derivation failed: %w", err)
	}

	pubkey, err := nostr.GetPublicKey(privateKey)
	if err != nil {
		return "", fmt.Errorf("pubkey derivation failed: %w", err)
	}

	return pubkey, nil
}

// backfillPlatformUsers ensures all existing signer web accounts have:
// 1. A pubkey (derives one deterministically if missing)
// 2. A corresponding platform user record
// This runs on startup to catch accounts created before platform integration.
func (ps *PostgresStorage) backfillPlatformUsers(ctx context.Context) error {
	// Find users without pubkeys and derive them deterministically
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id FROM signer_web_accounts WHERE pubkey IS NULL OR pubkey = ''`)
	if err != nil {
		return fmt.Errorf("failed to query users without pubkeys: %w", err)
	}
	defer rows.Close()

	var usersWithoutPubkey []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("failed to scan user id: %w", err)
		}
		usersWithoutPubkey = append(usersWithoutPubkey, id)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("error iterating users: %w", err)
	}

	// Derive pubkeys for users without them (deterministic from user ID)
	for _, userID := range usersWithoutPubkey {
		pubkey, err := ps.DeriveUserPubkey(ctx, userID)
		if err != nil {
			slog.Warn("failed to derive pubkey for user", "user_id", userID, "error", err)
			continue
		}

		_, err = ps.db.ExecContext(ctx, `
			UPDATE signer_web_accounts SET pubkey = $1, updated_at = NOW() WHERE id = $2`,
			pubkey, userID)
		if err != nil {
			slog.Warn("failed to update user pubkey", "user_id", userID, "error", err)
			continue
		}
		slog.Info("derived pubkey for existing user", "user_id", userID, "pubkey", shorten.ID(pubkey))
	}

	// Ensure all users with pubkeys have platform records
	_, err = ps.db.ExecContext(ctx, `
		INSERT INTO users (pubkey, enabled, created_at, updated_at)
		SELECT pubkey, TRUE, NOW(), NOW()
		FROM signer_web_accounts
		WHERE pubkey IS NOT NULL AND pubkey != ''
		ON CONFLICT (pubkey) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("failed to backfill platform users: %w", err)
	}

	slog.Info("platform user backfill complete", "users_without_pubkey", len(usersWithoutPubkey))
	return nil
}

func (ps *PostgresStorage) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := ps.db.QueryRowContext(ctx,
		`SELECT value FROM signer_settings WHERE key = $1`, key).Scan(&value)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", ErrSettingNotFound
		}
		return "", err
	}
	return value, nil
}

func (ps *PostgresStorage) SetSetting(ctx context.Context, key, value string) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_settings (key, value, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()`,
		key, value)
	return err
}

// FROST key management

func (ps *PostgresStorage) CreateFrostKey(ctx context.Context, key *FrostKey) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_frost_keys (id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		key.ID, nullString(key.Name), key.Pubkey, key.Threshold, key.TotalShares,
		key.GroupPublicKey, key.VerificationShares, key.CreatedAt, nullString(key.CreatedBy), nullString(key.OwnerID))
	if err != nil {
		if isDuplicateError(err) {
			return ErrKeyExists
		}
		return err
	}
	return nil
}

func (ps *PostgresStorage) GetFrostKey(ctx context.Context, id string) (*FrostKey, error) {
	key := &FrostKey{}
	var name, createdBy, ownerID sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE id = $1`, id).
		Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &key.CreatedAt, &createdBy, &ownerID)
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
	return key, nil
}

func (ps *PostgresStorage) GetFrostKeyByPubkey(ctx context.Context, pubkey string) (*FrostKey, error) {
	key := &FrostKey{}
	var name, createdBy, ownerID sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE pubkey = $1`, pubkey).
		Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &key.CreatedAt, &createdBy, &ownerID)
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
	return key, nil
}

func (ps *PostgresStorage) ListFrostKeys(ctx context.Context) ([]*FrostKey, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*FrostKey
	for rows.Next() {
		key := &FrostKey{}
		var name, createdBy, ownerID sql.NullString
		if err := rows.Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &key.CreatedAt, &createdBy, &ownerID); err != nil {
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
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// ListFrostKeysByOwner returns FROST keys owned by a specific user
func (ps *PostgresStorage) ListFrostKeysByOwner(ctx context.Context, ownerID string) ([]*FrostKey, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, name, pubkey, threshold, total_shares, group_public_key, verification_shares, created_at, created_by, owner_id
		FROM signer_frost_keys WHERE owner_id = $1 ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*FrostKey
	for rows.Next() {
		key := &FrostKey{}
		var name, createdBy, ownerIDNull sql.NullString
		if err := rows.Scan(&key.ID, &name, &key.Pubkey, &key.Threshold, &key.TotalShares,
			&key.GroupPublicKey, &key.VerificationShares, &key.CreatedAt, &createdBy, &ownerIDNull); err != nil {
			return nil, err
		}
		if name.Valid {
			key.Name = name.String
		}
		if createdBy.Valid {
			key.CreatedBy = createdBy.String
		}
		if ownerIDNull.Valid {
			key.OwnerID = ownerIDNull.String
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (ps *PostgresStorage) DeleteFrostKey(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_frost_keys WHERE id = $1`, id)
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

func (ps *PostgresStorage) CreateFrostShare(ctx context.Context, share *FrostShare) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_frost_shares (id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		share.ID, share.FrostKeyID, share.ShareIndex, share.EncryptedShare,
		nullString(share.HolderPubkey), nullString(SealSecret(ps.secrets, SecretShareHolder, share.ID, share.HolderBunkerURI)),
		share.IsLocal, share.PublicShare, share.CreatedAt)
	if err != nil {
		if isDuplicateError(err) {
			return ErrFrostShareExists
		}
		return err
	}
	return nil
}

func (ps *PostgresStorage) GetFrostShare(ctx context.Context, id string) (*FrostShare, error) {
	share := &FrostShare{}
	var holderPubkey, holderBunkerURI sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE id = $1`, id).
		Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare,
			&holderPubkey, &holderBunkerURI, &share.IsLocal, &share.PublicShare, &share.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrFrostShareNotFound
	}
	if err != nil {
		return nil, err
	}
	if holderPubkey.Valid {
		share.HolderPubkey = holderPubkey.String
	}
	if holderBunkerURI.Valid {
		share.HolderBunkerURI = OpenSecret(ps.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
	}
	return share, nil
}

func (ps *PostgresStorage) GetFrostShareByKeyAndIndex(ctx context.Context, keyID string, index int) (*FrostShare, error) {
	share := &FrostShare{}
	var holderPubkey, holderBunkerURI sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = $1 AND share_index = $2`, keyID, index).
		Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare,
			&holderPubkey, &holderBunkerURI, &share.IsLocal, &share.PublicShare, &share.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrFrostShareNotFound
	}
	if err != nil {
		return nil, err
	}
	if holderPubkey.Valid {
		share.HolderPubkey = holderPubkey.String
	}
	if holderBunkerURI.Valid {
		share.HolderBunkerURI = OpenSecret(ps.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
	}
	return share, nil
}

func (ps *PostgresStorage) ListFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = $1 ORDER BY share_index`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var shares []*FrostShare
	for rows.Next() {
		share := &FrostShare{}
		var holderPubkey, holderBunkerURI sql.NullString
		if err := rows.Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare,
			&holderPubkey, &holderBunkerURI, &share.IsLocal, &share.PublicShare, &share.CreatedAt); err != nil {
			return nil, err
		}
		if holderPubkey.Valid {
			share.HolderPubkey = holderPubkey.String
		}
		if holderBunkerURI.Valid {
			share.HolderBunkerURI = OpenSecret(ps.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
		}
		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (ps *PostgresStorage) ListLocalFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, frost_key_id, share_index, encrypted_share, holder_pubkey, holder_bunker_uri, is_local, public_share, created_at
		FROM signer_frost_shares WHERE frost_key_id = $1 AND is_local = TRUE ORDER BY share_index`, keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var shares []*FrostShare
	for rows.Next() {
		share := &FrostShare{}
		var holderPubkey, holderBunkerURI sql.NullString
		if err := rows.Scan(&share.ID, &share.FrostKeyID, &share.ShareIndex, &share.EncryptedShare,
			&holderPubkey, &holderBunkerURI, &share.IsLocal, &share.PublicShare, &share.CreatedAt); err != nil {
			return nil, err
		}
		if holderPubkey.Valid {
			share.HolderPubkey = holderPubkey.String
		}
		if holderBunkerURI.Valid {
			share.HolderBunkerURI = OpenSecret(ps.secrets, SecretShareHolder, share.ID, holderBunkerURI.String)
		}
		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (ps *PostgresStorage) DeleteFrostShare(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_frost_shares WHERE id = $1`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return ErrFrostShareNotFound
	}
	return nil
}

// FROST 2-of-N user-cosigner share CRUD (docs/frost-2-of-n-design.md §3.1).

func (ps *PostgresStorage) CreateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_frost_user_shares
			(id, key_id, owner_id, share_index, encrypted_share, verification_share,
			 threshold, total_shares, rotation_generation, created_at, updated_at,
			 encrypted_user_share_at_dkg, user_verification_share)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		share.ID, share.KeyID, share.OwnerID, share.ShareIndex,
		share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		share.CreatedAt, share.UpdatedAt,
		share.EncryptedUserShareAtDkg,
		nullString(share.UserVerificationShareHex))
	if err != nil {
		if isDuplicateError(err) {
			return ErrFrostUserShareExists
		}
		return err
	}
	return nil
}

func (ps *PostgresStorage) GetFrostUserShare(ctx context.Context, id string) (*FrostUserShare, error) {
	share := &FrostUserShare{}
	var userVerificationShare sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE id = $1`, id).
		Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&share.CreatedAt, &share.UpdatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare)
	if err == sql.ErrNoRows {
		return nil, ErrFrostUserShareNotFound
	}
	if err != nil {
		return nil, err
	}
	if userVerificationShare.Valid {
		share.UserVerificationShareHex = userVerificationShare.String
	}
	return share, nil
}

func (ps *PostgresStorage) GetFrostUserShareByKeyID(ctx context.Context, keyID string) (*FrostUserShare, error) {
	share := &FrostUserShare{}
	var userVerificationShare sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE key_id = $1`, keyID).
		Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&share.CreatedAt, &share.UpdatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare)
	if err == sql.ErrNoRows {
		return nil, ErrFrostUserShareNotFound
	}
	if err != nil {
		return nil, err
	}
	if userVerificationShare.Valid {
		share.UserVerificationShareHex = userVerificationShare.String
	}
	return share, nil
}

func (ps *PostgresStorage) ListFrostUserSharesByOwner(ctx context.Context, ownerID string) ([]*FrostUserShare, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, key_id, owner_id, share_index, encrypted_share, verification_share,
			threshold, total_shares, rotation_generation, created_at, updated_at,
			encrypted_user_share_at_dkg, user_verification_share
		FROM signer_frost_user_shares WHERE owner_id = $1 ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var shares []*FrostUserShare
	for rows.Next() {
		share := &FrostUserShare{}
		var userVerificationShare sql.NullString
		if err := rows.Scan(&share.ID, &share.KeyID, &share.OwnerID, &share.ShareIndex,
			&share.EncryptedShare, &share.VerificationShare,
			&share.Threshold, &share.TotalShares, &share.RotationGeneration,
			&share.CreatedAt, &share.UpdatedAt,
			&share.EncryptedUserShareAtDkg, &userVerificationShare); err != nil {
			return nil, err
		}
		if userVerificationShare.Valid {
			share.UserVerificationShareHex = userVerificationShare.String
		}
		shares = append(shares, share)
	}
	return shares, rows.Err()
}

func (ps *PostgresStorage) UpdateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	share.UpdatedAt = time.Now()
	result, err := ps.db.ExecContext(ctx, `
		UPDATE signer_frost_user_shares SET
			share_index = $1, encrypted_share = $2, verification_share = $3,
			threshold = $4, total_shares = $5, rotation_generation = $6, updated_at = $7,
			encrypted_user_share_at_dkg = $8, user_verification_share = $9
		WHERE id = $10`,
		share.ShareIndex, share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		share.UpdatedAt,
		share.EncryptedUserShareAtDkg,
		nullString(share.UserVerificationShareHex),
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

func (ps *PostgresStorage) DeleteFrostUserShare(ctx context.Context, id string) error {
	result, err := ps.db.ExecContext(ctx, `DELETE FROM signer_frost_user_shares WHERE id = $1`, id)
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

// App consent management (PostgresStorage implementation).

func (ps *PostgresStorage) RecordAppConsent(ctx context.Context, userID, appID, appName string) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_app_consents (user_id, app_id, app_name, approved_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (user_id, app_id) DO UPDATE
			SET app_name = EXCLUDED.app_name, approved_at = NOW()`,
		userID, appID, appName)
	return err
}

func (ps *PostgresStorage) HasAppConsent(ctx context.Context, userID, appID string) (bool, error) {
	var count int
	err := ps.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM signer_app_consents WHERE user_id = $1 AND app_id = $2`,
		userID, appID).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (ps *PostgresStorage) ListAppConsents(ctx context.Context, userID string) ([]*AppConsent, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT user_id, app_id, COALESCE(app_name, ''), approved_at
		FROM signer_app_consents
		WHERE user_id = $1
		ORDER BY approved_at DESC`,
		userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AppConsent
	for rows.Next() {
		c := &AppConsent{}
		if err := rows.Scan(&c.UserID, &c.AppID, &c.AppName, &c.ApprovedAt); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func (ps *PostgresStorage) RevokeAppConsent(ctx context.Context, userID, appID string) error {
	result, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_app_consents WHERE user_id = $1 AND app_id = $2`, userID, appID)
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

func (ps *PostgresStorage) RevokeAllAppConsents(ctx context.Context, userID string) error {
	_, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_app_consents WHERE user_id = $1`, userID)
	return err
}

func (ps *PostgresStorage) Close() error {
	return ps.db.Close()
}

// Helper functions

func isDuplicateError(err error) bool {
	if err == nil {
		return false
	}
	// Check for PostgreSQL unique violation error code 23505
	if pqErr, ok := err.(*pq.Error); ok {
		return pqErr.Code == "23505"
	}
	return false
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func int64ArrayToInt(arr pq.Int64Array) []int {
	if arr == nil {
		return nil
	}
	result := make([]int, len(arr))
	for i, v := range arr {
		result[i] = int(v)
	}
	return result
}

func intArrayToInt64(arr []int) pq.Int64Array {
	if arr == nil {
		return nil
	}
	result := make(pq.Int64Array, len(arr))
	for i, v := range arr {
		result[i] = int64(v)
	}
	return result
}

// ---- Passkey / WebAuthn Postgres implementations ----

func (ps *PostgresStorage) CreatePasskeyCredential(ctx context.Context, cred *PasskeyCredential) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_passkey_credentials
			(id, user_id, credential_id, public_key, aaguid, sign_count, transport, name, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		cred.ID, cred.UserID, cred.CredentialID, cred.PublicKey,
		cred.AAGUID, int64(cred.SignCount), pq.Array(cred.Transport),
		cred.Name, cred.CreatedAt)
	if err != nil {
		return fmt.Errorf("create passkey credential: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) GetPasskeyCredentialByCredentialID(ctx context.Context, credentialID []byte) (*PasskeyCredential, error) {
	cred := &PasskeyCredential{}
	var lastUsed sql.NullTime
	var transport pq.StringArray

	err := ps.db.QueryRowContext(ctx, `
		SELECT id, user_id, credential_id, public_key, aaguid, sign_count, transport, name, created_at, last_used_at
		FROM signer_passkey_credentials
		WHERE credential_id = $1`, credentialID).
		Scan(&cred.ID, &cred.UserID, &cred.CredentialID, &cred.PublicKey,
			&cred.AAGUID, &cred.SignCount, &transport, &cred.Name,
			&cred.CreatedAt, &lastUsed)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("get passkey credential: %w", err)
	}
	cred.Transport = []string(transport)
	if lastUsed.Valid {
		cred.LastUsedAt = &lastUsed.Time
	}
	return cred, nil
}

func (ps *PostgresStorage) ListPasskeyCredentials(ctx context.Context, userID string) ([]*PasskeyCredential, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, user_id, credential_id, public_key, aaguid, sign_count, transport, name, created_at, last_used_at
		FROM signer_passkey_credentials
		WHERE user_id = $1
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list passkey credentials: %w", err)
	}
	defer rows.Close()

	var creds []*PasskeyCredential
	for rows.Next() {
		c := &PasskeyCredential{}
		var lastUsed sql.NullTime
		var transport pq.StringArray
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey,
			&c.AAGUID, &c.SignCount, &transport, &c.Name,
			&c.CreatedAt, &lastUsed); err != nil {
			return nil, fmt.Errorf("scan passkey credential: %w", err)
		}
		c.Transport = []string(transport)
		if lastUsed.Valid {
			c.LastUsedAt = &lastUsed.Time
		}
		creds = append(creds, c)
	}
	return creds, rows.Err()
}

func (ps *PostgresStorage) UpdatePasskeyCredentialUsage(ctx context.Context, credentialID []byte, signCount uint32) error {
	_, err := ps.db.ExecContext(ctx, `
		UPDATE signer_passkey_credentials
		SET sign_count = $1, last_used_at = NOW()
		WHERE credential_id = $2`,
		int64(signCount), credentialID)
	if err != nil {
		return fmt.Errorf("update passkey usage: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) DeletePasskeyCredential(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_passkey_credentials WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete passkey credential: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) CreateWebAuthnSession(ctx context.Context, session *WebAuthnSession) error {
	userID := sql.NullString{String: session.UserID, Valid: session.UserID != ""}
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_webauthn_sessions (id, user_id, data, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		session.ID, userID, session.Data, session.ExpiresAt, session.CreatedAt)
	if err != nil {
		return fmt.Errorf("create webauthn session: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) GetWebAuthnSession(ctx context.Context, id string) (*WebAuthnSession, error) {
	s := &WebAuthnSession{}
	var userID sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, user_id, data, expires_at, created_at
		FROM signer_webauthn_sessions WHERE id = $1`, id).
		Scan(&s.ID, &userID, &s.Data, &s.ExpiresAt, &s.CreatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("get webauthn session: %w", err)
	}
	if userID.Valid {
		s.UserID = userID.String
	}
	return s, nil
}

func (ps *PostgresStorage) DeleteWebAuthnSession(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_webauthn_sessions WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete webauthn session: %w", err)
	}
	return nil
}

// ---- Recovery challenge Postgres implementations ----

func (ps *PostgresStorage) CreateRecoveryChallenge(ctx context.Context, c *RecoveryChallenge) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_recovery_challenges (id, user_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4)`,
		c.ID, c.UserID, c.ExpiresAt, c.CreatedAt)
	if err != nil {
		return fmt.Errorf("create recovery challenge: %w", err)
	}
	return nil
}

// ConsumeRecoveryChallenge atomically claims the challenge.
//
// The guard lives in the UPDATE's WHERE clause rather than in a read-then-write,
// so concurrent attempts serialise on the row: exactly one updates it and gets a
// row back, every other gets sql.ErrNoRows. A read-then-write would let two
// requests both observe used_at IS NULL and both proceed -- which for a
// credential-reset endpoint is the difference between single-use and not.
func (ps *PostgresStorage) ConsumeRecoveryChallenge(ctx context.Context, id string) (*RecoveryChallenge, error) {
	var c RecoveryChallenge
	err := ps.db.QueryRowContext(ctx, `
		UPDATE signer_recovery_challenges
		   SET used_at = NOW()
		 WHERE id = $1
		   AND used_at IS NULL
		   AND expires_at > NOW()
	 RETURNING id, user_id, expires_at, created_at, used_at`, id,
	).Scan(&c.ID, &c.UserID, &c.ExpiresAt, &c.CreatedAt, &c.UsedAt)
	if err == sql.ErrNoRows {
		return nil, ErrChallengeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("consume recovery challenge: %w", err)
	}
	return &c, nil
}

func (ps *PostgresStorage) DeleteExpiredRecoveryChallenges(ctx context.Context) (int, error) {
	res, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_recovery_challenges WHERE expires_at < NOW() - INTERVAL '24 hours'`)
	if err != nil {
		return 0, fmt.Errorf("delete expired recovery challenges: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ---- Lightning key (LNURL-auth LUD-04) Postgres implementations ----

func (ps *PostgresStorage) CreateLightningKey(ctx context.Context, key *LightningKey) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_lightning_keys (id, user_id, linking_key, name, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		key.ID, key.UserID, key.LinkingKey, key.Name, key.CreatedAt)
	if err != nil {
		if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
			return ErrLightningKeyExists
		}
		return fmt.Errorf("create lightning key: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) GetLightningKeyByLinkingKey(ctx context.Context, linkingKey string) (*LightningKey, error) {
	k := &LightningKey{}
	var lastUsedAt, confirmedAt sql.NullTime
	err := ps.db.QueryRowContext(ctx, `
		SELECT id, user_id, linking_key, name, created_at, last_used_at, confirmed_at
		FROM signer_lightning_keys WHERE linking_key = $1`, linkingKey).
		Scan(&k.ID, &k.UserID, &k.LinkingKey, &k.Name, &k.CreatedAt, &lastUsedAt, &confirmedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrLightningKeyNotFound
		}
		return nil, fmt.Errorf("get lightning key: %w", err)
	}
	if confirmedAt.Valid {
		k.ConfirmedAt = &confirmedAt.Time
	}
	if lastUsedAt.Valid {
		k.LastUsedAt = &lastUsedAt.Time
	}
	return k, nil
}

func (ps *PostgresStorage) ListLightningKeys(ctx context.Context, userID string) ([]*LightningKey, error) {
	rows, err := ps.db.QueryContext(ctx, `
		SELECT id, user_id, linking_key, name, created_at, last_used_at
		FROM signer_lightning_keys WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list lightning keys: %w", err)
	}
	defer rows.Close()

	var result []*LightningKey
	for rows.Next() {
		k := &LightningKey{}
		var lastUsedAt sql.NullTime
		if err := rows.Scan(&k.ID, &k.UserID, &k.LinkingKey, &k.Name, &k.CreatedAt, &lastUsedAt); err != nil {
			return nil, fmt.Errorf("scan lightning key: %w", err)
		}
		if lastUsedAt.Valid {
			k.LastUsedAt = &lastUsedAt.Time
		}
		result = append(result, k)
	}
	return result, rows.Err()
}

func (ps *PostgresStorage) UpdateLightningKeyLastUsed(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx,
		`UPDATE signer_lightning_keys SET last_used_at = NOW() WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("update lightning key last_used_at: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) ConfirmLightningKey(ctx context.Context, id string) error {
	res, err := ps.db.ExecContext(ctx,
		`UPDATE signer_lightning_keys SET confirmed_at = COALESCE(confirmed_at, NOW()) WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("confirm lightning key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLightningKeyNotFound
	}
	return nil
}

func (ps *PostgresStorage) DeleteLightningKey(ctx context.Context, id string) error {
	_, err := ps.db.ExecContext(ctx,
		`DELETE FROM signer_lightning_keys WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete lightning key: %w", err)
	}
	return nil
}

func (ps *PostgresStorage) RecordRetainedDeletion(ctx context.Context, userID, object, reason string) error {
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_account_deletion_retained (user_id, object, reason)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, object) DO UPDATE SET reason = EXCLUDED.reason, last_attempt_at = NOW()`,
		userID, object, reason)
	return err
}

func (ps *PostgresStorage) ListRetainedDeletions(ctx context.Context) ([]*RetainedDeletion, error) {
	rows, err := ps.db.QueryContext(ctx, `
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

func (ps *PostgresStorage) ClearRetainedDeletion(ctx context.Context, userID, object string) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_account_deletion_retained WHERE user_id = $1 AND object = $2`, userID, object)
	return err
}

// ---- LNURL-auth challenges ----

func (ps *PostgresStorage) CreateLightningChallenge(ctx context.Context, c *LightningChallenge) error {
	status := c.Status
	if status == "" {
		status = "pending"
	}
	_, err := ps.db.ExecContext(ctx, `
		INSERT INTO signer_lightning_challenges (k1, session_id, status, user_id, bound_user_id, is_link, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		c.K1, c.SessionID, status, nullString(c.UserID), nullString(c.BoundUserID), c.IsLink, c.ExpiresAt, c.CreatedAt)
	return err
}

func (ps *PostgresStorage) getLightningChallenge(ctx context.Context, where string, arg string) (*LightningChallenge, error) {
	c := &LightningChallenge{}
	var userID, bound, linkingKey sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		SELECT k1, session_id, status, user_id, bound_user_id, is_link, linking_key, expires_at, created_at
		FROM signer_lightning_challenges WHERE `+where+` = $1 AND expires_at > NOW()`, arg).
		Scan(&c.K1, &c.SessionID, &c.Status, &userID, &bound, &c.IsLink, &linkingKey, &c.ExpiresAt, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrLightningChallengeNotFound
	}
	if err != nil {
		return nil, err
	}
	c.UserID, c.BoundUserID, c.LinkingKey = userID.String, bound.String, linkingKey.String
	return c, nil
}

func (ps *PostgresStorage) GetLightningChallenge(ctx context.Context, k1 string) (*LightningChallenge, error) {
	return ps.getLightningChallenge(ctx, "k1", k1)
}

func (ps *PostgresStorage) GetLightningChallengeBySession(ctx context.Context, sessionID string) (*LightningChallenge, error) {
	return ps.getLightningChallenge(ctx, "session_id", sessionID)
}

// AuthenticateLightningChallenge is one conditional UPDATE, so two callbacks
// for the same k1 (on any replicas) cannot both succeed.
func (ps *PostgresStorage) AuthenticateLightningChallenge(ctx context.Context, k1, userID, linkingKey string) error {
	res, err := ps.db.ExecContext(ctx, `
		UPDATE signer_lightning_challenges SET status = 'authenticated', user_id = $2, linking_key = $3
		WHERE k1 = $1 AND status = 'pending' AND expires_at > NOW()`, k1, userID, nullString(linkingKey))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrLightningChallengeNotFound
	}
	return nil
}

// ConsumeLightningChallenge is one conditional DELETE ... RETURNING, so an
// authenticated challenge yields a sign-in exactly once.
func (ps *PostgresStorage) ConsumeLightningChallenge(ctx context.Context, sessionID string) (string, error) {
	var userID sql.NullString
	err := ps.db.QueryRowContext(ctx, `
		DELETE FROM signer_lightning_challenges
		WHERE session_id = $1 AND status = 'authenticated' AND expires_at > NOW()
		RETURNING user_id`, sessionID).Scan(&userID)
	if err == sql.ErrNoRows {
		return "", ErrLightningChallengeNotFound
	}
	return userID.String, err
}

func (ps *PostgresStorage) CleanExpiredLightningChallenges(ctx context.Context) error {
	_, err := ps.db.ExecContext(ctx, `DELETE FROM signer_lightning_challenges WHERE expires_at <= NOW()`)
	return err
}

// CompleteFrostMigration: see the Storage interface. The key row is updated
// first, conditionally on key_type = local, which also takes its row lock, so
// two migrations of one key serialize here and the second finds 0 rows.
func (ps *PostgresStorage) CompleteFrostMigration(ctx context.Context, share *FrostUserShare) error {
	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now

	tx, err := ps.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE signer_keys SET key_type = $1, encrypted_nsec = '', encryption_method = 'vault', encrypted_nsec_prev = NULL
		WHERE id = $2 AND key_type = $3`,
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
		switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM signer_keys WHERE id = $1`, share.KeyID).Scan(&one); {
		case err == sql.ErrNoRows:
			return ErrKeyNotFound
		case err != nil:
			return err
		}
		return ErrFrostMigrationConflict
	}

	var one int
	switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM signer_frost_user_shares WHERE key_id = $1`, share.KeyID).Scan(&one); {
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
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		share.ID, share.KeyID, share.OwnerID, share.ShareIndex,
		share.EncryptedShare, share.VerificationShare,
		share.Threshold, share.TotalShares, share.RotationGeneration,
		share.CreatedAt, share.UpdatedAt,
		share.EncryptedUserShareAtDkg, nullString(share.UserVerificationShareHex)); err != nil {
		if isDuplicateError(err) {
			return ErrFrostUserShareExists
		}
		return err
	}
	return tx.Commit()
}
