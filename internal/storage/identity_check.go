package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// IdentityCheck says whether an account's stored pubkey is the one the signer
// derives for it. It carries no key material, so it is safe to print.
type IdentityCheck struct {
	AccountID string
	Match     bool
}

// errCannotConnect leaves out the cause: the driver's errors can quote the whole
// database URL, password included.
var errCannotConnect = errors.New("cannot connect to the database: check DATABASE_URL")

// CheckStoredIdentities checks every account that has a stored pubkey and no
// signing key: those are known to other services by the derived pubkey.
//
// For an operator, against a live database. It does not use NewPostgresStorage,
// which migrates and fills in pubkeys. Everything runs in one read-only
// transaction, and a missing seed is an error, never created.
func CheckStoredIdentities(ctx context.Context, dsn string) ([]IdentityCheck, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, errCannotConnect
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errCannotConnect
	}
	defer func() { _ = tx.Rollback() }()

	var seed string
	err = tx.QueryRowContext(ctx, `SELECT value FROM signer_settings WHERE key = $1`, platformIdentitySeedKey).Scan(&seed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("this database has no platform identity seed")
	}
	if err != nil {
		return nil, fmt.Errorf("read platform identity seed: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT a.id, a.pubkey FROM signer_web_accounts a
		WHERE a.pubkey <> '' AND NOT EXISTS (SELECT 1 FROM signer_keys k WHERE k.owner_id = a.id)
		ORDER BY a.created_at, a.id`)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer rows.Close()
	var out []IdentityCheck
	for rows.Next() {
		var id, stored string
		if err := rows.Scan(&id, &stored); err != nil {
			return nil, fmt.Errorf("read account: %w", err)
		}
		derived, err := platformPubkey(seed, id)
		if err != nil {
			return nil, errors.New("the platform identity seed is not usable")
		}
		out = append(out, IdentityCheck{AccountID: id, Match: strings.EqualFold(stored, derived)})
	}
	return out, rows.Err()
}
