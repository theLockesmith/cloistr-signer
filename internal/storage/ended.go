package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
)

// EndedAccountKept is how long the record of a deleted account stays: a day more than
// the longest sign-in of any of our apps (Mail, 30 days), which has run out by then.
const EndedAccountKept = 31 * 24 * time.Hour

// FrostKeyImported is the CreatedBy of a threshold key that came in as a share.
const FrostKeyImported = "import"

// frostKeyProven reports whether a threshold key counts as its owner's own: made here for
// an account. An imported share may be a part of a key that several people hold.
func frostKeyProven(k *FrostKey) bool {
	return k.OwnerID != "" && k.CreatedBy != FrostKeyImported
}

// provenFrost is frostKeyProven in SQL.
const provenFrost = ` AND COALESCE(owner_id, '') <> '' AND COALESCE(created_by, '') <> '` + FrostKeyImported + `'`

// ownersOf selects the accounts that are known to hold a signing key. The key of a row
// in signer_keys was made here, or the person showed its secret or a signature by it.
func ownersOf(ph string) string {
	return `(SELECT owner_id FROM signer_keys WHERE pubkey = ` + ph + ` UNION SELECT owner_id FROM signer_frost_keys WHERE pubkey = ` + ph + provenFrost + `)`
}

func endedHash(enc *crypto.Encryptor, pubkey string) string {
	return enc.KeyedHash("signer_ended_accounts", pubkey)
}

// derivedOwner returns the account whose derived key is pubkey, "" if none: the key by
// which the apps know somebody who has no signing key. The column only finds the account;
// it is not proof of anything, so the key is derived again and compared.
func derivedOwner(ctx context.Context, db *sql.DB, ph, pubkey string, derive func(context.Context, string) (string, error)) (string, error) {
	rows, err := db.QueryContext(ctx, `SELECT id FROM signer_web_accounts WHERE pubkey = `+ph, pubkey)
	if err != nil {
		return "", err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return "", err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return "", err
	}
	for _, id := range ids {
		if pk, err := derive(ctx, id); err != nil {
			return "", err
		} else if pk == pubkey {
			return id, nil
		}
	}
	return "", nil
}

// recordEndedAccount notes each key that an account being deleted was known by: its
// signing keys, and the derived one if the store knows it.
func recordEndedAccount(ctx context.Context, tx *sql.Tx, enc *crypto.Encryptor, userID, derived, ph string) error {
	rows, err := tx.QueryContext(ctx, `SELECT pubkey FROM signer_keys WHERE owner_id = `+ph+` UNION SELECT pubkey FROM signer_frost_keys WHERE owner_id = `+ph+provenFrost, userID)
	if err != nil {
		return err
	}
	var pubkeys []string
	for rows.Next() {
		var pk string
		if err := rows.Scan(&pk); err != nil {
			_ = rows.Close()
			return err
		}
		pubkeys = append(pubkeys, pk)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if derived != "" {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM signer_web_accounts WHERE id = `+ph, userID).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			pubkeys = append(pubkeys, derived)
		}
	}
	second := "$2"
	if ph == "?1" {
		second = "?2"
	}
	for _, pk := range pubkeys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO signer_ended_accounts (pubkey_hash, ended_at) VALUES (`+ph+`, `+second+`)
			ON CONFLICT (pubkey_hash) DO UPDATE SET ended_at = excluded.ended_at`, endedHash(enc, pk), time.Now().UnixNano()); err != nil {
			return err
		}
	}
	return nil
}

// sessionsEnded adds the record of a deleted account to what the current ones say.
func sessionsEnded(ctx context.Context, db *sql.DB, enc *crypto.Encryptor, ph, pubkey string, accounts int, ended time.Time) (at, deletedAt time.Time, err error) {
	var gone int64
	switch err := db.QueryRowContext(ctx, `SELECT ended_at FROM signer_ended_accounts WHERE pubkey_hash = `+ph, endedHash(enc, pubkey)).Scan(&gone); {
	case err == sql.ErrNoRows:
		return ended, deletedAt, nil
	case err != nil:
		return at, deletedAt, err
	}
	if accounts == 0 {
		deletedAt = time.Unix(0, gone)
	}
	return latest(ended, time.Unix(0, gone)), deletedAt, nil
}

func forgetEndedAccounts(ctx context.Context, db *sql.DB, ph string, now time.Time) (int, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM signer_ended_accounts WHERE ended_at <= `+ph, now.Add(-EndedAccountKept).UnixNano())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
