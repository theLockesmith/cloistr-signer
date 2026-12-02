// Command reencrypt rotates the signer's server-held ENCRYPTION_KEY: it moves
// every value stored under the old key to the new key, in PostgreSQL.
//
// Keys are never given as flags (process listings) or typed inline (shell
// history). Each key is read from a file, or from the environment:
//
//	OLD_ENCRYPTION_KEY_FILE  file holding the key the data is under now
//	NEW_ENCRYPTION_KEY_FILE  file holding the key to move it to
//	OLD_ENCRYPTION_KEY / NEW_ENCRYPTION_KEY  the same, from the environment
//	                         (e.g. the pod env from signer-secret); a _FILE
//	                         variable wins if both are set
//	DATABASE_URL             the signer's PostgreSQL DSN
//
// Keys are 64 hex characters. Errors name the variable, never the value.
//
// It is a dry run unless -apply is given. A dry run decrypt-checks every value
// and prints counts per column; it writes nothing. Both modes fail when the
// old key is not confirmed by any stored value while FROST shares open under
// neither key (that is what a wrong old key looks like). -apply also writes
// nothing if any "enc:" value opens under neither key.
//
// Runbook. Run with every signer replica stopped: a signer on the old key
// cannot read moved values, and one on the new key cannot read unmoved ones.
//
//  1. Scale the signer to 0. Write both keys to files readable only by you
//     (chmod 600), or run where the env comes from the secret.
//  2. Dry run. Required: undecryptable=0 everywhere, and other_untouched=0 on
//     signer_frost_shares.encrypted_share. Anything else: stop.
//  3. -apply.
//  4. Dry run again. Required: old_key=0 in every column.
//  5. Put the new key in signer-secret, scale back up, check a login.
//
// Interrupted or partial runs. Each column is its own transaction, so a run
// stopped between columns leaves some columns on the new key and some on the
// old. Nothing is lost: rerun -apply with the same keys and it finishes, since
// values already on the new key are skipped. (A rerun can stop with the
// "old key not confirmed" error only when nothing is left under the old key
// and some share opens under neither; step 2 rules that out.)
//
// Rollback. Rerun with the keys swapped (old file = the new key, new file =
// the old key): every value moves back. Keep the old key until step 5 is
// confirmed.
//
// What it touches and what it leaves alone: see package internal/reencrypt.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/reencrypt"
)

func main() {
	apply := flag.Bool("apply", false, "write the re-encrypted values (default: dry run, writes nothing)")
	flag.Parse()

	oldKey, err := keyFromEnv("OLD_ENCRYPTION_KEY")
	if err != nil {
		fail(err)
	}
	newKey, err := keyFromEnv("NEW_ENCRYPTION_KEY")
	if err != nil {
		fail(err)
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		fail(fmt.Errorf("DATABASE_URL is not set"))
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		fail(fmt.Errorf("open database: %w", err))
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	rep, err := reencrypt.Run(ctx, db, oldKey, newKey, !*apply)
	if rep != nil {
		fmt.Print(rep.String())
	}
	if err != nil {
		fail(err)
	}
}

// keyFromEnv builds an encryptor from an environment variable. Error messages
// name the variable, never its value.
func keyFromEnv(name string) (*crypto.Encryptor, error) {
	v := os.Getenv(name)
	if path := os.Getenv(name + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s_FILE: cannot read the file", name)
		}
		v, name = strings.TrimSpace(string(b)), name+"_FILE"
	}
	if v == "" {
		return nil, fmt.Errorf("%s (or %s_FILE) is not set", name, name)
	}
	enc, err := crypto.NewEncryptor(v)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid 64-hex-character key", name)
	}
	return enc, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "reencrypt:", err)
	os.Exit(1)
}
