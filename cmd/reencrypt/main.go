// Command reencrypt rotates the signer's server-held ENCRYPTION_KEY: it moves
// every value stored under the old key to the new key, in PostgreSQL.
//
// Keys are read from the environment, never from flags (flags show up in
// process listings):
//
//	OLD_ENCRYPTION_KEY  the key the data is under now (64 hex chars)
//	NEW_ENCRYPTION_KEY  the key to move it to (64 hex chars)
//	DATABASE_URL        the signer's PostgreSQL DSN
//
// It is a dry run unless -apply is given. A dry run decrypt-checks every value
// and prints counts per column; it writes nothing. -apply does the same check
// first and writes nothing if any "enc:" value opens under neither key.
//
// Run it with every signer replica stopped: a signer still holding the old key
// cannot read values once they move, and the new signer cannot read values
// that have not. Order: scale the signer to 0, dry run, -apply, dry run again
// (expect old_key=0), put the new key in signer-secret, scale back up.
//
// What it touches and what it leaves alone: see package internal/reencrypt.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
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
	if v == "" {
		return nil, fmt.Errorf("%s is not set", name)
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
