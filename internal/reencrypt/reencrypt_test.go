package reencrypt

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Same rule as the storage tests: only signer_test / signer_test_<suffix>,
// never anything that mentions production, because these tests truncate.
var testDB = regexp.MustCompile(`^signer_test(?:_([a-z0-9]+))?$`)

const ownDB = "signer_test_reencrypt"

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL is not set in CI")
		}
		t.Skip("TEST_DATABASE_URL not set")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var name string
	if err := admin.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if m := testDB.FindStringSubmatch(name); m == nil || strings.Contains(m[1], "prod") {
		t.Fatalf("refusing to run against database %q", name)
	}
	// Own database: CI runs packages in parallel, and the storage tests
	// truncate every signer_ table of the shared one.
	var exists bool
	if err := admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, ownDB).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE ` + ownDB); err != nil {
			t.Fatalf("create %s: %v", ownDB, err)
		}
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + ownDB
	dsn = u.String()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// Creates and migrates the schema.
	ps, err := storage.NewPostgresStorage(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ps.Close()
	if _, err := db.Exec(`TRUNCATE signer_frost_shares, signer_frost_keys, signer_settings, signer_keys CASCADE`); err != nil {
		t.Fatal(err)
	}
	return db
}

func key(t *testing.T, b string) *crypto.Encryptor {
	t.Helper()
	e, err := crypto.NewEncryptor(strings.Repeat(b, 32))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func enc(t *testing.T, e *crypto.Encryptor, s string) string {
	t.Helper()
	ct, err := e.Encrypt(s)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func encB(t *testing.T, e *crypto.Encryptor, b []byte) []byte {
	t.Helper()
	ct, err := e.EncryptBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

type fixture struct {
	old, new             *crypto.Encryptor
	nsec, prev, identity string
	share                []byte
	plain                string
}

func seed(t *testing.T, db *sql.DB) *fixture {
	t.Helper()
	f := &fixture{
		old: key(t, "ab"), new: key(t, "cd"),
		nsec: strings.Repeat("11", 32), prev: strings.Repeat("22", 32), identity: strings.Repeat("33", 32),
		share: []byte("frost-share-bytes"),
		plain: strings.Repeat("44", 32),
	}
	ins := `INSERT INTO signer_keys (id, pubkey, encrypted_nsec, encrypted_nsec_prev) VALUES ($1, $2, $3, $4)`
	for _, r := range [][]any{
		{"k-old", "p1", enc(t, f.old, f.nsec), enc(t, f.old, f.prev)},
		{"k-new", "p2", enc(t, f.new, strings.Repeat("55", 32)), nil},
		{"k-vault", "p3", "vault:v1:abc", nil},
		{"k-pbk", "p4", "pbk:salt:ct", "pbk:salt:ct"},
		{"k-pbk2", "p5", "pbk2:salt:ct", nil},
		{"k-plain", "p6", f.plain, nil},
		{"k-proxy", "p7", "", nil},
	} {
		if _, err := db.Exec(ins, r...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO signer_settings (key, value) VALUES ('signer_identity', $1), ('recovery_opt_out:u', 'true')`, enc(t, f.old, f.identity)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO signer_frost_keys (id, pubkey, threshold, total_shares, group_public_key, verification_shares) VALUES ('fk', 'fp', 2, 3, '\x00', '\x00')`); err != nil {
		t.Fatal(err)
	}
	shares := `INSERT INTO signer_frost_shares (id, frost_key_id, share_index, encrypted_share, is_local) VALUES ($1, 'fk', $2, $3, $4)`
	for _, r := range [][]any{
		{"s-old", 1, encB(t, f.old, f.share), true},
		{"s-raw", 2, []byte("not-encrypted-share"), true},
		{"s-remote", 3, nil, false},
	} {
		if _, err := db.Exec(shares, r...); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// snapshot reads every value the tool could touch.
func snapshot(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	q := func(sqlText string) {
		rows, err := db.Query(sqlText)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var v []byte
			if err := rows.Scan(&k, &v); err != nil {
				t.Fatal(err)
			}
			out[k] = string(v)
		}
	}
	q(`SELECT 'nsec/'||id, convert_to(encrypted_nsec, 'UTF8') FROM signer_keys`)
	q(`SELECT 'prev/'||id, convert_to(encrypted_nsec_prev, 'UTF8') FROM signer_keys`)
	q(`SELECT 'set/'||key, convert_to(value, 'UTF8') FROM signer_settings`)
	q(`SELECT 'share/'||id, encrypted_share FROM signer_frost_shares`)
	return out
}

func col(t *testing.T, r *Report, name string) *Column {
	t.Helper()
	for _, c := range r.Columns {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no column %s in report", name)
	return nil
}

var oldKeyLocations = map[string]bool{"nsec/k-old": true, "prev/k-old": true, "set/signer_identity": true, "share/s-old": true}

func TestDryRunCountsEveryFormatAndWritesNothing(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	before := snapshot(t, db)

	rep, err := Run(context.Background(), db, f.old, f.new, true)
	if err != nil {
		t.Fatal(err)
	}
	nsec := col(t, rep, "signer_keys.encrypted_nsec").Counts
	for cl, n := range map[Class]int{OldKey: 1, AlreadyNew: 1, Vault: 1, Passphrase: 2, Other: 1, Empty: 1} {
		if nsec[cl] != n {
			t.Errorf("encrypted_nsec %s = %d, want %d", cl, nsec[cl], n)
		}
	}
	if c := col(t, rep, "signer_keys.encrypted_nsec_prev").Counts; c[OldKey] != 1 || c[Passphrase] != 1 {
		t.Errorf("encrypted_nsec_prev counts = %v", c)
	}
	if c := col(t, rep, "signer_settings.value").Counts; c[OldKey] != 1 || c[Other] != 1 {
		t.Errorf("signer_settings counts = %v", c)
	}
	if c := col(t, rep, "signer_frost_shares.encrypted_share").Counts; c[OldKey] != 1 || c[Other] != 1 || c[Empty] != 1 {
		t.Errorf("frost share counts = %v", c)
	}
	for _, c := range rep.Columns {
		if c.Rewritten != 0 {
			t.Errorf("dry run rewrote %d in %s", c.Rewritten, c.Name)
		}
	}
	after := snapshot(t, db)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("dry run changed %s", k)
		}
	}
}

func TestApplyMovesOldKeyValuesAndLeavesTheRestByteIdentical(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	before := snapshot(t, db)

	rep, err := Run(context.Background(), db, f.old, f.new, false)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, c := range rep.Columns {
		total += c.Rewritten
	}
	if total != 4 {
		t.Fatalf("rewrote %d values, want 4 (nsec, prev, identity, frost share)\n%s", total, rep)
	}
	after := snapshot(t, db)

	for loc, pt := range map[string]string{"nsec/k-old": f.nsec, "prev/k-old": f.prev, "set/signer_identity": f.identity} {
		got, err := f.new.Decrypt(after[loc])
		if err != nil || got != pt {
			t.Errorf("%s does not decrypt to its original under the new key", loc)
		}
		if _, err := f.old.Decrypt(after[loc]); err == nil {
			t.Errorf("%s still opens under the old key", loc)
		}
	}
	got, err := f.new.DecryptBytes([]byte(after["share/s-old"]))
	if err != nil || !bytes.Equal(got, f.share) {
		t.Error("frost share does not decrypt to its original under the new key")
	}
	for k, v := range before {
		if !oldKeyLocations[k] && after[k] != v {
			t.Errorf("%s changed but is not an old-key value", k)
		}
	}
}

func TestRerunIsIdempotent(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	if _, err := Run(context.Background(), db, f.old, f.new, false); err != nil {
		t.Fatal(err)
	}
	// The fixture's never-encrypted share opens under neither key, and nothing
	// is left under the old key to confirm it, so the rerun stops, by design
	// (the runbook requires other_untouched=0 on signer_frost_shares).
	if _, err := Run(context.Background(), db, f.old, f.new, false); !errors.Is(err, ErrUnconfirmedOldKey) {
		t.Fatalf("rerun with an unreadable share: err = %v, want ErrUnconfirmedOldKey", err)
	}
	if _, err := db.Exec(`DELETE FROM signer_frost_shares WHERE id = 's-raw'`); err != nil {
		t.Fatal(err)
	}
	first := snapshot(t, db)
	rep, err := Run(context.Background(), db, f.old, f.new, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Columns {
		if c.Rewritten != 0 || c.Counts[OldKey] != 0 {
			t.Errorf("rerun touched %s: %+v", c.Name, c)
		}
	}
	if c := col(t, rep, "signer_keys.encrypted_nsec").Counts; c[AlreadyNew] != 2 {
		t.Errorf("rerun saw %d already-new nsecs, want 2", c[AlreadyNew])
	}
	second := snapshot(t, db)
	for k, v := range first {
		if second[k] != v {
			t.Errorf("rerun changed %s (double wrap?)", k)
		}
	}
}

func TestWrongOldKeyBlocksAndWritesNothing(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	before := snapshot(t, db)

	rep, err := Run(context.Background(), db, key(t, "ef"), f.new, false)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
	if !rep.Blocked() || !strings.Contains(rep.String(), "BLOCKED") {
		t.Error("report does not say it is blocked")
	}
	after := snapshot(t, db)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("blocked run changed %s", k)
		}
	}
}

func TestSameOrMissingKeyRefused(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	if _, err := Run(context.Background(), db, f.old, key(t, "ab"), false); err == nil {
		t.Error("old == new accepted")
	}
	if _, err := Run(context.Background(), db, nil, f.new, true); err == nil {
		t.Error("missing old key accepted")
	}
}

func TestReportNeverContainsKeyMaterial(t *testing.T) {
	db := openDB(t)
	f := seed(t, db)
	rep, err := Run(context.Background(), db, f.old, f.new, true)
	if err != nil {
		t.Fatal(err)
	}
	s := rep.String()
	for _, secret := range []string{f.nsec, f.prev, f.identity, f.plain, string(f.share), strings.Repeat("ab", 32), strings.Repeat("cd", 32)} {
		if strings.Contains(s, secret) {
			t.Fatal("report contains secret material")
		}
	}
}

// Review MEDIUM: with no "enc:" value under the old key (prod signer_keys has
// none), a WRONG old key used to leave FROST shares as other_untouched and pass
// the old_key=0 check; retiring the old key then lost them. Both dry run and
// apply must fail when nothing confirms the old key and a share opens under
// neither key.
func TestWrongOldKeyWithOnlyFrostSharesFails(t *testing.T) {
	db := openDB(t)
	realOld, newKey, wrongOld := key(t, "ab"), key(t, "cd"), key(t, "ef")
	if _, err := db.Exec(`INSERT INTO signer_keys (id, pubkey, encrypted_nsec) VALUES ('k-pbk', 'p1', 'pbk2:salt:ct')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO signer_frost_keys (id, pubkey, threshold, total_shares, group_public_key, verification_shares) VALUES ('fk', 'fp', 2, 3, '\x00', '\x00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO signer_frost_shares (id, frost_key_id, share_index, encrypted_share, is_local) VALUES ('s1', 'fk', 1, $1, true)`, encB(t, realOld, []byte("share"))); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, db)

	for _, dry := range []bool{true, false} {
		rep, err := Run(context.Background(), db, wrongOld, newKey, dry)
		if !errors.Is(err, ErrUnconfirmedOldKey) {
			t.Fatalf("dryRun=%v: err = %v, want ErrUnconfirmedOldKey\n%v", dry, err, rep)
		}
	}
	after := snapshot(t, db)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed", k)
		}
	}

	// The right old key is confirmed by the share itself and goes through.
	if _, err := Run(context.Background(), db, realOld, newKey, false); err != nil {
		t.Fatalf("right old key refused: %v", err)
	}
}
