package storage

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCheckStoredIdentities(t *testing.T) {
	ps := getTestPostgresStorage(t)
	defer ps.Close()
	ctx, dsn := context.Background(), os.Getenv("TEST_DATABASE_URL")
	seeds := func() (n int) {
		t.Helper()
		if err := ps.db.QueryRow(`SELECT count(*) FROM signer_settings WHERE key = $1`, platformIdentitySeedKey).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if _, err := ps.db.Exec(`DELETE FROM signer_settings WHERE key = $1`, platformIdentitySeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckStoredIdentities(ctx, dsn); err == nil || seeds() != 0 {
		t.Fatalf("with no seed: err %v, %d seeds afterwards; want an error and none", err, seeds())
	}

	derived := func(id string) string {
		t.Helper()
		pk, err := ps.DeriveUserPubkey(ctx, id) // also creates the seed
		if err != nil {
			t.Fatal(err)
		}
		return pk
	}
	other := strings.Repeat("ab", 32)
	start := time.Now().Add(-time.Hour)
	for i, u := range []struct{ id, pubkey string }{
		{"same", derived("same")}, {"different", other}, {"someone-elses", derived("same")[:63] + "g"}, {"empty", ""}, {"has-key", strings.Repeat("cd", 32)},
	} {
		at := start.Add(time.Duration(i) * time.Minute)
		if err := ps.CreateUser(ctx, &User{ID: u.id, Username: u.id, Pubkey: u.pubkey, PasswordHash: "x", CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ps.CreateKey(ctx, &Key{ID: "k", Name: "k", Pubkey: strings.Repeat("ef", 32), EncryptedNsec: "x", OwnerID: "has-key", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	got, err := CheckStoredIdentities(ctx, dsn)
	want := []IdentityCheck{{"same", true}, {"different", false}, {"someone-elses", false}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	if u, err := ps.GetUser(ctx, "empty"); err != nil || u.Pubkey != "" {
		t.Errorf("the check filled in a pubkey: %+v, %v", u, err)
	}
}

func TestCheckStoredIdentities_BadURLIsNotQuoted(t *testing.T) {
	_, err := CheckStoredIdentities(context.Background(), "postgres://u:hunter2@host:notaport/db")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v, want one without the password", err)
	}
}
