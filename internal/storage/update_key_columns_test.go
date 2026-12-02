package storage

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// UpdateKey writes the same columns on every backend: the user-editable
// settings and the key's kind/proxy target. It never writes the identity or
// the secret (pubkey, encrypted_nsec, encryption_method, owner_id, is_primary,
// created_*, single_grant), which have their own calls. MemoryStorage used to
// store the whole struct, so a caller relying on UpdateKey for one of those
// passed every memory-backed test and silently did nothing in production.
func TestUpdateKey_WritesTheSameColumnsOnEveryBackend(t *testing.T) {
	backends := map[string]func(t *testing.T) Storage{
		"memory": func(t *testing.T) Storage { return NewMemoryStorage() },
		"sqlite": func(t *testing.T) Storage {
			s, err := NewSQLiteStorage(t.TempDir() + "/test.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"postgres": func(t *testing.T) Storage { return getTestPostgresStorage(t) }, // needs TEST_DATABASE_URL
	}
	for name, mk := range backends {
		t.Run(name, func(t *testing.T) {
			s := mk(t)
			ctx := context.Background()
			created := time.Now().UTC().Truncate(time.Second)
			if err := s.CreateUser(ctx, &User{ID: "owner1", Username: "owner1", PasswordHash: "x", Role: "user", CreatedAt: created, UpdatedAt: created}); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateUser(ctx, &User{ID: "owner2", Username: "owner2", PasswordHash: "x", Role: "user", CreatedAt: created, UpdatedAt: created}); err != nil {
				t.Fatal(err)
			}
			orig := &Key{
				ID: "k1", Name: "before", Pubkey: "aa11", KeyType: KeyTypeLocal,
				EncryptedNsec: "enc:original", EncryptionMethod: "local",
				CreatedAt: created, CreatedBy: "creator", OwnerID: "owner1",
			}
			if err := s.CreateKey(ctx, orig); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPrimaryKey(ctx, "owner1", "k1"); err != nil {
				t.Fatal(err)
			}

			upd := &Key{
				ID: "k1",
				// Written by UpdateKey:
				Name: "after", RequireApproval: true, DisposableMode: true, CoverTraffic: true, TorEgress: true,
				Relays: []string{"wss://r.example"}, KeyType: KeyTypeProxy,
				BunkerURI: "bunker://x", UpstreamPubkey: "bb22",
				// Never written by UpdateKey:
				Pubkey: "cc33", EncryptedNsec: "", EncryptionMethod: "vault",
				OwnerID: "owner2", IsPrimary: false, SingleGrant: true,
				CreatedBy: "someone-else", CreatedAt: created.Add(time.Hour), RelayMode: "manual",
			}
			if err := s.UpdateKey(ctx, upd); err != nil {
				t.Fatal(err)
			}

			got, err := s.GetKey(ctx, "k1")
			if err != nil {
				t.Fatal(err)
			}
			check := func(field string, have, want interface{}) {
				t.Helper()
				if !reflect.DeepEqual(have, want) {
					t.Errorf("%s = %v, want %v", field, have, want)
				}
			}
			check("Name", got.Name, "after")
			check("RequireApproval", got.RequireApproval, true)
			check("DisposableMode", got.DisposableMode, true)
			check("CoverTraffic", got.CoverTraffic, true)
			check("TorEgress", got.TorEgress, true)
			check("Relays", got.Relays, []string{"wss://r.example"})
			check("KeyType", got.KeyType, KeyTypeProxy)
			check("BunkerURI", got.BunkerURI, "bunker://x")
			check("UpstreamPubkey", got.UpstreamPubkey, "bb22")

			check("Pubkey", got.Pubkey, "aa11")
			check("EncryptedNsec", got.EncryptedNsec, "enc:original")
			check("EncryptionMethod", got.EncryptionMethod, "local")
			check("OwnerID", got.OwnerID, "owner1")
			check("IsPrimary", got.IsPrimary, true)
			check("SingleGrant", got.SingleGrant, false)
			check("CreatedBy", got.CreatedBy, "creator")
			check("CreatedAt", got.CreatedAt.UTC().Truncate(time.Second).Equal(created), true)
			check("RelayMode", got.RelayMode, "") // not stored by any SQL backend

			if _, err := s.GetKeyByPubkey(ctx, "aa11"); err != nil {
				t.Errorf("lookup by original pubkey after update: %v", err)
			}
			if _, err := s.GetKeyByPubkey(ctx, "cc33"); err == nil {
				t.Error("key reachable by a pubkey UpdateKey must not have written")
			}
			if k, err := s.GetKeyByName(ctx, "after"); err != nil || k.ID != "k1" {
				t.Errorf("lookup by new name: %v", err)
			}
		})
	}
}
