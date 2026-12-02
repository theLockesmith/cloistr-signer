package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

// FROST Path A migration turns a local key into a frost-user key: insert the
// signer's share, flip key_type, wipe the nsec ciphertext. These used to be
// separate statements with hand-written rollbacks, so a crash or a failing
// rollback between them left a key typed frost-user that still held its full
// nsec, or one typed frost-user with no share (unusable). CompleteFrostMigration
// does all three in one transaction, and only while the key is still local, so
// a concurrent second migration of the same key changes nothing.
func TestCompleteFrostMigration_AllOrNothingOnEveryBackend(t *testing.T) {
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
			ctx := context.Background()
			created := time.Now().UTC().Truncate(time.Second)
			setup := func(t *testing.T) Storage {
				s := mk(t)
				if err := s.CreateUser(ctx, &User{ID: "owner1", Username: "owner1", PasswordHash: "x", Role: "user", CreatedAt: created, UpdatedAt: created}); err != nil {
					t.Fatal(err)
				}
				for _, id := range []string{"k1", "k2"} {
					if err := s.CreateKey(ctx, &Key{
						ID: id, Name: id, Pubkey: "pub-" + id, KeyType: KeyTypeLocal,
						EncryptedNsec: "vault:v1:nsec-" + id, EncryptionMethod: "vault",
						CreatedAt: created, OwnerID: "owner1",
					}); err != nil {
						t.Fatal(err)
					}
				}
				return s
			}
			share := func(id, keyID string) *FrostUserShare {
				return &FrostUserShare{
					ID: id, KeyID: keyID, OwnerID: "owner1", ShareIndex: 1,
					EncryptedShare: []byte("vault:v1:share"), VerificationShare: []byte{2, 1},
					Threshold: 2, TotalShares: 2,
					EncryptedUserShareAtDkg: []byte("vault:v1:user"), UserVerificationShareHex: "02ab",
				}
			}
			assertUntouched := func(t *testing.T, s Storage, keyID string) {
				t.Helper()
				k, err := s.GetKey(ctx, keyID)
				if err != nil {
					t.Fatal(err)
				}
				if k.KeyType != KeyTypeLocal || k.EncryptedNsec != "vault:v1:nsec-"+keyID {
					t.Fatalf("key %s changed by a migration that failed: type=%q nsec=%q", keyID, k.KeyType, k.EncryptedNsec)
				}
			}

			t.Run("success converts in one step", func(t *testing.T) {
				s := setup(t)
				// Leave a retained previous ciphertext, which must be wiped too.
				if err := s.RewrapKeyCiphertext(ctx, "k1", "vault:v1:nsec-k1", "vault:v1:nsec2-k1", "vault"); err != nil {
					t.Fatal(err)
				}
				if prev, _ := s.GetKeyPrevCiphertext(ctx, "k1"); prev == "" {
					t.Fatal("setup: no retained previous ciphertext")
				}
				if err := s.CompleteFrostMigration(ctx, share("s1", "k1")); err != nil {
					t.Fatalf("CompleteFrostMigration: %v", err)
				}
				k, err := s.GetKey(ctx, "k1")
				if err != nil {
					t.Fatal(err)
				}
				if k.KeyType != KeyTypeFrostUser || k.EncryptedNsec != "" || k.EncryptionMethod != "vault" {
					t.Fatalf("after migration: type=%q nsec=%q method=%q", k.KeyType, k.EncryptedNsec, k.EncryptionMethod)
				}
				if prev, _ := s.GetKeyPrevCiphertext(ctx, "k1"); prev != "" {
					t.Fatal("retained previous nsec ciphertext survived the migration")
				}
				if _, err := s.GetFrostUserShareByKeyID(ctx, "k1"); err != nil {
					t.Fatalf("share row missing: %v", err)
				}
			})

			t.Run("share insert fails: key keeps its nsec and type", func(t *testing.T) {
				s := setup(t)
				// A share row with the same id already exists (for another key),
				// so the insert fails after the key update has run.
				if err := s.CreateFrostUserShare(ctx, share("dup", "k2")); err != nil {
					t.Fatal(err)
				}
				if err := s.CompleteFrostMigration(ctx, share("dup", "k1")); err == nil {
					t.Fatal("migration with a colliding share id succeeded")
				}
				assertUntouched(t, s, "k1")
			})

			t.Run("second migration of the same key is refused and changes nothing", func(t *testing.T) {
				s := setup(t)
				if err := s.CompleteFrostMigration(ctx, share("s1", "k1")); err != nil {
					t.Fatal(err)
				}
				err := s.CompleteFrostMigration(ctx, share("s2", "k1"))
				if !errors.Is(err, ErrFrostMigrationConflict) {
					t.Fatalf("second migration: err=%v, want ErrFrostMigrationConflict", err)
				}
				got, err := s.GetFrostUserShareByKeyID(ctx, "k1")
				if err != nil || got.ID != "s1" {
					t.Fatalf("first share replaced or lost: %+v %v", got, err)
				}
			})

			t.Run("a share already present for a still-local key is refused", func(t *testing.T) {
				s := setup(t)
				if err := s.CreateFrostUserShare(ctx, share("orphan", "k1")); err != nil {
					t.Fatal(err)
				}
				err := s.CompleteFrostMigration(ctx, share("s1", "k1"))
				if !errors.Is(err, ErrFrostMigrationConflict) {
					t.Fatalf("err=%v, want ErrFrostMigrationConflict", err)
				}
				assertUntouched(t, s, "k1")
			})

			t.Run("missing key", func(t *testing.T) {
				s := setup(t)
				if err := s.CompleteFrostMigration(ctx, share("s1", "nope")); !errors.Is(err, ErrKeyNotFound) {
					t.Fatalf("err=%v, want ErrKeyNotFound", err)
				}
			})
		})
	}
}
