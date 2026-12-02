package storage

import (
	"context"
	"errors"
	"testing"
)

// RewrapKeyCiphertext is the only write the login re-wrap makes to a user's key
// material, so its guarantees are tested on every backend: it swaps only from
// the ciphertext the caller read, keeps that ciphertext alongside in the same
// write, and a later full re-encryption (password change, recovery) drops it.
func TestRewrapKeyCiphertext(t *testing.T) {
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
		// Production's backend. Skips locally without TEST_DATABASE_URL; CI sets it.
		"postgres": func(t *testing.T) Storage { return getTestPostgresStorage(t) },
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			ctx := context.Background()
			if err := s.CreateKey(ctx, &Key{ID: "k1", Pubkey: "pub1", EncryptedNsec: "pbk:old", EncryptionMethod: "passphrase"}); err != nil {
				t.Fatal(err)
			}

			if prev, err := s.GetKeyPrevCiphertext(ctx, "k1"); err != nil || prev != "" {
				t.Fatalf("fresh key: prev=%q err=%v; want empty", prev, err)
			}

			// Stale expectation: nothing written.
			if err := s.RewrapKeyCiphertext(ctx, "k1", "pbk:not-current", "pbk2:new", "passphrase"); !errors.Is(err, ErrCiphertextChanged) {
				t.Fatalf("stale swap: err=%v; want ErrCiphertextChanged", err)
			}
			if k, _ := s.GetKey(ctx, "k1"); k.EncryptedNsec != "pbk:old" {
				t.Fatalf("stale swap wrote %q", k.EncryptedNsec)
			}

			if err := s.RewrapKeyCiphertext(ctx, "missing", "x", "y", "passphrase"); !errors.Is(err, ErrKeyNotFound) {
				t.Fatalf("unknown key: err=%v; want ErrKeyNotFound", err)
			}

			// Real swap: new current, old retained.
			if err := s.RewrapKeyCiphertext(ctx, "k1", "pbk:old", "pbk2:new", "passphrase"); err != nil {
				t.Fatal(err)
			}
			if k, _ := s.GetKey(ctx, "k1"); k.EncryptedNsec != "pbk2:new" {
				t.Fatalf("after swap current=%q", k.EncryptedNsec)
			}
			if prev, _ := s.GetKeyPrevCiphertext(ctx, "k1"); prev != "pbk:old" {
				t.Fatalf("after swap prev=%q; want the old ciphertext", prev)
			}

			// A full re-encryption drops the retained copy.
			if err := s.UpdateKeyEncryption(ctx, "k1", "pbk2:after-password-change", "passphrase"); err != nil {
				t.Fatal(err)
			}
			if prev, _ := s.GetKeyPrevCiphertext(ctx, "k1"); prev != "" {
				t.Fatalf("UpdateKeyEncryption kept prev=%q; the old-secret copy must go", prev)
			}

			if _, err := s.GetKeyPrevCiphertext(ctx, "missing"); !errors.Is(err, ErrKeyNotFound) {
				t.Fatalf("prev of unknown key: err=%v; want ErrKeyNotFound", err)
			}
		})
	}
}
