package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	gonostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func testEnc(t *testing.T, b string) *crypto.Encryptor {
	t.Helper()
	enc, err := crypto.NewEncryptor(strings.Repeat(b, 32))
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// storeIdentity puts an identity, encrypted under enc, into a fresh store.
func storeIdentity(t *testing.T, enc *crypto.Encryptor) (*storage.MemoryStorage, string, string) {
	t.Helper()
	store := storage.NewMemoryStorage()
	priv := gonostr.GeneratePrivateKey()
	ct, err := enc.Encrypt(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(context.Background(), signerIdentityKey, ct); err != nil {
		t.Fatal(err)
	}
	return store, priv, ct
}

func storedIdentity(t *testing.T, s storage.Storage) string {
	t.Helper()
	v, err := s.GetSetting(context.Background(), signerIdentityKey)
	if err != nil {
		t.Fatalf("read stored identity: %v", err)
	}
	return v
}

func TestNewRequiredEncryptor_RefusesMissingOrInvalidKey(t *testing.T) {
	if _, err := newRequiredEncryptor(""); err == nil {
		t.Fatal("empty ENCRYPTION_KEY accepted: the signer would store keys unencrypted")
	}
	if _, err := newRequiredEncryptor("not-hex"); err == nil {
		t.Fatal("invalid ENCRYPTION_KEY accepted")
	}
	if enc, err := newRequiredEncryptor(strings.Repeat("ab", 32)); err != nil || enc == nil {
		t.Fatalf("valid key refused: %v", err)
	}
}

// The master bug: with ENCRYPTION_KEY missing, the stored "enc:" identity was
// read as a raw key, failed validation, and a NEW identity was generated and
// written over it in plaintext.
func TestIdentity_MissingKeyNeverOverwritesStoredIdentity(t *testing.T) {
	store, _, ct := storeIdentity(t, testEnc(t, "ab"))
	if _, _, err := loadOrGenerateSignerIdentity(context.Background(), store, nil); err == nil {
		t.Fatal("loaded an identity with no encryptor")
	}
	if got := storedIdentity(t, store); got != ct {
		t.Fatalf("stored identity was overwritten (plaintext=%v)", !crypto.IsEncrypted(got))
	}
}

func TestIdentity_WrongKeyNeverRegenerates(t *testing.T) {
	store, _, ct := storeIdentity(t, testEnc(t, "ab"))
	priv, _, err := loadOrGenerateSignerIdentity(context.Background(), store, testEnc(t, "cd"))
	if err == nil {
		t.Fatal("wrong ENCRYPTION_KEY did not stop identity load")
	}
	if priv != "" {
		t.Fatal("returned a key despite the error")
	}
	if got := storedIdentity(t, store); got != ct {
		t.Fatal("stored identity was replaced after a decryption failure")
	}
}

func TestIdentity_InvalidStoredValueNeverRegenerates(t *testing.T) {
	enc := testEnc(t, "ab")
	store := storage.NewMemoryStorage()
	ct, _ := enc.Encrypt("not-a-private-key")
	_ = store.SetSetting(context.Background(), signerIdentityKey, ct)
	if _, _, err := loadOrGenerateSignerIdentity(context.Background(), store, enc); err == nil {
		t.Fatal("invalid stored identity accepted")
	}
	if got := storedIdentity(t, store); got != ct {
		t.Fatal("invalid stored identity was overwritten by a regenerated one")
	}
}

// failingSettings returns a non-"not found" error from GetSetting and records
// any write.
type failingSettings struct {
	*storage.MemoryStorage
	wrote bool
}

func (f *failingSettings) GetSetting(context.Context, string) (string, error) {
	return "", errors.New("connection refused")
}

func (f *failingSettings) SetSetting(ctx context.Context, k, v string) error {
	f.wrote = true
	return f.MemoryStorage.SetSetting(ctx, k, v)
}

func TestIdentity_ReadErrorNeverRegenerates(t *testing.T) {
	store := &failingSettings{MemoryStorage: storage.NewMemoryStorage()}
	if _, _, err := loadOrGenerateSignerIdentity(context.Background(), store, testEnc(t, "ab")); err == nil {
		t.Fatal("storage read error treated as 'no identity'")
	}
	if store.wrote {
		t.Fatal("a new identity was written after a storage read error")
	}
}

func TestIdentity_FirstRunStoresEncryptedAndReloads(t *testing.T) {
	enc := testEnc(t, "ab")
	store := storage.NewMemoryStorage()
	priv, pub, err := loadOrGenerateSignerIdentity(context.Background(), store, enc)
	if err != nil {
		t.Fatal(err)
	}
	got := storedIdentity(t, store)
	if !crypto.IsEncrypted(got) || strings.Contains(got, priv) {
		t.Fatal("new identity stored without encryption")
	}
	priv2, pub2, err := loadOrGenerateSignerIdentity(context.Background(), store, enc)
	if err != nil || priv2 != priv || pub2 != pub {
		t.Fatalf("reload returned a different identity (err=%v)", err)
	}
}

func TestIdentity_LegacyPlaintextKeptAndReEncrypted(t *testing.T) {
	enc := testEnc(t, "ab")
	store := storage.NewMemoryStorage()
	priv := gonostr.GeneratePrivateKey()
	_ = store.SetSetting(context.Background(), signerIdentityKey, priv)
	got, _, err := loadOrGenerateSignerIdentity(context.Background(), store, enc)
	if err != nil || got != priv {
		t.Fatalf("legacy plaintext identity not kept (err=%v)", err)
	}
	stored := storedIdentity(t, store)
	if !crypto.IsEncrypted(stored) {
		t.Fatal("legacy plaintext identity left in plaintext")
	}
	if dec, err := enc.Decrypt(stored); err != nil || dec != priv {
		t.Fatal("re-encrypted identity does not decrypt to the original")
	}
}
