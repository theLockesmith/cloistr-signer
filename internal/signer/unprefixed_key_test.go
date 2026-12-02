package signer

import (
	"context"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// M1: a stored nsec with no format prefix (legacy plaintext from a keyless
// run, or unknown) must be refused, never loaded verbatim as a private key.
func TestResolveSigningKeyRefusesUnprefixedRow(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := context.Background()
	plain := strings.Repeat("11", 32)
	pub := "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"
	if err := store.CreateKey(ctx, &storage.Key{ID: "k-plain", Pubkey: pub, EncryptedNsec: plain}); err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(&config.Config{}, store, nil, enc, nil, nil, nil)

	if got, ok := s.resolveSigningKey(ctx, pub); ok {
		t.Fatalf("unprefixed stored nsec loaded as-is (%d chars)", len(got))
	}
	s.keysLock.RLock()
	_, cached := s.keys[pub]
	s.keysLock.RUnlock()
	if cached {
		t.Fatal("unprefixed stored nsec cached as a signing key")
	}
}

func TestResolveSigningKeyStillLoadsServerHeldKey(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := context.Background()
	enc, _ := crypto.NewEncryptor(strings.Repeat("ab", 32))
	nsec := strings.Repeat("22", 32)
	ct, _ := enc.Encrypt(nsec)
	pub := "cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33cc33"
	if err := store.CreateKey(ctx, &storage.Key{ID: "k-enc", Pubkey: pub, EncryptedNsec: ct}); err != nil {
		t.Fatal(err)
	}
	s := New(&config.Config{}, store, nil, enc, nil, nil, nil)
	if got, ok := s.resolveSigningKey(ctx, pub); !ok || got != nsec {
		t.Fatal("server-held enc: key no longer resolves")
	}
}

func TestServerHeldKeyRefusesUnprefixedAndNilEncryptor(t *testing.T) {
	enc, _ := crypto.NewEncryptor(strings.Repeat("ab", 32))
	s := &Signer{encryptor: enc}
	if _, err := s.serverHeldKey(strings.Repeat("11", 32)); err == nil {
		t.Error("unprefixed material accepted")
	}
	ct, _ := enc.Encrypt("x")
	if _, err := (&Signer{}).serverHeldKey(ct); err == nil {
		t.Error("enc: material accepted with no encryptor")
	}
	if got, err := s.serverHeldKey(ct); err != nil || got != "x" {
		t.Errorf("enc: material = %q, %v", got, err)
	}
}
