package signer

import (
	"context"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Malformed rows are skipped and the others are loaded.
func TestStart_SkipsMalformedRows(t *testing.T) {
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx, store := context.Background(), storage.NewMemoryStorage()
	newKey := func() (sk, pk, sealed string) {
		sk = nostr.GeneratePrivateKey()
		pk, _ = nostr.GetPublicKey(sk)
		sealed, err := enc.Encrypt(sk)
		if err != nil {
			t.Fatal(err)
		}
		return sk, pk, sealed
	}
	goodSK, good, goodSealed := newKey()
	_, proxied, proxySealed := newKey()
	_, threshold, _ := newKey()
	_, _, badSealed := newKey()

	bad := []string{"", "abcdef12", strings.Repeat("z", 64), strings.Repeat("ab", 33)}
	for i, pk := range bad {
		id := "bad-" + string(rune('a'+i))
		if err := store.CreateFrostKey(ctx, &storage.FrostKey{ID: id, Pubkey: pk, Threshold: 1, TotalShares: 1}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateKey(ctx, &storage.Key{ID: id, Name: id, Pubkey: pk, EncryptedNsec: badSealed}); err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range []error{
		store.CreateFrostKey(ctx, &storage.FrostKey{ID: "good-threshold", Pubkey: threshold, Threshold: 2, TotalShares: 3}),
		store.CreateKey(ctx, &storage.Key{ID: "good", Name: "good", Pubkey: good, EncryptedNsec: goodSealed}),
		store.CreateKey(ctx, &storage.Key{ID: "proxy", Name: "proxy", Pubkey: proxied, KeyType: storage.KeyTypeProxy, UpstreamPubkey: "ab", EncryptedNsec: proxySealed}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	s := New(&config.Config{}, store, relay.NewClient(nil), enc, nil, nil, nil)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cancel)

	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	if s.keys[good] != goodSK || s.keys[proxied] == "" || s.frostKeys[threshold] != "good-threshold" {
		t.Error("a good key was not loaded")
	}
	for _, pk := range bad {
		_, key := s.keys[pk]
		_, frostKey := s.frostKeys[pk]
		if key || frostKey {
			t.Errorf("the malformed row %q was loaded", pk)
		}
	}
}
