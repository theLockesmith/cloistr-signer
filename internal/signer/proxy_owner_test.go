package signer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A proxy key is served only through a remote upstream, which applies its own
// grants. One that names a key on this signer gets an error for every method.
func TestProxy_UpstreamOnThisSignerRefused(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemoryStorage()
	s := New(&config.Config{}, store, nil, nil, nil, nil, nil)
	newKey := func(owner, keyType string) (sk, pk string) {
		sk = nostr.GeneratePrivateKey()
		pk, _ = nostr.GetPublicKey(sk)
		if err := store.CreateKey(ctx, &storage.Key{ID: pk, Pubkey: pk, OwnerID: owner, KeyType: keyType}); err != nil {
			t.Fatal(err)
		}
		return sk, pk
	}
	loadedSK, loaded := newKey("alice", storage.KeyTypeLocal)
	s.RegisterKey(loaded, loadedSK)
	_, elsewhere := newKey("alice", storage.KeyTypeLocal) // loaded on the other replica, or locked
	ownSK, own := newKey("bob", storage.KeyTypeLocal)
	s.RegisterKey(own, ownSK)
	chainSK, chained := newKey("alice", storage.KeyTypeProxy)
	s.RegisterProxyKey(chained, chainSK, "bunker://"+loaded+"?relay=wss://relay.example.test")
	threshold := strings.Repeat("f0", 32)
	if err := store.CreateFrostKey(ctx, &storage.FrostKey{ID: "frost-key-0123456789", Pubkey: threshold, OwnerID: "alice"}); err != nil {
		t.Fatal(err)
	}
	s.frostKeys[threshold] = "frost-key-0123456789"

	_, client := newKey("bob", storage.KeyTypeLocal)
	for name, upstream := range map[string]string{
		"another account, loaded here":     loaded,
		"another account, not loaded here": elsewhere,
		"another account, threshold key":   threshold,
		"another account, itself a proxy":  chained,
		"same account":                     own,
	} {
		t.Run(name, func(t *testing.T) {
			prSK, pr := newKey("bob", storage.KeyTypeProxy)
			s.RegisterProxyKey(pr, prSK, "bunker://"+upstream+"?relay=wss://relay.example.test")
			perm := &storage.Permission{KeyID: pr, UserPubkey: client, Methods: []string{"*"}}
			for method, params := range map[string][]string{
				"get_public_key": nil,
				"sign_event":     {`{"kind":1,"content":"x","created_at":1,"tags":[]}`},
				"nip04_encrypt":  {client, "hello"},
				"nip04_decrypt":  {client, "x?iv=y"},
				"nip44_encrypt":  {client, "hello"},
				"nip44_decrypt":  {client, "x"},
			} {
				if out, err := s.handleRequest(ctx, pr, prSK, client, &NIP46Request{ID: "1", Method: method, Params: params}, perm); err == nil || err.Error() != "a proxy key cannot use a key held by this signer" {
					t.Errorf("%s = %q, %v; want a refusal", method, out, err)
				}
			}
		})
	}
}

type brokenKeyLookup struct{ storage.Storage }

func (brokenKeyLookup) GetKeyByPubkey(context.Context, string) (*storage.Key, error) {
	return nil, errors.New("database unavailable")
}

func TestRequireRemoteUpstream(t *testing.T) {
	ctx := context.Background()
	remote := strings.Repeat("c3", 32)
	store := storage.NewMemoryStorage()
	if err := New(&config.Config{}, store, nil, nil, nil, nil, nil).RequireRemoteUpstream(ctx, remote); err != nil {
		t.Errorf("remote upstream refused: %v", err)
	}
	// Rows whose pubkey nobody proved do not stop a proxy; a key generated here does.
	for i, c := range []struct {
		owner, createdBy string
		refused          bool
	}{{"someone", "import", false}, {"", "", false}, {"someone", "", true}} {
		pk := strings.Repeat(string(rune('a'+i))+"7", 32)
		if err := store.CreateFrostKey(ctx, &storage.FrostKey{ID: pk, Pubkey: pk, OwnerID: c.owner, CreatedBy: c.createdBy}); err != nil {
			t.Fatal(err)
		}
		s := New(&config.Config{}, store, nil, nil, nil, nil, nil)
		s.RegisterFrostKey(pk, pk)
		if err := s.RequireRemoteUpstream(ctx, pk); (err != nil) != c.refused {
			t.Errorf("threshold row owner=%q created_by=%q: %v, want refused %v", c.owner, c.createdBy, err, c.refused)
		}
	}
	if err := New(&config.Config{}, brokenKeyLookup{store}, nil, nil, nil, nil, nil).RequireRemoteUpstream(ctx, remote); err == nil {
		t.Error("allowed although storage could not answer")
	}
}
