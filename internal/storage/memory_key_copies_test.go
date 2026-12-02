package storage

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// MemoryStorage must hand out copies, as the SQL backends do. It used to
// return the stored *Key itself, so a re-wrap (or any update) changed a struct
// another request was still reading: a data race under concurrent logins, and
// a caller's own fields changing under it.
func TestMemoryStorage_KeysAreCopies(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	orig := &Key{ID: "k1", Pubkey: "pk1", Name: "one", OwnerID: "u1", EncryptedNsec: "enc:old", Relays: []string{"wss://a"}}
	if err := s.CreateKey(ctx, orig); err != nil {
		t.Fatal(err)
	}
	orig.EncryptedNsec = "changed-by-caller"
	orig.Relays[0] = "wss://changed"

	got, err := s.GetKey(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if got.EncryptedNsec != "enc:old" || got.Relays[0] != "wss://a" {
		t.Fatalf("store shares the caller's struct: got %q %v", got.EncryptedNsec, got.Relays)
	}

	if err := s.RewrapKeyCiphertext(ctx, "k1", "enc:old", "pbk2:new", "passphrase"); err != nil {
		t.Fatal(err)
	}
	if got.EncryptedNsec != "enc:old" {
		t.Fatalf("re-wrap changed a key already handed out: %q", got.EncryptedNsec)
	}
	fetchers := map[string]func() (*Key, error){
		"GetKey":         func() (*Key, error) { return s.GetKey(ctx, "k1") },
		"GetKeyByPubkey": func() (*Key, error) { return s.GetKeyByPubkey(ctx, "pk1") },
		"GetKeyByName":   func() (*Key, error) { return s.GetKeyByName(ctx, "one") },
	}
	for name, fetch := range fetchers {
		k, err := fetch()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if k.EncryptedNsec != "pbk2:new" {
			t.Fatalf("%s: index not updated by re-wrap: %q", name, k.EncryptedNsec)
		}
		k.Relays[0] = "mutated"
	}
	list, _ := s.ListKeys(ctx, "u1")
	all, _ := s.ListAllKeys(ctx)
	if len(list) != 1 || len(all) != 1 || list[0].Relays[0] != "wss://a" {
		t.Fatalf("lists share stored memory or are wrong: %+v", list)
	}
}

// Readers and a re-wrapper running at once must not race (go test -race).
func TestMemoryStorage_ConcurrentRewrapAndRead(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	if err := s.CreateKey(ctx, &Key{ID: "k1", Pubkey: "pk1", OwnerID: "u1", EncryptedNsec: "c0"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if k, err := s.GetKey(ctx, "k1"); err == nil {
					_ = k.EncryptedNsec + k.EncryptionMethod
				}
				if ks, err := s.ListKeys(ctx, "u1"); err == nil {
					for _, k := range ks {
						_ = k.EncryptedNsec
					}
				}
			}
		}()
	}
	cur := "c0"
	for i := 1; i <= 200; i++ {
		next := fmt.Sprintf("c%d", i)
		if err := s.RewrapKeyCiphertext(ctx, "k1", cur, next, "passphrase"); err != nil {
			t.Fatal(err)
		}
		cur = next
	}
	wg.Wait()
}

// UpdateKey leaves IsPrimary alone, as the SQL backends' UPDATE does: only
// SetPrimaryKey moves the account identity.
func TestMemoryStorage_UpdateKeyKeepsPrimary(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	if err := s.CreateKey(ctx, &Key{ID: "k1", Pubkey: "pk1", Name: "a", OwnerID: "u1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrimaryKey(ctx, "u1", "k1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKey(ctx, &Key{ID: "k1", Pubkey: "pk1", Name: "b", OwnerID: "u1"}); err != nil {
		t.Fatal(err)
	}
	k, _ := s.GetKey(ctx, "k1")
	if !k.IsPrimary {
		t.Fatal("UpdateKey cleared IsPrimary")
	}
	if _, err := s.GetKeyByName(ctx, "a"); err == nil {
		t.Fatal("old name still indexed after rename")
	}
	if kb, err := s.GetKeyByName(ctx, "b"); err != nil || kb.ID != "k1" {
		t.Fatalf("new name not indexed: %v", err)
	}
}
