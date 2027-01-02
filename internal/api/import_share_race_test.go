package api

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// gatedStore holds every caller of the two existence checks until n callers
// have arrived, so concurrent imports all pass the checks before any writes.
type gatedStore struct {
	*storage.MemoryStorage
	gate *sync.WaitGroup
}

func (g gatedStore) GetFrostKeyByPubkey(ctx context.Context, pk string) (*storage.FrostKey, error) {
	k, err := g.MemoryStorage.GetFrostKeyByPubkey(ctx, pk)
	g.gate.Done()
	g.gate.Wait()
	return k, err
}

// bundles makes the bundles of shares 1 and 2 of one fresh 2-of-3 key.
func bundles(t *testing.T) (frost.ShareBundle, frost.ShareBundle) {
	t.Helper()
	kg := frost.NewKeyGenerator(plainEncryptor{})
	res, err := kg.GenerateKey(&frost.KeyGenConfig{Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	var out [2]frost.ShareBundle
	for i := range out {
		b, err := kg.CreateShareBundle(res.FrostKey, res.Shares[i])
		if err != nil {
			t.Fatal(err)
		}
		b.ShareData = hex.EncodeToString(res.SecretData[i])
		keepSecret(t, b.GroupPublicKey, res.SecretData)
		out[i] = *b
	}
	return out[0], out[1]
}

func raceImports(t *testing.T, h *Handler, store *storage.MemoryStorage, b frost.ShareBundle) []int {
	t.Helper()
	gate := &sync.WaitGroup{}
	gate.Add(2)
	h.storage = gatedStore{store, gate}
	defer func() { h.storage = store }()
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		req := importRequest(t, b)
		addAuthHeader(t, h, req)
		wg.Add(1)
		go func(i int, req *http.Request) {
			defer wg.Done()
			rr := httptest.NewRecorder()
			h.handleImportFrostShare(rr, req)
			codes[i] = rr.Code
		}(i, req)
	}
	wg.Wait()
	return codes
}

func oneOKOneConflict(t *testing.T, codes []int) {
	t.Helper()
	ok, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("statuses %v, want one 200 and one 409", codes)
	}
}

// Two concurrent imports of the same share into an existing key: one lands,
// the other gets 409, and the key holds the share once.
func TestImportFrostShare_ConcurrentSameIndex(t *testing.T) {
	h, store := frostEnabledHandler(t)
	first, second := bundles(t)
	req := importRequest(t, first)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()
	h.handleImportFrostShare(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("first import: %d %s", rr.Code, rr.Body.String())
	}

	oneOKOneConflict(t, raceImports(t, h, store, second))

	keys, _ := store.ListFrostKeys(context.Background())
	if len(keys) != 1 {
		t.Fatalf("%d keys, want 1", len(keys))
	}
	shares, _ := store.ListFrostShares(context.Background(), keys[0].ID)
	if len(shares) != 2 {
		t.Fatalf("%d shares, want 2 (index 1 and one copy of index 2)", len(shares))
	}
}

// Two concurrent first imports of a new key: one creates it, the other gets
// 409, and nothing is left half-stored.
func TestImportFrostShare_ConcurrentNewKey(t *testing.T) {
	h, store := frostEnabledHandler(t)
	first, _ := bundles(t)

	oneOKOneConflict(t, raceImports(t, h, store, first))

	keys, _ := store.ListFrostKeys(context.Background())
	if len(keys) != 1 {
		t.Fatalf("%d keys, want 1", len(keys))
	}
	shares, _ := store.ListFrostShares(context.Background(), keys[0].ID)
	if len(shares) != 1 {
		t.Fatalf("%d shares, want 1", len(shares))
	}
}
