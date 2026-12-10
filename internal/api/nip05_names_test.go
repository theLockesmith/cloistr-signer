package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A name shared by keys of different accounts identifies nobody.
func TestNIP05_SharedNameIdentifiesNobody(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	start := time.Now().Add(-time.Hour)
	pk := func(c string) string { return strings.Repeat(c, 64) }
	for i, k := range []storage.Key{
		{Name: "Alice", Pubkey: pk("1"), OwnerID: "alice"},
		{Name: "alice", Pubkey: pk("2"), OwnerID: "mallory"},
		{Name: "bob", Pubkey: pk("3"), OwnerID: "bob"},
		{Name: "Bob", Pubkey: pk("4"), OwnerID: "bob"},
		{Name: "carol", Pubkey: pk("5"), OwnerID: "carol"},
		{Name: "Carol", Pubkey: pk("6"), OwnerID: "mallory", DisposableMode: true},
	} {
		k.ID, k.CreatedAt = k.Pubkey[:16], start.Add(time.Duration(i)*time.Minute)
		if err := store.CreateKey(context.Background(), &k); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		"alice": "",      // two accounts
		"bob":   pk("3"), // one account, its oldest key
		"carol": pk("5"), // the other is never published, so it does not count
	} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name="+name, nil))
		var got NIP05Response
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %v", name, rr.Code, err)
		}
		wantEntries := 1
		if want == "" {
			wantEntries = 0
		}
		if got.Names[name] != want || len(got.Names) != wantEntries || len(got.Relays) != wantEntries {
			t.Errorf("%s = %+v, want only %q", name, got, want)
		}
	}
}
