package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gonostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// "_" answers for the signer's whole domain, so no user's key has it.
func TestNIP05_RootNameIsReserved(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	tok := testAuthToken(t, h)
	ctx := context.Background()
	old, named := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for _, k := range []storage.Key{
		{ID: "old", Name: "_", Pubkey: old}, // from before the name was reserved
		{ID: "named", Name: "named", Pubkey: named},
	} {
		k.OwnerID, k.CreatedAt = testUserID, time.Now()
		if err := store.CreateKey(ctx, &k); err != nil {
			t.Fatal(err)
		}
	}

	lookup := func(name string) string {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name="+name, nil))
		return rr.Body.String()
	}
	if got := lookup("_"); strings.Contains(got, old) {
		t.Errorf("_ is answered from a user's key: %s", got)
	}
	if got := lookup("named"); !strings.Contains(got, named) {
		t.Errorf("an ordinary name is not answered: %s", got)
	}

	remote, _ := gonostr.GetPublicKey(gonostr.GeneratePrivateKey())
	imported := gonostr.GeneratePrivateKey()
	for _, c := range []struct{ what, method, path, body string }{
		{"create", http.MethodPost, "/api/v1/keys", `{"name":"_"}`},
		{"import", http.MethodPost, "/api/v1/keys", `{"name":"_","private_key":"` + imported + `"}`},
		{"create proxy", http.MethodPost, "/api/v1/keys", `{"name":"_","key_type":"proxy","bunker_uri":"bunker://` + remote + `?relay=wss://relay.example.test"}`},
		{"threshold import", http.MethodPost, "/api/v1/keys/frost-migrate-b/init", `{"name":" _ ","pubkey":"` + remote + `"}`},
		{"rename", http.MethodPatch, "/api/v1/keys/named", `{"name":"_"}`},
	} {
		if rr := bearer(mux, c.method, c.path, tok, c.body); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "reserved") {
			t.Errorf("%s = %d %s, want 400 saying the name is reserved", c.what, rr.Code, rr.Body.String())
		}
	}
	if keys, err := store.ListKeys(ctx, testUserID); err != nil || len(keys) != 2 {
		t.Errorf("%d keys (%v), want the original 2", len(keys), err)
	}
	if k, err := store.GetKey(ctx, "named"); err != nil || k.Name != "named" {
		t.Errorf("the refused rename was saved: %+v, %v", k, err)
	}

	// A key that already has the name keeps working: its other settings can still be
	// saved with the name sent along, and it can be renamed.
	for _, body := range []string{`{"name":"_","require_approval":true}`, `{"name":"better"}`} {
		if rr := bearer(mux, http.MethodPatch, "/api/v1/keys/old", tok, body); rr.Code != http.StatusOK {
			t.Errorf("update %s = %d %s, want 200", body, rr.Code, rr.Body.String())
		}
	}
}
