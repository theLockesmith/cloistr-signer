package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	gonostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A relay a user gives must be one the signer may connect to.
func TestRelayAddress_CheckedWhereUsersGiveOne(t *testing.T) {
	relayaddr.Use(relayaddr.NewPolicy([]string{"ws://cloistr-relay"}, "vault.example.org"))
	t.Cleanup(func() { relayaddr.Use(nil) })

	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	tok := testAuthToken(t, h)
	sk := gonostr.GeneratePrivateKey()
	pk, _ := gonostr.GetPublicKey(sk)
	if err := store.CreateKey(context.Background(), &storage.Key{ID: "mine", Name: "mine", Pubkey: pk, OwnerID: testUserID, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	remote, _ := gonostr.GetPublicKey(gonostr.GeneratePrivateKey())
	client, _ := gonostr.GetPublicKey(gonostr.GeneratePrivateKey())

	for _, bad := range []string{"ws://relay.example.org", "wss://10.0.0.1", "wss://[::ffff:127.0.0.1]", "wss://vault.example.org", "wss://cloistr-relay", "wss://localhost:7777"} {
		for what, c := range map[string]struct{ method, path, body string }{
			"key relays":   {http.MethodPatch, "/api/v1/keys/mine", `{"relays":["wss://relay.damus.io","` + bad + `"]}`},
			"proxy key":    {http.MethodPost, "/api/v1/keys", `{"name":"p","key_type":"proxy","bunker_uri":"bunker://` + remote + `?relay=` + bad + `"}`},
			"nostrconnect": {http.MethodPost, "/api/v1/nostrconnect", `{"key_id":"mine","uri":"nostrconnect://` + client + `?relay=` + bad + `&secret=s"}`},
		} {
			if rr := bearer(mux, c.method, c.path, tok, c.body); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "not allowed") {
				t.Errorf("%s with %s = %d %s, want 400", what, bad, rr.Code, rr.Body.String())
			}
		}
	}
	if k, err := store.GetKey(context.Background(), "mine"); err != nil || len(k.Relays) != 0 {
		t.Errorf("relays were saved: %+v, %v", k, err)
	}
	for _, good := range []string{"wss://relay.damus.io", "ws://cloistr-relay"} {
		if rr := bearer(mux, http.MethodPatch, "/api/v1/keys/mine", tok, `{"relays":["`+good+`"]}`); rr.Code != http.StatusOK {
			t.Errorf("key relay %s = %d %s, want 200", good, rr.Code, rr.Body.String())
		}
	}
}
