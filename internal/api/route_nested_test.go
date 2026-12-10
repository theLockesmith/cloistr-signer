package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	gonostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Routes that name a record deeper in the path or in the body. With real records
// behind them, a caller who is signed out or is another account is refused as
// such (not by a later check), and nothing changes.
func TestNestedRoutesNeedOwner(t *testing.T) {
	h, store := testHandler(t)
	ctx, pk := context.Background(), strings.Repeat("a1", 32)
	client, _ := gonostr.GetPublicKey(gonostr.GeneratePrivateKey())
	soon := time.Now().Add(time.Hour)
	for _, err := range []error{
		store.CreateKey(ctx, &storage.Key{ID: "x", Pubkey: pk, OwnerID: "someone", KeyType: storage.KeyTypeLocal, CreatedAt: time.Now()}),
		store.CreateKey(ctx, &storage.Key{ID: "f", Pubkey: strings.Repeat("c3", 32), OwnerID: "someone", KeyType: storage.KeyTypeFrostUser, CreatedAt: time.Now()}),
		store.CreateFrostKey(ctx, &storage.FrostKey{ID: "x", Pubkey: pk, OwnerID: "someone", CreatedAt: time.Now()}),
		store.SetPermission(ctx, &storage.Permission{KeyID: pk, UserPubkey: client, Methods: []string{"sign_event"}, CreatedAt: time.Now(), ExpiresAt: &soon}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	type state struct {
		Key, Frost storage.Key
		Grant      storage.Permission
	}
	read := func() state {
		t.Helper()
		k, err1 := store.GetKey(ctx, "x")
		f, err2 := store.GetKey(ctx, "f")
		p, err3 := store.GetPermission(ctx, pk, client)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Fatal("a record is gone:", err1, err2, err3)
		}
		s := state{*k, *f, *p}
		expires := *p.ExpiresAt
		s.Grant.ExpiresAt = &expires
		return s
	}
	before := read()

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	stranger := testAuthToken(t, h)
	body := `{"key_id":"KEY","name":"n","session_id":"s","event_hash_hex":"` + pk + `","pubkey":"` + pk + `","client_pubkey":"` + client +
		`","user_pubkey":"` + client + `","methods":["*"],"uri":"nostrconnect://` + client + `?relay=ws://127.0.0.1:1&secret=s","message":"` + pk +
		`","ciphertext":"eA==","envelope":"eA==","encrypted_share":"eA==","password":"x","format":"nsec","ciphertext_b64":"eA==","salt_hex":"00","iv_hex":"00"}`
	for _, c := range []struct{ path, key string }{
		{"/api/v1/keys/x/primary", "x"},
		{"/api/v1/keys/x/permissions/" + client, "x"},
		{"/api/v1/keys/x/permissions/" + client + "/renew", "x"},
		{"/api/v1/keys/x/permissions/" + client + "/name", "x"},
		{"/api/v1/keys/x/frost-migrate", "x"},
		{"/api/v1/keys/x/export", "x"},
		{"/api/v1/frost/keys/x/export/1", "x"},
		{"/api/v1/frost/keys/x/sign", "x"},
		{"/api/v1/frost/sign/round1", "f"},
		{"/api/v1/frost/sign/round2", "f"},
		{"/api/v1/frost/share-transfer/upload", "f"},
		{"/api/v1/frost/user-dkg/recovery/f", "f"},
		{"/api/v1/nostrconnect", "x"},
		{"/api/v1/nostrconnect/session", "x"},
		{"/api/v1/bunker/x", "x"},
	} {
		for _, tok := range []string{"", stranger} {
			reached := false
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				req := httptest.NewRequest(method, c.path, strings.NewReader(strings.Replace(body, "KEY", c.key, 1)))
				if tok != "" {
					req.Header.Set("Authorization", "Bearer "+tok)
				}
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				switch rr.Code {
				case http.StatusMethodNotAllowed:
					continue
				case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
				default:
					t.Errorf("%s %s (signed in: %v) = %d %.90s", method, c.path, tok != "", rr.Code, rr.Body.String())
				}
				reached = true
			}
			if !reached {
				t.Errorf("%s answers no method: has it moved?", c.path)
			}
		}
	}
	if after := read(); !reflect.DeepEqual(before, after) {
		t.Errorf("a record changed:\nbefore %+v\nafter  %+v", before, after)
	}
}
