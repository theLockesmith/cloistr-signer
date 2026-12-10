package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func TestApproveAndDeny_OwnerOnly(t *testing.T) {
	for _, action := range []string{"approve", "deny"} {
		h, store, _ := testHandler(t)
		mux := http.NewServeMux()
		h.registerSPARoutes(mux)
		ctx := context.Background()
		ownerTok, owner := createTestUser(t, h, store, "owner")
		otherTok, _ := createTestUser(t, h, store, "other")
		pk, client := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
		if err := store.CreateKey(ctx, &storage.Key{ID: pk[:16], Pubkey: pk, OwnerID: owner.ID, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := store.CreatePendingRequest(ctx, &storage.PendingRequest{ID: "req-1", KeyPubkey: pk, ClientPubkey: client, Method: "sign_event", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		do := func(tok string) int {
			req := httptest.NewRequest(http.MethodPost, "/web/api/"+action, strings.NewReader(`{"request_id":"req-1","remember":true}`))
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: tok})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			return rr.Code
		}
		if code := do(otherTok); code != http.StatusNotFound {
			t.Errorf("%s by another account = %d, want 404", action, code)
		}
		if _, err := store.GetPendingRequest(ctx, "req-1"); err != nil {
			t.Errorf("%s by another account consumed the request: %v", action, err)
		}
		if perm, _ := store.GetPermission(ctx, pk, client); perm != nil {
			t.Errorf("%s by another account made a grant", action)
		}
		if code := do(ownerTok); code != http.StatusOK {
			t.Errorf("%s by the owner = %d, want 200", action, code)
		}
	}
}
