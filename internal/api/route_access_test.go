package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func TestRetiredAPIRoutes(t *testing.T) {
	h, _ := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	for _, tok := range []string{"", testAuthToken(t, h)} {
		for _, path := range []string{"/api/v1/policies", "/api/v1/policies/x", "/api/v1/tokens", "/api/v1/tokens/x", "/api/v1/tokens/x/redeem"} {
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
				req := httptest.NewRequest(method, path, strings.NewReader("{}"))
				if tok != "" {
					req.Header.Set("Authorization", "Bearer "+tok)
				}
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				if rr.Code != http.StatusGone {
					t.Errorf("%s %s (signed in: %v) = %d, want 410", method, path, tok != "", rr.Code)
				}
			}
		}
	}
}

// Threshold keys: the owner, or an admin when the key has no owner.
func TestFrostKeyAccess(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	ctx := context.Background()
	for id, owner := range map[string]string{"owned-key-00000000": testUserID, "ownerless-00000000": ""} {
		if err := store.CreateFrostKey(ctx, &storage.FrostKey{ID: id, Pubkey: strings.Repeat(id[4:5], 64), OwnerID: owner, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	h.config.Auth.AdminUserIDs = []string{"the-admin"}
	owner := testAuthToken(t, h)
	other, _, _ := sessionJWT(h, "someone-else", "x")
	admin, _, _ := sessionJWT(h, "the-admin", "x")
	for _, c := range []struct {
		name, path, tok string
		want            int
	}{
		{"shares, signed out", "/api/v1/frost/keys/owned-key-00000000/shares", "", http.StatusUnauthorized},
		{"shares, another account", "/api/v1/frost/keys/owned-key-00000000/shares", other, http.StatusNotFound},
		{"shares, owner", "/api/v1/frost/keys/owned-key-00000000/shares", owner, http.StatusOK},
		{"shares, no owner, any account", "/api/v1/frost/keys/ownerless-00000000/shares", other, http.StatusNotFound},
		{"shares, no owner, admin", "/api/v1/frost/keys/ownerless-00000000/shares", admin, http.StatusOK},
		{"key, no owner, any account", "/api/v1/frost/keys/ownerless-00000000", other, http.StatusForbidden},
		{"key, no owner, admin", "/api/v1/frost/keys/ownerless-00000000", admin, http.StatusOK},
		{"key generation, signed out", "/api/v1/frost/dkg", "", http.StatusUnauthorized},
		{"key generation, not admin", "/api/v1/frost/dkg", other, http.StatusForbidden},
		{"key generation session, not admin", "/api/v1/frost/dkg/x", other, http.StatusForbidden},
		{"key generation, admin (not enabled here)", "/api/v1/frost/dkg", admin, http.StatusServiceUnavailable},
	} {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		if c.tok != "" {
			req.Header.Set("Authorization", "Bearer "+c.tok)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != c.want {
			t.Errorf("%s = %d %s, want %d", c.name, rr.Code, rr.Body.String(), c.want)
		}
	}
}
