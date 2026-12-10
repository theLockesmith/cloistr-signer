package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
)

func TestRetiredRoutes(t *testing.T) {
	for name, register := range map[string]func(*Handler, *http.ServeMux){
		"spa":       (*Handler).registerSPARoutes,
		"templates": (*Handler).registerTemplateRoutes,
	} {
		h, store, _ := testHandler(t)
		mux := http.NewServeMux()
		register(h, mux)
		tok, _ := createTestUser(t, h, store, "someone")
		for _, path := range []string{"/web/api/register", "/web/api/login/nip07", "/web/api/settings/pubkey"} {
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
				req := httptest.NewRequest(method, path, strings.NewReader(`{"username":"newuser","password":"password123"}`))
				req.AddCookie(&http.Cookie{Name: "auth_token", Value: tok})
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				if rr.Code != http.StatusGone || len(rr.Result().Cookies()) != 0 {
					t.Errorf("%s: %s %s = %d, cookies %v; want 410 and none", name, method, path, rr.Code, rr.Result().Cookies())
				}
			}
		}
	}
}

func TestGetCurrentUser_NeedsASession(t *testing.T) {
	h, store, _ := testHandler(t)
	_, user := createTestUser(t, h, store, "someone")
	const adminPK = "ad00000000000000000000000000000000000000000000000000000000000001"
	h.config.Auth.AdminPubkeys = []string{adminPK}
	for _, id := range []string{user.ID, adminPK} {
		tok, _, err := auth.GenerateJWTWithSession(h.authConfig, id, "x", "")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/users", nil)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: tok})
		if u := h.getCurrentUser(req); u != nil {
			t.Errorf("token without a session accepted as %+v", u)
		}
	}
}
