package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The web UI's admin check (getCurrentUser) trusted the "admin:" username
// prefix; only the stored role counts now.
func TestGetCurrentUser_UsernamePrefixIsNotAdmin(t *testing.T) {
	h, store, _ := testHandler(t)
	_, mallory := createTestUser(t, h, store, "admin:mallory")
	for _, who := range []struct{ id, name string }{{mallory.ID, mallory.Username}, {"no-such-user", "admin:ghost"}} {
		tok, _, _ := sessionJWT(h, who.id, who.name)
		req := httptest.NewRequest(http.MethodGet, "/users", nil)
		req.AddCookie(&http.Cookie{Name: "auth_token", Value: tok})
		if u := h.getCurrentUser(req); u != nil && u.IsAdmin() {
			t.Errorf("token for %q (%s) is treated as admin", who.name, who.id)
		}
		rr := httptest.NewRecorder()
		h.handleUsers(rr, req)
		if rr.Code != http.StatusFound {
			t.Errorf("/users as %q: %d, want the non-admin redirect", who.name, rr.Code)
		}
	}
}
