package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The legacy web handlers use the configured session cookie name only, as the
// API does (internal/api/cookie_name_test.go says why).
func TestCookieName_Web(t *testing.T) {
	const name = "cloistr_staging_auth_token"
	h, store, _ := testHandler(t)
	h.config.Auth.CookieName = name
	_, user := createTestUser(t, h, store, "renamed")

	only := func(rr *httptest.ResponseRecorder) *http.Cookie {
		t.Helper()
		var got *http.Cookie
		for _, c := range rr.Result().Cookies() {
			switch c.Name {
			case name:
				got = c
			case "auth_token":
				t.Error("response sets auth_token")
			}
		}
		if got == nil {
			t.Fatalf("response does not set %s", name)
		}
		return got
	}

	rr := httptest.NewRecorder()
	h.handleAPILogin(rr, httptest.NewRequest(http.MethodPost, "/web/api/login", strings.NewReader(`{"username":"renamed","password":"password123"}`)))
	if c := only(rr); rr.Code != http.StatusOK || c.Value == "" {
		t.Fatalf("login: %d, cookie %+v", rr.Code, c)
	}

	tok, exp, err := auth.GenerateJWTWithSession(h.authConfig, user.ID, user.Username, "web-sess")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUserSession(context.Background(), &storage.UserSession{ID: "web-sess", UserID: user.ID, ExpiresAt: exp, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	with := func(cookie string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/logout", nil)
		r.AddCookie(&http.Cookie{Name: cookie, Value: tok})
		return r
	}
	if h.getCurrentUser(with("auth_token")) != nil {
		t.Error("auth_token accepted although another name is configured")
	}
	if h.getCurrentUser(with(name)) == nil {
		t.Error("configured cookie not accepted")
	}

	rr = httptest.NewRecorder()
	h.handleLogout(rr, with(name))
	if c := only(rr); c.MaxAge >= 0 {
		t.Errorf("logout did not clear the cookie: %+v", c)
	}
	if _, err := store.GetUserSession(context.Background(), "web-sess"); err == nil {
		t.Error("logout did not end the session named by the configured cookie")
	}
}
