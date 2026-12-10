package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// CLOISTR_AUTH_COOKIE_NAME: with it set, the session cookie is read, written
// and cleared under that name ONLY. A browser signed in to production also
// sends production's auth_token to staging hosts; staging must not read it.

const renamedCookie = "cloistr_staging_auth_token"

func renamedCookieServer(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	h, store := testHandler(t)
	h.config.Auth.CookieName = renamedCookie
	h.config.Auth.CookieDomain = ".staging.example.test"
	hash, err := auth.HashPassword("password123", auth.TestingBcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUser(context.Background(), &storage.User{ID: testUserID, Username: "testuser", PasswordHash: hash, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return h, mux
}

func serve(mux http.Handler, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// sessionCookies returns the response's cookies under either session name.
func sessionCookies(rr *httptest.ResponseRecorder) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for _, c := range rr.Result().Cookies() {
		if c.Name == renamedCookie || c.Name == "auth_token" {
			out[c.Name] = c
		}
	}
	return out
}

func signIn(t *testing.T, mux http.Handler) string {
	t.Helper()
	rr := serve(mux, http.MethodPost, "/api/v1/users/login", `{"username":"testuser","password":"password123"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rr.Code, rr.Body.String())
	}
	got := sessionCookies(rr)
	if got["auth_token"] != nil || got[renamedCookie] == nil || got[renamedCookie].Value == "" {
		t.Fatalf("login set session cookies %v, want only %s", got, renamedCookie)
	}
	return got[renamedCookie].Value
}

func TestCookieName_OnlyTheConfiguredNameIsRead(t *testing.T) {
	_, mux := renamedCookieServer(t)
	tok := signIn(t, mux)
	own := &http.Cookie{Name: renamedCookie, Value: tok}
	// The same valid token under the old name: only the name can refuse it.
	old := &http.Cookie{Name: "auth_token", Value: tok}
	foreign := &http.Cookie{Name: "auth_token", Value: "production-token"}

	for _, c := range []struct {
		name    string
		cookies []*http.Cookie
		want    int
	}{
		{"configured name", []*http.Cookie{own}, http.StatusOK},
		{"auth_token is ignored", []*http.Cookie{old}, http.StatusUnauthorized},
		{"production's auth_token first does not get in the way", []*http.Cookie{foreign, own}, http.StatusOK},
	} {
		if rr := serve(mux, http.MethodGet, "/api/v1/users/me", "", c.cookies...); rr.Code != c.want {
			t.Errorf("%s: /users/me = %d, want %d", c.name, rr.Code, c.want)
		}
	}
}

func TestCookieName_EverySignOutClearsTheConfiguredName(t *testing.T) {
	for _, c := range []struct{ name, path string }{
		{"sign out everywhere", "/api/v1/users/logout"},
		{"sign out this session", "/api/v1/users/session/logout"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, mux := renamedCookieServer(t)
			own := &http.Cookie{Name: renamedCookie, Value: signIn(t, mux)}
			rr := serve(mux, http.MethodPost, c.path, "", own)
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d %s", rr.Code, rr.Body.String())
			}
			got := sessionCookies(rr)
			cleared := got[renamedCookie]
			if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" || cleared.Domain != "staging.example.test" {
				t.Errorf("%s not cleared for its domain: %+v", renamedCookie, cleared)
			}
			if got["auth_token"] != nil {
				t.Error("touched auth_token, which is another deployment's cookie")
			}
			if rr := serve(mux, http.MethodGet, "/api/v1/users/me", "", own); rr.Code != http.StatusUnauthorized {
				t.Errorf("session still works after sign-out: %d", rr.Code)
			}
		})
	}
}

// Both requests that are forwarded to the replica holding the key must carry a
// cookie sign-in across under the configured name.
func TestCookieName_ForwardedRequestsKeepTheSession(t *testing.T) {
	for _, path := range []string{"/api/v1/nostrconnect/session", "/api/v1/nostrconnect"} {
		t.Run(path, func(t *testing.T) {
			a, b, _, _, loc := twoReplicas(t)
			a.config.Auth.CookieName, b.config.Auth.CookieName = renamedCookie, renamedCookie
			if err := a.SetForwarding(testForwardSecret, &staticLocator{}); err != nil {
				t.Fatal(err)
			}
			if err := b.SetForwarding(testForwardSecret, loc); err != nil {
				t.Fatal(err)
			}
			b.forward.allowAnyAddr = true
			mux := http.NewServeMux()
			b.RegisterRoutes(mux)
			body, _ := json.Marshal(map[string]any{
				"uri":    validNostrConnectURI(testClientPubkey, "wss://relay.example.test", "TestApp"),
				"key_id": "key-sso-001",
			})
			rr := serve(mux, http.MethodPost, path, string(body), &http.Cookie{Name: renamedCookie, Value: makeSessionToken(t, b, testUserIDSess)})
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d %s, want 200 from the replica holding the key", rr.Code, rr.Body.String())
			}
		})
	}
}
