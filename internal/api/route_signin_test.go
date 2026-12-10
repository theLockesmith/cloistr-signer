package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// openRoutes answer without a sign-in on purpose. Adding one here needs a reason.
var openRoutes = map[string]string{
	"/health":                              "probe",
	"/health/live":                         "probe",
	"/health/ready":                        "probe",
	"/version.json":                        "build identity, public",
	"/api/v1/status":                       "signed out it says only ok",
	"/.well-known/nostr.json":              "NIP-05 lookup, public by design",
	"/api/v1/session":                      "answers whether the caller is signed in",
	"/api/v1/users/register":               "creates an account",
	"/api/v1/users/login":                  "signs in: password and MFA",
	"/api/v1/users/logout":                 "idempotent: clears the caller's own cookies",
	"/api/v1/users/session/logout":         "idempotent: clears the caller's own cookies",
	"/api/v1/users/stay-signed-in/options": "which choices the sign-in form offers",
	"/api/v1/recovery/challenge":           "issues a recovery challenge, rate limited",
	"/api/v1/recovery/complete":            "proves the identity key by signature",
	"/api/v1/users/passkey/login/begin":    "issues a passkey challenge",
	"/api/v1/users/passkey/login/finish":   "proves the passkey",
	"/api/v1/users/lightning/challenge":    "issues a wallet challenge",
	"/api/v1/lnurl-auth/callback":          "proves the wallet key by signature",
	"/api/v1/users/lightning/status":       "holder of the random challenge session",
	"/api/v1/users/lightning/confirm":      "holder of the random challenge session",
}

// Every registered API route refuses a caller who is not signed in, for every
// method, unless openRoutes says why not, and refuses other accounts' records.
func TestEveryRouteNeedsSignInAndOwner(t *testing.T) {
	src, err := os.ReadFile("handler.go")
	if err != nil {
		t.Fatal(err)
	}
	h, store := testHandler(t)
	h.webauthn = &webauthn.WebAuthn{} // configured, so passkey routes reach their sign-in check
	// Records the paths below name, so that a missing one cannot stand in for a
	// refusal.
	ctx, pk := context.Background(), strings.Repeat("a1", 32)
	for _, err := range []error{
		store.CreateKey(ctx, &storage.Key{ID: "x", Pubkey: pk, OwnerID: "someone", CreatedAt: time.Now()}),
		store.CreateFrostKey(ctx, &storage.FrostKey{ID: "x", Pubkey: pk, OwnerID: "someone", CreatedAt: time.Now()}),
		store.CreatePendingRequest(ctx, &storage.PendingRequest{ID: "x", KeyPubkey: pk, ClientPubkey: pk, Method: "sign_event", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	found := regexp.MustCompile(`mux\.Handle(?:Func)?\("([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(found) < 60 {
		t.Fatalf("found only %d routes in handler.go: has registration moved?", len(found))
	}
	var paths []string
	for _, m := range found {
		path := m[1]
		if _, open := openRoutes[path]; open {
			continue
		}
		if !strings.HasSuffix(path, "/") {
			paths = append(paths, path)
			continue
		}
		for _, sub := range []string{"x", "x/permissions", "x/permissions/y", "x/primary", "x/export", "x/shares", "x/sign", "x/approve", "x/deny", "x/services/y", "x/redeem"} {
			paths = append(paths, path+sub)
		}
	}
	for _, path := range paths {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			noSuchRoute := rr.Code == http.StatusNotFound && strings.TrimSpace(rr.Body.String()) == `{"error":"not found"}`
			switch {
			case rr.Code == http.StatusUnauthorized, rr.Code == http.StatusMethodNotAllowed, rr.Code == http.StatusGone, noSuchRoute:
			default:
				t.Errorf("%s %s signed out = %d %.80s", method, path, rr.Code, rr.Body.String())
			}
		}
	}

	// Signed in as another account: no route that names a record may succeed on
	// someone else's, and none of those records may change.
	stranger := testAuthToken(t, h)
	for _, path := range paths {
		if !strings.Contains(path, "/x") {
			continue
		}
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			req := httptest.NewRequest(method, path, strings.NewReader(`{"name":"changed","user_pubkey":"`+strings.Repeat("b2", 32)+`","methods":["*"],"remember":true}`))
			req.Header.Set("Authorization", "Bearer "+stranger)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code < 400 {
				t.Errorf("%s %s as another account = %d %.80s", method, path, rr.Code, rr.Body.String())
			}
		}
	}
	if k, err := store.GetKey(ctx, "x"); err != nil || k.Name != "" || k.OwnerID != "someone" {
		t.Errorf("the key changed: %+v, %v", k, err)
	}
	if perms, err := store.ListPermissions(ctx, pk); err != nil || len(perms) != 0 {
		t.Errorf("a grant was made: %v, %v", perms, err)
	}
	if _, err := store.GetFrostKey(ctx, "x"); err != nil {
		t.Errorf("the threshold key is gone: %v", err)
	}
	if _, err := store.GetPendingRequest(ctx, "x"); err != nil {
		t.Errorf("the pending request is gone: %v", err)
	}
}
