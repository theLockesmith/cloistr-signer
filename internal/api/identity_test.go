package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gonostr "github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

func bearer(mux http.Handler, method, path, tok, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// The identity reported to services is the signing key, or the derived platform
// pubkey; never the account row's pubkey column.
func TestIdentity_IsSigningKeyOrDerived(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	ctx := context.Background()
	stored := strings.Repeat("ab", 32)
	if err := store.CreateUser(ctx, &storage.User{ID: testUserID, Username: "testuser", Pubkey: stored, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	derived, err := store.DeriveUserPubkey(ctx, testUserID)
	if err != nil {
		t.Fatal(err)
	}
	tok := testAuthToken(t, h)
	check := func(want string) {
		t.Helper()
		for _, path := range []string{"/api/v1/users/me", "/api/v1/session"} {
			rr := bearer(mux, http.MethodGet, path, tok, "")
			var got struct{ Pubkey string }
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusOK || got.Pubkey != want {
				t.Errorf("%s = %d %q, want 200 %q", path, rr.Code, got.Pubkey, want)
			}
		}
	}
	check(derived)
	signing := strings.Repeat("cd", 32)
	if err := store.CreateKey(ctx, &storage.Key{ID: "k", Pubkey: signing, OwnerID: testUserID, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	check(signing)
}

type unreadableStore struct {
	storage.Storage
	keys, user bool // which lookups fail
}

func (f unreadableStore) ListKeys(ctx context.Context, owner string) ([]*storage.Key, error) {
	if f.keys {
		return nil, errors.New("database unavailable")
	}
	return f.Storage.ListKeys(ctx, owner)
}

func (f unreadableStore) GetUser(ctx context.Context, id string) (*storage.User, error) {
	if f.user {
		return nil, errors.New("database unavailable")
	}
	return f.Storage.GetUser(ctx, id)
}

// When storage cannot say which key an account has, the answer is an error: not
// the fallback identity, and not "signed out".
func TestIdentity_StorageErrorIsNotAnIdentity(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	if err := store.CreateUser(context.Background(), &storage.User{ID: testUserID, Username: "testuser", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tok := testAuthToken(t, h)
	for _, c := range []struct {
		path string
		fail unreadableStore
	}{
		{"/api/v1/users/me", unreadableStore{keys: true}},
		{"/api/v1/session", unreadableStore{keys: true}},
		{"/api/v1/users/session", unreadableStore{keys: true}},
		{"/api/v1/session", unreadableStore{user: true}},
	} {
		c.fail.Storage = store
		h.storage = c.fail
		if rr := bearer(mux, http.MethodGet, c.path, tok, ""); rr.Code != http.StatusInternalServerError {
			t.Errorf("%s (keys fail %v, user fails %v) = %d %s, want 500", c.path, c.fail.keys, c.fail.user, rr.Code, rr.Body.String())
		}
	}
}

// Reconciling retires only the pubkey the signer derived for this account.
func TestReconcile_RetiresOnlyTheDerivedPubkey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()
	stored, signing := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	derived, _ := store.DeriveUserPubkey(ctx, testUserID)
	user := &storage.User{ID: testUserID, Username: "testuser", Pubkey: stored, CreatedAt: time.Now()}
	if err := store.CreateKey(ctx, &storage.Key{ID: "k", Pubkey: signing, OwnerID: testUserID, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec := &platformRecorder{Storage: store}
	h.storage = rec
	h.reconcilePlatformIdentity(ctx, user)
	if len(rec.removed) != 1 || rec.removed[0] != derived {
		t.Errorf("removed %v, want only the derived pubkey", rec.removed)
	}
}

type platformRecorder struct {
	storage.Storage
	removed []string
}

func (p *platformRecorder) RemovePlatformUser(_ context.Context, pubkey string) error {
	p.removed = append(p.removed, pubkey)
	return nil
}

func TestToken_NeedsASession(t *testing.T) {
	h, _ := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	tok, _, err := auth.GenerateJWTWithSession(h.authConfig, testUserID, "testuser", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/keys", "/api/v1/users/session", "/api/v1/users/me"} {
		if rr := bearer(mux, http.MethodGet, path, tok, ""); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s with a token that names no session = %d, want 401", path, rr.Code)
		}
	}
}

// Finalizing an import needs a signature by the imported key over that session.
// With no Vault in this test, 424 is the first answer after the signature check.
func TestFrostImport_RequiresSignature(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	tok := testAuthToken(t, h)
	sk := gonostr.GeneratePrivateKey()
	pk, _ := gonostr.GetPublicKey(sk)
	group := frost.DefaultCiphersuite.Group()
	pub := group.NewElement()
	if err := pub.DecodeHex("02" + pk); err != nil {
		t.Fatal(err)
	}

	sign := func(key string, kind int, tags gonostr.Tags) *gonostr.Event {
		ev := &gonostr.Event{Kind: kind, CreatedAt: gonostr.Now(), Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	action := gonostr.Tag{"action", "frost-migrate-b"}
	for _, c := range []struct {
		name  string
		want  int
		proof func(session string) *gonostr.Event
	}{
		{"none", http.StatusForbidden, func(string) *gonostr.Event { return nil }},
		{"another key", http.StatusForbidden, func(s string) *gonostr.Event {
			return sign(gonostr.GeneratePrivateKey(), 27235, gonostr.Tags{{"challenge", s}, action})
		}},
		{"another key, pubkey rewritten", http.StatusForbidden, func(s string) *gonostr.Event {
			ev := sign(gonostr.GeneratePrivateKey(), 27235, gonostr.Tags{{"challenge", s}, action})
			ev.PubKey = pk
			return ev
		}},
		{"another session", http.StatusForbidden, func(string) *gonostr.Event {
			return sign(sk, 27235, gonostr.Tags{{"challenge", "other"}, action})
		}},
		{"another purpose", http.StatusForbidden, func(s string) *gonostr.Event {
			return sign(sk, 27235, gonostr.Tags{{"challenge", s}})
		}},
		{"another kind", http.StatusForbidden, func(s string) *gonostr.Event {
			return sign(sk, 22242, gonostr.Tags{{"challenge", s}, action})
		}},
		{"the imported key", http.StatusFailedDependency, func(s string) *gonostr.Event {
			return sign(sk, 27235, gonostr.Tags{{"challenge", s}, action})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rr := bearer(mux, http.MethodPost, "/api/v1/keys/frost-migrate-b/init", tok, `{"pubkey":"`+pk+`","name":"n"}`)
			var init struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &init); err != nil || init.SessionID == "" {
				t.Fatalf("init: %d %s", rr.Code, rr.Body.String())
			}
			share := group.NewScalar().Random()
			body, _ := json.Marshal(map[string]any{
				"session_id":   init.SessionID,
				"p_signer_hex": hex.EncodeToString(share.Encode()),
				"r_user_hex":   hex.EncodeToString(pub.Copy().Subtract(group.Base().Multiply(share)).Encode()),
				"proof":        c.proof(init.SessionID),
			})
			if rr := bearer(mux, http.MethodPost, "/api/v1/keys/frost-migrate-b/finalize", tok, string(body)); rr.Code != c.want {
				t.Errorf("finalize = %d %s, want %d", rr.Code, rr.Body.String(), c.want)
			}
			if _, err := store.GetKeyByPubkey(context.Background(), pk); err == nil {
				t.Error("a key row was written")
			}
			if rr := bearer(mux, http.MethodPost, "/api/v1/keys/frost-migrate-b/finalize", tok, string(body)); rr.Code != http.StatusNotFound {
				t.Errorf("second finalize of one session = %d, want 404", rr.Code)
			}
		})
	}
}

func TestCreateProxyKey_UpstreamMustBeRemote(t *testing.T) {
	h, store := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	tok := testAuthToken(t, h)
	own, other, remote := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	for pk, owner := range map[string]string{own: testUserID, other: "someone-else"} {
		if err := store.CreateKey(context.Background(), &storage.Key{ID: pk[:16], Pubkey: pk, OwnerID: owner, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	threshold := strings.Repeat("d4", 32)
	if err := store.CreateFrostKey(context.Background(), &storage.FrostKey{ID: "frost-1", Pubkey: threshold, OwnerID: "someone-else"}); err != nil {
		t.Fatal(err)
	}
	for pk, want := range map[string]int{
		own: http.StatusForbidden, other: http.StatusForbidden, strings.ToUpper(other): http.StatusForbidden,
		threshold: http.StatusForbidden, remote: http.StatusCreated,
	} {
		rr := bearer(mux, http.MethodPost, "/api/v1/keys", tok, `{"name":"p","key_type":"proxy","bunker_uri":"bunker://`+pk+`?relay=wss://relay.example.test"}`)
		if rr.Code != want {
			t.Errorf("upstream %s…: %d %s, want %d", pk[:4], rr.Code, rr.Body.String(), want)
		}
	}
}
