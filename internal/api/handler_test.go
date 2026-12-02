package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// testHandler creates a handler with in-memory storage for testing
func testHandler(t *testing.T) (*Handler, *storage.MemoryStorage) {
	cfg := &config.Config{
		Relays: []string{"wss://relay.example.com"},
		Auth: config.AuthConfig{
			JWTSecret:       "test-secret-key-for-testing-only",
			JWTExpiry:       24,
			MFAIssuer:       "TestIssuer",
			MaxFailedLogins: 5,
			LockoutMinutes:  15,
		},
	}

	store := storage.NewMemoryStorage()

	// Production always has an at-rest encryptor (ENCRYPTION_KEY is required),
	// so the test handler has one too. Nil relay client.
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("test encryptor: %v", err)
	}
	s := signer.New(cfg, store, nil, enc, nil, nil, nil)

	h := NewHandler(cfg, s, store, enc, nil)
	return h, store
}

// testUserID is the user ID used in test auth tokens
const testUserID = "test-user-123"

// testAuthToken generates a valid auth token for testing
func testAuthToken(t *testing.T, h *Handler) string {
	token, _, err := auth.GenerateJWT(h.authConfig, testUserID, "testuser")
	if err != nil {
		t.Fatalf("failed to generate test auth token: %v", err)
	}
	return token
}

// addAuthHeader adds the Authorization header with a test token
func addAuthHeader(t *testing.T, h *Handler, req *http.Request) {
	token := testAuthToken(t, h)
	req.Header.Set("Authorization", "Bearer "+token)
}

// TestNewHandler verifies handler creation
func TestNewHandler(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			JWTSecret:       "test-secret",
			JWTExpiry:       24,
			MFAIssuer:       "TestIssuer",
			MaxFailedLogins: 5,
			LockoutMinutes:  15,
		},
	}
	store := storage.NewMemoryStorage()
	s := signer.New(cfg, store, nil, nil, nil, nil, nil)

	h := NewHandler(cfg, s, store, nil, nil)

	if h == nil {
		t.Fatal("NewHandler() returned nil")
	}
	if h.config != cfg {
		t.Error("handler config not set correctly")
	}
	if h.storage != store {
		t.Error("handler storage not set correctly")
	}
}

// TestRegisterRoutes verifies all routes are registered
func TestRegisterRoutes(t *testing.T) {
	h, _ := testHandler(t)
	mux := http.NewServeMux()

	h.RegisterRoutes(mux)

	// Test that routes are registered by making requests
	// Note: Some routes (health/ready, status) require a relay client so we skip them
	routes := []string{
		"/health",
		"/health/live",
		// "/health/ready", // requires relay client
		"/api/v1/keys",
		"/api/v1/policies",
		"/api/v1/tokens",
		"/api/v1/requests",
		"/api/v1/users/register",
		"/api/v1/users/login",
		// "/api/v1/status", // requires relay client
		"/.well-known/nostr.json",
		"/api/v1/audit",
	}

	for _, route := range routes {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		// 404 means route not registered, anything else means it was found
		if rr.Code == http.StatusNotFound && !strings.Contains(rr.Body.String(), "not found") {
			t.Errorf("route %s not registered", route)
		}
	}
}

// Health endpoint tests

func TestHandleHealth(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rr := httptest.NewRecorder()

	h.handleHealth(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleHealth() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var resp HealthResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Status != "ok" {
		t.Errorf("status = %q, want %q", resp.Status, "ok")
	}
	if resp.Timestamp == "" {
		t.Error("timestamp should not be empty")
	}
}

func TestHandleHealth_MethodNotAllowed(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/health", nil)
	rr := httptest.NewRecorder()

	h.handleHealth(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("handleHealth() status = %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

func TestHandleLive(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	rr := httptest.NewRecorder()

	h.handleLive(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleLive() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

// Key management tests

func TestHandleListKeys_Empty(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleListKeys() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var keys []KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&keys); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(keys) != 0 {
		t.Errorf("expected empty list, got %d keys", len(keys))
	}
}

func TestHandleCreateKey(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"name": "test-key"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusCreated {
		t.Errorf("handleCreateKey() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	var key KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&key); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if key.Name != "test-key" {
		t.Errorf("key.Name = %q, want %q", key.Name, "test-key")
	}
	if key.Pubkey == "" {
		t.Error("key.Pubkey should not be empty")
	}
	if len(key.Pubkey) != 64 {
		t.Errorf("key.Pubkey length = %d, want 64", len(key.Pubkey))
	}
	if key.ID == "" {
		t.Error("key.ID should not be empty")
	}
}

func TestHandleCreateKey_WithNsec(t *testing.T) {
	h, _ := testHandler(t)

	// Valid nsec for testing
	body := `{"name": "imported-key", "private_key": "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusCreated {
		t.Errorf("handleCreateKey() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	var key KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&key); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// The pubkey should be derived from the provided nsec
	if key.Pubkey == "" {
		t.Error("key.Pubkey should not be empty")
	}
}

func TestHandleCreateKey_InvalidBody(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader("invalid json"))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleCreateKey() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleGetKey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key first with test user as owner
	key := &storage.Key{
		ID:        "testkey123456789",
		Name:      "test-key",
		Pubkey:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/testkey123456789", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleGetKey(rr, req, "testkey123456789")

	if rr.Code != http.StatusOK {
		t.Errorf("handleGetKey() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var resp KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Name != "test-key" {
		t.Errorf("key.Name = %q, want %q", resp.Name, "test-key")
	}
}

func TestHandleGetKey_NotFound(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/nonexistent", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleGetKey(rr, req, "nonexistent")

	if rr.Code != http.StatusNotFound {
		t.Errorf("handleGetKey() status = %d, want %d", rr.Code, http.StatusNotFound)
	}
}

// TestKeyResponse_IsPrimarySerialised asserts that is_primary survives the
// storage → handler → JSON round-trip for both GET /api/v1/keys/{id} and the
// full list GET /api/v1/keys. This is the exact field whose absence caused the
// phantom "wrong key" session bugs: every UI call site has to know which key is
// primary so it does not silently fall back to keys[0].
func TestKeyResponse_IsPrimarySerialised(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create two keys owned by the test user.
	key1 := &storage.Key{
		ID:        "primary-key-00001",
		Name:      "main",
		Pubkey:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	key2 := &storage.Key{
		ID:        "secondary-key-002",
		Name:      "secondary",
		Pubkey:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key1)
	store.CreateKey(ctx, key2)

	// Mark key1 as primary.
	if err := store.SetPrimaryKey(ctx, testUserID, key1.ID); err != nil {
		t.Fatalf("SetPrimaryKey: %v", err)
	}

	// --- GET /api/v1/keys/{id} for the primary key ---
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/"+key1.ID, nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()
	h.handleGetKey(rr, req, key1.ID)

	if rr.Code != http.StatusOK {
		t.Fatalf("handleGetKey(primary) status = %d, want %d", rr.Code, http.StatusOK)
	}
	var got KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&got); err != nil {
		t.Fatalf("decode handleGetKey(primary): %v", err)
	}
	if !got.IsPrimary {
		t.Errorf("handleGetKey: primary key has IsPrimary = false, want true")
	}

	// --- GET /api/v1/keys/{id} for the non-primary key ---
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/keys/"+key2.ID, nil)
	addAuthHeader(t, h, req2)
	rr2 := httptest.NewRecorder()
	h.handleGetKey(rr2, req2, key2.ID)

	if rr2.Code != http.StatusOK {
		t.Fatalf("handleGetKey(secondary) status = %d, want %d", rr2.Code, http.StatusOK)
	}
	var got2 KeyResponse
	if err := json.NewDecoder(rr2.Body).Decode(&got2); err != nil {
		t.Fatalf("decode handleGetKey(secondary): %v", err)
	}
	if got2.IsPrimary {
		t.Errorf("handleGetKey: non-primary key has IsPrimary = true, want false")
	}

	// --- GET /api/v1/keys (list) ---
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
	addAuthHeader(t, h, reqList)
	rrList := httptest.NewRecorder()
	h.handleKeys(rrList, reqList)

	if rrList.Code != http.StatusOK {
		t.Fatalf("handleListKeys status = %d, want %d", rrList.Code, http.StatusOK)
	}
	var list []KeyResponse
	if err := json.NewDecoder(rrList.Body).Decode(&list); err != nil {
		t.Fatalf("decode handleListKeys: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("handleListKeys: got %d keys, want 2", len(list))
	}

	byID := make(map[string]KeyResponse, len(list))
	for _, k := range list {
		byID[k.ID] = k
	}

	if !byID[key1.ID].IsPrimary {
		t.Errorf("list: primary key %q has IsPrimary = false, want true", key1.ID)
	}
	if byID[key2.ID].IsPrimary {
		t.Errorf("list: secondary key %q has IsPrimary = true, want false", key2.ID)
	}
}

func TestHandleDeleteKey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key first with test user as owner
	key := &storage.Key{
		ID:        "todelete12345678",
		Name:      "to-delete",
		Pubkey:    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/todelete12345678", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleDeleteKey(rr, req, "todelete12345678")

	if rr.Code != http.StatusNoContent {
		t.Errorf("handleDeleteKey() status = %d, want %d", rr.Code, http.StatusNoContent)
	}

	// Verify key is deleted
	_, err := store.GetKey(ctx, "todelete12345678")
	if err != storage.ErrKeyNotFound {
		t.Error("key should be deleted")
	}
}

func TestHandleDeleteKey_NotFound(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/nonexistent", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleDeleteKey(rr, req, "nonexistent")

	if rr.Code != http.StatusNotFound {
		t.Errorf("handleDeleteKey() status = %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestHandleKeyByID_Routing(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key with test user as owner
	key := &storage.Key{
		ID:        "routetest1234567",
		Name:      "route-test",
		Pubkey:    "1111111111111111111111111111111111111111111111111111111111111111",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
	}{
		{"GET key", http.MethodGet, "/api/v1/keys/routetest1234567", http.StatusOK},
		{"DELETE key", http.MethodDelete, "/api/v1/keys/routetest1234567", http.StatusNoContent},
		{"missing id", http.MethodGet, "/api/v1/keys/", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Recreate key if deleted
			store.CreateKey(ctx, key)

			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.URL.Path = tt.path
			addAuthHeader(t, h, req)
			rr := httptest.NewRecorder()

			h.handleKeyByID(rr, req)

			if rr.Code != tt.wantStatus {
				t.Errorf("%s: status = %d, want %d", tt.name, rr.Code, tt.wantStatus)
			}
		})
	}
}

// Permission management tests

func TestHandleListPermissions(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key with test user as owner
	pubkey := "2222222222222222222222222222222222222222222222222222222222222222"
	key := &storage.Key{
		ID:        "permtest12345678",
		Name:      "perm-test",
		Pubkey:    pubkey,
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	// Create a permission
	perm := &storage.Permission{
		KeyID:      pubkey,
		UserPubkey: "3333333333333333333333333333333333333333333333333333333333333333",
		Methods:    []string{"sign_event", "ping"},
	}
	store.SetPermission(ctx, perm)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/permtest12345678/permissions", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleListPermissions(rr, req, "permtest12345678")

	if rr.Code != http.StatusOK {
		t.Errorf("handleListPermissions() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var perms []PermissionResponse
	if err := json.NewDecoder(rr.Body).Decode(&perms); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(perms) != 1 {
		t.Errorf("expected 1 permission, got %d", len(perms))
	}
}

// The list response must carry each grant's slot, so callers auditing a role
// key can tell the everyday grant from the publisher grant.
func TestHandleListPermissions_IncludesSlot(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	pubkey := "2323232323232323232323232323232323232323232323232323232323232323"
	store.CreateKey(ctx, &storage.Key{
		ID:        "slotlist12345678",
		Name:      "slot-list",
		Pubkey:    pubkey,
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	})
	store.SetPermission(ctx, &storage.Permission{
		KeyID:      pubkey,
		UserPubkey: "3434343434343434343434343434343434343434343434343434343434343434",
		Slot:       storage.SlotPublisher,
		Methods:    []string{"sign_event"},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/slotlist12345678/permissions", nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleListPermissions(rr, req, "slotlist12345678")

	if rr.Code != http.StatusOK {
		t.Fatalf("handleListPermissions() status = %d, want %d", rr.Code, http.StatusOK)
	}
	var perms []map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&perms); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(perms) != 1 {
		t.Fatalf("expected 1 permission, got %d", len(perms))
	}
	if got := perms[0]["slot"]; got != storage.SlotPublisher {
		t.Errorf("slot = %v, want %q", got, storage.SlotPublisher)
	}
}

func TestHandleSetPermission(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key with test user as owner
	pubkey := "4444444444444444444444444444444444444444444444444444444444444444"
	key := &storage.Key{
		ID:        "setperm123456789",
		Name:      "set-perm-test",
		Pubkey:    pubkey,
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	body := `{
		"user_pubkey": "5555555555555555555555555555555555555555555555555555555555555555",
		"methods": ["sign_event", "get_public_key"]
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/setperm123456789/permissions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleSetPermission(rr, req, "setperm123456789")

	if rr.Code != http.StatusOK {
		t.Errorf("handleSetPermission() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp PermissionResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(resp.Methods) != 2 {
		t.Errorf("expected 2 methods, got %d", len(resp.Methods))
	}
}

func TestHandleSetPermission_InvalidPubkey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key with test user as owner
	key := &storage.Key{
		ID:        "badpubkey1234567",
		Name:      "bad-pubkey-test",
		Pubkey:    "6666666666666666666666666666666666666666666666666666666666666666",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	body := `{
		"user_pubkey": "short",
		"methods": ["sign_event"]
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/badpubkey1234567/permissions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleSetPermission(rr, req, "badpubkey1234567")

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleSetPermission() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleDeletePermission(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key and permission with test user as owner
	pubkey := "7777777777777777777777777777777777777777777777777777777777777777"
	userPubkey := "8888888888888888888888888888888888888888888888888888888888888888"

	key := &storage.Key{
		ID:        "delperm123456789",
		Name:      "del-perm-test",
		Pubkey:    pubkey,
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	perm := &storage.Permission{
		KeyID:      pubkey,
		UserPubkey: userPubkey,
		Methods:    []string{"sign_event"},
	}
	store.SetPermission(ctx, perm)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/delperm123456789/permissions/"+userPubkey, nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleDeletePermission(rr, req, "delperm123456789", userPubkey)

	if rr.Code != http.StatusNoContent {
		t.Errorf("handleDeletePermission() status = %d, want %d", rr.Code, http.StatusNoContent)
	}
}

// Policy management tests

func TestHandleListPolicies_Empty(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies", nil)
	rr := httptest.NewRecorder()

	h.handlePolicies(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleListPolicies() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var policies []PolicyResponse
	if err := json.NewDecoder(rr.Body).Decode(&policies); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(policies) != 0 {
		t.Errorf("expected empty list, got %d policies", len(policies))
	}
}

func TestHandleCreatePolicy(t *testing.T) {
	h, _ := testHandler(t)

	body := `{
		"name": "basic-access",
		"description": "Basic signing access",
		"rules": [
			{"method": "sign_event", "allowed_kinds": [1, 4]},
			{"method": "ping"}
		]
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handlePolicies(rr, req)

	if rr.Code != http.StatusCreated {
		t.Errorf("handleCreatePolicy() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	var policy PolicyResponse
	if err := json.NewDecoder(rr.Body).Decode(&policy); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if policy.Name != "basic-access" {
		t.Errorf("policy.Name = %q, want %q", policy.Name, "basic-access")
	}
	if len(policy.Rules) != 2 {
		t.Errorf("expected 2 rules, got %d", len(policy.Rules))
	}
}

func TestHandleCreatePolicy_MissingName(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"rules": [{"method": "ping"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handlePolicies(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleCreatePolicy() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleCreatePolicy_NoRules(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"name": "empty-policy", "rules": []}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handlePolicies(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleCreatePolicy() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleGetPolicy(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	policy := &storage.Policy{
		ID:          "policy123",
		Name:        "test-policy",
		Description: "Test policy",
		Rules: []*storage.PolicyRule{
			{ID: "rule1", PolicyID: "policy123", Method: "sign_event"},
		},
		CreatedAt: time.Now(),
	}
	store.CreatePolicy(ctx, policy)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/policy123", nil)
	rr := httptest.NewRecorder()

	h.handleGetPolicy(rr, req, "policy123")

	if rr.Code != http.StatusOK {
		t.Errorf("handleGetPolicy() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

func TestHandleDeletePolicy(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	policy := &storage.Policy{
		ID:   "todelete",
		Name: "delete-me",
		Rules: []*storage.PolicyRule{
			{ID: "rule1", PolicyID: "todelete", Method: "ping"},
		},
		CreatedAt: time.Now(),
	}
	store.CreatePolicy(ctx, policy)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/policies/todelete", nil)
	rr := httptest.NewRecorder()

	h.handleDeletePolicy(rr, req, "todelete")

	if rr.Code != http.StatusNoContent {
		t.Errorf("handleDeletePolicy() status = %d, want %d", rr.Code, http.StatusNoContent)
	}
}

// Token management tests

func TestHandleListTokens(t *testing.T) {
	h, _ := testHandler(t)

	// Without key_id parameter
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tokens", nil)
	rr := httptest.NewRecorder()

	h.handleTokens(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleListTokens() without key_id status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleListTokens_WithKeyID(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tokens?key_id=testkey", nil)
	rr := httptest.NewRecorder()

	h.handleTokens(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleListTokens() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

func TestHandleCreateToken(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create prerequisites
	key := &storage.Key{
		ID:        "tokenkey12345678",
		Name:      "token-key",
		Pubkey:    "9999999999999999999999999999999999999999999999999999999999999999",
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	policy := &storage.Policy{
		ID:   "tokenpolicy123",
		Name: "token-policy",
		Rules: []*storage.PolicyRule{
			{ID: "rule1", PolicyID: "tokenpolicy123", Method: "sign_event"},
		},
		CreatedAt: time.Now(),
	}
	store.CreatePolicy(ctx, policy)

	body := `{
		"policy_id": "tokenpolicy123",
		"key_id": "tokenkey12345678",
		"client_name": "Test Client"
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleTokens(rr, req)

	if rr.Code != http.StatusCreated {
		t.Errorf("handleCreateToken() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}
}

func TestHandleCreateToken_MissingPolicy(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"key_id": "somekey"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleTokens(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleCreateToken() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

// Pending request tests

func TestHandleListRequests_MissingKeyPubkey(t *testing.T) {
	h, _ := testHandler(t)

	// With no key_pubkey the endpoint now scopes to the authenticated user's own
	// keys (so the signer UI's bare /requests poll works instead of 400). With no
	// session either, that's unauthorized — not a bad request.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/requests", nil)
	rr := httptest.NewRecorder()

	h.handleRequests(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("handleListRequests() status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestHandleListRequests_WithKeyPubkey(t *testing.T) {
	h, store := testHandler(t)

	// key_pubkey is no longer a free pass: the caller must be authenticated
	// AND own the key. See handler_pending_request_auth_test.go for the
	// anonymous and non-owner cases.
	const pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.CreateKey(context.Background(), &storage.Key{
		ID:        "listreqkey",
		Name:      "listreqkey",
		Pubkey:    pubkey,
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/requests?key_pubkey="+pubkey, nil)
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleRequests(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleListRequests() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

func TestHandleGetRequest_NotFound(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/requests/nonexistent", nil)
	rr := httptest.NewRecorder()

	h.handleGetRequest(rr, req, "nonexistent")

	if rr.Code != http.StatusNotFound {
		t.Errorf("handleGetRequest() status = %d, want %d", rr.Code, http.StatusNotFound)
	}
}

// User management tests

func TestHandleUserRegister(t *testing.T) {
	h, _ := testHandler(t)

	body := `{
		"username": "testuser",
		"email": "test@example.com",
		"password": "securepassword123"
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserRegister(rr, req)

	if rr.Code != http.StatusCreated {
		t.Errorf("handleUserRegister() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	var resp UserResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Username != "testuser" {
		t.Errorf("username = %q, want %q", resp.Username, "testuser")
	}
}

func TestHandleUserRegister_ShortUsername(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"username": "ab", "password": "securepassword123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserRegister(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleUserRegister() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleUserRegister_ShortPassword(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"username": "testuser", "password": "short"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserRegister(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleUserRegister() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleUserRegister_DuplicateUsername(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create existing user
	hash, _ := auth.HashPassword("password123", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "existing123",
		Username:     "existinguser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "existinguser", "password": "newpassword123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserRegister(rr, req)

	if rr.Code != http.StatusConflict {
		t.Errorf("handleUserRegister() status = %d, want %d", rr.Code, http.StatusConflict)
	}
}

func TestHandleUserLogin(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user
	hash, _ := auth.HashPassword("correctpassword", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "loginuser123",
		Username:     "loginuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "loginuser", "password": "correctpassword"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserLogin(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleUserLogin() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp LoginResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Token == "" {
		t.Error("token should not be empty")
	}
}

func TestHandleUserLogin_WrongPassword(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("correctpassword", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "wrongpw123",
		Username:     "wrongpwuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "wrongpwuser", "password": "wrongpassword"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserLogin(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("handleUserLogin() status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestHandleUserLogin_LockedAccount(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	lockUntil := time.Now().Add(time.Hour)
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "locked123",
		Username:     "lockeduser",
		PasswordHash: hash,
		LockedUntil:  &lockUntil,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "lockeduser", "password": "password"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserLogin(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("handleUserLogin() status = %d, want %d", rr.Code, http.StatusForbidden)
	}
}

func TestHandleUserMe(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "meuser123",
		Username:     "meuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	// Generate token
	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserMe(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleUserMe() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func TestHandleUserMe_NoAuth(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	rr := httptest.NewRecorder()

	h.handleUserMe(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("handleUserMe() status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

// changePwUser creates a user with password "oldpassword" and returns a valid token.
func changePwUser(t *testing.T, h *Handler, store *storage.MemoryStorage) (*storage.User, string) {
	t.Helper()
	ctx := context.Background()
	hash, _ := auth.HashPassword("oldpassword", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "pwuser123",
		Username:     "pwuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)
	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)
	return user, token
}

func TestHandleUserChangePassword(t *testing.T) {
	h, store := testHandler(t)
	_, token := changePwUser(t, h, store)

	body := `{"current_password":"oldpassword","new_password":"brandnewpass"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/password", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserChangePassword(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("handleUserChangePassword() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	// New password must now verify; old must not.
	updated, err := store.GetUser(context.Background(), "pwuser123")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !auth.VerifyPassword("brandnewpass", updated.PasswordHash) {
		t.Error("new password does not verify after change")
	}
	if auth.VerifyPassword("oldpassword", updated.PasswordHash) {
		t.Error("old password still verifies after change")
	}
}

func TestHandleUserChangePassword_WrongCurrent(t *testing.T) {
	h, store := testHandler(t)
	_, token := changePwUser(t, h, store)

	body := `{"current_password":"wrongpassword","new_password":"brandnewpass"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/password", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserChangePassword(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d; body: %s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
	// Password must be unchanged.
	updated, _ := store.GetUser(context.Background(), "pwuser123")
	if !auth.VerifyPassword("oldpassword", updated.PasswordHash) {
		t.Error("password changed despite wrong current password")
	}
}

func TestHandleUserChangePassword_ShortNew(t *testing.T) {
	h, store := testHandler(t)
	_, token := changePwUser(t, h, store)

	body := `{"current_password":"oldpassword","new_password":"short"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/password", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserChangePassword(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleUserChangePassword_NoAuth(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"current_password":"oldpassword","new_password":"brandnewpass"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/users/password", strings.NewReader(body))
	rr := httptest.NewRecorder()

	h.handleUserChangePassword(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestHandleUserChangePassword_WrongMethod(t *testing.T) {
	h, store := testHandler(t)
	_, token := changePwUser(t, h, store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/password", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserChangePassword(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}
}

func TestHandleUserMe_UsesSigningKeyAndOmitsLinkedPubkey(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "idmuser123",
		Username:     "idmuser",
		PasswordHash: hash,
		Pubkey:       "deadbeef00000000000000000000000000000000000000000000000000000000", // derived platform pubkey
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	// Give the user a Primary signing key distinct from the derived pubkey.
	signingPubkey := "11111111111111111111111111111111111111111111111111111111111111ab"
	store.CreateKey(ctx, &storage.Key{
		ID:        signingPubkey[:16],
		Name:      "Primary",
		Pubkey:    signingPubkey,
		OwnerID:   user.ID,
		CreatedAt: time.Now(),
	})

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserMe(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}
	body := rr.Body.String()
	// pubkey must be the signing key, never the derived platform pubkey.
	if !strings.Contains(body, signingPubkey) {
		t.Errorf("response should expose signing pubkey %s; body: %s", signingPubkey, body)
	}
	// The derived platform pubkey must not be surfaced at all.
	if strings.Contains(body, user.Pubkey) {
		t.Errorf("response should not contain derived platform pubkey %s; body: %s", user.Pubkey, body)
	}
	if strings.Contains(body, "linked_pubkey") {
		t.Errorf("response should no longer include linked_pubkey; body: %s", body)
	}
}

func TestHandleUserLogout(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "logoutuser123",
		Username:     "logoutuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	// Generate token
	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserLogout(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleUserLogout() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

func TestHandleUserSessions(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user and session
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "sessionuser123",
		Username:     "sessionuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	session := &storage.UserSession{
		ID:        "session123",
		UserID:    user.ID,
		Token:     "token123",
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	}
	store.CreateUserSession(ctx, session)

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserSessions(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleUserSessions() status = %d, want %d", rr.Code, http.StatusOK)
	}
}

// NIP-05 tests

func TestHandleNIP05(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create a key
	key := &storage.Key{
		ID:        "nip05key12345678",
		Name:      "alice",
		Pubkey:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name=alice", nil)
	rr := httptest.NewRecorder()

	h.handleNIP05(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleNIP05() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var resp NIP05Response
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Names["alice"] != key.Pubkey {
		t.Errorf("names[alice] = %q, want %q", resp.Names["alice"], key.Pubkey)
	}
}

// TestHandleStatus_RequiresAuthForFullStatus verifies that the /api/v1/status
// endpoint hides keys_loaded/connected_relays from unauthenticated callers
// (privacy-architecture §3.10) but still serves them to authenticated users
// for monitoring purposes.
func TestHandleStatus_RequiresAuthForFullStatus(t *testing.T) {
	h, _ := testHandler(t)

	t.Run("unauthenticated returns minimal status", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		rr := httptest.NewRecorder()
		h.handleStatus(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rr.Code)
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if _, leaks := resp["keys_loaded"]; leaks {
			t.Errorf("unauthenticated status response leaks keys_loaded")
		}
		if _, leaks := resp["connected_relays"]; leaks {
			t.Errorf("unauthenticated status response leaks connected_relays")
		}
		if resp["ok"] != true {
			t.Errorf("unauthenticated status response should be {ok: true}, got %v", resp)
		}
	})

	t.Run("authenticated returns full status", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		addAuthHeader(t, h, req)
		rr := httptest.NewRecorder()
		h.handleStatus(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rr.Code)
		}
		var resp map[string]interface{}
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if _, present := resp["keys_loaded"]; !present {
			t.Errorf("authenticated status response missing keys_loaded")
		}
	})
}

// TestHandleNIP05_PrivacyHardening covers privacy-architecture §3.10:
// NIP-05 no longer enumerates the full key set on empty name queries,
// disposable-mode keys are excluded entirely, and unnamed keys (which
// previously surfaced under their random ID) are not surfaced.
func TestHandleNIP05_PrivacyHardening(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	store.CreateKey(ctx, &storage.Key{
		ID:        "key-bob",
		Name:      "bob",
		Pubkey:    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		CreatedAt: time.Now(),
	})
	store.CreateKey(ctx, &storage.Key{
		ID:        "key-carol",
		Name:      "carol",
		Pubkey:    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		CreatedAt: time.Now(),
	})
	store.CreateKey(ctx, &storage.Key{
		ID:             "key-disposable",
		Name:           "ghost",
		Pubkey:         "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		DisposableMode: true,
		CreatedAt:      time.Now(),
	})
	store.CreateKey(ctx, &storage.Key{
		ID:        "key-unnamed",
		Name:      "",
		Pubkey:    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		CreatedAt: time.Now(),
	})

	decode := func(rr *httptest.ResponseRecorder) NIP05Response {
		t.Helper()
		var resp NIP05Response
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp
	}

	t.Run("empty name returns empty (no enumeration)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json", nil)
		rr := httptest.NewRecorder()
		h.handleNIP05(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rr.Code)
		}
		if len(decode(rr).Names) != 0 {
			t.Errorf("empty-name query should return zero names")
		}
	})

	t.Run("specific name returns that name", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name=bob", nil)
		rr := httptest.NewRecorder()
		h.handleNIP05(rr, req)
		resp := decode(rr)
		if got := resp.Names["bob"]; got != "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" {
			t.Errorf("bob lookup pubkey mismatch; got %q", got)
		}
	})

	t.Run("disposable-mode key is invisible to NIP-05", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name=ghost", nil)
		rr := httptest.NewRecorder()
		h.handleNIP05(rr, req)
		if len(decode(rr).Names) != 0 {
			t.Errorf("disposable-mode key 'ghost' should not appear in NIP-05")
		}
	})

	t.Run("unnamed key is invisible to NIP-05", func(t *testing.T) {
		// Previously the random key ID was used as a fallback name; that
		// surfaced every unnamed key. Now unnamed keys are excluded.
		req := httptest.NewRequest(http.MethodGet, "/.well-known/nostr.json?name=key-unnamed", nil)
		rr := httptest.NewRecorder()
		h.handleNIP05(rr, req)
		if len(decode(rr).Names) != 0 {
			t.Errorf("unnamed key should not appear in NIP-05 under its ID")
		}
	})
}

// Audit logs test

func TestHandleAuditLogs(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	rr := httptest.NewRecorder()

	h.handleAuditLogs(rr, req)

	// Sign-in required (see audit_auth_test.go).
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("handleAuditLogs() unauthenticated status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

// Helper function tests

func TestGenerateID(t *testing.T) {
	id1 := generateID()
	id2 := generateID()

	if id1 == "" {
		t.Error("generateID() returned empty string")
	}
	if id1 == id2 {
		t.Error("generateID() should return unique IDs")
	}
	if len(id1) != 32 {
		t.Errorf("generateID() length = %d, want 32", len(id1))
	}
}

func TestUrlDecode(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"hello", "hello"},
		{"hello+world", "hello world"},
		{"hello%20world", "hello world"},
		{"test%2Fpath", "test/path"},
		{"100%25", "100%"},
	}

	for _, tt := range tests {
		got, err := urlDecode(tt.input)
		if err != nil {
			t.Errorf("urlDecode(%q) error = %v", tt.input, err)
			continue
		}
		if got != tt.want {
			t.Errorf("urlDecode(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestValidateAuthHeader(t *testing.T) {
	h, _ := testHandler(t)

	// No auth header
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	_, err := h.validateAuthHeader(req)
	if err == nil {
		t.Error("validateAuthHeader() should error on missing header")
	}

	// Invalid format
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "InvalidFormat")
	_, err = h.validateAuthHeader(req)
	if err == nil {
		t.Error("validateAuthHeader() should error on invalid format")
	}

	// Valid token
	token, _, _ := auth.GenerateJWT(h.authConfig, "user123", "testuser")
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	claims, err := h.validateAuthHeader(req)
	if err != nil {
		t.Errorf("validateAuthHeader() error = %v", err)
	}
	if claims.UserID != "user123" {
		t.Errorf("claims.UserID = %q, want %q", claims.UserID, "user123")
	}
}

// Nostrconnect tests

func TestHandleNostrConnect_InvalidURI(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"uri": "invalid://uri", "key_id": "testkey"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req) // /nostrconnect now requires auth before validation
	rr := httptest.NewRecorder()

	h.handleNostrConnect(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleNostrConnect() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleNostrConnect_MissingURI(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"key_id": "testkey"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req) // /nostrconnect now requires auth before validation
	rr := httptest.NewRecorder()

	h.handleNostrConnect(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleNostrConnect() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleNostrConnect_MissingKeyID(t *testing.T) {
	h, _ := testHandler(t)

	body := `{"uri": "nostrconnect://eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee?relay=wss://relay.example.com"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nostrconnect", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req) // /nostrconnect now requires auth before validation
	rr := httptest.NewRecorder()

	h.handleNostrConnect(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleNostrConnect() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

// Bunker connect tests

func TestHandleBunkerConnect_MissingKeyID(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bunker/", nil)
	req.URL.Path = "/api/v1/bunker/"
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleBunkerConnect(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleBunkerConnect() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleBunkerConnect_KeyNotFound(t *testing.T) {
	h, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bunker/nonexistent", nil)
	req.URL.Path = "/api/v1/bunker/nonexistent"
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleBunkerConnect(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("handleBunkerConnect() status = %d, want %d", rr.Code, http.StatusNotFound)
	}
}

func TestHandleBunkerConnect_Success(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	key := &storage.Key{
		ID:        "bunkerkey1234567",
		Name:      "bunker-key",
		Pubkey:    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		OwnerID:   testUserID,
		CreatedAt: time.Now(),
	}
	store.CreateKey(ctx, key)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bunker/bunkerkey1234567", nil)
	req.URL.Path = "/api/v1/bunker/bunkerkey1234567"
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()

	h.handleBunkerConnect(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleBunkerConnect() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp BunkerConnectResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.SignerPubkey != key.Pubkey {
		t.Errorf("signer_pubkey = %q, want %q", resp.SignerPubkey, key.Pubkey)
	}
	if resp.Secret == "" {
		t.Error("secret should not be empty")
	}
	if !strings.HasPrefix(resp.BunkerURI, "bunker://") {
		t.Errorf("bunker_uri should start with bunker://, got %q", resp.BunkerURI)
	}
}

// JSON response helper tests

func TestJsonResponse(t *testing.T) {
	h, _ := testHandler(t)

	rr := httptest.NewRecorder()
	h.jsonResponse(rr, http.StatusOK, map[string]string{"test": "value"})

	if rr.Code != http.StatusOK {
		t.Errorf("jsonResponse() status = %d, want %d", rr.Code, http.StatusOK)
	}

	contentType := rr.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("Content-Type = %q, want %q", contentType, "application/json")
	}

	var resp map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["test"] != "value" {
		t.Errorf("response body incorrect")
	}
}

func TestErrorResponse(t *testing.T) {
	h, _ := testHandler(t)

	rr := httptest.NewRecorder()
	h.errorResponse(rr, http.StatusBadRequest, "test error")

	if rr.Code != http.StatusBadRequest {
		t.Errorf("errorResponse() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}

	var resp map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["error"] != "test error" {
		t.Errorf("error = %q, want %q", resp["error"], "test error")
	}
}

// MFA tests

func TestHandleMFASetup(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "mfauser123",
		Username:     "mfauser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/mfa/setup", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleMFASetup(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("handleMFASetup() status = %d, want %d; body: %s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp MFASetupResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Secret == "" {
		t.Error("secret should not be empty")
	}
	if resp.QRCodeURL == "" {
		t.Error("qr_code_url should not be empty")
	}
	if len(resp.BackupCodes) == 0 {
		t.Error("backup_codes should not be empty")
	}
}

func TestHandleMFASetup_AlreadyEnabled(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "mfaenabled123",
		Username:     "mfaenableduser",
		PasswordHash: hash,
		MFAEnabled:   true,
		MFASecret:    "secret",
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/mfa/setup", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleMFASetup(rr, req)

	if rr.Code != http.StatusConflict {
		t.Errorf("handleMFASetup() status = %d, want %d", rr.Code, http.StatusConflict)
	}
}

func TestHandleMFAVerify_NotSetup(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "nosetup123",
		Username:     "nosetupuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	body := `{"code": "123456"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/mfa/verify", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleMFAVerify(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleMFAVerify() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestHandleMFADisable_NotEnabled(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "nodisable123",
		Username:     "nodisableuser",
		PasswordHash: hash,
		MFAEnabled:   false,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)

	body := `{"code": "123456"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/mfa/disable", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleMFADisable(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("handleMFADisable() status = %d, want %d", rr.Code, http.StatusBadRequest)
	}
}

// Key ownership and isolation tests

func TestHandleListKeys_OwnerIsolation(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create two users
	user1ID := "user1-isolation"
	user2ID := "user2-isolation"

	// Create keys owned by user1
	store.CreateKey(ctx, &storage.Key{
		ID:        "key1-user1",
		Name:      "user1-key-1",
		Pubkey:    "1111111111111111111111111111111111111111111111111111111111111111",
		OwnerID:   user1ID,
		CreatedAt: time.Now(),
	})
	store.CreateKey(ctx, &storage.Key{
		ID:        "key2-user1",
		Name:      "user1-key-2",
		Pubkey:    "2222222222222222222222222222222222222222222222222222222222222222",
		OwnerID:   user1ID,
		CreatedAt: time.Now(),
	})

	// Create key owned by user2
	store.CreateKey(ctx, &storage.Key{
		ID:        "key1-user2",
		Name:      "user2-key-1",
		Pubkey:    "3333333333333333333333333333333333333333333333333333333333333333",
		OwnerID:   user2ID,
		CreatedAt: time.Now(),
	})

	// User1 should only see their 2 keys
	token1, _, _ := auth.GenerateJWT(h.authConfig, user1ID, "user1")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
	req.Header.Set("Authorization", "Bearer "+token1)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("handleKeys() status = %d, want %d", rr.Code, http.StatusOK)
	}

	var keys []KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&keys); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(keys) != 2 {
		t.Errorf("user1 should see 2 keys, got %d", len(keys))
	}

	// User2 should only see their 1 key
	token2, _, _ := auth.GenerateJWT(h.authConfig, user2ID, "user2")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
	req.Header.Set("Authorization", "Bearer "+token2)
	rr = httptest.NewRecorder()

	h.handleKeys(rr, req)

	if err := json.NewDecoder(rr.Body).Decode(&keys); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(keys) != 1 {
		t.Errorf("user2 should see 1 key, got %d", len(keys))
	}
}

func TestHandleGetKey_OwnershipRequired(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key owned by user1
	store.CreateKey(ctx, &storage.Key{
		ID:        "owned-key-123",
		Name:      "owned-key",
		Pubkey:    "4444444444444444444444444444444444444444444444444444444444444444",
		OwnerID:   "owner-user-id",
		CreatedAt: time.Now(),
	})

	// Different user tries to access
	token, _, _ := auth.GenerateJWT(h.authConfig, "different-user-id", "different")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/owned-key-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleGetKey(rr, req, "owned-key-123")

	// Should be forbidden or not found (depending on implementation - not found is more secure)
	if rr.Code != http.StatusNotFound && rr.Code != http.StatusForbidden {
		t.Errorf("non-owner access to key: status = %d, want 403 or 404", rr.Code)
	}
}

func TestHandleDeleteKey_OwnershipRequired(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key owned by user1
	store.CreateKey(ctx, &storage.Key{
		ID:        "delete-owned-key",
		Name:      "delete-owned",
		Pubkey:    "5555555555555555555555555555555555555555555555555555555555555555",
		OwnerID:   "owner-user-id",
		CreatedAt: time.Now(),
	})

	// Different user tries to delete
	token, _, _ := auth.GenerateJWT(h.authConfig, "attacker-user-id", "attacker")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/delete-owned-key", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleDeleteKey(rr, req, "delete-owned-key")

	// Should be forbidden or not found
	if rr.Code != http.StatusNotFound && rr.Code != http.StatusForbidden {
		t.Errorf("non-owner delete of key: status = %d, want 403 or 404", rr.Code)
	}

	// Verify key still exists
	_, err := store.GetKey(ctx, "delete-owned-key")
	if err != nil {
		t.Error("key should not be deleted by non-owner")
	}
}

func TestHandleSetPermission_OwnershipRequired(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key owned by user1
	store.CreateKey(ctx, &storage.Key{
		ID:        "perm-owned-key",
		Name:      "perm-owned",
		Pubkey:    "6666666666666666666666666666666666666666666666666666666666666666",
		OwnerID:   "owner-user-id",
		CreatedAt: time.Now(),
	})

	// Different user tries to set permission
	token, _, _ := auth.GenerateJWT(h.authConfig, "attacker-user-id", "attacker")
	body := `{
		"user_pubkey": "7777777777777777777777777777777777777777777777777777777777777777",
		"methods": ["sign_event"]
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/perm-owned-key/permissions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleSetPermission(rr, req, "perm-owned-key")

	// Should be forbidden or not found
	if rr.Code != http.StatusNotFound && rr.Code != http.StatusForbidden {
		t.Errorf("non-owner set permission: status = %d, want 403 or 404", rr.Code)
	}
}

func TestHandleCreateKey_SetsOwner(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key as authenticated user
	userID := "key-creator-user"
	token, _, _ := auth.GenerateJWT(h.authConfig, userID, "keycreator")

	body := `{"name": "my-new-key"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("handleCreateKey() status = %d, want %d; body: %s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	var keyResp KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&keyResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// Verify owner is set correctly in storage
	key, err := store.GetKey(ctx, keyResp.ID)
	if err != nil {
		t.Fatalf("failed to get created key: %v", err)
	}

	if key.OwnerID != userID {
		t.Errorf("key.OwnerID = %q, want %q", key.OwnerID, userID)
	}
}

// single_grant is taken at creation and reported back; it defaults to false.
func TestHandleCreateKey_SingleGrant(t *testing.T) {
	h, store := testHandler(t)
	token, _, _ := auth.GenerateJWT(h.authConfig, "fleet-user", "fleet")
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"name": "arbiter:role", "single_grant": true}`, true},
		{`{"name": "everyday"}`, false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		h.handleKeys(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("%s: status %d %s", tc.body, rr.Code, rr.Body.String())
		}
		var resp KeyResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		key, err := store.GetKey(context.Background(), resp.ID)
		if err != nil || key.SingleGrant != tc.want || resp.SingleGrant != tc.want {
			t.Fatalf("%s: stored %+v (%v), response single_grant %v; want %v", tc.body, key, err, resp.SingleGrant, tc.want)
		}
	}
}

// Session and Vault token tests

func TestHandleUserLogin_CreatesSession(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user
	hash, _ := auth.HashPassword("password123", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "session-test-user",
		Username:     "sessiontestuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "sessiontestuser", "password": "password123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	h.handleUserLogin(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("handleUserLogin() status = %d, want %d", rr.Code, http.StatusOK)
	}

	// Verify session was created
	sessions, err := store.ListUserSessions(ctx, user.ID)
	if err != nil {
		t.Fatalf("failed to list sessions: %v", err)
	}

	if len(sessions) == 0 {
		t.Error("login should create a session")
	}
}

// TestHandleUserLogin_NoIPRetention verifies privacy-architecture §3.6:
// login does not store the user's IP in either the user record (LastLoginIP)
// or the session record (IPAddress). Even with a non-empty RemoteAddr on the
// request, both fields are empty after login.
func TestHandleUserLogin_NoIPRetention(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	hash, _ := auth.HashPassword("password123", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "noip-test-user",
		Username:     "noipuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	body := `{"username": "noipuser", "password": "password123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.0.0.42:12345" // would have been captured before §3.6
	rr := httptest.NewRecorder()

	h.handleUserLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: status=%d body=%s", rr.Code, rr.Body.String())
	}

	stored, err := store.GetUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if stored.LastLoginIP != "" {
		t.Errorf("LastLoginIP should be empty after login, got %q", stored.LastLoginIP)
	}

	sessions, err := store.ListUserSessions(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserSessions: %v", err)
	}
	if len(sessions) == 0 {
		t.Fatal("expected at least one session")
	}
	for _, s := range sessions {
		if s.IPAddress != "" {
			t.Errorf("session %s IPAddress should be empty, got %q", s.ID, s.IPAddress)
		}
	}
}

func TestHandleUserLogout_DeletesSessions(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create user and session
	hash, _ := auth.HashPassword("password", auth.TestingBcryptCost)
	user := &storage.User{
		ID:           "logout-test-user",
		Username:     "logouttestuser",
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	store.CreateUser(ctx, user)

	session := &storage.UserSession{
		ID:        "session-to-delete",
		UserID:    user.ID,
		Token:     "token-prefix",
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	}
	store.CreateUserSession(ctx, session)

	// Generate token and logout
	token, _, _ := auth.GenerateJWT(h.authConfig, user.ID, user.Username)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleUserLogout(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("handleUserLogout() status = %d, want %d", rr.Code, http.StatusOK)
	}

	// Verify sessions were deleted
	sessions, _ := store.ListUserSessions(ctx, user.ID)
	if len(sessions) != 0 {
		t.Errorf("logout should delete all sessions, got %d", len(sessions))
	}
}

// Encryption method tracking

func TestHandleCreateKey_TracksEncryptionMethod(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key without Vault (should use local encryption or none)
	userID := "enc-method-user"
	token, _, _ := auth.GenerateJWT(h.authConfig, userID, "encuser")

	body := `{"name": "enc-method-key"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleKeys(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("handleCreateKey() status = %d, want %d", rr.Code, http.StatusCreated)
	}

	var keyResp KeyResponse
	if err := json.NewDecoder(rr.Body).Decode(&keyResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// Get key and check encryption method
	key, _ := store.GetKey(ctx, keyResp.ID)
	// Without Vault enabled, encryption method should be empty or "local"
	// (depends on whether local encryption is configured)
	if key.EncryptionMethod == "vault" {
		t.Error("encryption method should not be 'vault' when Vault is not enabled")
	}
}

// Bunker ownership tests

func TestHandleBunkerConnect_OwnershipRequired(t *testing.T) {
	h, store := testHandler(t)
	ctx := context.Background()

	// Create key owned by user1
	store.CreateKey(ctx, &storage.Key{
		ID:        "bunker-owned-key",
		Name:      "bunker-owned",
		Pubkey:    "8888888888888888888888888888888888888888888888888888888888888888",
		OwnerID:   "owner-user-id",
		CreatedAt: time.Now(),
	})

	// Different user tries to get bunker URI
	token, _, _ := auth.GenerateJWT(h.authConfig, "attacker-user-id", "attacker")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/bunker/bunker-owned-key", nil)
	req.URL.Path = "/api/v1/bunker/bunker-owned-key"
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.handleBunkerConnect(rr, req)

	// Should be forbidden or not found
	if rr.Code != http.StatusNotFound && rr.Code != http.StatusForbidden {
		t.Errorf("non-owner bunker connect: status = %d, want 403 or 404", rr.Code)
	}
}

// FROST owner isolation tests

func TestFrostKeyStorage_OwnerIsolation(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := context.Background()

	// Create FROST keys for different owners
	err := store.CreateFrostKey(ctx, &storage.FrostKey{
		ID:          "frost-user1-1",
		Pubkey:      "frostpub1111111111111111111111111111111111111111111111111111111111",
		Threshold:   2,
		TotalShares: 3,
		OwnerID:     "user1",
		CreatedAt:   time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateFrostKey() error = %v", err)
	}

	err = store.CreateFrostKey(ctx, &storage.FrostKey{
		ID:          "frost-user1-2",
		Pubkey:      "frostpub2222222222222222222222222222222222222222222222222222222222",
		Threshold:   2,
		TotalShares: 3,
		OwnerID:     "user1",
		CreatedAt:   time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateFrostKey() error = %v", err)
	}

	err = store.CreateFrostKey(ctx, &storage.FrostKey{
		ID:          "frost-user2-1",
		Pubkey:      "frostpub3333333333333333333333333333333333333333333333333333333333",
		Threshold:   2,
		TotalShares: 3,
		OwnerID:     "user2",
		CreatedAt:   time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateFrostKey() error = %v", err)
	}

	// User1 should see only their 2 keys
	keys, err := store.ListFrostKeysByOwner(ctx, "user1")
	if err != nil {
		t.Fatalf("ListFrostKeysByOwner(user1) error = %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("ListFrostKeysByOwner(user1) = %d keys, want 2", len(keys))
	}

	// User2 should see only their 1 key
	keys, err = store.ListFrostKeysByOwner(ctx, "user2")
	if err != nil {
		t.Fatalf("ListFrostKeysByOwner(user2) error = %v", err)
	}
	if len(keys) != 1 {
		t.Errorf("ListFrostKeysByOwner(user2) = %d keys, want 1", len(keys))
	}

	// NonExistent user should see 0 keys
	keys, err = store.ListFrostKeysByOwner(ctx, "user3")
	if err != nil {
		t.Fatalf("ListFrostKeysByOwner(user3) error = %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("ListFrostKeysByOwner(user3) = %d keys, want 0", len(keys))
	}
}

func TestFrostKey_GetVerifiesOwnership(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := context.Background()

	// Create FROST key with owner
	store.CreateFrostKey(ctx, &storage.FrostKey{
		ID:          "frost-owned",
		Pubkey:      "frostpubowned1111111111111111111111111111111111111111111111111111",
		Threshold:   2,
		TotalShares: 3,
		OwnerID:     "owner-user",
		CreatedAt:   time.Now(),
	})

	// GetFrostKey returns the key regardless of ownership (handler does the check)
	key, err := store.GetFrostKey(ctx, "frost-owned")
	if err != nil {
		t.Fatalf("GetFrostKey() error = %v", err)
	}
	if key.OwnerID != "owner-user" {
		t.Errorf("key.OwnerID = %q, want %q", key.OwnerID, "owner-user")
	}
}

func TestFrostShare_EncryptionIsolation(t *testing.T) {
	store := storage.NewMemoryStorage()
	ctx := context.Background()

	// Create FROST key
	store.CreateFrostKey(ctx, &storage.FrostKey{
		ID:          "frost-key-shares",
		Pubkey:      "frostpubshares11111111111111111111111111111111111111111111111111",
		Threshold:   2,
		TotalShares: 3,
		OwnerID:     "share-owner",
		CreatedAt:   time.Now(),
	})

	// Create shares - local shares should have encrypted data
	localShare := &storage.FrostShare{
		ID:             "share-local",
		FrostKeyID:     "frost-key-shares",
		ShareIndex:     1,
		EncryptedShare: []byte("encrypted-share-data"),
		IsLocal:        true,
		CreatedAt:      time.Now(),
	}
	store.CreateFrostShare(ctx, localShare)

	// Create remote share - no encrypted data, has holder info
	remoteShare := &storage.FrostShare{
		ID:              "share-remote",
		FrostKeyID:      "frost-key-shares",
		ShareIndex:      2,
		HolderPubkey:    "holder1111111111111111111111111111111111111111111111111111111111",
		HolderBunkerURI: "bunker://holder@relay.example.com",
		IsLocal:         false,
		CreatedAt:       time.Now(),
	}
	store.CreateFrostShare(ctx, remoteShare)

	// ListLocalFrostShares should only return local shares
	localShares, err := store.ListLocalFrostShares(ctx, "frost-key-shares")
	if err != nil {
		t.Fatalf("ListLocalFrostShares() error = %v", err)
	}
	if len(localShares) != 1 {
		t.Errorf("ListLocalFrostShares() = %d, want 1", len(localShares))
	}
	if !localShares[0].IsLocal {
		t.Error("local share should have IsLocal=true")
	}

	// ListFrostShares should return all shares
	allShares, err := store.ListFrostShares(ctx, "frost-key-shares")
	if err != nil {
		t.Fatalf("ListFrostShares() error = %v", err)
	}
	if len(allShares) != 2 {
		t.Errorf("ListFrostShares() = %d, want 2", len(allShares))
	}
}

func TestHandleCreateKey_NoEncryptorRefusesPlaintext(t *testing.T) {
	h, store := testHandler(t)
	h.encryptor = nil // no local encryptor and no Vault session

	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(`{"name": "plain"}`))
	req.Header.Set("Content-Type", "application/json")
	addAuthHeader(t, h, req)
	rr := httptest.NewRecorder()
	h.handleKeys(rr, req)

	if rr.Code == http.StatusCreated {
		t.Fatal("key created with no encryptor (stored in plaintext)")
	}
	keys, _ := store.ListKeys(context.Background(), testUserID)
	if len(keys) != 0 {
		t.Fatalf("%d key(s) stored with no encryptor", len(keys))
	}
}

// Low (review of !261): with no passphrase and no encryptor the initial key
// must be refused, not stored as the raw private key.
func TestCreateInitialSigningKey_NoPassphraseNoEncryptorRefuses(t *testing.T) {
	h, store := testHandler(t)
	h.encryptor = nil
	if _, err := h.createInitialSigningKey(context.Background(), testUserID, "initial", "", ""); err == nil {
		t.Fatal("initial key created with no passphrase and no encryptor")
	}
	keys, _ := store.ListKeys(context.Background(), testUserID)
	if len(keys) != 0 {
		t.Fatalf("%d key(s) stored", len(keys))
	}
}
