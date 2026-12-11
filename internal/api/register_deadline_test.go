package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

// registerFixture: a handler with Vault enabled behind a stateful fake Vault
// that holds no objects yet.
func registerFixture(t *testing.T) (*Handler, *statefulVault) {
	t.Helper()
	h, _, fv := provisionRaceFixture(t)
	fv.mu.Lock()
	fv.objs = map[string]bool{}
	fv.mu.Unlock()
	h.config.Vault.Enabled = true
	return h, fv
}

// registerOverHTTP registers through a real HTTP server wrapped in the metrics
// middleware, as in production, whose WriteTimeout is writeTimeout.
func registerOverHTTP(t *testing.T, h *Handler, username string, writeTimeout time.Duration) (*http.Response, []byte, error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(metrics.Middleware(http.HandlerFunc(h.handleUserRegister)))
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	b, _ := json.Marshal(map[string]string{"username": username, "password": "password123"})
	resp, err := srv.Client().Post(srv.URL+"/api/v1/users/register", "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp, body, err
}

func registeredAccount(t *testing.T, h *Handler, body []byte) string {
	t.Helper()
	var got UserResponse
	if err := json.Unmarshal(body, &got); err != nil || got.ID == "" {
		t.Fatalf("response is not the created account: %s", body)
	}
	if _, err := h.storage.GetUser(context.Background(), got.ID); err != nil {
		t.Fatalf("account in the response does not exist: %v", err)
	}
	if keys, _ := h.storage.ListKeys(context.Background(), got.ID); len(keys) != 1 {
		t.Errorf("account has %d signing keys, want 1", len(keys))
	}
	return got.ID
}

// Production 2026-12-11: under a slow Vault a registration ran past the
// server's 15 s WriteTimeout. The account was created, but net/http dropped the
// connection unanswered and the caller got a 502 from the proxy.
func TestRegister_SlowerThanServerWriteTimeoutStillAnswers(t *testing.T) {
	h, fv := registerFixture(t)
	fv.beforeTransitCreate = func() { time.Sleep(400 * time.Millisecond) }

	resp, body, err := registerOverHTTP(t, h, "slowvault", 100*time.Millisecond)
	if err != nil {
		t.Fatalf("no reply to a successful registration (the proxy turns this into a 502): %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body %s", resp.StatusCode, body)
	}
	id := registeredAccount(t, h, body)
	if !fv.has("userpass/"+id) || !fv.has("policy/"+vault.UserPolicyName(id)) {
		t.Errorf("Vault not provisioned for the slow registration: %v", fv.left())
	}
}

// A Vault that never answers must not hold the registration open until the
// server drops it: provisioning gives up inside its own limit (it is
// best-effort, as before), and the account is created with its key.
func TestRegister_HungVaultStillCreatesAccountAndAnswers(t *testing.T) {
	h, fv := registerFixture(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // runs before the fake Vault closes
	fv.beforeTransitCreate = func() { <-release }
	old := registerVaultTimeout
	registerVaultTimeout = 200 * time.Millisecond
	t.Cleanup(func() { registerVaultTimeout = old })

	start := time.Now()
	resp, body, err := registerOverHTTP(t, h, "hungvault", 100*time.Millisecond)
	if err != nil {
		t.Fatalf("no reply when Vault hangs: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body %s", resp.StatusCode, body)
	}
	// Without the limit, provisioning waits out the Vault client's own
	// timeouts (12 s, one retry: about 24 s). The rest of registration (bcrypt
	// and the passphrase KDF) takes several seconds under -race in CI, so the
	// bound sits between the two.
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("reply took %v; the Vault provisioning limit was not applied", took)
	}
	registeredAccount(t, h, body)
}
