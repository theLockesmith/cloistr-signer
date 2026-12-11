package nostr

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
)

// Every relay connection here goes through the address policy, publishing and
// redirects included.
func TestRelayConnect_FollowsThePolicy(t *testing.T) {
	relayaddr.Use(relayaddr.NewPolicy(nil, ""))
	t.Cleanup(func() { relayaddr.Use(nil) })

	if _, err := relayConnect(context.Background(), "ws://127.0.0.1:1"); !errors.Is(err, relayaddr.ErrNotAllowed) {
		t.Errorf("relayConnect = %v, want a refusal", err)
	}
	c := NewClient(nil)
	if err := c.PublishToRelay(context.Background(), "wss://10.1.2.3", nil); !errors.Is(err, relayaddr.ErrNotAllowed) {
		t.Errorf("PublishToRelay = %v, want a refusal", err)
	}

	// A public relay that redirects to an internal address.
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer internal.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL, http.StatusFound)
	}))
	defer redirector.Close()
	client := &http.Client{CheckRedirect: relayaddr.CheckRedirect}
	req, _ := http.NewRequest(http.MethodGet, redirector.URL, nil)
	if _, err := client.Do(req); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("redirect to an internal address = %v, want a refusal", err)
	}
}
