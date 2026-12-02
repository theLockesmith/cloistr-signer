package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const configJSPrefix = "window.__CLOISTR_CONFIG__="

// getConfigJS requests /config.js from mux and returns the response.
func getConfigJS(t *testing.T, mux *http.ServeMux) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/config.js", nil))
	return rr
}

// decodeConfigJS checks /config.js is the runtime-config script and returns
// the object it assigns.
func decodeConfigJS(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /config.js status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(strings.ToLower(body), "<html") || strings.Contains(strings.ToLower(body), "<!doctype") {
		t.Fatalf("GET /config.js served HTML, not the runtime config:\n%.200s", body)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Errorf("Content-Type = %q, want application/javascript", ct)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store (a cached config pins a browser to one environment)", cc)
	}
	if !strings.HasPrefix(body, configJSPrefix) {
		t.Fatalf("body does not assign %s:\n%.200s", configJSPrefix, body)
	}
	raw := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(body, configJSPrefix)), ";")
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("config object is not JSON: %v\n%s", err, raw)
	}
	return cfg
}

func setStagingEnv(t *testing.T) map[string]string {
	t.Helper()
	want := map[string]string{
		"signerUrl":    "https://signer.staging.example.test",
		"relayUrl":     "wss://relay.staging.example.test",
		"baseDomain":   "staging.example.test",
		"environment":  "staging",
		"blossomUrl":   "https://files.staging.example.test",
		"discoveryUrl": "https://discover.staging.example.test",
		"appUrl":       "https://signer.staging.example.test",
		"cookieDomain": ".staging.example.test",
	}
	env := map[string]string{
		"CLOISTR_SIGNER_URL":    want["signerUrl"],
		"CLOISTR_RELAY_URL":     want["relayUrl"],
		"CLOISTR_BASE_DOMAIN":   want["baseDomain"],
		"CLOISTR_ENVIRONMENT":   want["environment"],
		"CLOISTR_BLOSSOM_URL":   want["blossomUrl"],
		"CLOISTR_DISCOVERY_URL": want["discoveryUrl"],
		"CLOISTR_APP_URL":       want["appUrl"],
		"CLOISTR_COOKIE_DOMAIN": want["cookieDomain"],
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	return want
}

func clearRuntimeEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CLOISTR_SIGNER_URL", "CLOISTR_RELAY_URL", "CLOISTR_BASE_DOMAIN", "CLOISTR_ENVIRONMENT",
		"CLOISTR_BLOSSOM_URL", "CLOISTR_DISCOVERY_URL", "CLOISTR_APP_URL", "CLOISTR_COOKIE_DOMAIN",
	} {
		t.Setenv(k, "")
	}
}

// spaMux registers the SPA routes against a dev-path SPA whose index.html is
// a recognisable page, so a fall-through to the SPA is detectable.
func spaMux(t *testing.T) *http.ServeMux {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!DOCTYPE html><html><body>SPA</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPA_DEV_PATH", dir)
	h, _, _ := testHandler(t)
	mux := http.NewServeMux()
	h.registerSPARoutes(mux)
	return mux
}

func TestConfigJS_SPA_ServesConfiguredValues(t *testing.T) {
	want := setStagingEnv(t)
	cfg := decodeConfigJS(t, getConfigJS(t, spaMux(t)))
	for k, v := range want {
		if cfg[k] != v {
			t.Errorf("%s = %v, want %q", k, cfg[k], v)
		}
	}
}

func TestConfigJS_TemplateMode_ServesConfiguredValues(t *testing.T) {
	want := setStagingEnv(t)
	h, _, _ := testHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	cfg := decodeConfigJS(t, getConfigJS(t, mux))
	if cfg["signerUrl"] != want["signerUrl"] || cfg["relayUrl"] != want["relayUrl"] {
		t.Errorf("config = %v, want staging values", cfg)
	}
}

// An unconfigured signer must not hand the browser production addresses: the
// shared libraries fail closed on a missing value, which is the point.
func TestConfigJS_Unconfigured_HasNoProductionDefaults(t *testing.T) {
	clearRuntimeEnv(t)
	rr := getConfigJS(t, spaMux(t))
	cfg := decodeConfigJS(t, rr)
	if len(cfg) != 0 {
		t.Errorf("unconfigured config = %v, want an empty object", cfg)
	}
	if strings.Contains(rr.Body.String(), "cloistr.xyz") {
		t.Errorf("unconfigured config mentions a production host: %s", rr.Body.String())
	}
}

// Values are JSON-encoded, so a hostile env value cannot break out of the
// script or close a surrounding <script> tag.
func TestConfigJS_EscapesValues(t *testing.T) {
	clearRuntimeEnv(t)
	t.Setenv("CLOISTR_ENVIRONMENT", `x"};alert(1);</script><script>{"`)
	rr := getConfigJS(t, spaMux(t))
	if strings.Contains(rr.Body.String(), "</script>") {
		t.Fatalf("value not escaped: %s", rr.Body.String())
	}
	cfg := decodeConfigJS(t, rr)
	if cfg["environment"] != `x"};alert(1);</script><script>{"` {
		t.Errorf("environment round-trip = %v", cfg["environment"])
	}
}

// Other missing paths still fall through to the SPA (client-side routing).
func TestConfigJS_OtherPathsStillReachSPA(t *testing.T) {
	clearRuntimeEnv(t)
	rr := httptest.NewRecorder()
	spaMux(t).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if !strings.Contains(rr.Body.String(), "SPA") {
		t.Errorf("/dashboard did not reach the SPA: %d %.200s", rr.Code, rr.Body.String())
	}
}
