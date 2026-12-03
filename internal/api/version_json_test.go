package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GET /version.json reports the build (commit, ref, pipeline, builtAt) as
// uncached JSON, with no sign-in, and never falls through to the web UI's
// catch-all.
func TestVersionJSON(t *testing.T) {
	f := newExportFixture(t, nil)
	mux := http.NewServeMux()
	f.h.RegisterRoutes(mux)
	// Stand-in for the web UI's "/" catch-all registered after the API routes.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>spa</title>"))
	})

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/version.json", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q (body %q): fell through to the UI", ct, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	var v map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		t.Fatalf("body is not JSON: %v: %q", err, rr.Body.String())
	}
	for _, k := range []string{"commit", "ref", "pipeline", "builtAt"} {
		if v[k] == "" {
			t.Errorf("missing %q in %v", k, v)
		}
	}
}
