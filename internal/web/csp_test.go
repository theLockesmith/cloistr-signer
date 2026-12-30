package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every page carries the policy, under the reporting name unless the
// deployment asks for exactly the enforcing one; scripts do not carry it.
func TestContentSecurityPolicyHeader(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"index.html": "<!doctype html>", "app.js": "1"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	spa := NewSPAHandler(dir)
	get := func(path string) http.Header {
		rr := httptest.NewRecorder()
		spa.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rr.Code)
		}
		return rr.Header()
	}

	for _, tc := range []struct{ env, want, other string }{
		{"", cspReportOnly, cspEnforce},
		{"yes", cspReportOnly, cspEnforce},
		{cspReportOnly, cspReportOnly, cspEnforce},
		{cspEnforce, cspEnforce, cspReportOnly},
	} {
		t.Run("env="+tc.env, func(t *testing.T) {
			t.Setenv("CLOISTR_CSP_HEADER", tc.env)
			for _, path := range []string{"/", "/apps", "/index.html"} {
				h := get(path)
				got := h.Get(tc.want)
				if !strings.Contains(got, "script-src 'self';") || !strings.Contains(got, "frame-ancestors 'none'") {
					t.Errorf("GET %s: %s = %q", path, tc.want, got)
				}
				if v := h.Get(tc.other); v != "" {
					t.Errorf("GET %s also sends %s: %q", path, tc.other, v)
				}
			}
			if h := get("/app.js"); h.Get(cspEnforce)+h.Get(cspReportOnly) != "" {
				t.Error("a script carries the page policy")
			}
		})
	}
}
