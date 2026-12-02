package web

import (
	"encoding/json"
	"net/http"
	"os"
)

// runtimeConfigEnv maps each window.__CLOISTR_CONFIG__ key to the environment
// variable it is read from. The names match the nginx-served Cloistr apps
// (cloistr-collab-common docs/runtime-config-adoption.md), plus baseDomain and
// cookieDomain, which @cloistr/ui reads.
var runtimeConfigEnv = map[string]string{
	"signerUrl":    "CLOISTR_SIGNER_URL",
	"relayUrl":     "CLOISTR_RELAY_URL",
	"baseDomain":   "CLOISTR_BASE_DOMAIN",
	"environment":  "CLOISTR_ENVIRONMENT",
	"blossomUrl":   "CLOISTR_BLOSSOM_URL",
	"discoveryUrl": "CLOISTR_DISCOVERY_URL",
	"appUrl":       "CLOISTR_APP_URL",
	"cookieDomain": "CLOISTR_COOKIE_DOMAIN",
}

// buildRuntimeConfigJS renders /config.js from the environment. Unset values
// are left out rather than defaulted: the shared libraries fail closed on a
// missing value, so an unconfigured deployment shows an error instead of
// quietly talking to production. json.Marshal escapes <, > and &, so a value
// cannot close the surrounding <script> tag.
func buildRuntimeConfigJS(getenv func(string) string) []byte {
	cfg := make(map[string]string, len(runtimeConfigEnv))
	for key, env := range runtimeConfigEnv {
		if v := getenv(env); v != "" {
			cfg[key] = v
		}
	}
	obj, err := json.Marshal(cfg)
	if err != nil { // a map[string]string always marshals
		obj = []byte("{}")
	}
	return append(append([]byte("window.__CLOISTR_CONFIG__="), obj...), ";\n"...)
}

// runtimeConfigHandler serves the config rendered once, at startup. It is
// registered as an exact /config.js route so it never falls through to the SPA.
func runtimeConfigHandler() http.HandlerFunc {
	body := buildRuntimeConfigJS(os.Getenv)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		// A cached config pins a browser (or an edge cache) to one environment.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	}
}
