package web

import (
	"net/http"
	"os"
)

const (
	cspEnforce    = "Content-Security-Policy"
	cspReportOnly = "Content-Security-Policy-Report-Only"
)

// contentSecurityPolicy lets the signer's pages run only scripts from the
// signer's own address, and lets no site show them in a frame. Pictures and
// connections stay open to any https/wss address: app icons, avatars and the
// relays a person chose can be anywhere.
//
// 'wasm-unsafe-eval' lets the browser compile WebAssembly, and nothing else:
// eval stays refused. The FROST signing module is WebAssembly; without it the
// browser refuses the module as soon as the policy is enforced.
const contentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; media-src 'self' blob: https:; font-src 'self' data:; connect-src 'self' https: wss:; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// cspHeaderName is the header the policy is sent under. CLOISTR_CSP_HEADER must
// be exactly Content-Security-Policy to enforce it. Anything else, unset
// included, only reports: the browser blocks nothing and writes what it would
// have blocked to its console.
func cspHeaderName() string {
	if os.Getenv("CLOISTR_CSP_HEADER") == cspEnforce {
		return cspEnforce
	}
	return cspReportOnly
}

// setCSP adds the policy to an HTML response.
func setCSP(w http.ResponseWriter) {
	w.Header().Set(cspHeaderName(), contentSecurityPolicy)
}
