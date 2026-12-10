package config

import (
	"strings"
	"testing"
)

func loadWithCookieName(t *testing.T, name, domain string) *Config {
	t.Helper()
	t.Setenv("CLOISTR_AUTH_COOKIE_NAME", name)
	t.Setenv("COOKIE_DOMAIN", domain)
	return loadWithWebAuthnEnv(t, "example.test", "https://signer.example.test")
}

func TestSessionCookieName_EmptyIsAuthToken(t *testing.T) {
	cfg := loadWithCookieName(t, "", ".example.test")
	if got := cfg.Auth.SessionCookieName(); got != "auth_token" {
		t.Fatalf("SessionCookieName() = %q, want auth_token", got)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

func TestSessionCookieName_FromEnv(t *testing.T) {
	cfg := loadWithCookieName(t, "cloistr_staging_auth_token", ".staging.example.test")
	if got := cfg.Auth.SessionCookieName(); got != "cloistr_staging_auth_token" {
		t.Fatalf("SessionCookieName() = %q, want the configured name", got)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

// A name a browser or net/http drops leaves sign-in answering 200 and never
// sticking, so the server must refuse to start instead.
func TestValidate_RefusesUnusableCookieName(t *testing.T) {
	for name, c := range map[string]struct{ cookie, domain string }{
		"space":                     {"auth token", ""},
		"only a space":              {" ", ""},
		"trailing newline":          {"auth_token\n", ""},
		"semicolon":                 {"a;b", ""},
		"equals sign":               {"a=b", ""},
		"non-ASCII":                 {"séance", ""},
		"the stay-signed-in cookie": {"cloistr_seal_half", ""},
		"__Host- with a domain":     {"__Host-auth", ".example.test"},
		"__host- with a domain":     {"__host-auth", ".example.test"},
	} {
		t.Run(name, func(t *testing.T) {
			err := loadWithCookieName(t, c.cookie, c.domain).Validate()
			if err == nil || !strings.Contains(err.Error(), "CLOISTR_AUTH_COOKIE_NAME") {
				t.Fatalf("Validate() = %v, want an error naming CLOISTR_AUTH_COOKIE_NAME", err)
			}
		})
	}
	if err := loadWithCookieName(t, "__Host-auth", "").Validate(); err != nil {
		t.Fatalf("__Host- without a domain: Validate() = %v, want nil", err)
	}
}
