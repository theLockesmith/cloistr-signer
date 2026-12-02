package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A Vault error response is read into the error message; an oversized one must
// be capped (4 KiB) instead of being read whole into memory and into the log.
func TestVaultErrorBodyIsCapped(t *testing.T) {
	huge := strings.Repeat("x", 1<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(huge))
	}))
	defer server.Close()
	client, _ := NewClient(&Config{Address: server.URL, Token: "t"})
	ctx := context.Background()

	calls := map[string]func() error{
		"TransitDecryptWithToken": func() error {
			_, err := client.TransitDecryptWithToken(ctx, "tok", "k", "vault:v1:x")
			return err
		},
		"TransitDecrypt": func() error {
			_, err := client.TransitDecrypt(ctx, "k", "vault:v1:x")
			return err
		},
		"TransitEncryptWithToken": func() error {
			_, err := client.TransitEncryptWithToken(ctx, "tok", "k", "eA==")
			return err
		},
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Errorf("%s: want error on 500", name)
			continue
		}
		if n := len(err.Error()); n > 4096+256 {
			t.Errorf("%s: error message is %d bytes, want at most ~4096", name, n)
		}
	}
}
