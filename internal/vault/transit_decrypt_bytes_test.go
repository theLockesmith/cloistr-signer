package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTransitDecryptBytesWithToken(t *testing.T) {
	secret := []byte("5f1e0c2a9b8d7e6f5f1e0c2a9b8d7e6f5f1e0c2a9b8d7e6f5f1e0c2a9b8d7e6f")
	var status int
	var plaintextField string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/transit/decrypt/k1" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if r.Header.Get("X-Vault-Token") != "user-token" {
			t.Errorf("token header = %q, want the caller's token", r.Header.Get("X-Vault-Token"))
		}
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["ciphertext"] != "vault:v1:abc" {
			t.Errorf("ciphertext = %q", in["ciphertext"])
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": plaintextField}})
	}))
	defer server.Close()
	client, _ := NewClient(&Config{Address: server.URL, Token: "service-token"})

	t.Run("returns the decoded plaintext as bytes", func(t *testing.T) {
		status, plaintextField = http.StatusOK, base64.StdEncoding.EncodeToString(secret)
		got, err := client.TransitDecryptBytesWithToken(context.Background(), "user-token", "k1", "vault:v1:abc")
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("got %q, want %q", got, secret)
		}
	})
	t.Run("vault error status is an error", func(t *testing.T) {
		status, plaintextField = http.StatusForbidden, ""
		if _, err := client.TransitDecryptBytesWithToken(context.Background(), "user-token", "k1", "vault:v1:abc"); err == nil {
			t.Fatal("want error on 403")
		}
	})
	t.Run("plaintext that is not base64 is an error", func(t *testing.T) {
		status, plaintextField = http.StatusOK, "not base64!"
		if _, err := client.TransitDecryptBytesWithToken(context.Background(), "user-token", "k1", "vault:v1:abc"); err == nil {
			t.Fatal("want error on malformed plaintext")
		}
	})
}
