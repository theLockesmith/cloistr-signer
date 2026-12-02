package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

const legacyTestVaultToken = "user-vault-token-test"

// offlineOwner owns the keys in these tests. It is not the harness's signed-in
// user, so the harness's own background key load at sign-in never touches
// them and only the call under test can re-wrap them.
const offlineOwner = "offline-owner"

// legacyVaultCiphertext is what the first cmd/migrate produced: the raw hex
// nsec sent as Vault's plaintext field with no base64 wrapping. The fake Vault
// in setupFrostTestEnvWithStore stores the plaintext field as given, so its
// decrypt hands the hex back verbatim, as real Vault does for these rows.
func legacyVaultCiphertext(nsecHex string) string {
	return "vault:v1:" + base64.StdEncoding.EncodeToString([]byte(nsecHex))
}

func createVaultKey(t *testing.T, store storage.Storage, ownerID, id, pubkey, ct string) {
	t.Helper()
	if err := store.CreateKey(context.Background(), &storage.Key{
		ID: id, Name: id, Pubkey: pubkey, KeyType: storage.KeyTypeLocal,
		EncryptedNsec: ct, EncryptionMethod: "vault",
		OwnerID: ownerID, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("create key: %v", err)
	}
}

// A key in the legacy raw-plaintext Vault format is converted to the current
// format the first time it opens, with the old ciphertext kept as the
// previous ciphertext. Four production keys are in this format and are only
// readable through the DecryptRaw fallback until they convert.
func TestVaultLegacyKey_RewrappedToCurrentFormatOnLoad(t *testing.T) {
	env := setupFrostTestEnvWithStore(t, storage.NewMemoryStorage())
	defer env.close()
	ctx := context.Background()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	legacyCT := legacyVaultCiphertext(sk)
	createVaultKey(t, env.store, offlineOwner, "legacy", pk, legacyCT)

	// Precondition: the standard path cannot open it.
	std := crypto.NewVaultEncryptor(env.handler.vaultClient, offlineOwner, legacyTestVaultToken)
	if p, err := std.DecryptWithContext(ctx, legacyCT); err == nil && p == sk {
		t.Fatal("setup: legacy ciphertext opens via the standard path")
	}

	if n := env.handler.loadUserVaultKeysCount(ctx, offlineOwner, legacyTestVaultToken); n < 1 {
		t.Fatalf("legacy key did not load (loaded %d)", n)
	}

	got, err := env.store.GetKey(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if got.EncryptedNsec == legacyCT {
		t.Fatal("legacy-format ciphertext was not re-wrapped")
	}
	p, err := std.DecryptWithContext(ctx, got.EncryptedNsec)
	if err != nil || p != sk {
		t.Fatalf("re-wrapped ciphertext does not open via the standard path to the key: err=%v", err)
	}
	if prev, _ := env.store.GetKeyPrevCiphertext(ctx, "legacy"); prev != legacyCT {
		t.Fatal("old ciphertext not kept as the previous ciphertext")
	}
}

// A key already in the current format is never rewritten.
func TestVaultCurrentKey_NotRewrappedOnLoad(t *testing.T) {
	env := setupFrostTestEnvWithStore(t, storage.NewMemoryStorage())
	defer env.close()
	ctx := context.Background()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	std := crypto.NewVaultEncryptor(env.handler.vaultClient, offlineOwner, legacyTestVaultToken)
	ct, err := std.EncryptWithContext(ctx, sk)
	if err != nil {
		t.Fatal(err)
	}
	createVaultKey(t, env.store, offlineOwner, "current", pk, ct)

	if n := env.handler.loadUserVaultKeysCount(ctx, offlineOwner, legacyTestVaultToken); n < 1 {
		t.Fatalf("current-format key did not load (loaded %d)", n)
	}
	got, err := env.store.GetKey(ctx, "current")
	if err != nil {
		t.Fatal(err)
	}
	if got.EncryptedNsec != ct {
		t.Fatal("current-format ciphertext was rewritten")
	}
	if prev, _ := env.store.GetKeyPrevCiphertext(ctx, "current"); prev != "" {
		t.Fatal("current-format key gained a previous ciphertext")
	}
}

// If the new ciphertext does not decrypt back to this key through the
// standard path, nothing is written: the legacy row stays as it is (still
// readable via the fallback) and the key still loads.
func TestVaultLegacyKey_RoundTripFailureLeavesRowUntouched(t *testing.T) {
	env := setupFrostTestEnvWithStore(t, storage.NewMemoryStorage())
	defer env.close()
	ctx := context.Background()

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	other := nostr.GeneratePrivateKey()
	legacyCT := legacyVaultCiphertext(sk)
	createVaultKey(t, env.store, offlineOwner, "legacy-bad-roundtrip", pk, legacyCT)

	// A Vault whose encrypt returns a ciphertext that decrypts to another key.
	const badCT = "vault:v1:roundtrip-bad"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		switch {
		case strings.Contains(r.URL.Path, "/transit/encrypt/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ciphertext": badCT}})
		case strings.Contains(r.URL.Path, "/transit/decrypt/"):
			plain := base64.StdEncoding.EncodeToString([]byte(other))
			if payload["ciphertext"] != badCT {
				raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(payload["ciphertext"], "vault:v1:"))
				plain = string(raw)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"plaintext": plain}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"initialized": true, "sealed": false})
		}
	}))
	defer srv.Close()
	client, err := vault.NewClient(&vault.Config{Address: srv.URL, Token: "service-token"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := env.store.GetKey(ctx, "legacy-bad-roundtrip")
	if err != nil {
		t.Fatal(err)
	}

	priv, ok := env.handler.openVaultKey(ctx, crypto.NewVaultEncryptor(client, offlineOwner, legacyTestVaultToken), key)
	if !ok || priv != sk {
		t.Fatal("legacy key did not open")
	}
	got, err := env.store.GetKey(ctx, key.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.EncryptedNsec != legacyCT {
		t.Fatal("row rewritten although the new ciphertext failed the round-trip check")
	}
	if prev, _ := env.store.GetKeyPrevCiphertext(ctx, key.ID); prev != "" {
		t.Fatal("previous ciphertext set although nothing should have been written")
	}
}
