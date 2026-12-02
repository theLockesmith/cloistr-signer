package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Converting a local key to FROST (Path A) must delete the signer's copy of
// the full private key: afterwards the signer holds one share and "no full
// nsec exists anywhere". The handler used to clear EncryptedNsec through
// UpdateKey, whose SQL UPDATE never writes encrypted_nsec, so on Postgres and
// SQLite the key type flipped to frost-user while the full nsec ciphertext
// stayed in the row. MemoryStorage wrote every field and hid it.
func TestFrostMigratePathA_DeletesStoredNsec(t *testing.T) {
	backends := map[string]func(t *testing.T) storage.Storage{
		"memory": func(t *testing.T) storage.Storage { return storage.NewMemoryStorage() },
		"sqlite": func(t *testing.T) storage.Storage {
			s, err := storage.NewSQLiteStorage(t.TempDir() + "/migrate.db")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
	}
	for name, mk := range backends {
		t.Run(name, func(t *testing.T) {
			env := setupFrostTestEnvWithStore(t, mk(t))
			defer env.close()
			ctx := context.Background()

			sk := nostr.GeneratePrivateKey()
			pk, _ := nostr.GetPublicKey(sk)
			userEnc := crypto.NewVaultEncryptor(env.handler.vaultClient, env.userID, "user-vault-token-test")
			ct, err := userEnc.EncryptBytes([]byte(sk))
			if err != nil {
				t.Fatalf("encrypt nsec: %v", err)
			}
			key := &storage.Key{
				ID: "migrate-me", Name: "to convert", Pubkey: pk, KeyType: storage.KeyTypeLocal,
				EncryptedNsec: string(ct), EncryptionMethod: "vault",
				OwnerID: env.userID, CreatedAt: time.Now(),
			}
			if err := env.store.CreateKey(ctx, key); err != nil {
				t.Fatalf("create key: %v", err)
			}

			// The login's Vault token is populated asynchronously; until then
			// the endpoint answers 424.
			var w *httptest.ResponseRecorder
			for i := 0; i < 50; i++ {
				w = postJSON(t, env.mux, "/api/v1/keys/"+key.ID+"/frost-migrate", env.authToken, map[string]string{})
				if w.Code != http.StatusFailedDependency {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if w.Code != http.StatusOK {
				t.Fatalf("frost-migrate: %d %s", w.Code, w.Body.String())
			}

			got, err := env.store.GetKey(ctx, key.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.KeyType != storage.KeyTypeFrostUser {
				t.Fatalf("key type = %q, want %q", got.KeyType, storage.KeyTypeFrostUser)
			}
			if got.EncryptedNsec != "" {
				t.Fatalf("full nsec ciphertext still stored after FROST migration (%d bytes)", len(got.EncryptedNsec))
			}
			if prev, _ := env.store.GetKeyPrevCiphertext(ctx, key.ID); prev != "" {
				t.Fatal("retained previous nsec ciphertext still stored after FROST migration")
			}
			if _, err := env.store.GetFrostUserShareByKeyID(ctx, key.ID); err != nil {
				t.Fatalf("signer share row missing: %v", err)
			}
		})
	}
}
