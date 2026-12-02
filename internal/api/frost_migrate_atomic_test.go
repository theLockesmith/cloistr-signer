package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// failingMigrateStore fails every write the FROST migration can make after
// the share is prepared, including the rollback of the key type, the way a
// database that drops mid-migration would.
type failingMigrateStore struct {
	storage.Storage
	updateKeyCalls int
}

var errInjected = errors.New("injected storage failure")

func (f *failingMigrateStore) UpdateKey(ctx context.Context, key *storage.Key) error {
	f.updateKeyCalls++
	if f.updateKeyCalls > 1 {
		return errInjected // the rollback write
	}
	return f.Storage.UpdateKey(ctx, key)
}

func (f *failingMigrateStore) UpdateKeyEncryption(ctx context.Context, keyID, encryptedNsec, encryptionMethod string) error {
	return errInjected
}

func (f *failingMigrateStore) CompleteFrostMigration(ctx context.Context, share *storage.FrostUserShare) error {
	return errInjected
}

func makeMigratableKey(t *testing.T, env *frostTestEnv, id string) *storage.Key {
	t.Helper()
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	userEnc := crypto.NewVaultEncryptor(env.handler.vaultClient, env.userID, "user-vault-token-test")
	ct, err := userEnc.EncryptBytes([]byte(sk))
	if err != nil {
		t.Fatalf("encrypt nsec: %v", err)
	}
	key := &storage.Key{
		ID: id, Name: id, Pubkey: pk, KeyType: storage.KeyTypeLocal,
		EncryptedNsec: string(ct), EncryptionMethod: "vault",
		OwnerID: env.userID, CreatedAt: time.Now(),
	}
	if err := env.store.CreateKey(context.Background(), key); err != nil {
		t.Fatalf("create key: %v", err)
	}
	return key
}

func postMigrate(t *testing.T, env *frostTestEnv, keyID string) *httptest.ResponseRecorder {
	t.Helper()
	var w *httptest.ResponseRecorder
	for i := 0; i < 50; i++ { // the login's Vault token arrives asynchronously
		w = postJSON(t, env.mux, "/api/v1/keys/"+keyID+"/frost-migrate", env.authToken, map[string]string{})
		if w.Code != http.StatusFailedDependency {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return w
}

// M1/M2: when the storage writes fail part-way (rollback included), the key
// must end up exactly as it started: local, full nsec ciphertext, no share.
// The old two-statement code left it typed frost-user with no share row, so
// the key could no longer sign and only a log line said so.
func TestFrostMigratePathA_StorageFailureLeavesKeyUsable(t *testing.T) {
	base := storage.NewMemoryStorage()
	store := &failingMigrateStore{Storage: base}
	env := setupFrostTestEnvWithStore(t, store)
	defer env.close()
	ctx := context.Background()

	key := makeMigratableKey(t, env, "fails-midway")
	w := postMigrate(t, env, key.ID)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("frost-migrate with failing storage: %d %s", w.Code, w.Body.String())
	}

	got, err := base.GetKey(ctx, key.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyType != storage.KeyTypeLocal {
		t.Fatalf("key type = %q after a failed migration, want %q (key can no longer sign)", got.KeyType, storage.KeyTypeLocal)
	}
	if got.EncryptedNsec != key.EncryptedNsec {
		t.Fatal("nsec ciphertext changed by a failed migration")
	}
	if _, err := base.GetFrostUserShareByKeyID(ctx, key.ID); err == nil {
		t.Fatal("share row left behind by a failed migration")
	}
}

// M3: a second migration racing the first (here: a share already stored for
// the key while it still reads as local) must get a clean 409 and change
// nothing, not a 500 from a unique-constraint collision.
func TestFrostMigratePathA_ConcurrentMigrationIsConflict(t *testing.T) {
	env := setupFrostTestEnvWithStore(t, storage.NewMemoryStorage())
	defer env.close()
	ctx := context.Background()

	key := makeMigratableKey(t, env, "raced")
	if err := env.store.CreateFrostUserShare(ctx, &storage.FrostUserShare{
		ID: "winner", KeyID: key.ID, OwnerID: env.userID, ShareIndex: frost.SignerIndex,
		EncryptedShare: []byte("x"), VerificationShare: []byte{2}, Threshold: 2, TotalShares: 2,
	}); err != nil {
		t.Fatal(err)
	}

	w := postMigrate(t, env, key.ID)
	if w.Code != http.StatusConflict {
		t.Fatalf("racing migration: %d %s, want 409", w.Code, w.Body.String())
	}
	got, err := env.store.GetKey(ctx, key.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyType != storage.KeyTypeLocal || got.EncryptedNsec != key.EncryptedNsec {
		t.Fatalf("racing migration changed the key: type=%q", got.KeyType)
	}
	if s, err := env.store.GetFrostUserShareByKeyID(ctx, key.ID); err != nil || s.ID != "winner" {
		t.Fatalf("winning share replaced: %+v %v", s, err)
	}
}

// L1: the decrypted nsec hex and its decoded bytes are zeroed once the scalar
// is built. The old code's "zeroing" was two no-op statements.
func TestNsecScalarFromHex_ZeroesItsInput(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	buf := []byte(sk)
	group := frost.DefaultCiphersuite.Group()

	p, err := nsecScalarFromHex(group, buf)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("decrypted nsec buffer not zeroed (byte %d = %#x)", i, b)
		}
	}
	want, _ := hex.DecodeString(sk)
	if hex.EncodeToString(p.Encode()) != hex.EncodeToString(want) {
		t.Fatal("scalar does not match the nsec")
	}

	bad := []byte("not-hex")
	if _, err := nsecScalarFromHex(group, bad); err == nil {
		t.Fatal("malformed nsec accepted")
	}
	for _, b := range bad {
		if b != 0 {
			t.Fatal("malformed input not zeroed")
		}
	}
}
