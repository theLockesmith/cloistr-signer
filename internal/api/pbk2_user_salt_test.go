package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// A login used to pay one 600k-iteration PBKDF2 derivation per passphrase-wrapped
// key, because every pbk: ciphertext carried its own salt: 75 keys took about 84
// seconds in production, and a key could not sign until its turn came. pbk2: puts
// all of a user's keys under one salt so a login derives once.
//
// The re-wrap rewrites the only stored copy of a user's keys, so the properties
// under test are as much about what it must never do as about the speed-up.

const pbk2Pass = "pbk2 test passphrase"

type pbk2Backend struct {
	name  string
	setup func(t *testing.T) (*Handler, storage.Storage, string)
}

var pbk2Backends = []pbk2Backend{
	{"memory", func(t *testing.T) (*Handler, storage.Storage, string) {
		h, store := newWrapTestHandler(t, "")
		return h, store, "pbk2-owner"
	}},
	// SQL too: the memory store has hidden SQL-only bugs here before
	// (UpdateKey never wrote encrypted_nsec on the SQL backends).
	{"sqlite", func(t *testing.T) (*Handler, storage.Storage, string) {
		h, store := sqliteRewrapHandler(t)
		return h, store, testUserID
	}},
}

type seededKey struct {
	id, pubkey, priv string
}

// seedKeys stores n real keys for owner, wrapped by wrap.
func seedKeys(t *testing.T, store storage.Storage, owner string, n int, wrap func(priv string) string) []seededKey {
	t.Helper()
	var out []seededKey
	for i := 0; i < n; i++ {
		priv := nostr.GeneratePrivateKey()
		pub, err := nostr.GetPublicKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		k := &storage.Key{
			ID: pub[:16], Name: fmt.Sprintf("k%d", i), Pubkey: pub, KeyType: storage.KeyTypeLocal,
			EncryptedNsec: wrap(priv), EncryptionMethod: string(crypto.EncryptionMethodPassphrase),
			CreatedAt: time.Now(), OwnerID: owner, CreatedBy: owner,
		}
		if err := store.CreateKey(context.Background(), k); err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		out = append(out, seededKey{id: k.ID, pubkey: pub, priv: priv})
	}
	return out
}

// wrapV1 wraps under a fresh per-key salt, as every key stored before pbk2: was.
func wrapV1(t *testing.T, passphrase string) func(string) string {
	return func(priv string) string {
		pe, err := crypto.NewPassphraseEncryptor(passphrase)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := pe.Encrypt(priv)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
}

func wrapV2(t *testing.T, passphrase string, salt []byte) func(string) string {
	return func(priv string) string {
		pe, err := crypto.NewPassphraseEncryptor(passphrase)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := pe.EncryptWithUserSalt(priv, salt)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
}

func unloadAll(h *Handler, keys []seededKey) {
	for _, k := range keys {
		h.signer.UnregisterKey(k.pubkey)
	}
}

func assertAllLoaded(t *testing.T, h *Handler, keys []seededKey, when string) {
	t.Helper()
	missing := 0
	for _, k := range keys {
		if !h.signer.IsKeyLoaded(k.pubkey) {
			missing++
		}
	}
	if missing > 0 {
		t.Fatalf("%s: %d of %d keys not loaded", when, missing, len(keys))
	}
}

// storedState returns each key's current ciphertext and the set of pbk2 salts.
func storedState(t *testing.T, store storage.Storage, keys []seededKey) (cts map[string]string, v1 int, salts map[string]int) {
	t.Helper()
	cts = make(map[string]string)
	salts = make(map[string]int)
	for _, k := range keys {
		got, err := store.GetKey(context.Background(), k.id)
		if err != nil {
			t.Fatal(err)
		}
		cts[k.id] = got.EncryptedNsec
		if !crypto.IsPassphraseEncryptedV2(got.EncryptedNsec) {
			v1++
			continue
		}
		salt, err := crypto.PassphraseSalt(got.EncryptedNsec)
		if err != nil {
			t.Fatal(err)
		}
		salts[string(salt)]++
	}
	return cts, v1, salts
}

// The headline property: after one login has moved them, N keys load with
// exactly one KDF derivation. Fails on the per-key-salt loader, which leaves the
// keys as pbk: and derives N times on every login.
func TestLoadUserPassphraseKeys_ManyKeysLoadWithOneDerivation(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			const n = 12
			keys := seedKeys(t, store, owner, n, wrapV1(t, pbk2Pass))
			originals, _, _ := storedState(t, store, keys)

			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "first login")

			_, v1, salts := storedState(t, store, keys)
			if v1 != 0 || len(salts) != 1 {
				t.Fatalf("after first login: %d keys still pbk:, %d distinct pbk2 salts; want 0 and 1", v1, len(salts))
			}
			// Write-alongside: the pre-re-wrap ciphertext is retained, not destroyed.
			for _, k := range keys {
				prev, err := store.GetKeyPrevCiphertext(ctx, k.id)
				if err != nil || prev != originals[k.id] {
					t.Fatalf("key %s: retained ciphertext is not the original pbk: copy (err=%v)", k.id, err)
				}
			}

			unloadAll(h, keys)
			before := crypto.KDFDerivations()
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			if got := crypto.KDFDerivations() - before; got != 1 {
				t.Fatalf("second login ran %d KDF derivations for %d keys; want exactly 1", got, n)
			}
			assertAllLoaded(t, h, keys, "second login")
		})
	}
}

// A user holding both formats loads every key, and the pbk: ones join the salt
// the existing pbk2: keys already share rather than starting a second one.
func TestLoadUserPassphraseKeys_MixedFormatsLoadAll(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			salt, err := crypto.NewUserSalt()
			if err != nil {
				t.Fatal(err)
			}
			keys := append(seedKeys(t, store, owner, 3, wrapV2(t, pbk2Pass, salt)),
				seedKeys(t, store, owner, 3, wrapV1(t, pbk2Pass))...)

			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "mixed login")

			_, v1, salts := storedState(t, store, keys)
			if v1 != 0 || len(salts) != 1 || salts[string(salt)] != len(keys) {
				t.Fatalf("after mixed login: %d still pbk:, salts=%d; want every key under the existing user salt", v1, len(salts))
			}
		})
	}
}

// failingRewrapStore lets the first `allow` re-wraps through and fails the rest,
// as a crash or a dropped database connection partway through would.
type failingRewrapStore struct {
	storage.Storage
	allow int
	calls int
}

func (f *failingRewrapStore) RewrapKeyCiphertext(ctx context.Context, keyID, expectedOld, newCiphertext, method string) error {
	f.calls++
	if f.calls > f.allow {
		return errors.New("simulated failure mid re-wrap")
	}
	return f.Storage.RewrapKeyCiphertext(ctx, keyID, expectedOld, newCiphertext, method)
}

// An interrupted re-wrap must leave login working: the keys it did not reach
// stay pbk:, the ones it did are pbk2:, and every key still loads. The next
// clean login finishes the job.
func TestLoadUserPassphraseKeys_InterruptedRewrapLeavesLoginWorking(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			keys := seedKeys(t, store, owner, 6, wrapV1(t, pbk2Pass))

			h.storage = &failingRewrapStore{Storage: store, allow: 2}
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "interrupted login")

			_, v1, salts := storedState(t, store, keys)
			if v1 != 4 || len(salts) != 1 {
				t.Fatalf("after interruption: %d pbk: and %d salts; want 4 untouched and the 2 written under one salt", v1, len(salts))
			}

			// Login works on the half-moved state, still failing writes.
			unloadAll(h, keys)
			h.storage = &failingRewrapStore{Storage: store, allow: 0}
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "login on half-moved keys")

			// A clean login completes it, under the salt already in use.
			unloadAll(h, keys)
			h.storage = store
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "clean login")
			_, v1, salts = storedState(t, store, keys)
			if v1 != 0 || len(salts) != 1 {
				t.Fatalf("after clean login: %d pbk:, %d salts; want 0 and 1", v1, len(salts))
			}
		})
	}
}

// If the current ciphertext is ever unreadable, the retained copy still loads
// the key, and the loader leaves both copies alone rather than re-wrapping
// (which would make the unreadable copy the retained one).
func TestLoadUserPassphraseKeys_UnreadableCurrentFallsBackToRetained(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			keys := seedKeys(t, store, owner, 2, wrapV1(t, pbk2Pass))
			good, _, _ := storedState(t, store, keys)

			// Corrupt key 0's current copy, retaining the good one alongside.
			garbage := crypto.PassphrasePrefixV2 + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			if err := store.RewrapKeyCiphertext(ctx, keys[0].id, good[keys[0].id], garbage, string(crypto.EncryptionMethodPassphrase)); err != nil {
				t.Fatal(err)
			}

			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			assertAllLoaded(t, h, keys, "login with one unreadable current copy")

			got, _ := store.GetKey(ctx, keys[0].id)
			prev, _ := store.GetKeyPrevCiphertext(ctx, keys[0].id)
			if got.EncryptedNsec != garbage || prev != good[keys[0].id] {
				t.Fatal("loader rewrote a key it could read only from its retained copy")
			}
		})
	}
}

// A wrong passphrase loads nothing and writes nothing, in either format.
func TestLoadUserPassphraseKeys_WrongPassphraseFailsBothFormats(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			salt, _ := crypto.NewUserSalt()
			keys := append(seedKeys(t, store, owner, 2, wrapV2(t, pbk2Pass, salt)),
				seedKeys(t, store, owner, 2, wrapV1(t, pbk2Pass))...)
			before, _, _ := storedState(t, store, keys)

			h.loadUserPassphraseKeys(ctx, owner, "not the passphrase")
			for _, k := range keys {
				if h.signer.IsKeyLoaded(k.pubkey) {
					t.Fatal("a wrong passphrase loaded a key")
				}
			}
			after, _, _ := storedState(t, store, keys)
			for id, ct := range before {
				if after[id] != ct {
					t.Fatalf("a wrong passphrase rewrote key %s", id)
				}
			}
		})
	}
}

// A password change moves every key to pbk2: under a FRESH salt, drops the
// retained old-password copies, and leaves keys readable only under the new
// passphrase -- with one derivation at the next login.
func TestRewrapPassphraseKeys_FreshUserSaltAndDropsOldCopies(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			oldSalt, _ := crypto.NewUserSalt()
			keys := append(seedKeys(t, store, owner, 3, wrapV2(t, pbk2Pass, oldSalt)),
				seedKeys(t, store, owner, 2, wrapV1(t, pbk2Pass))...)
			// One login first, so retained old copies exist to be dropped.
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)

			const newPass = "the new passphrase"
			_, count, err := h.rewrapPassphraseKeys(ctx, owner, pbk2Pass, newPass)
			if err != nil || count != len(keys) {
				t.Fatalf("rewrapPassphraseKeys: count=%d err=%v", count, err)
			}

			_, v1, salts := storedState(t, store, keys)
			if v1 != 0 || len(salts) != 1 {
				t.Fatalf("after password change: %d pbk:, %d salts; want 0 and 1", v1, len(salts))
			}
			for s := range salts {
				if bytes.Equal([]byte(s), oldSalt) {
					t.Fatal("password change reused the old user salt")
				}
			}
			for _, k := range keys {
				if prev, _ := store.GetKeyPrevCiphertext(ctx, k.id); prev != "" {
					t.Fatalf("key %s still retains a copy under the old passphrase", k.id)
				}
			}

			unloadAll(h, keys)
			h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
			for _, k := range keys {
				if h.signer.IsKeyLoaded(k.pubkey) {
					t.Fatal("the old passphrase still opens a key after the change")
				}
			}
			before := crypto.KDFDerivations()
			h.loadUserPassphraseKeys(ctx, owner, newPass)
			if got := crypto.KDFDerivations() - before; got != 1 {
				t.Fatalf("login after password change ran %d derivations; want 1", got)
			}
			assertAllLoaded(t, h, keys, "login under the new passphrase")
		})
	}
}

// Export reads the stored ciphertext, so it needs the same fallback as login:
// a key that signs because its retained copy decrypts must also export.
func TestDecryptOwnedKey_FallsBackToRetainedCiphertext(t *testing.T) {
	for _, b := range pbk2Backends {
		t.Run(b.name, func(t *testing.T) {
			h, store, owner := b.setup(t)
			ctx := context.Background()
			keys := seedKeys(t, store, owner, 1, wrapV1(t, pbk2Pass))
			good, _, _ := storedState(t, store, keys)
			garbage := crypto.PassphrasePrefixV2 + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			if err := store.RewrapKeyCiphertext(ctx, keys[0].id, good[keys[0].id], garbage, string(crypto.EncryptionMethodPassphrase)); err != nil {
				t.Fatal(err)
			}
			k, err := store.GetKey(ctx, keys[0].id)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := h.decryptOwnedKey(ctx, &storage.User{ID: owner}, pbk2Pass, k)
			if err != nil || priv != keys[0].priv {
				t.Fatalf("export of a key readable only from its retained copy failed: %v", err)
			}
			if _, err := h.decryptOwnedKey(ctx, &storage.User{ID: owner}, "wrong", k); err == nil {
				t.Fatal("a wrong password exported the key through the retained copy")
			}
		})
	}
}

// Legacy server-held keys move straight to pbk2: under one salt: the batch
// costs a constant number of derivations, not one per key. On staging, 75 keys
// at one derivation each ran past the login's budget after 35 keys. Fails on
// the per-key pbk: re-wrap.
func TestRewrapLegacyLocalKeys_ManyKeysConstantDerivations(t *testing.T) {
	ctx := context.Background()
	serverKey, _ := crypto.GenerateKey()
	h, store := newWrapTestHandler(t, serverKey)
	const owner, n = "owner-legacy-many", 10
	keys := seedKeys(t, store, owner, n, func(priv string) string {
		ct, err := h.encryptor.Encrypt(priv)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	})

	before := crypto.KDFDerivations()
	if got := h.rewrapLegacyLocalKeys(ctx, owner, pbk2Pass); got != n {
		t.Fatalf("migrated %d keys, want %d", got, n)
	}
	// One to encrypt the batch, one for the independent verify.
	if got := crypto.KDFDerivations() - before; got > 2 {
		t.Fatalf("legacy re-wrap of %d keys ran %d derivations; want at most 2", n, got)
	}
	_, v1, salts := storedState(t, store, keys)
	if v1 != 0 || len(salts) != 1 {
		t.Fatalf("after legacy re-wrap: %d not pbk2, %d salts; want 0 and 1", v1, len(salts))
	}
	for _, k := range keys {
		if prev, _ := store.GetKeyPrevCiphertext(ctx, k.id); prev != "" {
			t.Fatal("a server-decryptable copy was retained; it must be replaced, not kept")
		}
	}

	unloadAll(h, keys)
	before = crypto.KDFDerivations()
	h.loadUserPassphraseKeys(ctx, owner, pbk2Pass)
	if got := crypto.KDFDerivations() - before; got != 1 {
		t.Fatalf("login after legacy re-wrap ran %d derivations; want 1", got)
	}
	assertAllLoaded(t, h, keys, "login after legacy re-wrap")
}
