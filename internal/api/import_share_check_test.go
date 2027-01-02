package api

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bytemare/secret-sharing/keys"
	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// plainEncryptor stands in for the real one: these tests are about what is stored.
type plainEncryptor struct{}

func (plainEncryptor) Encrypt(b []byte) ([]byte, error) { return b, nil }
func (plainEncryptor) Decrypt(b []byte) ([]byte, error) { return b, nil }

// newBundle makes the bundle of share 1 of a fresh 2-of-3 key, as an export would.
func newBundle(t *testing.T) frost.ShareBundle {
	t.Helper()
	kg := frost.NewKeyGenerator(plainEncryptor{})
	res, err := kg.GenerateKey(&frost.KeyGenConfig{Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	b, err := kg.CreateShareBundle(res.FrostKey, res.Shares[0])
	if err != nil {
		t.Fatal(err)
	}
	b.ShareData = hex.EncodeToString(res.SecretData[0])
	keepSecret(t, b.GroupPublicKey, res.SecretData)
	return *b
}

// groupSecrets holds the whole secret of each 2-of-n key made for these tests.
var groupSecrets sync.Map

// keepSecret puts the secret together from shares 1 and 2 of a line: s = 2*s1 - s2.
func keepSecret(t *testing.T, groupKey string, shares [][]byte) {
	t.Helper()
	var s [2]*keys.KeyShare
	for i := range s {
		s[i] = new(keys.KeyShare)
		if err := s[i].Decode(shares[i]); err != nil {
			t.Fatal(err)
		}
	}
	secret := s[0].Secret.Copy().Add(s[0].Secret).Subtract(s[1].Secret)
	groupSecrets.Store(groupKey, hex.EncodeToString(secret.Encode()))
}

// shareProof signs the import of b into userID's account, as only the holder of the key
// can. change alters the event before it is signed.
func shareProof(t *testing.T, b frost.ShareBundle, userID string, change func(*nostr.Event)) *nostr.Event {
	t.Helper()
	secret, ok := groupSecrets.Load(b.GroupPublicKey)
	if !ok {
		return nil
	}
	ev := &nostr.Event{Kind: nostr.KindHTTPAuth, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"action", shareProofAction}, {"user", userID}}}
	if change != nil {
		change(ev)
	}
	if err := ev.Sign(secret.(string)); err != nil {
		t.Fatal(err)
	}
	return ev
}

// A share is taken in only from who holds the key it names.
func TestImportFrostShare_NeedsAProof(t *testing.T) {
	stranger := nostr.GeneratePrivateKey()
	for name, tt := range map[string]struct {
		proof func(t *testing.T, b frost.ShareBundle) *nostr.Event
		want  int
	}{
		"none":       {func(*testing.T, frost.ShareBundle) *nostr.Event { return nil }, http.StatusForbidden},
		"by the key": {func(t *testing.T, b frost.ShareBundle) *nostr.Event { return shareProof(t, b, testUserID, nil) }, http.StatusOK},
		"for another user": {func(t *testing.T, b frost.ShareBundle) *nostr.Event {
			return shareProof(t, b, "some-other-user-456", nil)
		}, http.StatusForbidden},
		"for something else": {func(t *testing.T, b frost.ShareBundle) *nostr.Event {
			return shareProof(t, b, testUserID, func(e *nostr.Event) { e.Tags[0][1] = importProofAction })
		}, http.StatusForbidden},
		"an old one": {func(t *testing.T, b frost.ShareBundle) *nostr.Event {
			return shareProof(t, b, testUserID, func(e *nostr.Event) { e.CreatedAt -= 600 })
		}, http.StatusForbidden},
		"by another key": {func(t *testing.T, b frost.ShareBundle) *nostr.Event {
			ev := shareProof(t, b, testUserID, nil)
			_ = ev.Sign(stranger)
			return ev
		}, http.StatusForbidden},
		"another key's signature under this name": {func(t *testing.T, b frost.ShareBundle) *nostr.Event {
			ev := shareProof(t, b, testUserID, nil)
			name := ev.PubKey
			_ = ev.Sign(stranger)
			ev.PubKey = name
			return ev
		}, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			h, store := frostEnabledHandler(t)
			b := newBundle(t)
			req := importRequestWith(t, b, tt.proof(t, b))
			addAuthHeader(t, h, req)
			rr := httptest.NewRecorder()
			h.handleImportFrostShare(rr, req)
			if rr.Code != tt.want {
				t.Errorf("%d %s, want %d", rr.Code, rr.Body, tt.want)
			}
			k, err := store.GetFrostKeyByPubkey(t.Context(), b.GroupPublicKey[2:])
			if stored := err == nil; stored != (tt.want == http.StatusOK) {
				t.Errorf("stored: %v", stored)
			} else if stored && k.CreatedBy != storage.FrostKeyImported {
				t.Errorf("created by %q", k.CreatedBy)
			}
		})
	}
}

// An import is checked in full before anything is stored.
func TestImportFrostShare_MalformedStoresNothing(t *testing.T) {
	other := newBundle(t)
	for name, change := range map[string]func(*frost.ShareBundle){
		"group key of 4 bytes":          func(b *frost.ShareBundle) { b.GroupPublicKey = "02abcdef" },
		"group key of 7 bytes":          func(b *frost.ShareBundle) { b.GroupPublicKey = "02abcdef010203" },
		"group key of 32 bytes":         func(b *frost.ShareBundle) { b.GroupPublicKey = b.GroupPublicKey[2:] },
		"group key not on the curve":    func(b *frost.ShareBundle) { b.GroupPublicKey = "02" + strings.Repeat("ff", 32) },
		"group key of another key":      func(b *frost.ShareBundle) { b.GroupPublicKey = other.GroupPublicKey },
		"share that does not decode":    func(b *frost.ShareBundle) { b.ShareData = "01" },
		"share of another key":          func(b *frost.ShareBundle) { b.ShareData = other.ShareData },
		"share under another index":     func(b *frost.ShareBundle) { b.ShareIndex = 2 },
		"no verification shares":        func(b *frost.ShareBundle) { b.VerificationShares = "" },
		"too few verification shares":   func(b *frost.ShareBundle) { b.TotalShares = 4 },
		"verification of another key":   func(b *frost.ShareBundle) { b.VerificationShares = other.VerificationShares },
		"more shares than can be named": func(b *frost.ShareBundle) { b.TotalShares = 1 << 17 },
	} {
		t.Run(name, func(t *testing.T) {
			h, store := frostEnabledHandler(t)
			b := newBundle(t)
			change(&b)
			req := importRequest(t, b)
			addAuthHeader(t, h, req)
			rr := httptest.NewRecorder()
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("panic: %v", p)
					}
				}()
				h.handleImportFrostShare(rr, req)
			}()
			if rr.Code != http.StatusBadRequest {
				t.Errorf("status %d %s, want 400", rr.Code, rr.Body.String())
			}
			if keys, err := store.ListFrostKeys(context.Background()); err != nil || len(keys) != 0 {
				t.Errorf("%d threshold keys stored (%v), want none", len(keys), err)
			}
		})
	}
}

// A share imported into a key that already exists must describe that key.
func TestImportFrostShare_IntoExistingKeyMustMatchIt(t *testing.T) {
	kg := frost.NewKeyGenerator(plainEncryptor{})
	res, err := kg.GenerateKey(&frost.KeyGenConfig{Threshold: 2, TotalShares: 3})
	if err != nil {
		t.Fatal(err)
	}
	bundle := func(i int) frost.ShareBundle {
		b, err := kg.CreateShareBundle(res.FrostKey, res.Shares[i])
		if err != nil {
			t.Fatal(err)
		}
		b.ShareData = hex.EncodeToString(res.SecretData[i])
		keepSecret(t, b.GroupPublicKey, res.SecretData)
		return *b
	}
	for name, tamper := range map[string]func(stored *storage.FrostKey, second *frost.ShareBundle){
		"matching":          func(*storage.FrostKey, *frost.ShareBundle) {},
		"another threshold": func(_ *storage.FrostKey, b *frost.ShareBundle) { b.Threshold = 3 },
		"another total":     func(k *storage.FrostKey, _ *frost.ShareBundle) { k.TotalShares = 4 },
		"another verification": func(k *storage.FrostKey, _ *frost.ShareBundle) {
			k.VerificationShares = append([]byte{0, 9}, k.VerificationShares[2:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, store := frostEnabledHandler(t)
			send := func(b frost.ShareBundle) *httptest.ResponseRecorder {
				req := importRequest(t, b)
				addAuthHeader(t, h, req)
				rr := httptest.NewRecorder()
				h.handleImportFrostShare(rr, req)
				return rr
			}
			if rr := send(bundle(0)); rr.Code != http.StatusOK {
				t.Fatalf("first import = %d %s", rr.Code, rr.Body.String())
			}
			keys, _ := store.ListFrostKeys(context.Background())
			stored, err := store.GetFrostKey(context.Background(), keys[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			second := bundle(1)
			changed := *stored
			tamper(&changed, &second)
			if err := store.DeleteFrostKey(context.Background(), stored.ID); err != nil {
				t.Fatal(err)
			}
			if err := store.CreateFrostKey(context.Background(), &changed); err != nil {
				t.Fatal(err)
			}
			want := http.StatusBadRequest
			if name == "matching" {
				want = http.StatusOK
			}
			if rr := send(second); rr.Code != want {
				t.Errorf("second import = %d %s, want %d", rr.Code, rr.Body.String(), want)
			}
		})
	}
}
