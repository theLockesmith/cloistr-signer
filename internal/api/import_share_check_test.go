package api

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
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
	return *b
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
