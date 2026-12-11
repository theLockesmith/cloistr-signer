// FROST P7 Path A: server-side conversion of existing user-owned
// Vault-encrypted keys to FROST-user (2-of-2) shape.
//
// Design contract: docs/frost-2-of-n-design.md §13.2 Path A.
//
// Flow (transactional):
//   1. Load the target Key + verify user ownership.
//   2. Verify KeyType is currently "local" and NOT already FROST.
//   3. Vault-decrypt the existing nsec (plaintext transient in signer memory).
//   4. Derive existing pubkey from nsec and cross-check against Key.Pubkey.
//   5. Split nsec into random p_signer + p_user = p - p_signer (mod n).
//   6. Vault-encrypt p_signer (signer's new share).
//   7. Vault-encrypt p_user (the recovery blob the browser will fetch).
//   8. Compute verification shares (p_signer·G, p_user·G) for later
//      cosign validation.
//   9. Write FrostUserShare row + flip Key.KeyType to frost-user +
//      wipe the old EncryptedPrivateKey column atomically.
//  10. Return the recovery blob so the browser can fetch p_user
//      immediately and store it in IndexedDB.
//
// After this returns 200, the key's pubkey is unchanged (same Nostr
// identity, same followers, same NIP-05) but the signer can no
// longer sign alone — cosigning is now required.

package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bytemare/ecc"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// FrostMigrateResponse is what the endpoint returns after a successful
// Path-A conversion. All hex is compressed-SEC1 for elements or
// 32-byte big-endian for scalars.
type FrostMigrateResponse struct {
	KeyID                    string `json:"key_id"`
	Pubkey                   string `json:"pubkey"`
	UserShareForImmediateStore string `json:"user_share_hex"` // p_user 32-byte scalar hex; browser stores in IndexedDB
	UserVerificationShareHex string `json:"user_verification_share_hex"`
	SignerVerificationShare  string `json:"signer_verification_share_hex"`
}

// handleFrostMigratePathA runs the Path A conversion for a key already
// under signer custody (KeyType == KeyTypeLocal).
//
// Route: POST /api/v1/keys/{keyId}/frost-migrate
func (h *Handler) handleFrostMigratePathA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Path: /api/v1/keys/{keyId}/frost-migrate
	const prefix = "/api/v1/keys/"
	const suffix = "/frost-migrate"
	pathPart := strings.TrimPrefix(r.URL.Path, prefix)
	pathPart = strings.TrimSuffix(pathPart, suffix)
	if pathPart == "" || strings.Contains(pathPart, "/") {
		h.errorResponse(w, http.StatusBadRequest, "invalid key id in path")
		return
	}
	keyID := pathPart

	ctx := r.Context()

	key, err := h.storage.GetKey(ctx, keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to load key")
		return
	}
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found") // don't disclose ownership
		return
	}
	if key.KeyType == storage.KeyTypeFrostUser {
		h.errorResponse(w, http.StatusConflict, "key is already a FROST-user key")
		return
	}
	if key.KeyType != storage.KeyTypeLocal {
		h.errorResponse(w, http.StatusBadRequest, "only local keys can be migrated to FROST via Path A")
		return
	}

	enc := h.getUserVaultEncryptor(ctx, claims)
	if enc == nil {
		h.errorResponse(w, http.StatusFailedDependency, "vault unavailable; migration requires Vault transit encryption")
		return
	}

	// Decrypt existing nsec.
	nsecHex, err := enc.DecryptBytes([]byte(key.EncryptedNsec))
	if err != nil {
		slog.Error("migrate: decrypt existing nsec failed", "error", err, "key_id", keyID)
		h.errorResponse(w, http.StatusInternalServerError, "failed to decrypt existing key")
		return
	}
	group := frost.DefaultCiphersuite.Group()

	// Decode nsec into a scalar; nsecScalarFromHex zeroes the decrypted hex
	// and the decoded bytes.
	p, err := nsecScalarFromHex(group, nsecHex)
	if errors.Is(err, errMalformedNsec) {
		h.errorResponse(w, http.StatusInternalServerError, "existing key material is malformed")
		return
	}
	if err != nil {
		slog.Error("migrate: nsec scalar decode failed", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to interpret existing key material")
		return
	}
	// The full key and both shares exist as scalars until the handler returns
	// (pUser is sent to the browser once). Zero them on the way out.
	var pSigner, pUser *ecc.Scalar
	defer func() {
		for _, s := range []*ecc.Scalar{p, pSigner, pUser} {
			if s != nil {
				s.Zero()
			}
		}
	}()

	// Sanity check: derived pubkey matches the stored Key.Pubkey.
	derivedPub := group.Base().Multiply(p)
	derivedEnc := derivedPub.Encode()
	if len(derivedEnc) != 33 {
		h.errorResponse(w, http.StatusInternalServerError, "unexpected pubkey encoding length")
		return
	}
	derivedXOnly := hex.EncodeToString(derivedEnc[1:])
	if !strings.EqualFold(derivedXOnly, key.Pubkey) {
		slog.Error("migrate: derived pubkey does not match stored key pubkey",
			"derived", derivedXOnly, "stored", key.Pubkey)
		h.errorResponse(w, http.StatusInternalServerError, "existing key material does not match this key's pubkey; refusing migration")
		return
	}

	// Split: p_signer = random, p_user = p - p_signer.
	var pSignerBytes [32]byte
	if _, err := rand.Read(pSignerBytes[:]); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to sample randomness")
		return
	}
	pSigner = group.NewScalar()
	err = pSigner.Decode(pSignerBytes[:])
	wipeBytes(pSignerBytes[:])
	if err != nil {
		// Reject with clarity - astronomically unlikely (scalar out of range).
		h.errorResponse(w, http.StatusInternalServerError, "sampled signer share out of range; retry")
		return
	}
	pUser = p.Copy().Subtract(pSigner)

	// Verification shares (public).
	signerVerification := group.Base().Multiply(pSigner)
	userVerification := group.Base().Multiply(pUser)

	// Sanity: signer_verif + user_verif == joint pubkey (p·G).
	sum := signerVerification.Copy().Add(userVerification)
	if !sum.Equal(derivedPub) {
		h.errorResponse(w, http.StatusInternalServerError, "verification-share sum mismatch (should be impossible)")
		return
	}

	// Encrypt p_signer for signer storage (Vault-encrypted signer share).
	encSignerShare, err := enc.EncryptBytes(pSigner.Encode())
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt signer share")
		return
	}
	// Encrypt p_user for recovery-blob storage (browser fetches on demand).
	encUserShare, err := enc.EncryptBytes(pUser.Encode())
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt user share")
		return
	}

	// Persist: FrostUserShare + Key update.
	shareID := generateID()
	now := time.Now()
	shareRow := &storage.FrostUserShare{
		ID:                       shareID,
		KeyID:                    key.ID,
		OwnerID:                  claims.UserID,
		ShareIndex:               frost.SignerIndex,
		EncryptedShare:           encSignerShare,
		VerificationShare:        signerVerification.Encode(),
		Threshold:                2,
		TotalShares:              2,
		RotationGeneration:       0,
		CreatedAt:                now,
		UpdatedAt:                now,
		EncryptedUserShareAtDkg:  encUserShare,
		UserVerificationShareHex: userVerification.Hex(),
	}
	// Store the share, flip the key to frost-user and wipe its nsec ciphertext
	// in ONE transaction, only while the key is still local with no share.
	// There is no half-done state to roll back or alert on: either the key is
	// fully migrated or it is exactly as it was. A concurrent migration of the
	// same key loses cleanly with ErrFrostMigrationConflict.
	if err := h.storage.CompleteFrostMigration(ctx, shareRow); err != nil {
		switch {
		case errors.Is(err, storage.ErrFrostMigrationConflict):
			h.errorResponse(w, http.StatusConflict, "key is already migrated to FROST or a migration is in progress")
		case errors.Is(err, storage.ErrKeyNotFound):
			h.errorResponse(w, http.StatusNotFound, "key not found")
		default:
			slog.Error("migrate: FROST migration not stored; key unchanged", "error", err, "key_id", keyID)
			h.errorResponse(w, http.StatusInternalServerError, "failed to store FROST migration")
		}
		return
	}
	key.KeyType = storage.KeyTypeFrostUser
	key.EncryptedNsec = ""
	key.EncryptionMethod = "vault"

	slog.Info("frost migrate Path A completed",
		"user_id", claims.UserID,
		"key_id", keyID,
		"pubkey", shorten.ID(key.Pubkey))

	// Return the user share so the browser can immediately store it in
	// IndexedDB under its password-derived KEK. If the browser somehow
	// loses this response, the recovery endpoint can also serve it back
	// via the same Vault decryption path.
	h.jsonResponse(w, http.StatusOK, FrostMigrateResponse{
		KeyID:                    key.ID,
		Pubkey:                   key.Pubkey,
		UserShareForImmediateStore: pUser.Hex(),
		UserVerificationShareHex: userVerification.Hex(),
		SignerVerificationShare:  hex.EncodeToString(signerVerification.Encode()),
	})

}

var errMalformedNsec = errors.New("nsec is not 64 hex characters")

// nsecScalarFromHex decodes a hex nsec into a scalar. It zeroes nsecHex and
// the decoded bytes before returning, on success and on failure, and never
// copies the secret into a Go string (strings cannot be wiped).
func nsecScalarFromHex(group ecc.Group, nsecHex []byte) (*ecc.Scalar, error) {
	defer wipeBytes(nsecHex)
	trimmed := bytes.TrimSpace(nsecHex)
	if len(trimmed) != 64 {
		return nil, errMalformedNsec
	}
	var raw [32]byte
	defer wipeBytes(raw[:])
	if _, err := hex.Decode(raw[:], trimmed); err != nil {
		return nil, errMalformedNsec
	}
	p := group.NewScalar()
	if err := p.Decode(raw[:]); err != nil {
		return nil, fmt.Errorf("decode nsec scalar: %w", err)
	}
	return p, nil
}

// wipeBytes overwrites b with zeros.
func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
