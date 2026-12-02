package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/pbkdf2"
)

// PassphraseEncryptor encrypts key material under a KEK derived from the user's login
// passphrase (PBKDF2-HMAC-SHA-256), giving self-hosters the same security property as
// Vault transit -- the server cannot decrypt a user's key without that user -- with no
// external dependency.
//
// This exists so that the strong posture is NOT gated behind running a Vault. The three
// KeyEncryptor implementations line up as:
//
//	Encryptor           local AES-GCM under a server-held ENCRYPTION_KEY
//	                    -> server CAN decrypt alone. Legacy; do not use for new keys.
//	VaultEncryptor      Vault transit under the user's own token (userpass)
//	                    -> server CANNOT decrypt alone. Requires a Vault.
//	PassphraseEncryptor PBKDF2 KEK from the user's passphrase
//	                    -> server CANNOT decrypt alone. Requires nothing.
//
// Ciphertext format:  pbk:<base64( salt[16] || nonce[12] || aesgcm_ciphertext )>
//
// The salt is random per encryption and stored inline, so there is no salt registry to
// keep in sync and every key can be re-wrapped independently.
//
// IMPORTANT (see cloistr-password-reset-recovery-gap): the passphrase is cryptographically
// load-bearing here. A password change MUST re-wrap every key encrypted under the old
// passphrase (see ReWrap) or the material becomes unreadable, and a forgotten passphrase
// means the key is unrecoverable by anyone, including the operator. That is the intended
// trade-off -- it is what "the server cannot decrypt without you" actually costs.
//
// Two formats share that layout:
//
//	pbk:   the salt is random per key, so loading N keys costs N derivations.
//	pbk2:  every key a user owns carries the SAME salt (the user's salt), so the
//	       encryptor derives the KEK once and reuses it for all of them.
//
// A per-key salt buys nothing here: every key is under the same passphrase, so
// cracking any one ciphertext yields the passphrase for all of them. What it did
// cost was one 600k-iteration derivation per key at every login -- 75 keys took
// about 84 seconds, and a key could not sign until its turn came.
type PassphraseEncryptor struct {
	passphrase string

	// keks caches derived KEKs by salt for the lifetime of this encryptor, which
	// callers scope to one operation (a login, a password change). It holds
	// nothing the passphrase field does not already let this value recompute.
	mu   sync.Mutex
	keks map[string][]byte
}

const (
	// PassphrasePrefix identifies passphrase-KEK ciphertext with a per-key salt.
	PassphrasePrefix = "pbk:"

	// PassphrasePrefixV2 identifies passphrase-KEK ciphertext under the user's
	// shared salt. Same byte layout as PassphrasePrefix.
	PassphrasePrefixV2 = "pbk2:"

	// DefaultPBKDF2Iterations matches the browser-side IndexedDB/FROST-share
	// discipline (600k, OWASP-recommended for PBKDF2-HMAC-SHA-256). This is the
	// value production runs and the value TestProductionIterationCount pins.
	DefaultPBKDF2Iterations = 600_000

	pbkdf2SaltLen = 16 // 128-bit salt, stored inline with the ciphertext
	pbkdf2KeyLen  = 32 // AES-256
)

// pbkdf2Iterations is a var rather than a const purely so tests can lower it.
//
// 600k iterations is deliberately expensive -- that is the entire point of a KEK
// -- but a test suite pays it on every Encrypt, Decrypt and ReWrap. It made
// internal/crypto the single slowest package in CI at 196s under -race (against
// 8s locally without it), which is what pushed the signer suite past Go's
// default 10-minute test timeout on 2026-07-28.
//
// Production NEVER changes this. Only LowerIterationsForTesting does, and
// TestProductionIterationCount asserts the shipped default is still 600k so this
// cannot be quietly weakened.
//
// The count is NOT stored in the ciphertext, so material encrypted at one count
// cannot be decrypted at another. That is safe because production only ever uses
// the default -- but it is why this is a testing hook and not a tuning knob.
var pbkdf2Iterations = DefaultPBKDF2Iterations

// LowerIterationsForTesting reduces the KEK cost for the duration of a test and
// returns a function restoring the production value. It exists because the
// api-package tests also exercise the passphrase path and cannot reach an
// unexported hook in this package.
//
// Call it only from tests:
//
//	defer crypto.LowerIterationsForTesting()()
//
// It is not safe for parallel use: it mutates package state.
func LowerIterationsForTesting() func() {
	prev := pbkdf2Iterations
	pbkdf2Iterations = 1_000
	return func() { pbkdf2Iterations = prev }
}

// ErrEmptyPassphrase is returned when constructing an encryptor with no passphrase.
var ErrEmptyPassphrase = errors.New("passphrase must not be empty")

// NewPassphraseEncryptor creates an encryptor bound to a user's passphrase.
// The passphrase is held only for the lifetime of this value; callers should scope it
// to an authenticated session and release it on logout, exactly as Vault tokens are.
func NewPassphraseEncryptor(passphrase string) (*PassphraseEncryptor, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	return &PassphraseEncryptor{passphrase: passphrase}, nil
}

// IsPassphraseEncrypted reports whether a value was encrypted with a passphrase KEK,
// in either format.
func IsPassphraseEncrypted(value string) bool {
	return strings.HasPrefix(value, PassphrasePrefix) || strings.HasPrefix(value, PassphrasePrefixV2)
}

// IsPassphraseEncryptedV2 reports whether a value is in the shared-salt format.
func IsPassphraseEncryptedV2(value string) bool {
	return strings.HasPrefix(value, PassphrasePrefixV2)
}

// kdfDerivations counts PBKDF2 runs process-wide. Tests read it to prove a load
// costs one derivation, not one per key; nothing in production branches on it.
var kdfDerivations atomic.Int64

// KDFDerivations returns the number of PBKDF2 derivations run so far.
func KDFDerivations() int64 { return kdfDerivations.Load() }

// deriveKEK stretches the passphrase into an AES-256 key using the given salt,
// reusing an earlier derivation for the same salt.
func (p *PassphraseEncryptor) deriveKEK(salt []byte) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if k, ok := p.keks[string(salt)]; ok {
		return k
	}
	k := pbkdf2.Key([]byte(p.passphrase), salt, pbkdf2Iterations, pbkdf2KeyLen, sha256.New)
	kdfDerivations.Add(1)
	if p.keks == nil {
		p.keks = make(map[string][]byte)
	}
	p.keks[string(salt)] = k
	return k
}

// NewUserSalt returns a fresh random salt for a user's pbk2 keys.
func NewUserSalt() ([]byte, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	return salt, nil
}

// PassphraseSalt returns the salt embedded in a pbk: or pbk2: ciphertext.
func PassphraseSalt(ciphertext string) ([]byte, error) {
	raw, err := decodePassphraseCiphertext(ciphertext)
	if err != nil {
		return nil, err
	}
	if len(raw) < pbkdf2SaltLen {
		return nil, fmt.Errorf("%w: too short for salt", ErrInvalidCiphertext)
	}
	return raw[:pbkdf2SaltLen], nil
}

// EncryptWithUserSalt encrypts plaintext under the KEK for the given user salt and
// returns it in the pbk2: format. Every key a user owns should use the same salt.
func (p *PassphraseEncryptor) EncryptWithUserSalt(plaintext string, salt []byte) (string, error) {
	if len(salt) != pbkdf2SaltLen {
		return "", fmt.Errorf("user salt must be %d bytes, got %d", pbkdf2SaltLen, len(salt))
	}
	raw, err := p.sealWithSalt([]byte(plaintext), salt)
	if err != nil {
		return "", err
	}
	return PassphrasePrefixV2 + base64.StdEncoding.EncodeToString(raw), nil
}

// EncryptBytes encrypts plaintext under a freshly-salted passphrase-derived KEK.
func (p *PassphraseEncryptor) EncryptBytes(plaintext []byte) ([]byte, error) {
	salt, err := NewUserSalt()
	if err != nil {
		return nil, err
	}
	return p.sealWithSalt(plaintext, salt)
}

// sealWithSalt returns salt || nonce || AES-GCM(KEK(salt), plaintext).
func (p *PassphraseEncryptor) sealWithSalt(plaintext, salt []byte) ([]byte, error) {
	gcm, err := newGCM(p.deriveKEK(salt))
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// salt || nonce || ciphertext -- Seal appends to the nonce prefix.
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return append(append([]byte{}, salt...), sealed...), nil
}

// DecryptBytes reverses EncryptBytes, recovering the salt from the ciphertext.
func (p *PassphraseEncryptor) DecryptBytes(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < pbkdf2SaltLen {
		return nil, fmt.Errorf("%w: too short for salt", ErrInvalidCiphertext)
	}
	salt, rest := ciphertext[:pbkdf2SaltLen], ciphertext[pbkdf2SaltLen:]

	gcm, err := newGCM(p.deriveKEK(salt))
	if err != nil {
		return nil, err
	}

	if len(rest) < gcm.NonceSize() {
		return nil, fmt.Errorf("%w: too short for nonce", ErrInvalidCiphertext)
	}
	nonce, sealed := rest[:gcm.NonceSize()], rest[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		// Wrong passphrase is indistinguishable from tampering, by design.
		return nil, fmt.Errorf("%w: authentication failed (wrong passphrase or corrupt data)", ErrInvalidCiphertext)
	}
	return plaintext, nil
}

// Encrypt encrypts plaintext and returns it base64-encoded with the "pbk:" prefix.
func (p *PassphraseEncryptor) Encrypt(plaintext string) (string, error) {
	raw, err := p.EncryptBytes([]byte(plaintext))
	if err != nil {
		return "", err
	}
	return PassphrasePrefix + base64.StdEncoding.EncodeToString(raw), nil
}

// decodePassphraseCiphertext strips either prefix (or none) and base64-decodes.
func decodePassphraseCiphertext(ciphertext string) ([]byte, error) {
	body := ciphertext
	if strings.HasPrefix(body, PassphrasePrefixV2) {
		body = strings.TrimPrefix(body, PassphrasePrefixV2)
	} else {
		body = strings.TrimPrefix(body, PassphrasePrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode failed: %v", ErrInvalidCiphertext, err)
	}
	return raw, nil
}

// Decrypt decrypts ciphertext produced by Encrypt or EncryptWithUserSalt, with or
// without the prefix.
func (p *PassphraseEncryptor) Decrypt(ciphertext string) (string, error) {
	raw, err := decodePassphraseCiphertext(ciphertext)
	if err != nil {
		return "", err
	}
	plaintext, err := p.DecryptBytes(raw)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// ReWrap re-encrypts ciphertext from the old passphrase to a new one. This MUST be
// called for every key a user owns whenever their password changes -- the KEK is derived
// from the passphrase, so without it the material becomes permanently unreadable.
//
// It is a package-level function rather than a method so the caller must hold both
// passphrases explicitly, making the requirement hard to overlook.
func ReWrap(oldPassphrase, newPassphrase, ciphertext string) (string, error) {
	oldEnc, err := NewPassphraseEncryptor(oldPassphrase)
	if err != nil {
		return "", fmt.Errorf("old passphrase: %w", err)
	}
	newEnc, err := NewPassphraseEncryptor(newPassphrase)
	if err != nil {
		return "", fmt.Errorf("new passphrase: %w", err)
	}

	plaintext, err := oldEnc.Decrypt(ciphertext)
	if err != nil {
		return "", fmt.Errorf("re-wrap failed to decrypt under old passphrase: %w", err)
	}
	return newEnc.Encrypt(plaintext)
}

// newGCM builds an AES-256-GCM AEAD from a 32-byte key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	return gcm, nil
}

// Ensure PassphraseEncryptor satisfies the same seam as the other two.
var _ KeyEncryptor = (*PassphraseEncryptor)(nil)
