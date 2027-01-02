package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

var (
	ErrInvalidKey        = errors.New("invalid encryption key: must be 32 bytes (64 hex chars)")
	ErrInvalidCiphertext = errors.New("invalid ciphertext")
	ErrDecryptionFailed  = errors.New("decryption failed")
)

// Encryptor handles AES-256-GCM encryption/decryption
type Encryptor struct {
	gcm     cipher.AEAD
	hashKey []byte // derived, see KeyedHash
}

// NewEncryptor creates a new Encryptor with the given hex-encoded key.
// The key must be 32 bytes (64 hex characters) for AES-256.
func NewEncryptor(hexKey string) (*Encryptor, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}

	if len(key) != 32 {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidKey, len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	derive := hmac.New(sha256.New, key)
	derive.Write([]byte("cloistr-signer keyed hash"))
	return &Encryptor{gcm: gcm, hashKey: derive.Sum(nil)}, nil
}

// KeyedHash is a hash of value that nobody can compute, or check a guess against,
// without the key. purpose keeps equal values apart in different places.
func (e *Encryptor) KeyedHash(purpose, value string) string {
	var key []byte
	if e != nil {
		key = e.hashKey
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte(purpose + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Encryptor) nonce() ([]byte, error) {
	nonce := make([]byte, e.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	return nonce, nil
}

// Encrypt encrypts plaintext using AES-256-GCM.
// Returns base64-encoded ciphertext with "enc:" prefix.
func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	// Generate random nonce
	nonce, err := e.nonce()
	if err != nil {
		return "", err
	}

	// Encrypt and append nonce to ciphertext
	ciphertext := e.gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	// Return with prefix to identify encrypted values
	return "enc:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decrypts ciphertext that was encrypted with Encrypt.
// Accepts ciphertext with or without "enc:" prefix.
func (e *Encryptor) Decrypt(ciphertext string) (string, error) {
	// Strip prefix if present
	ciphertext = strings.TrimPrefix(ciphertext, "enc:")

	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("%w: base64 decode failed: %v", ErrInvalidCiphertext, err)
	}

	nonceSize := e.gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("%w: data too short", ErrInvalidCiphertext)
	}

	nonce, ciphertextBytes := data[:nonceSize], data[nonceSize:]
	plaintext, err := e.gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}

	return string(plaintext), nil
}

// EncryptBytes encrypts plaintext bytes using AES-256-GCM.
// Returns raw ciphertext with nonce prepended (suitable for binary storage).
func (e *Encryptor) EncryptBytes(plaintext []byte) ([]byte, error) {
	// Generate random nonce
	nonce := make([]byte, e.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt and append nonce to ciphertext
	ciphertext := e.gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// DecryptBytes decrypts ciphertext that was encrypted with EncryptBytes.
func (e *Encryptor) DecryptBytes(ciphertext []byte) ([]byte, error) {
	nonceSize := e.gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("%w: data too short", ErrInvalidCiphertext)
	}

	nonce, ciphertextBytes := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := e.gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}

	return plaintext, nil
}

// IsEncrypted checks if a value has the encryption prefix
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, "enc:")
}

// GenerateKey generates a random 32-byte key and returns it hex-encoded.
// Use this to generate a new encryption key.
func GenerateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("failed to generate key: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// DeriveNostrKey deterministically derives a Nostr private key from a seed and identifier.
// Uses HKDF-SHA256 to produce a 32-byte key suitable for secp256k1.
// The same seed + identifier always produces the same key (deterministic).
// Returns hex-encoded private key.
func DeriveNostrKey(seedHex, identifier, context string) (string, error) {
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return "", fmt.Errorf("invalid seed hex: %w", err)
	}

	// HKDF: extract-then-expand with SHA-256
	// Salt = context string, Info = identifier
	hkdfReader := hkdf.New(sha256.New, seed, []byte(context), []byte(identifier))

	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
		return "", fmt.Errorf("HKDF expansion failed: %w", err)
	}

	return hex.EncodeToString(derivedKey), nil
}

// IsVaultEncrypted checks if a value was encrypted with Vault transit
// Vault transit ciphertext starts with "vault:v1:" prefix
func IsVaultEncrypted(value string) bool {
	return strings.HasPrefix(value, "vault:")
}

// EncryptionMethod indicates how a key was encrypted
type EncryptionMethod string

const (
	EncryptionMethodLocal      EncryptionMethod = "local"      // AES-256-GCM with local key
	EncryptionMethodVault      EncryptionMethod = "vault"      // Vault transit
	EncryptionMethodPassphrase EncryptionMethod = "passphrase" // PBKDF2 KEK from user passphrase
)

// UserHeldMethods are the methods the server cannot decrypt on its own: they require
// the user (a Vault token from userpass, or the passphrase itself). Key material stored
// under these is undecryptable at boot and only becomes available once the user
// authenticates -- which is why such keys must be warmed at login rather than startup.
func (m EncryptionMethod) UserHeld() bool {
	return m == EncryptionMethodVault || m == EncryptionMethodPassphrase
}

// DetectEncryptionMethod determines how a ciphertext was encrypted
func DetectEncryptionMethod(ciphertext string) EncryptionMethod {
	if IsVaultEncrypted(ciphertext) {
		return EncryptionMethodVault
	}
	if IsPassphraseEncrypted(ciphertext) {
		return EncryptionMethodPassphrase
	}
	if IsEncrypted(ciphertext) {
		return EncryptionMethodLocal
	}
	// Assume local if no prefix (legacy unencrypted or unknown)
	return EncryptionMethodLocal
}
