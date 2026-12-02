package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestEncryptWithUserSalt_RoundTripAndFormat(t *testing.T) {
	e := newTestPassphraseEncryptor(t, testPassphrase)
	salt, err := NewUserSalt()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := e.EncryptWithUserSalt(testNsec, salt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, PassphrasePrefixV2) || !IsPassphraseEncrypted(ct) || !IsPassphraseEncryptedV2(ct) {
		t.Fatalf("pbk2 ciphertext misclassified: %q", ct[:8])
	}
	if DetectEncryptionMethod(ct) != EncryptionMethodPassphrase {
		t.Fatal("pbk2 not detected as passphrase-encrypted")
	}
	got, err := PassphraseSalt(ct)
	if err != nil || !bytes.Equal(got, salt) {
		t.Fatalf("embedded salt not the user salt (err=%v)", err)
	}
	// A fresh encryptor (no cache) must open it: the salt travels in the ciphertext.
	pt, err := newTestPassphraseEncryptor(t, testPassphrase).Decrypt(ct)
	if err != nil || pt != testNsec {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := newTestPassphraseEncryptor(t, "wrong").Decrypt(ct); err == nil {
		t.Fatal("wrong passphrase opened a pbk2 ciphertext")
	}
	// pbk: is still read by the same encryptor.
	v1, _ := e.Encrypt(testNsec)
	if IsPassphraseEncryptedV2(v1) {
		t.Fatal("pbk: ciphertext classified as pbk2")
	}
	if pt, err := e.Decrypt(v1); err != nil || pt != testNsec {
		t.Fatalf("pbk: no longer decrypts: %v", err)
	}
}

func TestEncryptWithUserSalt_OneDerivationPerSalt(t *testing.T) {
	e := newTestPassphraseEncryptor(t, testPassphrase)
	salt, _ := NewUserSalt()
	before := KDFDerivations()
	var cts []string
	for i := 0; i < 5; i++ {
		ct, err := e.EncryptWithUserSalt(testNsec, salt)
		if err != nil {
			t.Fatal(err)
		}
		cts = append(cts, ct)
	}
	for _, ct := range cts {
		if _, err := e.Decrypt(ct); err != nil {
			t.Fatal(err)
		}
	}
	if got := KDFDerivations() - before; got != 1 {
		t.Fatalf("5 encrypts + 5 decrypts under one salt ran %d derivations; want 1", got)
	}
	// Same plaintext, same salt, still distinct ciphertexts (fresh nonce each).
	if cts[0] == cts[1] {
		t.Fatal("two pbk2 ciphertexts identical: nonce not fresh")
	}
}

func TestEncryptWithUserSalt_RejectsBadSalt(t *testing.T) {
	e := newTestPassphraseEncryptor(t, testPassphrase)
	if _, err := e.EncryptWithUserSalt(testNsec, []byte("short")); err == nil {
		t.Fatal("accepted a 5-byte salt")
	}
	if _, err := e.EncryptWithUserSalt(testNsec, nil); err == nil {
		t.Fatal("accepted a nil salt")
	}
}
