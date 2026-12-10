// Package safe has the shared helpers for handling content received from relays.
package safe

import (
	"crypto/aes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"

	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// Recover logs an unexpected error and goes on. It must be the deferred call itself
// (defer safe.Recover("what was being done")), and covers only the goroutine it is
// deferred in.
//
// It logs function names and line numbers, never arguments or content.
func Recover(doing string) {
	p := recover()
	if p == nil {
		return
	}
	what := fmt.Sprintf("%T", p)
	if err, ok := p.(runtime.Error); ok {
		what = err.Error()
	}
	pcs := make([]uintptr, 24)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var at []string
	for {
		f, more := frames.Next()
		if f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			at = append(at, fmt.Sprintf("%s:%d", f.Function, f.Line))
		}
		if !more {
			break
		}
	}
	slog.Error("panic recovered", "doing", doing, "panic", what, "at", strings.Join(at, " < "))
}

// Do runs f with Recover.
func Do(doing string, f func()) {
	defer Recover(doing)
	f()
}

var errMalformed = errors.New("malformed encrypted content")

// DecryptNIP04 checks the format of content and decrypts it.
func DecryptNIP04(content string, key []byte) (string, error) {
	parts := strings.Split(content, "?iv=")
	if len(parts) != 2 {
		return "", errMalformed
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return "", errMalformed
	}
	if iv, err := base64.StdEncoding.DecodeString(parts[1]); err != nil || len(iv) != aes.BlockSize {
		return "", errMalformed
	}
	return nip04.Decrypt(content, key)
}

// minNIP44 is the size of the smallest NIP-44 payload: version, nonce, one padded
// block and MAC.
const minNIP44 = 1 + 32 + 34 + 32

// DecryptNIP44 checks the format of content and decrypts it.
func DecryptNIP44(content string, key [32]byte) (string, error) {
	if strings.ContainsAny(content, "\r\n") {
		return "", errMalformed
	}
	if decoded, err := base64.StdEncoding.DecodeString(content); err != nil || len(decoded) < minNIP44 {
		return "", errMalformed
	}
	return nip44.Decrypt(content, key)
}
