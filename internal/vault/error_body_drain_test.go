package vault

import (
	"bytes"
	"testing"
)

// The helper must drain what it does not keep (up to a bound), so the HTTP
// connection can be reused after an error response, but never read an
// arbitrarily large body to the end.
func TestReadVaultErrorBodyDrainsBounded(t *testing.T) {
	// A modest error body: kept up to the cap, the rest drained to EOF.
	small := bytes.NewReader(bytes.Repeat([]byte("e"), 3*maxVaultErrorBody))
	got := readVaultErrorBody(small)
	if len(got) != maxVaultErrorBody {
		t.Fatalf("kept %d bytes, want %d", len(got), maxVaultErrorBody)
	}
	if small.Len() != 0 {
		t.Fatalf("%d bytes left unread; the remainder should be drained for connection reuse", small.Len())
	}

	// A huge body: reading stops at cap + drain bound.
	const total = 8 << 20
	huge := bytes.NewReader(make([]byte, total))
	readVaultErrorBody(huge)
	consumed := total - huge.Len()
	if consumed > maxVaultErrorBody+maxVaultErrorDrain {
		t.Fatalf("consumed %d bytes, want at most %d", consumed, maxVaultErrorBody+maxVaultErrorDrain)
	}
}
