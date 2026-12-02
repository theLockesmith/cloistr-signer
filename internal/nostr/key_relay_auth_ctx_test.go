package nostr

import (
	"context"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// NIP-42 auth on a per-key connection must honour the caller's context: a
// cancelled login or a Disconnect must not leave the auth waiting out its own
// timeout against a relay that never answers.
func TestKeyRelayAuthenticateHonoursCallerContext(t *testing.T) {
	f := newFakeRelay(t, 100, 100) // accepts, reads, never sends OK
	relay, err := nostr.RelayConnect(context.Background(), f.url())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// Not closed here: go-nostr's Close races its own write loop when called
	// right after connect; the fake relay's cleanup ends the connection.
	_ = relay

	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	c := &KeyRelayClient{pubkey: pk, privateKey: sk}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = c.authenticateRelay(ctx, relay)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("auth ignored the caller's 100ms deadline and took %v", took)
	}
}
