package nostr

import (
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
)

// Only well-formed messages reach the handler.
func TestDMHandler_SurvivesAnyMessage(t *testing.T) {
	sk, sender := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	from, _ := nostr.GetPublicKey(sender)
	shared, _ := nip04.ComputeSharedSecret(pk, sender)
	good, err := nip04.Encrypt(`{"type":"hello"}`, shared)
	if err != nil {
		t.Fatal(err)
	}

	handled := 0
	handle := dmEventHandler(pk, sk, func(string, *DMMessage) {
		handled++
		panic("a bug in a message handler")
	})
	block := "AAAAAAAAAAAAAAAAAAAAAA=="
	for _, content := range []string{"", block + "?iv=AAAA", "AAAA?iv=" + block, strings.Repeat("\n", 200), good, good} {
		handle(&nostr.Event{PubKey: from, Content: content}, "wss://relay.example.test")
	}
	if handled != 2 {
		t.Errorf("%d messages reached the handler, want the 2 good ones", handled)
	}
}
