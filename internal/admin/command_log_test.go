package admin

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The log names the command an admin sent and nothing else from the message.
func TestHandleEvent_LogsOnlyTheCommandName(t *testing.T) {
	adminSK, signerSK := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	adminPK, _ := nostr.GetPublicKey(adminSK)
	signerPK, _ := nostr.GetPublicKey(signerSK)
	shared, err := nip04.ComputeSharedSecret(signerPK, adminSK)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Auth.AdminPubkeys = []string{adminPK}
	h := New(cfg, storage.NewMemoryStorage(), relay.NewClient(nil), nil, newMockKeyCreator(), newMockRequestHandler())
	h.SetSignerKey(signerPK, signerSK)

	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	for message, want := range map[string]string{
		"Get_Key typed-secret": "command=get_key",
		"typed-secret":         "command=unknown",
		"":                     "command=help",
	} {
		log.Reset()
		content, err := nip04.Encrypt(message, shared)
		if err != nil {
			t.Fatal(err)
		}
		h.handleEvent(&nostr.Event{Kind: KindEncryptedDM, PubKey: adminPK, Content: content, Tags: nostr.Tags{{"p", signerPK}}})
		if got := log.String(); !strings.Contains(got, want) || strings.Contains(got, "typed-secret") {
			t.Errorf("%q logged %q, want %s and nothing typed", message, got, want)
		}
	}
}
