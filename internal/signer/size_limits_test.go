package signer

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/audit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// The retained audit record (the one the audit-log API returns), not only the
// log line, keeps at most maxDTagBytes of an app-supplied d tag, cut on a
// character boundary, for signed and refused requests alike.
func TestSignAudit_RetainedDTagIsCapped(t *testing.T) {
	logger := audit.NewMemoryLogger(100)
	s := New(&config.Config{}, storage.NewMemoryStorage(), nil, nil, nil, nil, logger)
	priv := nostr.GeneratePrivateKey()
	account, _ := nostr.GetPublicKey(priv)
	s.RegisterKey(account, priv)
	client, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	perm := &storage.Permission{KeyID: account, UserPubkey: client, Methods: []string{"sign_event"}, AllowedKinds: []int{30023}}
	ctx := context.Background()

	// "a" then two-byte characters: the 200th byte falls inside a character.
	long := "a" + strings.Repeat("é", 50_000)
	if _, err := s.handleRequest(ctx, account, priv, client, addressableReq(t, 30023, long), perm); err != nil {
		t.Fatal(err)
	}
	if _, err := s.handleRequest(ctx, account, priv, client, addressableReq(t, 30024, long), perm); err == nil {
		t.Fatal("kind 30024 should be refused by the permission")
	}

	for _, typ := range []audit.EventType{audit.EventSignCompleted, audit.EventSignFailed} {
		recs, _ := logger.Query(ctx, &audit.Filter{Types: []audit.EventType{typ}})
		if len(recs) != 1 {
			t.Fatalf("%s: %d records, want 1", typ, len(recs))
		}
		d, _ := recs[0].Details["d_tag"].(string)
		if len(d) == 0 || len(d) > maxDTagBytes {
			t.Errorf("%s: retained d_tag is %d bytes, want 1..%d", typ, len(d), maxDTagBytes)
		}
		if !utf8.ValidString(d) || !strings.HasPrefix(long, d) {
			t.Errorf("%s: retained d_tag is not a clean prefix of the original", typ)
		}
		if recs[0].Details["d_tag_truncated"] != true {
			t.Errorf("%s: record does not say the d tag was cut: %v", typ, recs[0].Details["d_tag_truncated"])
		}
	}
}

// A d tag within the cap is kept whole and not marked as cut.
func TestCapDTag_ShortUnchanged(t *testing.T) {
	for _, d := range []string{"my-page", strings.Repeat("x", maxDTagBytes), strings.Repeat("é", maxDTagBytes/2)} {
		got, cut := capDTag(d)
		if got != d || cut {
			t.Errorf("capDTag(%d bytes) = %d bytes, cut=%v; want unchanged", len(d), len(got), cut)
		}
	}
}

func sizedRequest(t *testing.T, pk string, content string, tags nostr.Tags) *nostr.Event {
	t.Helper()
	ev := &nostr.Event{Kind: KindNIP46Request, CreatedAt: nostr.Now(), Content: content, Tags: append(nostr.Tags{{"p", pk}}, tags...)}
	if err := ev.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	return ev
}

func seen(s *Signer, id string) bool {
	s.seenEventsLock.Lock()
	defer s.seenEventsLock.Unlock()
	_, ok := s.seenEvents[id]
	return ok
}

// A request over the size cap is dropped on arrival: before it is recorded as
// seen, claimed, decrypted or parsed. One at the cap goes on as before.
func TestHandleEvent_OversizedRequestDropped(t *testing.T) {
	s, _, _, pk := newKeyedSigner(t)

	atCap := sizedRequest(t, pk, strings.Repeat("A", maxRequestBytes-200), nil)
	s.handleEventWithRelay(atCap, "")
	if !seen(s, atCap.ID) {
		t.Fatal("a request within the cap was dropped")
	}

	for name, ev := range map[string]*nostr.Event{
		"content": sizedRequest(t, pk, strings.Repeat("A", maxRequestBytes+1), nil),
		"tags":    sizedRequest(t, pk, "x", nostr.Tags{{"t", strings.Repeat("A", maxRequestBytes)}}),
		"many tags": sizedRequest(t, pk, "x", func() nostr.Tags {
			var ts nostr.Tags
			for i := 0; i < maxRequestBytes/16+1; i++ {
				ts = append(ts, nostr.Tag{"t", "0123456789abcdef"})
			}
			return ts
		}()),
	} {
		t.Run(name, func(t *testing.T) {
			s.handleEventWithRelay(ev, "")
			if seen(s, ev.ID) {
				t.Fatal("an oversized request was taken in")
			}
		})
	}
}
