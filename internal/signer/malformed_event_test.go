package signer

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

const oneBlock = "AAAAAAAAAAAAAAAAAAAAAA==" // 16 bytes in base64

var malformedContent = map[string]string{
	"empty":                    "",
	"not encrypted":            "hello",
	"short iv":                 oneBlock + "?iv=AAAA",
	"no iv":                    oneBlock + "?iv=",
	"long iv":                  oneBlock + "?iv=" + strings.Repeat("AAAA", 8),
	"partial block":            "AAAA?iv=" + oneBlock,
	"empty ciphertext":         "?iv=" + oneBlock,
	"one block, wrong padding": oneBlock + "?iv=" + oneBlock,
	"only line breaks":         strings.Repeat("\n", 132),
	"line breaks and base64":   "AgAA" + strings.Repeat("\r\n", 100),
	"short decoded data":       "Ag==" + strings.Repeat("\n", 132),
}

func newKeyedSigner(t *testing.T) (s *Signer, store storage.Storage, sk, pk string) {
	t.Helper()
	store = storage.NewMemoryStorage()
	s = New(&config.Config{}, store, relay.NewClient(nil), nil, nil, nil, nil)
	sk = nostr.GeneratePrivateKey()
	pk, _ = nostr.GetPublicKey(sk)
	s.keys[pk] = sk
	return s, store, sk, pk
}

func noPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("panic: %v", p)
		}
	}()
	f()
}

// Events with malformed content are dropped.
func TestHandleEvent_MalformedContent(t *testing.T) {
	s, _, _, pk := newKeyedSigner(t)
	sender := nostr.GeneratePrivateKey()
	for name, content := range malformedContent {
		t.Run(name, func(t *testing.T) {
			ev := &nostr.Event{Kind: KindNIP46Request, CreatedAt: nostr.Now(), Content: content, Tags: nostr.Tags{{"p", pk}}}
			if err := ev.Sign(sender); err != nil {
				t.Fatal(err)
			}
			noPanic(t, func() { s.handleEventWithRelay(ev, "") })
		})
	}
	if !s.keysLock.TryLock() {
		t.Error("a lock is still held")
	}
}

// An event is taken in only under its own ID.
func TestHandleEvent_IDMustMatch(t *testing.T) {
	s, _, _, pk := newKeyedSigner(t)
	ev := &nostr.Event{Kind: KindNIP46Request, CreatedAt: nostr.Now(), Content: "x", Tags: nostr.Tags{{"p", pk}}}
	if err := ev.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	real := ev.ID
	ev.ID = strings.Repeat("ab", 32)
	s.handleEventWithRelay(ev, "")
	if len(s.seenEvents) != 0 {
		t.Error("an event with another ID was taken in")
	}
	ev.ID = real
	s.handleEventWithRelay(ev, "")
	if _, seen := s.seenEvents[real]; !seen {
		t.Error("the real event was dropped")
	}
}

// Malformed ciphertext gets an error answer.
func TestHandleRequest_MalformedCiphertext(t *testing.T) {
	s, _, sk, pk := newKeyedSigner(t)
	client, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	perm := &storage.Permission{KeyID: pk, UserPubkey: client, Methods: []string{"*"}}
	for name, content := range malformedContent {
		for _, method := range []string{"nip04_decrypt", "nip44_decrypt"} {
			t.Run(method+" "+name, func(t *testing.T) {
				noPanic(t, func() {
					if name == "one block, wrong padding" {
						_, _ = s.handleRequest(context.Background(), pk, sk, client, &NIP46Request{ID: "1", Method: method, Params: []string{client, content}}, perm)
						return
					}
					if out, err := s.handleRequest(context.Background(), pk, sk, client, &NIP46Request{ID: "1", Method: method, Params: []string{client, content}}, perm); err == nil {
						t.Errorf("= %q, want an error", out)
					}
				})
			})
		}
	}
}

type panickingStore struct{ storage.Storage }

func (panickingStore) GetPermission(context.Context, string, string) (*storage.Permission, error) {
	panic("a bug while handling an event")
}

func (panickingStore) GetKeyByPubkey(context.Context, string) (*storage.Key, error) {
	panic("a bug while answering a request")
}

// Both steps of handling a request recover on their own.
func TestHandling_SurvivesAPanic(t *testing.T) {
	s, store, sk, pk := newKeyedSigner(t)
	s.storage = panickingStore{store}
	clientSK := nostr.GeneratePrivateKey()
	client, _ := nostr.GetPublicKey(clientSK)
	key, err := nip44.GenerateConversationKey(pk, clientSK)
	if err != nil {
		t.Fatal(err)
	}
	content, err := nip44.Encrypt(`{"id":"1","method":"ping","params":[]}`, key)
	if err != nil {
		t.Fatal(err)
	}
	ev := &nostr.Event{ID: "e", PubKey: client, Kind: KindNIP46Request, Content: content}
	noPanic(t, func() { s.decryptAndDispatch(ev, pk, sk, "") })
	noPanic(t, func() {
		perm := &storage.Permission{KeyID: pk, UserPubkey: client, Methods: []string{"*"}}
		req := &NIP46Request{ID: "1", Method: "sign_event", Params: []string{`{"kind":1,"content":"x","created_at":1,"tags":[]}`}}
		s.processRequest(context.Background(), pk, sk, client, "", req, perm, nil, true, time.Now())
	})
}

// The key maps can be read while keys are added and removed.
func TestKeyMaps_SafeWhileSigning(t *testing.T) {
	s, _, sk, pk := newKeyedSigner(t)
	s.keyRelays[pk] = []string{"ws://127.0.0.1:1"}
	client, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	perm := &storage.Permission{KeyID: pk, UserPubkey: client, Methods: []string{"*"}}
	otherSK := nostr.GeneratePrivateKey()
	other, _ := nostr.GetPublicKey(otherSK)

	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, use := range []func(){
		func() {
			_, _ = s.handleRequest(context.Background(), pk, sk, client, &NIP46Request{ID: "1", Method: "sign_event", Params: []string{`{"kind":1,"content":"x","created_at":1,"tags":[]}`}}, perm)
		},
		func() { _ = s.relaysFor(pk) },
		func() { _, _ = s.proxyURI(pk) },
		func() { _ = s.loadedKeyCount() },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					use()
				}
			}
		}()
	}
	for range 300 {
		s.RegisterProxyKey(other, otherSK, "bunker://"+other+"?relay=ws://127.0.0.1:1")
		s.UnregisterKey(other)
	}
	close(done)
	wg.Wait()
}
