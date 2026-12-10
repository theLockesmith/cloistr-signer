package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
)

// upstreamRelay is a relay with a remote signer behind it. The signer answers
// every request with the pubkey that asked, which is who it would check grants for.
//
// Nothing here closes a socket, at the end of the test either: go-nostr v0.52.3
// clears Relay.Connection without a lock on close, which fails under -race.
type upstreamRelay struct{ url, pubkey string }

func newUpstreamRelay() upstreamRelay {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		ctx := r.Context()
		send := func(v ...any) {
			b, _ := json.Marshal(v)
			_ = ws.Write(ctx, websocket.MessageText, b)
		}
		var sub string
		for {
			_, msg, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame []json.RawMessage
			var kind string
			if json.Unmarshal(msg, &frame) != nil || len(frame) < 2 || json.Unmarshal(frame[0], &kind) != nil {
				continue
			}
			switch kind {
			case "REQ":
				_ = json.Unmarshal(frame[1], &sub)
				send("EOSE", sub)
			case "EVENT":
				var ev nostr.Event
				if json.Unmarshal(frame[1], &ev) != nil {
					continue
				}
				send("OK", ev.ID, true, "")
				ck, _ := nip44.GenerateConversationKey(ev.PubKey, sk)
				plain, err := nip44.Decrypt(ev.Content, ck)
				var req NIP46Request
				if err != nil || json.Unmarshal([]byte(plain), &req) != nil {
					continue
				}
				body, _ := json.Marshal(NIP46Response{ID: req.ID, Result: ev.PubKey})
				resp := nostr.Event{Kind: KindNIP46Response, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", ev.PubKey}}}
				resp.Content, _ = nip44.Encrypt(string(body), ck)
				_ = resp.Sign(sk)
				send("EVENT", sub, resp)
			}
		}
	}))
	return upstreamRelay{url: "ws" + strings.TrimPrefix(srv.URL, "http"), pubkey: pk}
}

func TestConnection_BelongsToOneProxyKey(t *testing.T) {
	u := newUpstreamRelay()
	c := NewClient(&config.Config{})
	ctx := context.Background()
	skA, skB := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pkA, _ := nostr.GetPublicKey(skA)
	pkB, _ := nostr.GetPublicKey(skB)
	uri := func(pk string) string { return "bunker://" + pk + "?relay=" + u.url }

	type dial func(context.Context, string, string, string) (*UpstreamConnection, error)
	get := func(d dial, upstream, sk, pk string) *UpstreamConnection {
		t.Helper()
		conn, err := d(ctx, uri(upstream), sk, pk)
		if err != nil {
			t.Fatal(err)
		}
		if asker, err := conn.GetPublicKey(ctx); err != nil || asker != pk {
			t.Fatalf("upstream was asked by %q (%v), want the proxy key's own %q", asker, err, pk)
		}
		return conn
	}
	a := get(c.GetConnection, u.pubkey, skA, pkA)
	b := get(c.GetConnection, u.pubkey, skB, pkB)
	for name, d := range map[string]dial{"GetConnection": c.GetConnection, "Connect": c.Connect} {
		if get(d, u.pubkey, skA, pkA) != a || get(d, u.pubkey, skB, pkB) != b {
			t.Errorf("%s: a proxy key's own connection was not reused", name)
		}
		if get(d, strings.ToUpper(u.pubkey), skA, pkA) != a {
			t.Errorf("%s: the same upstream in uppercase got a second connection", name)
		}
	}

	// Losing one leaves the other, and reconnecting restores the one that was lost.
	a.connected.Store(false)
	a.onDisconnect()
	held := func(pk string) *UpstreamConnection {
		c.connMu.RLock()
		defer c.connMu.RUnlock()
		return c.connections[newConnKey(pk, u.pubkey)]
	}
	if held(pkA) != nil {
		t.Error("the lost connection was not removed")
	}
	if held(pkB) != b {
		t.Error("losing one proxy key's connection dropped another's")
	}
	c.reconnectIfNeeded()
	if again := held(pkA); again == nil || again == a || again.LocalPubkey != pkA {
		t.Error("the lost connection was not restored for its own proxy key")
	}
	if held(pkB) != b {
		t.Error("reconnecting replaced another proxy key's connection")
	}
	a.onDisconnect() // a late report about the old connection
	if held(pkA) == nil {
		t.Error("a late report about the old connection removed the new one")
	}
}
