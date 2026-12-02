package nostr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// fakeRelay accepts websocket handshakes and limits new connections the way
// cloistr-relay does: a bucket of `burst` handshakes, refilled at `perSec`, and
// HTTP 429 once it is empty. rejectFirst 429s the first N handshakes
// regardless, and delay holds every handshake open that long first.
type fakeRelay struct {
	srv *httptest.Server

	mu          sync.Mutex
	tokens      float64
	last        time.Time
	burst       float64
	perSec      float64
	rejectFirst int
	delay       time.Duration

	accepted atomic.Int64
	limited  atomic.Int64
	seen     atomic.Int64
}

func newFakeRelay(t *testing.T, burst int, perSec float64) *fakeRelay {
	t.Helper()
	f := &fakeRelay{tokens: float64(burst), last: time.Now(), burst: float64(burst), perSec: perSec}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRelay) url() string { return "ws" + strings.TrimPrefix(f.srv.URL, "http") }

func (f *fakeRelay) allow() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.seen.Add(1)
	if int(n) <= f.rejectFirst {
		return false
	}
	if f.perSec <= 0 {
		return true
	}
	now := time.Now()
	f.tokens += now.Sub(f.last).Seconds() * f.perSec
	if f.tokens > f.burst {
		f.tokens = f.burst
	}
	f.last = now
	if f.tokens < 1 {
		return false
	}
	f.tokens--
	return true
}

func (f *fakeRelay) serve(w http.ResponseWriter, r *http.Request) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if !f.allow() {
		f.limited.Add(1)
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	f.accepted.Add(1)
	defer c.CloseNow()
	for {
		if _, _, err := c.Read(r.Context()); err != nil {
			return
		}
	}
}

func testPubkey(i int) string {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	_ = i
	return pk
}

func waitConnected(t *testing.T, clients []*KeyRelayClient, within time.Duration) (connected int) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		connected = 0
		for _, c := range clients {
			if len(c.GetConnectedRelays()) > 0 {
				connected++
			}
		}
		if connected == len(clients) || time.Now().After(deadline) {
			return connected
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A many-key login (or boot restore) must not trip the relay's per-IP
// connection limit, and every key must end up connected. Before the fix the
// manager dialed every key at once: the relay 429'd everything past its burst
// and those keys stayed unconnected until the 30-second reconnect loop.
func TestGetClient_ManyKeysStayUnderRelayConnectLimit(t *testing.T) {
	relay := newFakeRelay(t, 25, 5) // cloistr-relay: 5/s per IP, burst 5x
	m := NewKeyRelayManager([]string{relay.url()}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const keys = 32
	clients := make([]*KeyRelayClient, keys)
	var wg sync.WaitGroup
	for i := 0; i < keys; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			clients[i] = m.GetClient(ctx, testPubkey(i), nostr.GeneratePrivateKey(), nil)
		}(i)
	}
	wg.Wait()

	got := waitConnected(t, clients, 10*time.Second)
	if got != keys {
		t.Errorf("connected keys = %d, want %d", got, keys)
	}
	if n := relay.limited.Load(); n != 0 {
		t.Errorf("relay answered %d handshakes with 429, want 0", n)
	}
}

// A handshake the relay refuses with 429 is retried with backoff instead of
// being logged and dropped.
func TestGetClient_RetriesHandshake429(t *testing.T) {
	relay := newFakeRelay(t, 0, 0)
	relay.rejectFirst = 3
	m := NewKeyRelayManager([]string{relay.url()}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := m.GetClient(ctx, testPubkey(0), nostr.GeneratePrivateKey(), nil)
	if got := waitConnected(t, []*KeyRelayClient{c}, 8*time.Second); got != 1 {
		t.Fatalf("key not connected after %d refused handshakes (seen %d)", relay.rejectFirst, relay.seen.Load())
	}
	if relay.limited.Load() != 3 {
		t.Errorf("429s = %d, want 3", relay.limited.Load())
	}
}

// One key's slow relay handshake must not hold up GetClient for another key.
// Before the fix GetClient dialed under the manager-wide lock, so every
// response publish for any key queued behind the slowest warm-up dial.
func TestGetClient_SlowDialDoesNotBlockOtherKeys(t *testing.T) {
	slow := newFakeRelay(t, 0, 0)
	slow.delay = 1500 * time.Millisecond
	fast := newFakeRelay(t, 0, 0)
	m := NewKeyRelayManager(nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go m.GetClient(ctx, testPubkey(0), nostr.GeneratePrivateKey(), []string{slow.url()})
	time.Sleep(100 * time.Millisecond) // the slow dial is in flight

	start := time.Now()
	m.GetClient(ctx, testPubkey(1), nostr.GeneratePrivateKey(), []string{fast.url()})
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("GetClient for an unrelated key took %v behind a slow dial", took)
	}
}
