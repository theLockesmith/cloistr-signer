package nostr

import (
	"context"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// Relays limit new connections per client IP (cloistr-relay: 5 per second,
// burst 25). Each signing key holds its own connection to each of its relays,
// so a many-key login or a boot restore opens dozens of connections from one
// pod at once; dialed all together, everything past the relay's burst was
// refused with HTTP 429 and those keys stayed deaf until the 30-second
// reconnect loop. Dials are therefore paced per relay host, kept below the
// relay's limit, and a 429 handshake is retried with jittered backoff.
const (
	defaultDialRate        = 4  // new connections per second, per relay host
	defaultDialBurst       = 15 // connections that may open at once, per relay host
	defaultDialInFlight    = 4  // background (warm-up, reconnect) dials in flight at once; urgent dials (needed to send a response) bypass this cap but still take a pacer token
	defaultDial429Retries  = 5
	defaultDial429Backoff  = 500 * time.Millisecond
	defaultDial429MaxDelay = 8 * time.Second
)

// dialPacer is a token bucket per relay host. Urgent waiters (a dial needed to
// send a response) take the next token ahead of background waiters (warm-up,
// reconnect).
type dialPacer struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	hosts map[string]*dialBucket
}

type dialBucket struct {
	tokens        float64
	last          time.Time
	urgentWaiting int
}

func newDialPacer(perSecond float64, burst int, _ int) *dialPacer {
	return &dialPacer{rate: perSecond, burst: float64(burst), hosts: make(map[string]*dialBucket)}
}

// wait blocks until a new connection to host may be opened.
func (p *dialPacer) wait(ctx context.Context, host string, urgent bool) error {
	p.mu.Lock()
	b, ok := p.hosts[host]
	if !ok {
		b = &dialBucket{tokens: p.burst, last: time.Now()}
		p.hosts[host] = b
	}
	if urgent {
		b.urgentWaiting++
	}
	for {
		now := time.Now()
		b.tokens = math.Min(p.burst, b.tokens+now.Sub(b.last).Seconds()*p.rate)
		b.last = now
		if b.tokens >= 1 && (urgent || b.urgentWaiting == 0) {
			b.tokens--
			if urgent {
				b.urgentWaiting--
			}
			p.mu.Unlock()
			return nil
		}
		need := time.Duration(math.Max(0, 1-b.tokens) / p.rate * float64(time.Second))
		if need < time.Millisecond {
			need = time.Millisecond // a token is there, but an urgent dial has it first
		}
		if !urgent {
			// Spread background waiters so they do not all wake on one tick.
			need += time.Duration(rand.Int64N(int64(need) + 1))
		}
		p.mu.Unlock()

		t := time.NewTimer(need)
		select {
		case <-ctx.Done():
			t.Stop()
			if urgent {
				p.mu.Lock()
				b.urgentWaiting--
				p.mu.Unlock()
			}
			return ctx.Err()
		case <-t.C:
		}
		p.mu.Lock()
	}
}

type urgentDialKey struct{}

// WithUrgentDial marks ctx so that relay dials made under it (to deliver a
// response) go ahead of background warm-up dials.
func WithUrgentDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, urgentDialKey{}, true)
}

func isUrgentDial(ctx context.Context) bool {
	v, _ := ctx.Value(urgentDialKey{}).(bool)
	return v
}

// relayDialer opens relay connections through the pacer, retrying a 429.
type relayDialer struct {
	pacer      *dialPacer
	inFlight   chan struct{} // caps background dials in flight
	retries    int
	backoff    time.Duration
	maxBackoff time.Duration
	connect    func(ctx context.Context, url string) (*nostr.Relay, error)
}

func newRelayDialer() *relayDialer {
	return &relayDialer{
		pacer:      newDialPacer(defaultDialRate, defaultDialBurst, 0),
		inFlight:   make(chan struct{}, defaultDialInFlight),
		retries:    defaultDial429Retries,
		backoff:    defaultDial429Backoff,
		maxBackoff: defaultDial429MaxDelay,
		connect:    func(ctx context.Context, u string) (*nostr.Relay, error) { return nostr.RelayConnect(ctx, u) },
	}
}

// dial connects to relayURL. A nil dialer connects directly (unpaced).
func (d *relayDialer) dial(ctx context.Context, relayURL string) (*nostr.Relay, error) {
	if d == nil {
		return nostr.RelayConnect(ctx, relayURL)
	}
	urgent := isUrgentDial(ctx)
	if !urgent {
		select {
		case d.inFlight <- struct{}{}:
			defer func() { <-d.inFlight }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	host := relayHost(relayURL)
	backoff := d.backoff
	for attempt := 0; ; attempt++ {
		if err := d.pacer.wait(ctx, host, urgent); err != nil {
			return nil, err
		}
		relay, err := d.connect(ctx, relayURL)
		if err == nil || !isHandshakeRateLimited(err) || attempt >= d.retries {
			return relay, err
		}
		delay := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		slog.Debug("relay refused connection (429), retrying", "url", relayURL, "attempt", attempt+1, "delay_ms", delay.Milliseconds())
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
		backoff = min(backoff*2, d.maxBackoff)
	}
}

// isHandshakeRateLimited reports a websocket handshake refused with HTTP 429.
func isHandshakeRateLimited(err error) bool {
	s := err.Error()
	return strings.Contains(s, "got 429") || strings.Contains(s, "429 Too Many Requests")
}

func relayHost(relayURL string) string {
	if u, err := url.Parse(relayURL); err == nil && u.Host != "" {
		return u.Host
	}
	return relayURL
}
