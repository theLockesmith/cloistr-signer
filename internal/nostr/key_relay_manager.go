package nostr

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip13"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

// KeyRelayManager manages per-key relay connections.
// Each signing key gets its own set of relay connections, authenticated as that key.
// This isolates rate limits per key and ensures proper NIP-42 authentication.
type KeyRelayManager struct {
	mu                sync.RWMutex
	clients           map[string]*KeyRelayClient // pubkey -> client
	globalRelays      []string                   // fallback relays if key has none configured
	publicURLMappings map[string]string          // internal URL -> public URL for NIP-42 auth
	dialer            *relayDialer               // paced dials shared by all keys
}

// KeyRelayClient is a relay client dedicated to a specific signing key
type KeyRelayClient struct {
	pubkey            string
	privateKey        string
	relayURLs         []string
	relays            map[string]*nostr.Relay
	publicURLMappings map[string]string // internal URL -> public URL for NIP-42 auth
	dialer            *relayDialer
	mu                sync.RWMutex
	closed            bool          // set by Disconnect; late dials are closed, not stored
	ready             chan struct{} // closed when the initial Connect has finished
	readyOnce         sync.Once
}

// NewKeyRelayManager creates a new manager for per-key relay connections.
// publicURLMappings maps internal relay URLs to public URLs for NIP-42 authentication.
func NewKeyRelayManager(globalRelays []string, publicURLMappings map[string]string) *KeyRelayManager {
	return &KeyRelayManager{
		clients:           make(map[string]*KeyRelayClient),
		globalRelays:      globalRelays,
		publicURLMappings: publicURLMappings,
		dialer:            newRelayDialer(),
	}
}

// GetClient returns a relay client for the given key, creating one if needed.
// relayURLs are the key-specific relays; if empty, global relays are used.
//
// It never waits for a relay handshake: a new client connects in the
// background (paced, see relayDialer) and the manager-wide lock is held only
// to look up or insert the client. Callers that need the initial connections
// wait with WaitReady; a publish dials on demand if its relay is not up yet.
func (m *KeyRelayManager) GetClient(ctx context.Context, pubkey, privateKey string, relayURLs []string) *KeyRelayClient {
	m.mu.RLock()
	client, exists := m.clients[pubkey]
	m.mu.RUnlock()

	if exists {
		return client
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Double-check after acquiring write lock
	if client, exists = m.clients[pubkey]; exists {
		return client
	}

	// Use key-specific relays if configured, otherwise fall back to global relays
	// This respects user intent - if they configure specific relays, use only those
	var urls []string

	if len(relayURLs) > 0 {
		// Key has specific relays configured - use only those
		urlSet := make(map[string]bool)
		for _, url := range relayURLs {
			if !urlSet[url] {
				urlSet[url] = true
				urls = append(urls, url)
			}
		}
		slog.Debug("using key-specific relays", "pubkey", shorten.ID(pubkey), "relays", urls)
	} else {
		// No key-specific relays - use global relays as default
		urls = m.globalRelays
		slog.Debug("using global relays (no key-specific config)", "pubkey", shorten.ID(pubkey), "relays", urls)
	}

	client = &KeyRelayClient{
		pubkey:            pubkey,
		privateKey:        privateKey,
		relayURLs:         urls,
		relays:            make(map[string]*nostr.Relay),
		publicURLMappings: m.publicURLMappings,
		dialer:            m.dialer,
		ready:             make(chan struct{}),
	}
	m.clients[pubkey] = client
	slog.Info("created per-key relay client", "pubkey", shorten.ID(pubkey), "relays", len(urls))

	go client.Connect(ctx)

	return client
}

// RemoveClient disconnects and removes a client for a key
func (m *KeyRelayManager) RemoveClient(pubkey string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if client, exists := m.clients[pubkey]; exists {
		client.Disconnect()
		delete(m.clients, pubkey)
		slog.Info("removed per-key relay client", "pubkey", shorten.ID(pubkey))
	}
}

// Connect establishes connections to all configured relays for this key. The
// dials happen without holding c.mu, so a publish for this key is never stuck
// behind a paced warm-up dial; it dials on demand instead.
func (c *KeyRelayClient) Connect(ctx context.Context) {
	defer c.markReady()
	for _, url := range c.relayURLs {
		c.mu.RLock()
		_, have := c.relays[url]
		c.mu.RUnlock()
		if have {
			continue
		}
		relay, err := c.dialer.dial(ctx, url)
		if err != nil {
			slog.Warn("failed to connect per-key relay", "pubkey", shorten.ID(c.pubkey), "url", url, "error", err)
			continue
		}
		c.storeRelay(url, relay)
		slog.Debug("per-key relay connected", "pubkey", shorten.ID(c.pubkey), "url", url)
		// Don't proactively auth - will auth reactively when publish fails with auth-required
	}

	c.mu.RLock()
	metrics.SetRelayConnections(len(c.relays))
	c.mu.RUnlock()
}

// storeRelay records a freshly dialed connection and returns the one to use.
// If another dial for the same URL won the race, or the client was
// disconnected meanwhile, the new connection is closed.
func (c *KeyRelayClient) storeRelay(url string, relay *nostr.Relay) *nostr.Relay {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		relay.Close()
		return nil
	}
	if existing, ok := c.relays[url]; ok && existing != relay {
		relay.Close()
		return existing
	}
	c.relays[url] = relay
	return relay
}

func (c *KeyRelayClient) markReady() {
	if c.ready == nil {
		return
	}
	c.readyOnce.Do(func() { close(c.ready) })
}

// WaitReady blocks until the client's initial Connect has finished (each
// relay connected or given up on) or ctx is done.
func (c *KeyRelayClient) WaitReady(ctx context.Context) {
	if c.ready == nil {
		return
	}
	select {
	case <-c.ready:
	case <-ctx.Done():
	}
}

// Disconnect closes all relay connections for this key
func (c *KeyRelayClient) Disconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	for url, relay := range c.relays {
		relay.Close()
		slog.Debug("per-key relay disconnected", "pubkey", shorten.ID(c.pubkey), "url", url)
	}
	c.relays = make(map[string]*nostr.Relay)
}

// getPublicURL returns the public URL for a relay URL.
// This maps internal K8s service URLs to public URLs for NIP-42 authentication.
func (c *KeyRelayClient) getPublicURL(internalURL string) string {
	if c.publicURLMappings != nil {
		if public, ok := c.publicURLMappings[internalURL]; ok {
			return public
		}
	}
	return internalURL
}

// authenticateRelay performs NIP-42 authentication with this key.
// Uses the public URL mapping for the relay tag in the AUTH event.
func (c *KeyRelayClient) authenticateRelay(ctx context.Context, relay *nostr.Relay) error {
	if c.privateKey == "" {
		return nil
	}

	// Get the public URL for this relay (for AUTH event relay tag)
	publicURL := c.getPublicURL(relay.URL)

	// Short timeout - if relay doesn't respond to AUTH quickly, continue without it.
	// Derived from the caller's context so a cancelled login or Disconnect
	// stops waiting at once instead of running out the full timeout.
	authCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	return relay.Auth(authCtx, func(event *nostr.Event) error {
		event.PubKey = c.pubkey
		// Replace the relay tag with the public URL
		// go-nostr sets this to relay.URL (internal), but we need the public URL
		for i, tag := range event.Tags {
			if len(tag) >= 2 && tag[0] == "relay" {
				event.Tags[i] = nostr.Tag{"relay", publicURL}
				break
			}
		}
		return event.Sign(c.privateKey)
	})
}

// PublishToRelay publishes an event to a specific relay with rate-limit retry
func (c *KeyRelayClient) PublishToRelay(ctx context.Context, relayURL string, event *nostr.Event) error {
	c.mu.RLock()
	relay, exists := c.relays[relayURL]
	c.mu.RUnlock()

	// A publish delivers a response: its dials go ahead of warm-up dials.
	ctx = WithUrgentDial(ctx)

	if !exists {
		// Try to connect to this relay on-demand
		dialed, err := c.dialer.dial(ctx, relayURL)
		if err != nil {
			return err
		}
		if relay = c.storeRelay(relayURL, dialed); relay == nil {
			return fmt.Errorf("relay client for %s... was closed", shorten.To(c.pubkey, 16))
		}
		// Don't proactively auth - publishWithRetry handles auth-required errors
	}

	// Publish with rate-limit retry and adaptive POW
	return c.publishWithRetry(ctx, relay, event, relayURL)
}

// isConnectionError checks if an error indicates a dead connection that needs reconnect
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "connection closed") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "use of closed") ||
		strings.Contains(errStr, "eof")
}

// publishWithRetry handles rate-limiting, POW, auth retry, and connection recovery
func (c *KeyRelayClient) publishWithRetry(ctx context.Context, relay *nostr.Relay, event *nostr.Event, url string) error {
	var err error
	backoff := 1 * time.Second   // Start with 1s backoff (was 500ms)
	maxRetries := 5              // More retries for longer rate windows (was 3)
	currentRelay := relay        // May be replaced on reconnection

	for attempt := 0; attempt <= maxRetries; attempt++ {
		publishStart := time.Now()
		err = currentRelay.Publish(ctx, *event)
		if err == nil {
			if attempt > 0 {
				slog.Info("publish succeeded after retry",
					"url", url,
					"attempt", attempt+1,
					"publish_ms", time.Since(publishStart).Milliseconds(),
					"event_kind", event.Kind,
				)
			}
			return nil
		}

		// Log the actual error for debugging rate limit issues
		slog.Info("publish attempt failed",
			"url", url,
			"attempt", attempt+1,
			"max_attempts", maxRetries+1,
			"error", err.Error(),
			"is_rate_limited", isRateLimited(err),
			"is_auth_required", isAuthRequired(err),
			"is_connection_error", isConnectionError(err),
			"event_kind", event.Kind,
		)

		// Handle connection errors by reconnecting
		if isConnectionError(err) {
			slog.Info("connection error detected, reconnecting", "url", url)
			c.mu.Lock()
			if c.relays[url] == currentRelay {
				delete(c.relays, url) // Remove stale relay
			}
			c.mu.Unlock()
			newRelay, connectErr := c.dialer.dial(ctx, url)
			if connectErr != nil {
				slog.Warn("failed to reconnect to relay", "url", url, "error", connectErr)
				// Continue with backoff, maybe next attempt will succeed
			} else if stored := c.storeRelay(url, newRelay); stored != nil {
				currentRelay = stored
				// Don't proactively auth - if auth is needed, publish will fail
				// with auth-required and we'll handle it below
				continue
			}
		}

		// Handle auth required
		if isAuthRequired(err) || isRestricted(err) {
			slog.Debug("auth required, authenticating", "url", url)
			if authErr := c.authenticateRelay(ctx, relay); authErr == nil {
				err = relay.Publish(ctx, *event)
				if err == nil {
					return nil
				}
			}
		}

		// Handle POW required
		difficulty := parsePowRequirement(err.Error())
		if difficulty > 0 {
			slog.Info("relay requires POW, mining...", "url", url, "difficulty", difficulty)
			powEvent, powErr := c.mineAndSignPow(ctx, event, difficulty)
			if powErr != nil {
				return powErr
			}
			err = relay.Publish(ctx, *powEvent)
			if err == nil {
				return nil
			}

			// POW event might still need auth
			if isAuthRequired(err) || isRestricted(err) {
				if authErr := c.authenticateRelay(ctx, relay); authErr == nil {
					err = relay.Publish(ctx, *powEvent)
					if err == nil {
						return nil
					}
				}
			}
		}

		// Retry any error that isn't definitively non-retryable
		// This is more permissive - we assume network/rate issues are transient
		if !isRetryableError(err) || attempt == maxRetries {
			return err
		}

		slog.Info("retrying after backoff", "url", url, "backoff_ms", backoff.Milliseconds(), "next_attempt", attempt+2, "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second  // Allow longer waits for aggressive rate limiters (was 5s)
		}
	}

	return err
}

// mineAndSignPow mines POW and signs the event
func (c *KeyRelayClient) mineAndSignPow(ctx context.Context, event *nostr.Event, difficulty int) (*nostr.Event, error) {
	// Create a fresh unsigned event for POW mining
	unsignedEvent := nostr.Event{
		Kind:      event.Kind,
		Content:   event.Content,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      event.Tags,
		PubKey:    event.PubKey,
	}

	// Mine POW with 60 second timeout
	powCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	start := time.Now()
	nonceTag, err := nip13.DoWork(powCtx, unsignedEvent, difficulty)
	if err != nil {
		return nil, err
	}

	unsignedEvent.Tags = append(unsignedEvent.Tags, nonceTag)
	slog.Info("POW mined", "difficulty", difficulty, "duration", time.Since(start))

	if err := unsignedEvent.Sign(c.privateKey); err != nil {
		return nil, err
	}

	return &unsignedEvent, nil
}

// GetConnectedRelays returns the list of connected relay URLs
func (c *KeyRelayClient) GetConnectedRelays() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	urls := make([]string, 0, len(c.relays))
	for url := range c.relays {
		urls = append(urls, url)
	}
	return urls
}

// SubscribeWithAuth authenticates as this key and subscribes to the given filters.
// This is required for HAVEN-enabled relays where inbox events can only be read
// by the authenticated owner of that inbox.
func (c *KeyRelayClient) SubscribeWithAuth(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event, string)) {
	c.mu.RLock()
	relaysCopy := make(map[string]*nostr.Relay)
	for url, relay := range c.relays {
		relaysCopy[url] = relay
	}
	c.mu.RUnlock()

	for url, relay := range relaysCopy {
		go c.subscribeToRelayWithAuth(ctx, url, relay, filters, handler)
	}

	// Start reconnection loop
	go c.subscribeReconnectLoop(ctx, filters, handler)
}

// subscribeToRelayWithAuth subscribes to a relay, authenticating if required.
// NIP-42 flow: subscribe first, if rejected with restricted/auth, authenticate and retry.
func (c *KeyRelayClient) subscribeToRelayWithAuth(ctx context.Context, url string, relay *nostr.Relay, filters nostr.Filters, handler func(*nostr.Event, string)) {
	// First attempt without auth
	sub, err := relay.Subscribe(ctx, filters)
	if err != nil {
		slog.Warn("initial subscribe failed", "pubkey", shorten.ID(c.pubkey), "url", url, "error", err)
		// Check if it's an auth-related error
		if isAuthRequired(err) || isRestricted(err) {
			sub = c.authAndRetrySubscribe(ctx, url, relay, filters)
		}
		if sub == nil {
			c.mu.Lock()
			delete(c.relays, url)
			c.mu.Unlock()
			return
		}
	}

	slog.Info("subscribed", "pubkey", shorten.ID(c.pubkey), "url", url, "filters", filters)

	// Monitor for immediate CLOSED (auth rejection) vs normal event flow
	for {
		select {
		case <-ctx.Done():
			return
		case reason, ok := <-sub.ClosedReason:
			if !ok {
				// Channel closed without reason
				slog.Warn("subscription closed (no reason)", "pubkey", shorten.ID(c.pubkey), "url", url)
				c.mu.Lock()
				delete(c.relays, url)
				c.mu.Unlock()
				return
			}
			slog.Info("subscription CLOSED received", "pubkey", shorten.ID(c.pubkey), "url", url, "reason", reason)

			// Check if it's an auth-related rejection
			reasonLower := strings.ToLower(reason)
			if strings.Contains(reasonLower, "restricted") ||
				strings.Contains(reasonLower, "auth") ||
				strings.Contains(reasonLower, "owner") {
				// Authenticate and retry
				sub = c.authAndRetrySubscribe(ctx, url, relay, filters)
				if sub == nil {
					c.mu.Lock()
					delete(c.relays, url)
					c.mu.Unlock()
					return
				}
				slog.Info("subscribed after auth", "pubkey", shorten.ID(c.pubkey), "url", url)
				// Continue the loop with new subscription
				continue
			}
			// Closed for other reason - mark for reconnection
			c.mu.Lock()
			delete(c.relays, url)
			c.mu.Unlock()
			return

		case ev, ok := <-sub.Events:
			if !ok {
				// Events channel closed
				slog.Warn("subscription events closed", "pubkey", shorten.ID(c.pubkey), "url", url)
				c.mu.Lock()
				delete(c.relays, url)
				c.mu.Unlock()
				return
			}
			safe.Do("handling a relay event", func() { handler(ev, url) })
		}
	}
}

// authAndRetrySubscribe authenticates and retries subscription
func (c *KeyRelayClient) authAndRetrySubscribe(ctx context.Context, url string, relay *nostr.Relay, filters nostr.Filters) *nostr.Subscription {
	if err := c.authenticateRelay(ctx, relay); err != nil {
		slog.Warn("auth failed", "pubkey", shorten.ID(c.pubkey), "url", url, "error", err)
		return nil
	}
	slog.Info("authenticated", "pubkey", shorten.ID(c.pubkey), "url", url)

	sub, err := relay.Subscribe(ctx, filters)
	if err != nil {
		slog.Warn("subscribe failed after auth", "pubkey", shorten.ID(c.pubkey), "url", url, "error", err)
		return nil
	}
	return sub
}

// subscribeReconnectLoop periodically reconnects dropped relays and re-subscribes
func (c *KeyRelayClient) subscribeReconnectLoop(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event, string)) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reconnectAndSubscribe(ctx, filters, handler)
		}
	}
}

// reconnectAndSubscribe reconnects to any disconnected relays and re-subscribes
func (c *KeyRelayClient) reconnectAndSubscribe(ctx context.Context, filters nostr.Filters, handler func(*nostr.Event, string)) {
	c.mu.Lock()
	// Find relays that need reconnection
	connectedURLs := make(map[string]bool)
	for url := range c.relays {
		connectedURLs[url] = true
	}
	c.mu.Unlock()

	for _, url := range c.relayURLs {
		if connectedURLs[url] {
			continue // Already connected
		}

		// Reconnect
		dialed, err := c.dialer.dial(ctx, url)
		if err != nil {
			slog.Debug("reconnect failed", "pubkey", shorten.ID(c.pubkey), "url", url, "error", err)
			continue
		}
		relay := c.storeRelay(url, dialed)
		if relay == nil {
			return // client disconnected
		}

		slog.Info("reconnected relay", "pubkey", shorten.ID(c.pubkey), "url", url)

		// Authenticate and subscribe in goroutine
		go c.subscribeToRelayWithAuth(ctx, url, relay, filters, handler)
	}
}
