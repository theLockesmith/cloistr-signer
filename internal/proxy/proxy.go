// Package proxy implements NIP-46 client functionality for connecting to upstream signers.
// This enables signer chaining where this signer acts as a client to another signer.
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/bunker"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
)

const (
	KindNIP46Request  = 24133
	KindNIP46Response = 24133
)

// NIP46Request represents a NIP-46 JSON-RPC request
type NIP46Request struct {
	ID     string   `json:"id"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

// NIP46Response represents a NIP-46 JSON-RPC response
type NIP46Response struct {
	ID     string `json:"id"`
	Result string `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// pendingResponse tracks a response we're waiting for
type pendingResponse struct {
	respChan chan *NIP46Response
}

// UpstreamConnection represents a connection to an upstream signer
type UpstreamConnection struct {
	URI          *bunker.URI
	LocalPrivkey string // Our ephemeral private key for this connection
	LocalPubkey  string // Our ephemeral public key
	relay        *nostr.Relay
	pendingMu    sync.RWMutex
	pending      map[string]*pendingResponse // requestID -> pending response
	ctx          context.Context
	cancel       context.CancelFunc
	connected    atomic.Bool
	useNIP44     atomic.Bool // Whether upstream supports NIP-44
	onDisconnect func()      // Callback when connection is lost
}

// connectionParams stores parameters needed to reconnect
type connectionParams struct {
	bunkerURI    string
	localPrivkey string
	localPubkey  string
}

// connKey identifies a connection. The upstream grants access to the local key
// that asks, so a connection belongs to one proxy key and is never reused for
// another, even when both name the same upstream.
type connKey struct {
	local    string // the proxy key's own pubkey
	upstream string
}

func newConnKey(localPubkey, upstreamPubkey string) connKey {
	return connKey{local: strings.ToLower(localPubkey), upstream: strings.ToLower(upstreamPubkey)}
}

// Client manages connections to upstream signers
type Client struct {
	config      *config.Config
	connections map[connKey]*UpstreamConnection
	connParams  map[connKey]*connectionParams // for reconnection
	connMu      sync.RWMutex

	// Reconnection management
	ctx           context.Context
	cancel        context.CancelFunc
	reconnectOnce sync.Once
}

// NewClient creates a new proxy client
func NewClient(cfg *config.Config) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		config:      cfg,
		connections: make(map[connKey]*UpstreamConnection),
		connParams:  make(map[connKey]*connectionParams),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// Connect establishes a connection to an upstream signer using the provided local keypair.
// The local keypair should be persistent to maintain permissions across restarts.
func (c *Client) Connect(ctx context.Context, bunkerURI string, localPrivkey, localPubkey string) (*UpstreamConnection, error) {
	// Parse the bunker URI
	uri, err := bunker.Parse(bunkerURI)
	if err != nil {
		return nil, fmt.Errorf("failed to parse bunker URI: %w", err)
	}

	// Check if this proxy key already has a connection
	key := newConnKey(localPubkey, uri.SignerPubkey)
	c.connMu.RLock()
	existing, exists := c.connections[key]
	c.connMu.RUnlock()
	if exists && existing.connected.Load() {
		return existing, nil
	}

	if len(uri.Relays) == 0 {
		return nil, fmt.Errorf("bunker URI has no relays specified")
	}

	// Create connection context
	connCtx, cancel := context.WithCancel(ctx)

	conn := &UpstreamConnection{
		URI:          uri,
		LocalPrivkey: localPrivkey,
		LocalPubkey:  localPubkey,
		pending:      make(map[string]*pendingResponse),
		ctx:          connCtx,
		cancel:       cancel,
	}
	conn.useNIP44.Store(true) // Try NIP-44 first (modern standard)

	// Connect to the first available relay
	var lastErr error
	for _, relayURL := range uri.Relays {
		if err := relayaddr.Allowed(relayURL); err != nil {
			lastErr = err
			continue
		}
		relay, err := nostr.RelayConnect(connCtx, relayURL, relayaddr.RelayOptions(relayURL)...)
		if err != nil {
			lastErr = err
			slog.Warn("failed to connect to upstream relay", "relay", relayURL, "error", err)
			continue
		}
		conn.relay = relay
		break
	}

	if conn.relay == nil {
		cancel()
		return nil, fmt.Errorf("failed to connect to any upstream relay: %w", lastErr)
	}

	// Subscribe to responses from the upstream signer BEFORE sending any requests
	// This avoids race conditions where we send a request before the subscription is ready
	subReady := make(chan struct{})
	go conn.subscribeToResponses(subReady)

	// Wait for subscription to be established (with timeout)
	select {
	case <-subReady:
		// Subscription is ready
	case <-time.After(5 * time.Second):
		cancel()
		return nil, fmt.Errorf("timeout waiting for upstream subscription")
	case <-connCtx.Done():
		return nil, connCtx.Err()
	}

	conn.connected.Store(true)

	// Set cleanup callback for when connection is lost
	// Note: we only delete from connections map, not connParams (needed for reconnect)
	conn.onDisconnect = func() {
		c.connMu.Lock()
		if c.connections[key] == conn {
			delete(c.connections, key)
		}
		c.connMu.Unlock()
		slog.Info("upstream connection lost, will reconnect", "upstream", shorten.ID(uri.SignerPubkey))
	}

	// Store connection and params for reconnection
	c.connMu.Lock()
	c.connections[key] = conn
	c.connParams[key] = &connectionParams{
		bunkerURI:    bunkerURI,
		localPrivkey: localPrivkey,
		localPubkey:  localPubkey,
	}
	c.connMu.Unlock()

	// Start reconnection ticker on first connection
	c.reconnectOnce.Do(func() {
		go c.reconnectLoop()
	})

	slog.Info("connected to upstream signer",
		"signer", shorten.ID(uri.SignerPubkey),
		"relay", conn.relay.URL,
		"local_pubkey", shorten.ID(localPubkey),
	)

	// Send connect request if we have a secret
	if uri.Secret != "" {
		_, err := conn.SendRequest(connCtx, "connect", []string{localPubkey, uri.Secret})
		if err != nil {
			slog.Warn("failed to send connect request", "error", err)
			// Don't fail - some signers don't require connect
		}
	}

	return conn, nil
}

// GetConnection returns an existing connection or creates a new one.
// The local keypair should be persistent (from the proxy key) to maintain permissions.
func (c *Client) GetConnection(ctx context.Context, bunkerURI string, localPrivkey, localPubkey string) (*UpstreamConnection, error) {
	// Parse to get the upstream pubkey
	uri, err := bunker.Parse(bunkerURI)
	if err != nil {
		return nil, err
	}

	c.connMu.RLock()
	conn, exists := c.connections[newConnKey(localPubkey, uri.SignerPubkey)]
	c.connMu.RUnlock()

	if exists && conn.connected.Load() {
		return conn, nil
	}

	return c.Connect(ctx, bunkerURI, localPrivkey, localPubkey)
}

// Close closes all upstream connections and stops the reconnection loop
func (c *Client) Close() {
	// Stop reconnection loop
	if c.cancel != nil {
		c.cancel()
	}

	c.connMu.Lock()
	defer c.connMu.Unlock()

	for _, conn := range c.connections {
		conn.Close()
	}
	c.connections = make(map[connKey]*UpstreamConnection)
	c.connParams = make(map[connKey]*connectionParams)
}

// reconnectLoop periodically checks for disconnected upstream signers and reconnects
func (c *Client) reconnectLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.reconnectIfNeeded()
		}
	}
}

// reconnectIfNeeded attempts to reconnect any disconnected upstream signers
func (c *Client) reconnectIfNeeded() {
	c.connMu.RLock()
	// Find params for connections that are missing or disconnected
	var toReconnect []*connectionParams
	for key, params := range c.connParams {
		conn, exists := c.connections[key]
		if !exists || !conn.connected.Load() {
			toReconnect = append(toReconnect, params)
		}
	}
	c.connMu.RUnlock()

	// Reconnect outside the lock
	for _, params := range toReconnect {
		slog.Info("attempting to reconnect to upstream signer", "bunker_uri", shorten.To(params.bunkerURI, 40)+"...")
		_, err := c.Connect(c.ctx, params.bunkerURI, params.localPrivkey, params.localPubkey)
		if err != nil {
			slog.Warn("failed to reconnect to upstream signer", "error", err)
		}
	}
}

// subscribeToResponses listens for NIP-46 responses from the upstream signer
func (conn *UpstreamConnection) subscribeToResponses(ready chan<- struct{}) {
	filters := nostr.Filters{{
		Kinds:   []int{KindNIP46Response},
		Authors: []string{conn.URI.SignerPubkey},
		Tags:    nostr.TagMap{"p": []string{conn.LocalPubkey}},
	}}

	sub, err := conn.relay.Subscribe(conn.ctx, filters)
	if err != nil {
		slog.Error("failed to subscribe to upstream responses", "error", err)
		close(ready) // Signal ready even on error to avoid blocking
		return
	}

	// Signal that subscription is established
	close(ready)

	slog.Debug("subscription to upstream established",
		"upstream", shorten.ID(conn.URI.SignerPubkey),
		"local", shorten.ID(conn.LocalPubkey),
	)

	// Use for-range to detect channel closure when relay disconnects
	for event := range sub.Events {
		// Check context cancellation between events
		select {
		case <-conn.ctx.Done():
			sub.Unsub()
			return
		default:
		}
		conn.handleResponse(event)
	}

	// Channel closed - relay disconnected silently
	// Mark connection as disconnected so GetConnection will reconnect
	slog.Warn("upstream relay subscription closed, connection lost",
		"upstream", shorten.ID(conn.URI.SignerPubkey),
		"relay", conn.relay.URL,
	)
	conn.connected.Store(false)

	// Fail all pending requests immediately instead of letting them timeout
	conn.failPendingRequests("upstream connection lost")

	// Notify parent Client to clean up connection from map
	if conn.onDisconnect != nil {
		conn.onDisconnect()
	}
}

// failPendingRequests sends error responses to all waiting requests
func (conn *UpstreamConnection) failPendingRequests(reason string) {
	conn.pendingMu.Lock()
	defer conn.pendingMu.Unlock()

	for id, pending := range conn.pending {
		select {
		case pending.respChan <- &NIP46Response{ID: id, Error: reason}:
		default:
		}
	}
	// Clear the map
	conn.pending = make(map[string]*pendingResponse)
}

// handleResponse processes a response from the upstream signer
func (conn *UpstreamConnection) handleResponse(event *nostr.Event) {
	defer safe.Recover("handling an upstream response")
	// Try to decrypt the response
	var decrypted string
	var err error

	// Try NIP-44 first
	if conn.useNIP44.Load() {
		conversationKey, kerr := nip44.GenerateConversationKey(conn.URI.SignerPubkey, conn.LocalPrivkey)
		if kerr == nil {
			decrypted, err = safe.DecryptNIP44(event.Content, conversationKey)
		}
	}

	// Fall back to NIP-04 if NIP-44 failed
	if decrypted == "" || err != nil {
		sharedSecret, serr := nip04.ComputeSharedSecret(conn.URI.SignerPubkey, conn.LocalPrivkey)
		if serr != nil {
			slog.Error("failed to compute shared secret for upstream response", "error", serr)
			return
		}
		decrypted, err = safe.DecryptNIP04(event.Content, sharedSecret)
		if err != nil {
			slog.Error("failed to decrypt upstream response", "error", err)
			return
		}
		// Mark that upstream uses NIP-04
		conn.useNIP44.Store(false)
	}

	var response NIP46Response
	if err := json.Unmarshal([]byte(decrypted), &response); err != nil {
		slog.Error("failed to parse upstream response", "error", err)
		return
	}

	slog.Debug("received upstream response",
		"request_id", response.ID,
		"has_result", response.Result != "",
		"has_error", response.Error != "",
	)

	// Find and notify the waiting request
	conn.pendingMu.RLock()
	pending, exists := conn.pending[response.ID]
	conn.pendingMu.RUnlock()

	if exists {
		select {
		case pending.respChan <- &response:
		default:
			slog.Warn("response channel full", "request_id", response.ID)
		}
	} else {
		slog.Debug("no pending request for response", "request_id", response.ID)
	}
}

// SendRequest sends a NIP-46 request to the upstream signer and waits for a response
func (conn *UpstreamConnection) SendRequest(ctx context.Context, method string, params []string) (*NIP46Response, error) {
	timeout := 30 * time.Second // Default timeout

	// Generate a unique request ID
	requestID := generateRequestID()

	request := NIP46Request{
		ID:     requestID,
		Method: method,
		Params: params,
	}

	requestJSON, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// Encrypt the request
	var encrypted string
	if conn.useNIP44.Load() {
		conversationKey, err := nip44.GenerateConversationKey(conn.URI.SignerPubkey, conn.LocalPrivkey)
		if err != nil {
			return nil, fmt.Errorf("failed to generate conversation key: %w", err)
		}
		encrypted, err = nip44.Encrypt(string(requestJSON), conversationKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt request: %w", err)
		}
	} else {
		sharedSecret, err := nip04.ComputeSharedSecret(conn.URI.SignerPubkey, conn.LocalPrivkey)
		if err != nil {
			return nil, fmt.Errorf("failed to compute shared secret: %w", err)
		}
		encrypted, err = nip04.Encrypt(string(requestJSON), sharedSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt request: %w", err)
		}
	}

	// Create the request event
	event := nostr.Event{
		Kind:      KindNIP46Request,
		Content:   encrypted,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      nostr.Tags{{"p", conn.URI.SignerPubkey}},
		PubKey:    conn.LocalPubkey,
	}

	if err := event.Sign(conn.LocalPrivkey); err != nil {
		return nil, fmt.Errorf("failed to sign request: %w", err)
	}

	// Register pending response
	pending := &pendingResponse{
		respChan: make(chan *NIP46Response, 1),
	}

	conn.pendingMu.Lock()
	conn.pending[requestID] = pending
	conn.pendingMu.Unlock()

	defer func() {
		conn.pendingMu.Lock()
		delete(conn.pending, requestID)
		conn.pendingMu.Unlock()
	}()

	// Publish the request
	if err := conn.relay.Publish(ctx, event); err != nil {
		return nil, fmt.Errorf("failed to publish request: %w", err)
	}

	slog.Info("sent request to upstream",
		"method", method,
		"request_id", requestID,
		"upstream", shorten.ID(conn.URI.SignerPubkey),
	)

	// Wait for response
	select {
	case response := <-pending.respChan:
		if response.Error != "" {
			return nil, fmt.Errorf("upstream error: %s", response.Error)
		}
		return response, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("upstream request timeout after %v", timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SignEvent sends a sign_event request to the upstream signer
func (conn *UpstreamConnection) SignEvent(ctx context.Context, eventJSON string) (string, error) {
	response, err := conn.SendRequest(ctx, "sign_event", []string{eventJSON})
	if err != nil {
		return "", err
	}
	return response.Result, nil
}

// Encrypt sends an encryption request to the upstream signer (NIP-04 or NIP-44)
func (conn *UpstreamConnection) Encrypt(ctx context.Context, method, thirdPartyPubkey, plaintext string) (string, error) {
	response, err := conn.SendRequest(ctx, method, []string{thirdPartyPubkey, plaintext})
	if err != nil {
		return "", err
	}
	return response.Result, nil
}

// Decrypt sends a decryption request to the upstream signer (NIP-04 or NIP-44)
func (conn *UpstreamConnection) Decrypt(ctx context.Context, method, thirdPartyPubkey, ciphertext string) (string, error) {
	response, err := conn.SendRequest(ctx, method, []string{thirdPartyPubkey, ciphertext})
	if err != nil {
		return "", err
	}
	return response.Result, nil
}

// GetPublicKey gets the public key from the upstream signer
func (conn *UpstreamConnection) GetPublicKey(ctx context.Context) (string, error) {
	response, err := conn.SendRequest(ctx, "get_public_key", nil)
	if err != nil {
		return "", err
	}
	return response.Result, nil
}

// Close closes the connection to the upstream signer
func (conn *UpstreamConnection) Close() {
	conn.connected.Store(false)
	conn.failPendingRequests("connection closed")
	if conn.cancel != nil {
		conn.cancel()
	}
	if conn.relay != nil {
		conn.relay.Close()
	}
}

// generateRequestID generates a random request ID
func generateRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
