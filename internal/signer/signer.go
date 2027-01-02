package signer

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"git.aegis-hq.xyz/coldforge/cloistr-common/relayprefs"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/audit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/bunker"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/claim"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/discovery"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	relay "git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/proxy"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

const (
	KindNIP46Request  = 24133
	KindNIP46Response = 24133 // Same kind, differentiated by tags
)

// normalizePubkey converts a compressed pubkey (33 bytes with 02/03 prefix) to x-only format (32 bytes)
// NIP-44 requires x-only pubkeys, but some clients send compressed SEC1 format
func normalizePubkey(pubkey string) string {
	// If it's 66 chars (33 bytes hex) and starts with 02 or 03, strip the prefix
	if len(pubkey) == 66 && (pubkey[:2] == "02" || pubkey[:2] == "03") {
		return pubkey[2:]
	}
	return pubkey
}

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

// pendingRequestContext stores the context needed to process a request after authorization
type pendingRequestContext struct {
	targetPubkey string
	privateKey   string
	clientPubkey string
	sourceRelay  string // The relay the request came from (for targeted responses)
	request      *NIP46Request
	perm         *storage.Permission
	resultChan   chan authResult
}

// authResult contains the result of an authorization decision
type authResult struct {
	approved bool
	perm     *storage.Permission // Permission to use (may be from token redemption)
}

// Signer handles NIP-46 remote signing requests
type Signer struct {
	config                 *config.Config
	storage                storage.Storage
	relayClient            *relay.Client
	keyRelayManager        *relay.KeyRelayManager // Per-key relay connections for scalability
	encryptor              *crypto.Encryptor
	auditLogger            audit.Logger                      // Audit logging for compliance and security
	proxyClient            *proxy.Client                     // Client for upstream signer connections
	relaySelector          *discovery.Selector               // Relay selection with optional discovery
	relayPrefs             *relayprefs.Client                // Relay preferences for user data delivery
	frostCoordinator       *frost.Coordinator                // FROST threshold signing coordinator (Phase 13)
	frostUserSigner        *frost.UserSignerCoordinator      // FROST 2-of-N user-cosigner coordinator (P4)
	cosignListenerRegistry sync.Map                          // user_id (string) → cosign listener ephemeral pubkey (string), P4e
	servicePubkey          string                            // the SERVICE's own identity, for messages the service authors
	servicePriv            string                            // never a user's custody key -- see SetServiceKey
	keys                   map[string]string                 // pubkey -> private key (hex)
	keysLock               sync.RWMutex                      // Protects keys map for concurrent access
	keyRestorer            KeyRestorer                       // stay signed in: restores a locked user-held key from a session seal (guarded by keysLock)
	keyRelays              map[string][]string               // pubkey -> configured relays (from storage)
	proxyKeys              map[string]string                 // pubkey -> bunker URI (for proxy keys)
	frostKeys              map[string]string                 // pubkey -> frost key ID (for FROST keys)
	grantUses              sync.Map                          // key + client -> when its last use was written
	pendingCtx             map[string]*pendingRequestContext // requestID -> context
	pendingCtxLock         sync.RWMutex
	seenEvents             map[string]time.Time // event ID -> first seen time (per-replica dedup across relays)
	seenEventsLock         sync.RWMutex
	claimer                *claim.Claimer  // cross-replica request-claim coordination (nil = disabled/single-replica)
	ctx                    context.Context // Main context for subscription management
	cancel                 context.CancelFunc
	subCancels             map[string]context.CancelFunc // Per-key subscription cancel functions (pubkey -> cancel)
	subLock                sync.Mutex                    // Protects subscription refresh

	// Readiness, see IsReady. pendingSubs holds the keys whose subscription was
	// started but that no relay has confirmed yet.
	startedAt       time.Time
	startupLoadDone atomic.Bool
	ready           atomic.Bool // latched: once ready, later sign-ins never undo it
	pendingSubsMu   sync.Mutex
	pendingSubs     map[string]struct{}

	// Shutdown, see Stop: stopping refuses new requests, inFlight counts those
	// taken and not finished.
	stopping atomic.Bool
	inFlight atomic.Int64
}

// frostEncryptorAdapter wraps crypto.Encryptor to implement frost.Encryptor
type frostEncryptorAdapter struct {
	enc *crypto.Encryptor
}

func (a *frostEncryptorAdapter) Encrypt(plaintext []byte) ([]byte, error) {
	return a.enc.EncryptBytes(plaintext)
}

func (a *frostEncryptorAdapter) Decrypt(ciphertext []byte) ([]byte, error) {
	return a.enc.DecryptBytes(ciphertext)
}

// New creates a new NIP-46 signer
func New(cfg *config.Config, store storage.Storage, relayClient *relay.Client, encryptor *crypto.Encryptor, relaySelector *discovery.Selector, relayPrefs *relayprefs.Client, auditLogger audit.Logger) *Signer {
	// Create FROST coordinator if encryptor is available
	var frostCoord *frost.Coordinator
	if encryptor != nil {
		adapter := &frostEncryptorAdapter{enc: encryptor}
		frostCoord = frost.NewCoordinator(store, adapter)
	}

	return &Signer{
		config:           cfg,
		storage:          store,
		relayClient:      relayClient,
		keyRelayManager:  relay.NewKeyRelayManager(cfg.Relays, cfg.RelayPublicMappings),
		encryptor:        encryptor,
		auditLogger:      auditLogger,
		proxyClient:      proxy.NewClient(cfg),
		relaySelector:    relaySelector,
		relayPrefs:       relayPrefs,
		frostCoordinator: frostCoord,
		frostUserSigner:  frost.NewUserSignerCoordinator(),
		keys:             make(map[string]string),
		keyRelays:        make(map[string][]string),
		proxyKeys:        make(map[string]string),
		frostKeys:        make(map[string]string),
		pendingCtx:       make(map[string]*pendingRequestContext),
		seenEvents:       make(map[string]time.Time),
		subCancels:       make(map[string]context.CancelFunc),
	}
}

// SetClaimer installs the cross-replica request-claim coordinator. A nil claimer
// (no CACHE_URL configured) disables coordination: every replica processes each
// request, which is correct for a single replica.
func (s *Signer) SetClaimer(c *claim.Claimer) {
	s.claimer = c
}

// isPubkey reports whether s has the form every stored pubkey should have: 32
// bytes of lowercase hex.
func isPubkey(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Start begins listening for NIP-46 requests
func (s *Signer) Start(ctx context.Context) error {
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.startedAt = time.Now()

	// Connect to relays
	if err := s.relayClient.Connect(s.ctx); err != nil {
		return fmt.Errorf("failed to connect to relays: %w", err)
	}

	// Load keys from storage (all keys for internal signer operations)
	keys, err := s.storage.ListAllKeys(s.ctx)
	if err != nil {
		return fmt.Errorf("failed to load keys: %w", err)
	}

	// Load any existing keys into runtime map
	// Note: Only locally-encrypted keys are loaded at startup
	// Vault-encrypted keys require user login to decrypt
	s.keysLock.Lock()
	vaultKeyCount := 0
	for _, key := range keys {
		if !isPubkey(key.Pubkey) {
			slog.Error("key skipped: its stored pubkey is malformed", "key_id", key.ID)
			continue
		}
		// Store per-key relay configuration and proxy metadata FIRST. This must happen
		// even for Vault-encrypted keys, whose private material is not available until
		// the user logs in: previously the vault `continue` below skipped these
		// assignments, so a vault key registered at login had no relay config and
		// silently fell back to the default relay set.
		if len(key.Relays) > 0 {
			s.keyRelays[key.Pubkey] = key.Relays
		}
		if key.IsProxy() {
			s.proxyKeys[key.Pubkey] = key.BunkerURI
		}

		// Decrypt the local private key if needed (both local and proxy keys have this)
		privateKey := key.EncryptedNsec
		if privateKey != "" {
			// Skip user-held keys at startup (Vault transit, or a passphrase-derived
			// KEK). The server cannot decrypt these on its own by design; they are
			// loaded when the user logs in, and warmed there (see warmKeyRelayClient).
			// This MUST cover every user-held method: an unskipped ciphertext would
			// fall through the "enc:" check below and be stored verbatim as if it were
			// the private key.
			if method := crypto.DetectEncryptionMethod(privateKey); method.UserHeld() {
				vaultKeyCount++
				slog.Debug("skipping user-held key at startup",
					"pubkey", shorten.ID(key.Pubkey), "method", string(method))
				continue
			}
			decrypted, err := s.serverHeldKey(privateKey)
			if err != nil {
				slog.Error("key not loaded", "pubkey", shorten.ID(key.Pubkey), "error", err)
				continue
			}
			s.keys[key.Pubkey] = decrypted
		}

		// Relay config + proxy registration already handled above (hoisted so Vault
		// keys are not skipped). Only the load-confirmation log belongs here, since it
		// applies to keys whose private material actually made it into the runtime map.
		if key.IsProxy() {
			slog.Info("loaded proxy key", "pubkey", shorten.ID(key.Pubkey), "upstream", shorten.ID(key.UpstreamPubkey))
		}
	}
	s.keysLock.Unlock()

	if len(keys) == 0 {
		slog.Warn("no keys configured yet, will subscribe once keys are added via API")
	} else {
		loadedCount := len(keys) - vaultKeyCount
		slog.Info("loaded keys from storage",
			"total", len(keys),
			"loaded", loadedCount,
			"vault_pending", vaultKeyCount,
		)
		if vaultKeyCount > 0 {
			slog.Info("vault-encrypted keys will be loaded when users log in", "count", vaultKeyCount)
		}
	}
	metrics.SetKeysManaged(len(keys))

	// Load FROST keys from storage
	frostKeys, err := s.storage.ListFrostKeys(s.ctx)
	if err != nil {
		slog.Error("failed to load FROST keys", "error", err)
	} else {
		s.keysLock.Lock()
		for _, fk := range frostKeys {
			if !isPubkey(fk.Pubkey) {
				slog.Error("FROST key skipped: its stored pubkey is malformed", "key_id", fk.ID)
				continue
			}
			s.frostKeys[fk.Pubkey] = fk.ID
			slog.Info("loaded FROST key", "pubkey", shorten.ID(fk.Pubkey), "threshold", fk.Threshold, "total", fk.TotalShares)
		}
		s.keysLock.Unlock()
		if len(frostKeys) > 0 {
			slog.Info("loaded FROST keys from storage", "count", len(frostKeys))
		}
	}

	// Pre-warm per-key relay clients in background
	// This establishes connections before the first request, avoiding timeout on first connect
	go s.prewarmKeyRelayClients()

	// Start subscription with #p filter for our keys
	s.refreshSubscription()

	return nil
}

// prewarmKeyRelayClients establishes per-key relay connections for all loaded keys.
// This runs in the background so startup isn't blocked.
func (s *Signer) prewarmKeyRelayClients() {
	s.keysLock.RLock()
	keysToWarm := make(map[string]string)
	for pubkey, privateKey := range s.keys {
		keysToWarm[pubkey] = privateKey
	}
	keyRelaysCopy := make(map[string][]string)
	for pubkey, relays := range s.keyRelays {
		keyRelaysCopy[pubkey] = relays
	}
	s.keysLock.RUnlock()

	for pubkey, privateKey := range keysToWarm {
		relays := keyRelaysCopy[pubkey]
		slog.Info("pre-warming relay client", "pubkey", shorten.ID(pubkey))
		s.keyRelayManager.GetClient(s.ctx, pubkey, privateKey, relays)
	}
	slog.Info("finished pre-warming relay clients", "count", len(keysToWarm))
}

// refreshSubscription updates per-key relay subscriptions.
// Each key gets its own authenticated subscription to support HAVEN inbox access.
// Call this when keys are added or removed.
func (s *Signer) refreshSubscription() {
	s.subLock.Lock()
	defer s.subLock.Unlock()

	// If Start() hasn't been called yet, skip subscription refresh
	if s.ctx == nil {
		return
	}

	// Get current pubkeys and their private keys (regular keys + FROST keys)
	s.keysLock.RLock()
	currentKeys := make(map[string]string) // pubkey -> privateKey
	keyRelaysCopy := make(map[string][]string)
	for pubkey, privateKey := range s.keys {
		currentKeys[pubkey] = privateKey
	}
	for pubkey, relays := range s.keyRelays {
		keyRelaysCopy[pubkey] = relays
	}
	// FROST keys don't have private keys here, they use the coordinator
	frostPubkeys := make(map[string]bool)
	for pubkey := range s.frostKeys {
		frostPubkeys[pubkey] = true
	}
	s.keysLock.RUnlock()

	// Cancel subscriptions for keys that were removed
	for pubkey, cancel := range s.subCancels {
		_, hasRegular := currentKeys[pubkey]
		_, hasFrost := frostPubkeys[pubkey]
		if !hasRegular && !hasFrost {
			slog.Info("canceling subscription for removed key", "pubkey", shorten.ID(pubkey))
			cancel()
			delete(s.subCancels, pubkey)
			s.subscriptionSettled(pubkey)
		}
	}

	if len(currentKeys) == 0 && len(frostPubkeys) == 0 {
		slog.Info("no keys to subscribe for, waiting for keys to be added")
		return
	}

	// Start subscriptions for regular keys that don't have one yet
	for pubkey, privateKey := range currentKeys {
		if _, exists := s.subCancels[pubkey]; exists {
			continue // Already has subscription
		}

		// Create per-key subscription context
		subCtx, cancel := context.WithCancel(s.ctx)
		s.subCancels[pubkey] = cancel
		s.subscriptionPending(pubkey)

		// Get or create per-key relay client. Its connections open in the
		// background, paced to stay under the relays' per-IP connection
		// limits, so this loop (which holds subLock) never waits on a
		// handshake; the subscription starts once the initial connect is done.
		relays := keyRelaysCopy[pubkey]
		keyClient := s.keyRelayManager.GetClient(s.ctx, pubkey, privateKey, relays)

		// Create filter for just this key's pubkey. No Since: it would also drop
		// live requests from a client whose clock runs slow. Requests a relay
		// replays from storage are age-checked in the relay client instead.
		filters := nostr.Filters{{
			Kinds: []int{KindNIP46Request},
			Tags:  nostr.TagMap{"p": []string{pubkey}},
		}}

		// Subscribe with authentication (required for HAVEN inbox access)
		go func(pubkey string) {
			keyClient.WaitReady(subCtx)
			if subCtx.Err() != nil {
				return
			}
			slog.Info("starting per-key authenticated subscription", "pubkey", shorten.ID(pubkey), "relays", len(keyClient.GetConnectedRelays()))
			subscribed := keyClient.SubscribeWithAuth(subCtx, filters, s.handleEventWithRelay)
			select {
			case <-subscribed:
				s.subscriptionSettled(pubkey)
			case <-subCtx.Done():
			}
		}(pubkey)
	}

	// For FROST keys, we still need to receive events but don't have the private key here
	// Use the main relay client for FROST keys (they may not need auth if on different relays)
	// TODO: FROST keys may need a different approach for HAVEN-enabled relays
	for pubkey := range frostPubkeys {
		if _, exists := s.subCancels[pubkey]; exists {
			continue // Already has subscription
		}
		if _, hasRegular := currentKeys[pubkey]; hasRegular {
			continue // Handled by regular key subscription above
		}

		// Create subscription context
		subCtx, cancel := context.WithCancel(s.ctx)
		s.subCancels[pubkey] = cancel

		filters := nostr.Filters{{
			Kinds: []int{KindNIP46Request},
			Tags:  nostr.TagMap{"p": []string{pubkey}},
		}}

		slog.Info("starting FROST key subscription (unauthenticated)", "pubkey", shorten.ID(pubkey))

		// FROST keys use main relay client (may not work on HAVEN relays without auth)
		go s.relayClient.SubscribeWithRelayInfoReconnect(subCtx, filters, s.handleEventWithRelay)
	}

	slog.Info("subscription refresh complete", "regular_keys", len(currentKeys), "frost_keys", len(frostPubkeys))
}

// RefreshSubscription is the public method to trigger subscription refresh.
// Call this after adding or removing keys via the API.
func (s *Signer) RefreshSubscription() {
	s.refreshSubscription()
}

// Stop stops the signer
//
// Requests already taken are finished first, for at most stopFinishTimeout: their
// claim keeps every other replica from answering them. New ones are not taken.
func (s *Signer) Stop() {
	s.stopping.Store(true)

	// Cancel all per-key subscriptions; the connections stay up for the answers
	s.subLock.Lock()
	for pubkey, cancel := range s.subCancels {
		cancel()
		delete(s.subCancels, pubkey)
	}
	s.subLock.Unlock()

	unfinished := func() int64 { return max(s.inFlight.Load(), s.claimer.Unfinished()) }
	for end := time.Now().Add(stopFinishTimeout); unfinished() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			slog.Warn("stopping with requests unfinished", "count", unfinished())
			break
		}
	}

	// Cancel main context (also cancels any remaining child contexts)
	if s.cancel != nil {
		s.cancel()
	}
	s.relayClient.Disconnect()
}

// AuditLogger returns the audit logger for querying audit logs
func (s *Signer) AuditLogger() audit.Logger {
	return s.auditLogger
}

// GetRelaysForBunker returns the relays to include in a bunker:// URI for a key.
// Uses the discovery-aware relay selector if available, otherwise falls back to
// key-specific relays or global config.
// Internal relay URLs are mapped to public URLs for bunker URIs.
func (s *Signer) GetRelaysForBunker(ctx context.Context, key *storage.Key) []string {
	var relays []string

	// If we have a relay selector, use it
	if s.relaySelector != nil {
		input := discovery.SelectionInput{
			KeyRelays:     key.Relays,
			Mode:          discovery.RelayMode(key.RelayMode),
			DiscoveryHint: key.Pubkey, // Use the signing key's pubkey for discovery
		}
		relays = s.relaySelector.SelectRelays(ctx, input)
	} else {
		// Fallback: use key relays if set, otherwise global config
		if len(key.Relays) > 0 {
			relays = key.Relays
		} else {
			relays = s.config.Relays
		}
	}

	// Map internal URLs to public URLs for bunker URIs
	// Key-specific and discovery relays pass through unchanged (not in mapping)
	return s.config.MapRelaysToPublic(relays)
}

// RegisterKey registers a key for signing (runtime, not persisted)
// Also refreshes the relay subscription to include the new key.
func (s *Signer) RegisterKey(pubkey, privateKeyHex string) {
	s.keysLock.Lock()
	s.keys[pubkey] = privateKeyHex
	s.keysLock.Unlock()
	s.refreshSubscription()
	s.warmKeyRelayClient(pubkey, privateKeyHex)
}

// warmKeyRelayClient establishes this key's authenticated relay connection ahead of
// its first use, so the connect + NIP-42 AUTH round-trip is not paid inline on the
// user's first signing request.
//
// This is the login-time counterpart to UnregisterKey's RemoveClient: setup and
// teardown are now symmetric. It matters most for Vault-encrypted keys, which cannot
// be warmed at boot at all — their private material only exists after the user
// authenticates, so login is the only point at which warming is possible.
//
// Warming a connection does NOT extend private-key residency: the key is already in
// the runtime map for the session either way, and is evicted by UnregisterKey on
// logout. Runs in the background so login is never blocked on a relay handshake.
func (s *Signer) warmKeyRelayClient(pubkey, privateKeyHex string) {
	if s.ctx == nil || s.keyRelayManager == nil || privateKeyHex == "" {
		return
	}

	s.keysLock.RLock()
	relays := s.keyRelays[pubkey]
	s.keysLock.RUnlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("panic while warming relay client", "pubkey", shorten.ID(pubkey), "panic", r)
			}
		}()
		slog.Debug("warming relay client on key registration", "pubkey", shorten.ID(pubkey))
		s.keyRelayManager.GetClient(s.ctx, pubkey, privateKeyHex, relays)
	}()
}

// RegisterProxyKey registers a proxy key that forwards to an upstream signer (runtime, not persisted)
// Also refreshes the relay subscription to include the new key.
func (s *Signer) RegisterProxyKey(pubkey, privateKeyHex, bunkerURI string) {
	s.keysLock.Lock()
	s.keys[pubkey] = privateKeyHex
	s.proxyKeys[pubkey] = bunkerURI
	s.keysLock.Unlock()
	s.refreshSubscription()
	s.warmKeyRelayClient(pubkey, privateKeyHex)
}

// UnregisterKey removes a key from the signer (runtime only).
// Also refreshes the relay subscription to remove the key.
func (s *Signer) UnregisterKey(pubkey string) {
	s.keysLock.Lock()
	delete(s.keys, pubkey)
	delete(s.proxyKeys, pubkey)
	delete(s.keyRelays, pubkey)
	delete(s.frostKeys, pubkey)
	s.keysLock.Unlock()
	s.keyRelayManager.RemoveClient(pubkey)
	s.refreshSubscription()
}

// evictIfKeyDeleted drops a key from memory when it no longer exists in
// storage: its account was deleted, possibly on another replica, while this
// replica still held it. Checked only when a request finds no grant, so the
// normal path pays nothing extra. Returns true if it evicted.
func (s *Signer) evictIfKeyDeleted(ctx context.Context, pubkey string) bool {
	if !s.IsKeyLoaded(pubkey) {
		return false
	}
	if _, err := s.storage.GetKeyByPubkey(ctx, pubkey); !errors.Is(err, storage.ErrKeyNotFound) {
		return false
	}
	s.UnregisterKey(pubkey)
	slog.Info("evicted a key whose account no longer exists", "pubkey", shorten.ID(pubkey))
	return true
}

// The key maps change on every sign-in and sign-out, so each read takes keysLock.
// Do not call these while holding it.

// proxyURI returns the bunker URI of a proxy key.
func (s *Signer) proxyURI(pubkey string) (string, bool) {
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	uri, ok := s.proxyKeys[pubkey]
	return uri, ok
}

// relaysFor returns a copy of the relays configured for a key.
func (s *Signer) relaysFor(pubkey string) []string {
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	return slices.Clone(s.keyRelays[pubkey])
}

func (s *Signer) loadedKeyCount() int {
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	return len(s.keys)
}

// IsKeyLoaded reports whether the given signing key's private material is
// currently in the runtime map. Vault-encrypted keys are NOT loaded at startup
// and are wiped on pod restart, so a cookie-SSO nostrconnect (no fresh password
// login) can hit a key that isn't loaded — callers use this to trigger an
// on-demand load before signing.
func (s *Signer) IsKeyLoaded(pubkey string) bool {
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	_, ok := s.keys[pubkey]
	return ok
}

// LoadedKeyPubkeys lists the pubkeys whose private material is in the runtime
// map (pubkeys only; used to publish key locations for cross-replica routing).
func (s *Signer) LoadedKeyPubkeys() []string {
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	out := make([]string, 0, len(s.keys))
	for pk := range s.keys {
		out = append(out, pk)
	}
	return out
}

// RegisterFrostKey registers a FROST threshold signing key (runtime, not persisted).
// Also refreshes the relay subscription to include the new key.
func (s *Signer) RegisterFrostKey(pubkey, frostKeyID string) {
	s.keysLock.Lock()
	s.frostKeys[pubkey] = frostKeyID
	s.keysLock.Unlock()
	s.refreshSubscription()
}

// UnregisterFrostKey removes a FROST key from the signer (runtime only).
// Also refreshes the relay subscription to remove the key.
func (s *Signer) UnregisterFrostKey(pubkey string) {
	s.keysLock.Lock()
	delete(s.frostKeys, pubkey)
	s.keysLock.Unlock()
	s.refreshSubscription()
}

// nip40Expired reports whether tags carry a NIP-40 "expiration" tag naming a
// unix timestamp in the past.
func nip40Expired(tags nostr.Tags) (bool, string) {
	for _, tag := range tags {
		if len(tag) >= 2 && tag[0] == "expiration" {
			secs, err := strconv.ParseInt(tag[1], 10, 64)
			if err != nil {
				continue
			}
			if time.Unix(secs, 0).Before(time.Now()) {
				return true, tag[1]
			}
		}
	}
	return false, ""
}

// handleEventWithRelay wraps event handling with source relay tracking for targeted responses
func (s *Signer) handleEventWithRelay(event *nostr.Event, sourceRelay string) {
	defer safe.Recover("receiving a NIP-46 event")
	if event.Kind != KindNIP46Request {
		return
	}

	// Size first: everything after this (hashing the ID, dedup, claim, decrypt,
	// parse) costs in proportion to the request.
	if len(event.Tags) > maxRequestTags {
		slog.Warn("event dropped: too many tags", "tags", len(event.Tags), "limit", maxRequestTags,
			"from", shorten.ID(event.PubKey), "relay_host", sourceRelay)
		return
	}
	if size := requestSize(event); size > maxRequestBytes {
		slog.Warn("event dropped: request too large", "bytes", size, "limit", maxRequestBytes,
			"from", shorten.ID(event.PubKey), "relay_host", sourceRelay)
		return
	}

	// Duplicates and claims go by the ID, so it must belong to the content.
	if !event.CheckID() {
		slog.Warn("event dropped: its ID does not match its content", "relay_host", sourceRelay)
		return
	}

	// A request past its own NIP-40 expiration is never answered.
	if expired, exp := nip40Expired(event.Tags); expired {
		slog.Info("expired NIP-46 request skipped", "event_id", event.ID, "expiration", exp, "relay_host", sourceRelay)
		return
	}

	// Deduplicate events - same event may arrive from multiple relays
	// We only want to process it once (from the first relay that delivers it)
	s.seenEventsLock.Lock()
	if _, seen := s.seenEvents[event.ID]; seen {
		s.seenEventsLock.Unlock()
		slog.Debug("skipping duplicate event", "event_id", event.ID, "relay_host", sourceRelay)
		return
	}
	s.seenEvents[event.ID] = time.Now()
	// Cleanup old entries (keep last 5 minutes)
	for id, t := range s.seenEvents {
		if time.Since(t) > 5*time.Minute {
			delete(s.seenEvents, id)
		}
	}
	s.seenEventsLock.Unlock()

	// Lock keys for reading during event handling
	s.keysLock.RLock()

	// Ignore events authored by our own keys (these are responses, not requests)
	// This prevents the signer from trying to process its own responses
	// when using same-instance proxy keys
	if _, isOurKey := s.keys[event.PubKey]; isOurKey {
		s.keysLock.RUnlock()
		slog.Debug("ignoring event from our own key", "event_id", event.ID, "author", shorten.ID(event.PubKey))
		return
	}

	// Find which of our keys this is addressed to
	targetPubkey := ""
	for _, tag := range event.Tags {
		if len(tag) >= 2 && tag[0] == "p" {
			if _, exists := s.keys[tag[1]]; exists {
				targetPubkey = tag[1]
				break
			}
		}
	}

	if targetPubkey == "" {
		s.keysLock.RUnlock()
		slog.Debug("event not addressed to any of our keys", "event_id", event.ID)
		return
	}

	privateKey := s.keys[targetPubkey]
	s.keysLock.RUnlock()

	// Cross-replica coordination: every replica's per-key subscription receives
	// this request, so without it each would sign and publish its own response
	// and the client would log duplicate "no matching pending request id".
	// Coordinate runs the work on exactly one replica, and — if that replica dies
	// mid-request — a watching replica takes over so the request still gets
	// answered instead of the client timing out. Fail-open (nil claimer or Redis
	// error runs it here): a duplicate response is benign, a dropped one is not.
	//
	// Coordinate never blocks when we lose: relay events are dispatched
	// synchronously on the subscription read loop, so blocking here would stall
	// every subsequent event on this relay.
	//
	// Counted before looking at stopping, so Stop either sees this request or
	// this request sees Stop, and leaves the claim to another replica.
	s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	if s.stopping.Load() {
		return
	}
	s.claimer.CoordinateAsync(context.Background(), event.ID, func() <-chan struct{} {
		return s.decryptAndDispatch(event, targetPubkey, privateKey, sourceRelay)
	})
}

// decryptAndDispatch decrypts a claimed NIP-46 request and handles it. It is
// invoked by the claim coordinator either inline on the owning replica or, on
// takeover, from that replica's watcher goroutine — so it must not depend on
// the caller's goroutine or on request-scoped state. The channel it returns
// closes when the request is finished; nil means there is nothing left to do.
func (s *Signer) decryptAndDispatch(event *nostr.Event, targetPubkey, privateKey, sourceRelay string) <-chan struct{} {
	defer safe.Recover("decrypting a NIP-46 request")
	clientPubkey := event.PubKey
	requestStart := time.Now()

	// The lines of one request name neither account, app nor method: a person's
	// private message is an encryption and a signature, and its time is theirs.
	slog.Info("received NIP-46 request",
		"event_id", event.ID,
		"relay_host", sourceRelay,
		"event_created", time.Unix(int64(event.CreatedAt), 0).Format(time.RFC3339),
		"latency_ms", time.Since(time.Unix(int64(event.CreatedAt), 0)).Milliseconds(),
	)

	// Try NIP-44 decryption first (newer standard), fall back to NIP-04
	var decrypted string
	var useNIP44 bool
	var nip44Err, nip04Err error

	// Try NIP-44 first (normalize pubkey in case it has 02/03 prefix)
	normalizedClientPubkey := normalizePubkey(clientPubkey)
	conversationKey, err := nip44.GenerateConversationKey(normalizedClientPubkey, privateKey)
	if err != nil {
		nip44Err = fmt.Errorf("conversation key: %w", err)
	} else {
		decrypted, nip44Err = safe.DecryptNIP44(event.Content, conversationKey)
		if nip44Err == nil {
			useNIP44 = true
		}
	}

	// Fall back to NIP-04 if NIP-44 failed
	if !useNIP44 {
		slog.Debug("NIP-44 decryption failed, trying NIP-04", "nip44_error", nip44Err)
		sharedSecret, err := nip04.ComputeSharedSecret(clientPubkey, privateKey)
		if err != nil {
			slog.Error("failed to compute shared secret", "error", err)
			return nil
		}
		decrypted, nip04Err = safe.DecryptNIP04(event.Content, sharedSecret)
		if nip04Err != nil {
			slog.Error("failed to decrypt request",
				"nip44_error", nip44Err,
				"nip04_error", nip04Err,
			)
			return nil
		}
	}

	var request NIP46Request
	if err := json.Unmarshal([]byte(decrypted), &request); err != nil {
		slog.Error("failed to parse request", "error", err, "event_id", event.ID)
		return nil
	}

	decryptDuration := time.Since(requestStart)
	slog.Info("processing request",
		"request_id", shorten.To(request.ID, 8),
		"event_id", event.ID,
		"decrypt_ms", decryptDuration.Milliseconds(),
	)

	// Check permissions
	ctx := context.Background()
	perm, err := s.grantFor(ctx, targetPubkey, clientPubkey)
	if perm == nil && s.evictIfKeyDeleted(ctx, targetPubkey) {
		// The account was deleted (on this or another replica): its grants
		// are gone and so is the key. Nothing to answer.
		return nil
	}

	// Handle request in a goroutine to avoid blocking the event loop
	// This is especially important for authorization callbacks which may take time
	finished := make(chan struct{})
	s.inFlight.Add(1)
	go func() {
		defer s.inFlight.Add(-1)
		defer close(finished)
		s.processRequest(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, &request, perm, err, useNIP44, requestStart)
	}()
	return finished
}

// processRequest handles a NIP-46 request, potentially waiting for authorization
func (s *Signer) processRequest(ctx context.Context, targetPubkey, privateKey, clientPubkey, sourceRelay string, request *NIP46Request, perm *storage.Permission, permErr error, useNIP44 bool, requestStart time.Time) {
	defer safe.Recover("answering a NIP-46 request")
	// Log timing at the end
	defer func() {
		slog.Info("request completed",
			"request_id", shorten.To(request.ID, 8),
			"total_ms", time.Since(requestStart).Milliseconds(),
		)
	}()

	// If we have a valid permission
	if permErr == nil {
		// Check if method is allowed
		if !s.isMethodAllowed(perm, request.Method) {
			slog.Warn("method not allowed", "client", shorten.ID(clientPubkey))
			s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, "method not allowed", useNIP44)
			return
		}

		// Check if this permission requires approval (hybrid mode)
		if s.shouldRequireApproval(ctx, targetPubkey, perm) {
			slog.Info("permission requires approval", "client", shorten.ID(clientPubkey))
			s.handlePendingApproval(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request, perm, useNIP44)
			return
		}

		// Handle the request
		result, err := s.handleRequest(ctx, targetPubkey, privateKey, clientPubkey, request, perm)
		if err != nil {
			slog.Error("request handling failed", "error", err)
			s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, proxy.ClientText(err), useNIP44)
			return
		}

		// Update last used timestamp (async, don't block on this)
		go func() {
			defer safe.Recover("recording when a grant was used")
			if err := s.recordGrantUse(ctx, targetPubkey, clientPubkey); err != nil {
				slog.Debug("failed to update last used timestamp", "error", err)
			}
		}()

		s.sendResult(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, result, useNIP44)
		return
	}

	// AN EXPIRED GRANT IS A REFUSAL, NEVER A FALL-THROUGH, and the difference
	// is not cosmetic.
	//
	// Everything below this point reads "no permission" as "a client we have
	// not met yet". On a key that does not require approval -- which is the
	// SHIPPED DEFAULT, config.Auth.RequireApproval is false for simpler UX --
	// that path mints a temporary permission with Methods ["*"] and no
	// AllowedKinds restriction and serves the request. So letting an expiry
	// land here does not merely fail to revoke the grant: it UPGRADES it, by
	// replacing a scoped, kind-limited permission with an unscoped one at the
	// exact moment it was supposed to stop working.
	//
	// The storage layer has always enforced the expiry; what it could not do
	// was say WHICH refusal this was, because every backend returned a bare
	// ErrNotAuthorized for "expired" and for "never existed" alike.
	// ErrPermissionExpired wraps ErrNotAuthorized, so nothing else changes.
	if errors.Is(permErr, storage.ErrPermissionExpired) {
		slog.Warn("grant expired", "client", shorten.ID(clientPubkey))
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, "grant expired", useNIP44)
		return
	}

	// No permission - check for bunker secret on connect requests
	// NIP-46 connect params: [pubkey, secret?]
	if request.Method == "connect" && len(request.Params) >= 2 && request.Params[1] != "" {
		fullPerm, refusal := s.redeemBunkerSecret(ctx, targetPubkey, clientPubkey, request.Params[1])
		if refusal != "" {
			slog.Warn("bunker secret refused", "client", shorten.ID(clientPubkey))
			s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, refusal, useNIP44)
			return
		}
		result, err := s.handleRequest(ctx, targetPubkey, privateKey, clientPubkey, request, fullPerm)
		if err != nil {
			slog.Error("request handling failed", "error", err)
			s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, proxy.ClientText(err), useNIP44)
			return
		}
		// Update last used timestamp (async)
		go func() {
			defer safe.Recover("recording when a grant was used")
			if err := s.recordGrantUse(ctx, targetPubkey, clientPubkey); err != nil {
				slog.Debug("failed to update last used timestamp", "error", err)
			}
		}()
		s.sendResult(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, result, useNIP44)
		return
	}

	// Said plainly, so that the page asks to sign in again instead of failing.
	if errors.Is(permErr, storage.ErrSignInEnded) {
		slog.Info("refused: the grant's sign-in has ended", "client", shorten.ID(clientPubkey))
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, SignInEndedRefusal, useNIP44)
		return
	}

	// No permission and no valid bunker secret: refuse. The old path minted a
	// temporary Methods:["*"] permission when RequireApproval was false, letting
	// any relay peer sign with any held key.
	if !s.shouldRequireApproval(ctx, targetPubkey, nil) {
		slog.Warn("unknown client refused (no grant exists)", "client", shorten.ID(clientPubkey))
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, "unauthorized", useNIP44)
		return
	}

	// Approval required - handle pending approval flow
	s.handlePendingApproval(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request, nil, useNIP44)
}

// handlePendingApproval handles the approval workflow for requests that need manual authorization
func (s *Signer) handlePendingApproval(ctx context.Context, targetPubkey, privateKey, clientPubkey, sourceRelay string, request *NIP46Request, perm *storage.Permission, useNIP44 bool) {
	// Create pending request context
	reqCtx := &pendingRequestContext{
		targetPubkey: targetPubkey,
		privateKey:   privateKey,
		clientPubkey: clientPubkey,
		sourceRelay:  sourceRelay,
		request:      request,
		perm:         perm,
	}

	// Notify admins if enabled
	if s.config.Auth.NotifyAdmins && len(s.config.Auth.AdminPubkeys) > 0 {
		s.notifyAdminsOfPendingRequest(ctx, targetPubkey, clientPubkey, request)
	}

	// Wait for authorization
	timeout := time.Duration(s.config.Auth.AuthorizationTimeout) * time.Second
	approved, approvedPerm, err := s.waitForAuthorization(ctx, reqCtx, timeout)
	if err != nil {
		slog.Warn("authorization failed", "client", shorten.ID(clientPubkey), "error", err)
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, "authorization timeout", useNIP44)
		return
	}

	if !approved {
		slog.Info("request denied by admin", "client", shorten.ID(clientPubkey))
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, "request denied", useNIP44)
		return
	}

	// Request was approved - use the approved permission, existing permission, or create a temporary one
	permToUse := approvedPerm
	if permToUse == nil {
		permToUse = perm
	}
	if permToUse == nil {
		// Create a temporary permission for this request only
		permToUse = &storage.Permission{
			KeyID:      targetPubkey,
			UserPubkey: clientPubkey,
			Methods:    []string{request.Method},
		}
	}

	// Handle the request
	result, err := s.handleRequest(ctx, targetPubkey, privateKey, clientPubkey, request, permToUse)
	if err != nil {
		slog.Error("request handling failed after approval", "error", err)
		s.sendError(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, proxy.ClientText(err), useNIP44)
		return
	}

	slog.Info("request approved and processed", "client", shorten.ID(clientPubkey))
	s.sendResult(ctx, targetPubkey, privateKey, clientPubkey, sourceRelay, request.ID, result, useNIP44)
}

func (s *Signer) isMethodAllowed(perm *storage.Permission, method string) bool {
	// "disconnect" is a sign-out courtesy that changes nothing here and reveals
	// nothing, so every grant may send it (it is answered "ack").
	if method == "disconnect" {
		return true
	}
	for _, m := range perm.Methods {
		if m == method || m == "*" || m == "all" {
			return true
		}
	}
	return false
}

// SignInEndedRefusal is what a page of ours hears once the web sign-in that
// connected it is over. Our apps match on it, the older ones on the last word: do
// not change it.
const SignInEndedRefusal = "this sign-in has ended, sign in again: unauthorized"

// grantFor returns the client's grant on a key. A grant made by a web sign-in is
// good only while that sign-in lives, however it ended: sign-out, password
// change, expiry. Looked up for every request, so there is nothing to clean up at
// a sign-out and nothing another replica could miss. If the session store cannot
// be asked, the grant counts, as a web session does then.
//
// This is against forgotten connections, not against somebody who had the sign-in:
// they can make a grant without a session, as the connect form does. The answer to
// that is Sign Out Everywhere with "also disconnect all apps".
func (s *Signer) grantFor(ctx context.Context, keyPubkey, clientPubkey string) (*storage.Permission, error) {
	perm, err := s.storage.GetPermission(ctx, keyPubkey, clientPubkey)
	if err != nil || perm.SessionID == "" {
		return perm, err
	}
	_, err = s.storage.GetUserSession(ctx, perm.SessionID)
	if errors.Is(err, storage.ErrSessionNotFound) {
		return nil, storage.ErrSignInEnded
	}
	if err != nil {
		slog.Warn("cannot check the sign-in of a grant; allowing the request", "client", shorten.ID(clientPubkey), "error", err)
	}
	return perm, nil
}

// BunkerSecretRefusal is what an app hears when it connects with a link whose
// secret is unknown, already used or past its lifetime.
const BunkerSecretRefusal = "This link has expired, make a new one"

// redeemBunkerSecret spends a connect link's one-time secret. On success it
// saves and returns a full grant for the client that presented it; otherwise
// it returns the refusal to send. Only the first presenter wins (the storage
// claims the secret atomically).
func (s *Signer) redeemBunkerSecret(ctx context.Context, targetPubkey, clientPubkey, secret string) (*storage.Permission, string) {
	if _, err := s.storage.ValidateBunkerSecret(ctx, targetPubkey, secret); err != nil {
		return nil, BunkerSecretRefusal
	}
	slog.Info("auto-approving connect with valid bunker secret", "client", shorten.ID(clientPubkey))
	fullPerm := &storage.Permission{
		KeyID:      targetPubkey,
		UserPubkey: clientPubkey,
		Methods:    []string{"*"}, // Allow all methods
	}
	if err := s.storage.SetPermission(ctx, fullPerm); err != nil {
		slog.Error("failed to save permission from bunker secret", "error", err)
	}
	return fullPerm, ""
}

// shouldRequireApproval determines if manual approval is needed for a request.
// Priority: permission setting -> key setting -> global config
//
// The key and global settings gate NEW clients only. A client that holds a
// grant was approved when the grant was made; reading the key setting for it
// too sent every request from every already-connected app back to the
// approval queue. Per-request approval for a granted client is the grant's
// own explicit RequireApproval.
func (s *Signer) shouldRequireApproval(ctx context.Context, targetPubkey string, perm *storage.Permission) bool {
	// 1. A grant decides for its own client.
	if perm != nil {
		return perm.RequireApproval != nil && *perm.RequireApproval
	}

	// 2. Check key-level setting
	key, err := s.storage.GetKeyByPubkey(ctx, targetPubkey)
	if err == nil && key.RequireApproval {
		return true
	}

	// 3. Fall back to global config
	return s.config.Auth.RequireApproval
}

// checkPolicyUsage checks if a method can be used based on policy usage limits
// Returns (allowed, ruleID, error) - ruleID is used to increment usage after successful request
func (s *Signer) checkPolicyUsage(ctx context.Context, policyID, method string) (bool, string, error) {
	policy, err := s.storage.GetPolicy(ctx, policyID)
	if err != nil {
		// Policy not found or expired - allow (graceful degradation)
		slog.Warn("policy not found for usage check, allowing request", "policy_id", policyID)
		return true, "", nil
	}

	// Find matching rule
	for _, rule := range policy.Rules {
		if rule.Method == method || rule.Method == "*" {
			// Check usage limit
			if rule.MaxUsage > 0 && rule.CurrentUsage >= rule.MaxUsage {
				slog.Warn("policy usage limit exceeded",
					"policy_id", policyID,
					"current", rule.CurrentUsage,
					"max", rule.MaxUsage,
				)
				return false, "", nil
			}
			return true, rule.ID, nil
		}
	}

	// No matching rule - this shouldn't happen if permission was created correctly
	// Allow to avoid breaking existing functionality
	return true, "", nil
}

func (s *Signer) handleRequest(ctx context.Context, targetPubkey, privateKey, clientPubkey string, req *NIP46Request, perm *storage.Permission) (result string, err error) {
	// Record timing for latency metrics
	start := time.Now()

	// Record metrics on completion
	defer func() {
		metrics.RecordSigningRequest(req.Method, err == nil)
		// Record latency for methods that do actual work
		switch req.Method {
		case "sign_event", "batch_sign", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt", "cloistr_ecdh_tag":
			metrics.RecordSigningLatency(req.Method, time.Since(start))
		}
	}()

	// Audit logging on completion (for methods that warrant it). A successful
	// sign_event or batch_sign leaves one record per signed event, carrying the
	// event id and kind but never its content.
	defer func() {
		if s.auditLogger == nil || !s.shouldAuditMethod(req.Method) {
			return
		}
		var events []*audit.Event
		withDTag := func(e *audit.Event, d string) *audit.Event {
			if d != "" {
				capped, cut := capDTag(d)
				e.Details["d_tag"] = capped
				if cut {
					e.Details["d_tag_truncated"] = true
				}
			}
			return e
		}
		if err != nil {
			events = append(events, withDTag(audit.NewSignEvent(audit.EventSignFailed, clientPubkey, targetPubkey, req.Method, s.extractEventKind(req), false, err.Error()), extractDTag(req)))
		} else if signed := signedEventsInResult(req.Method, result); len(signed) > 0 {
			for _, ev := range signed {
				e := audit.NewSignEvent(audit.EventSignCompleted, clientPubkey, targetPubkey, req.Method, ev.Kind, true, "")
				e.Details["event_id"] = ev.ID
				events = append(events, withDTag(e, dTagOf(ev.Tags)))
			}
		} else {
			events = append(events, withDTag(audit.NewSignEvent(audit.EventSignCompleted, clientPubkey, targetPubkey, req.Method, s.extractEventKind(req), true, ""), extractDTag(req)))
		}

		for _, auditEvent := range events {
			// Add proxy/delegate info if this is a proxy key
			if bunkerURI, isProxy := s.proxyURI(targetPubkey); isProxy {
				if uri, parseErr := bunker.Parse(bunkerURI); parseErr == nil {
					auditEvent.Details["proxy_key"] = targetPubkey
					auditEvent.Details["upstream_pubkey"] = uri.SignerPubkey
					auditEvent.Details["is_chained"] = true
				}
			}

			// Add delegate pubkey if set on permission
			if perm.DelegatePubkey != "" {
				auditEvent.Details["delegate_pubkey"] = perm.DelegatePubkey
			}

			if logErr := s.auditLogger.Log(ctx, auditEvent); logErr != nil {
				slog.Warn("failed to log audit event", "error", logErr)
			}
		}
	}()

	// Check policy usage limits if permission is policy-based
	if perm.PolicyID != "" {
		allowed, ruleID, err := s.checkPolicyUsage(ctx, perm.PolicyID, req.Method)
		if err != nil {
			return "", fmt.Errorf("failed to check policy usage: %w", err)
		}
		if !allowed {
			return "", fmt.Errorf("usage limit exceeded for method %s", req.Method)
		}
		// Increment usage after we confirm the method is valid
		if ruleID != "" {
			defer func() {
				if err := s.storage.IncrementRuleUsage(ctx, ruleID); err != nil {
					slog.Warn("failed to increment rule usage", "rule_id", ruleID, "error", err)
				}
			}()
		}
	}

	// Check if this is a proxy key - forward certain methods to upstream
	bunkerURI, isProxy := s.proxyURI(targetPubkey)
	if isProxy && s.shouldProxyMethod(req.Method) {
		if req.Method == "sign_event" {
			if err := refuseForwardedConfirmProof(req.Params); err != nil {
				return "", err
			}
		}
		return s.handleProxyRequest(ctx, targetPubkey, privateKey, bunkerURI, req, clientPubkey)
	}

	switch req.Method {
	case "connect":
		return s.handleConnect(ctx, targetPubkey, clientPubkey, req.Params, perm)
	case "disconnect":
		// NIP-46 clients send this on sign-out; nothing to do, answer it.
		return "ack", nil
	case "ping":
		return "pong", nil
	case "get_public_key":
		// For proxy keys, return the upstream pubkey
		if isProxy {
			return s.getUpstreamPubkey(ctx, targetPubkey, privateKey, bunkerURI)
		}
		return targetPubkey, nil
	case "get_relays":
		return s.handleGetRelays()
	case "sign_event":
		return s.handleSignEvent(ctx, targetPubkey, privateKey, clientPubkey, req.Params, perm)
	case "batch_sign":
		// Cloistr extension: sign multiple events in one request to reduce round-trips
		return s.handleBatchSign(ctx, targetPubkey, privateKey, req.Params, perm)
	case "nip04_encrypt":
		return s.handleNIP04Encrypt(ctx, targetPubkey, privateKey, req.Params)
	case "nip04_decrypt":
		return s.handleNIP04Decrypt(privateKey, req.Params)
	case "nip44_encrypt":
		return s.handleNIP44Encrypt(privateKey, req.Params)
	case "nip44_decrypt":
		return s.handleNIP44Decrypt(privateKey, req.Params)
	case "cloistr_ecdh_tag":
		return s.handleECDHTag(privateKey, req.Params)
	default:
		return "", fmt.Errorf("unknown method: %s", req.Method)
	}
}

// shouldAuditMethod returns true if the method should be audit logged
func (s *Signer) shouldAuditMethod(method string) bool {
	switch method {
	case "sign_event", "batch_sign", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt", "cloistr_ecdh_tag":
		return true
	default:
		return false
	}
}

type signedRef struct {
	ID   string     `json:"id"`
	Kind int        `json:"kind"`
	Tags [][]string `json:"tags"`
}

// dTagOf returns the value of the first "d" tag (the name an addressable
// event keeps across edits), or "" when there is none. It goes in the sign
// record so a stray publication can be traced to the page it replaced.
func dTagOf(tags [][]string) string {
	for _, t := range tags {
		if len(t) >= 2 && t[0] == "d" {
			return t[1]
		}
	}
	return ""
}

// maxDTagBytes caps the d tag kept in a sign record, in the log line and in
// the retained record alike: the app supplies it, so without a cap one request
// could make each record as large as the request itself.
const maxDTagBytes = 200

// maxRequestBytes caps an incoming NIP-46 request, content plus tags; a larger
// one is dropped on arrival, before it is hashed, claimed, decrypted or parsed.
// 256 KiB is about three times the largest NIP-44 request (NIP-44 caps the
// plaintext at 64 KiB, about 87 KiB once encrypted), so it leaves room for a
// large page signed over NIP-04, and stays under the 500 KB our own relay
// accepts; outside relays may pass far larger events, which is why the signer
// needs its own cap.
const maxRequestBytes = 256 << 10

// maxRequestTags caps the tags on an incoming request. A NIP-46 request needs
// only its p tag; 8 leaves room for clients that add a few more. Without a
// count cap, hundreds of thousands of empty tags measure almost nothing below
// yet are still hashed with the event.
const maxRequestTags = 8

// requestSize is the bytes an incoming request carries in content and tags,
// counting each tag's brackets and comma and each value's quotes and comma, so
// empty tags and values still cost what they cost on the wire.
func requestSize(ev *nostr.Event) int {
	n := len(ev.Content)
	for _, tag := range ev.Tags {
		n += 3
		for _, v := range tag {
			n += len(v) + 3
		}
	}
	return n
}

// capDTag cuts d to at most maxDTagBytes on a character boundary and reports
// whether it cut anything.
func capDTag(d string) (string, bool) {
	if len(d) <= maxDTagBytes {
		return d, false
	}
	i := maxDTagBytes
	for i > 0 && !utf8.RuneStart(d[i]) {
		i--
	}
	return d[:i], true
}

// extractDTag is extractEventKind for the d tag: read from the request, for
// records of signatures that did not complete.
func extractDTag(req *NIP46Request) string {
	if req.Method != "sign_event" || len(req.Params) < 1 {
		return ""
	}
	var event struct {
		Tags [][]string `json:"tags"`
	}
	if json.Unmarshal([]byte(req.Params[0]), &event) != nil {
		return ""
	}
	return dTagOf(event.Tags)
}

// signedEventsInResult returns the id, kind and tags of each event a successful
// sign_event or batch_sign produced, or nil for other methods.
func signedEventsInResult(method, result string) []signedRef {
	switch method {
	case "sign_event":
		var ev signedRef
		if json.Unmarshal([]byte(result), &ev) != nil || ev.ID == "" {
			return nil
		}
		return []signedRef{ev}
	case "batch_sign":
		var evs []signedRef
		if json.Unmarshal([]byte(result), &evs) != nil {
			return nil
		}
		return evs
	}
	return nil
}

// extractEventKind extracts the event kind from sign_event params
func (s *Signer) extractEventKind(req *NIP46Request) int {
	if req.Method != "sign_event" || len(req.Params) < 1 {
		return 0
	}
	var event struct {
		Kind int `json:"kind"`
	}
	if err := json.Unmarshal([]byte(req.Params[0]), &event); err != nil {
		return 0
	}
	return event.Kind
}

func (s *Signer) handleConnect(ctx context.Context, targetPubkey, clientPubkey string, params []string, perm *storage.Permission) (string, error) {
	// If the key is FROST-user type, copy the owner's active web-session
	// vault_token onto the NIP-46 session so downstream sign_event can
	// decrypt the signer's share. Silent no-op for non-FROST keys.
	vaultToken := s.lookupVaultTokenForKey(ctx, targetPubkey)

	session := &storage.Session{
		ID:           fmt.Sprintf("%s:%s", shorten.To(targetPubkey, 8), shorten.To(clientPubkey, 8)),
		KeyID:        targetPubkey,
		ClientPubkey: clientPubkey,
		Permissions:  perm.Methods,
		CreatedAt:    time.Now(),
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		VaultToken:   vaultToken,
	}

	if err := s.storage.CreateSession(ctx, session); err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}

	// NIP-46: a successful connect is answered with "ack". This used to return
	// {"pubkey":...} as a Cloistr shortcut, but no Cloistr client read it, and
	// clients that check for "ack" (NDK, Cloistr Photos) failed the connect.
	return "ack", nil
}

// FrostUserSigner exposes the FROST user-cosigner coordinator to the
// API layer for the direct-sign HTTP endpoints (P7 Path C + admin UI).
func (s *Signer) FrostUserSigner() *frost.UserSignerCoordinator {
	return s.frostUserSigner
}

// RegisterCosignListener stores the ephemeral pubkey the browser
// admin UI is currently listening on for FROST cosign requests.
// Called from the API layer's POST /frost/cosign-listener/register.
// Empty pubkey clears the entry (used at logout).
func (s *Signer) RegisterCosignListener(userID, ephemeralPubkey string) {
	if ephemeralPubkey == "" {
		s.cosignListenerRegistry.Delete(userID)
		return
	}
	s.cosignListenerRegistry.Store(userID, ephemeralPubkey)
}

// GetCosignListener returns the currently-registered listener pubkey
// for a user (empty if none). Public helper for the API layer.
func (s *Signer) GetCosignListener(userID string) string {
	v, ok := s.cosignListenerRegistry.Load(userID)
	if !ok {
		return ""
	}
	return v.(string)
}

// lookupVaultTokenForKey returns the vault_token of an active web session
// belonging to the owner of the given key, for FROST-user keys only. Empty
// string for any other key type, if the owner has no qualifying session, or
// if the key isn't found. Called at NIP-46 connect time so that FROST-key
// sign_event dispatch (P4d) has the token available without needing the
// user's web tab active per-signature.
func (s *Signer) lookupVaultTokenForKey(ctx context.Context, targetPubkey string) string {
	key, err := s.storage.GetKeyByPubkey(ctx, targetPubkey)
	if err != nil || key == nil || key.OwnerID == "" || key.KeyType != storage.KeyTypeFrostUser {
		return ""
	}
	session, err := s.storage.GetLatestUserSessionWithVaultToken(ctx, key.OwnerID)
	if err != nil || session == nil {
		return ""
	}
	return session.VaultToken
}

func (s *Signer) handleGetRelays() (string, error) {
	relays := s.relayClient.GetConnectedRelays()
	data, err := json.Marshal(relays)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// shouldProxyMethod returns true if the method should be forwarded to the upstream signer
func (s *Signer) shouldProxyMethod(method string) bool {
	switch method {
	case "sign_event", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt":
		return true
	default:
		return false
	}
}

var errUpstreamOnThisSigner = errors.New("a proxy key cannot use a key held by this signer")

// RequireRemoteUpstream refuses a proxy whose upstream key is held by this
// signer, whoever owns it and whichever replica has it loaded. Only a remote
// upstream applies its own grants to the proxy, so only that is supported. If
// storage cannot say, the answer is no.
func (s *Signer) RequireRemoteUpstream(ctx context.Context, pubkey string) error {
	pubkey = strings.ToLower(pubkey)
	if _, err := s.storage.GetKeyByPubkey(ctx, pubkey); !errors.Is(err, storage.ErrKeyNotFound) {
		return errUpstreamOnThisSigner
	}
	// A threshold key counts only if it was generated here for an account. The
	// pubkey of an imported share (CreatedBy "import"), or of a key generated with
	// remote parties (no owner), is whatever they said it was, and must not stop
	// anyone's proxy. No NIP-46 request is served by a threshold key, so letting
	// one through gives no access to it.
	fk, err := s.storage.GetFrostKeyByPubkey(ctx, pubkey)
	if err != nil && !errors.Is(err, storage.ErrFrostKeyNotFound) {
		return errUpstreamOnThisSigner
	}
	if err == nil && fk.OwnerID != "" && fk.CreatedBy != storage.FrostKeyImported {
		return errUpstreamOnThisSigner
	}
	s.keysLock.RLock()
	defer s.keysLock.RUnlock()
	if _, loaded := s.keys[pubkey]; loaded {
		return errUpstreamOnThisSigner
	}
	return nil
}

// handleProxyRequest forwards a request to the upstream signer
// clientPubkey is the original client that initiated the request (for audit trail)
func (s *Signer) handleProxyRequest(ctx context.Context, targetPubkey, privateKey, bunkerURI string, req *NIP46Request, clientPubkey string) (string, error) {
	// Parse the bunker URI to get the upstream pubkey
	uri, err := bunker.Parse(bunkerURI)
	if err != nil {
		return "", fmt.Errorf("failed to parse bunker URI: %w", err)
	}

	if err := s.RequireRemoteUpstream(ctx, uri.SignerPubkey); err != nil {
		return "", err
	}

	// Get or create connection to upstream using the proxy key's persistent keypair
	// This ensures permissions persist across restarts
	conn, err := s.proxyClient.GetConnection(ctx, bunkerURI, privateKey, targetPubkey)
	if err != nil {
		return "", fmt.Errorf("failed to connect to upstream: %w", err)
	}

	// Forward the request
	slog.Info("forwarding request to upstream")

	response, err := conn.SendRequest(ctx, req.Method, req.Params)
	if err != nil {
		return "", fmt.Errorf("upstream request failed: %w", err)
	}

	return response.Result, nil
}

// getUpstreamPubkey retrieves the public key from the upstream signer
func (s *Signer) getUpstreamPubkey(ctx context.Context, targetPubkey, privateKey, bunkerURI string) (string, error) {
	// Parse the bunker URI to get the upstream pubkey
	uri, err := bunker.Parse(bunkerURI)
	if err != nil {
		return "", fmt.Errorf("failed to parse bunker URI: %w", err)
	}

	if err := s.RequireRemoteUpstream(ctx, uri.SignerPubkey); err != nil {
		return "", err
	}

	// Connect to the upstream signer
	conn, err := s.proxyClient.GetConnection(ctx, bunkerURI, privateKey, targetPubkey)
	if err != nil {
		return "", fmt.Errorf("failed to connect to upstream: %w", err)
	}

	return conn.GetPublicKey(ctx)
}

// disposableKindRefusal maps event kinds that disposable-mode keys refuse to sign.
// Kind 0 (profile metadata), 3 (contact list), 10002 (relay list metadata) trivially
// link a disposable identity to the operator: a disposable npub posting the same
// profile, following the same contacts, or pinning the same relay set as the master
// re-correlates them. Kind 4 (NIP-04 DM) names the recipient in cleartext via a
// `p` tag; refused in favor of NIP-17 gift-wrap (kind:1059 with NIP-44-encrypted
// inner) which hides the recipient.
var disposableKindRefusal = map[int]string{
	0:     "disposable-mode key refuses kind:0 (profile metadata reveals identity)",
	3:     "disposable-mode key refuses kind:3 (contact list reveals social graph)",
	10002: "disposable-mode key refuses kind:10002 (relay list metadata reveals relay set)",
	4:     "disposable-mode key refuses kind:4 (NIP-04 leaks recipient via p-tag); use NIP-17 (kind:1059) for stronger metadata privacy",
}

// keyIsDisposable returns true if the key with the given pubkey has DisposableMode
// set. Graceful: returns false on lookup error so signing proceeds normally if the
// key cannot be loaded (consistent with the existing graceful-degradation pattern
// elsewhere in this file).
func (s *Signer) keyIsDisposable(ctx context.Context, targetPubkey string) bool {
	key, err := s.storage.GetKeyByPubkey(ctx, targetPubkey)
	if err != nil || key == nil {
		return false
	}
	return key.DisposableMode
}

// stripFingerprintTags removes tags that fingerprint the signing software. Called
// for events signed by disposable-mode keys to defeat cross-identity correlation
// via signer-software tells.
func stripFingerprintTags(event *nostr.Event) {
	filtered := event.Tags[:0]
	for _, tag := range event.Tags {
		if len(tag) > 0 && tag[0] == "client" {
			continue
		}
		filtered = append(filtered, tag)
	}
	event.Tags = filtered
}

// applyDisposableJitter introduces a short random response delay for disposable-mode
// keys to break per-request timing correlation between the disposable identity and
// the master identity. 0-150ms window: small enough to be human-imperceptible,
// large enough to obscure sub-millisecond timing tells.
func applyDisposableJitter() {
	jitterUpTo(150)
}

// applyBaseJitter is the always-on signing-time jitter for every key
// (privacy-architecture §3.11 free-tier behavior). 0-50ms window: small enough
// that fast UX is preserved, large enough that a relay observer cannot
// trivially decide whether "user X signed at 14:32:07.103" was a key-press
// response or a scheduled task. Disposable-mode keys get an additional
// applyDisposableJitter() call on top of this for stronger timing privacy.
func applyBaseJitter() {
	jitterUpTo(50)
}

// jitterUpTo sleeps a uniformly random duration in [0, maxMs) milliseconds.
// On crypto/rand failure, returns immediately without sleeping (privacy-positive
// graceful degradation: better to sign promptly than to fail-closed and break
// signing for an entropy hiccup).
func jitterUpTo(maxMs int) {
	if maxMs <= 0 {
		return
	}
	var b [2]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return
	}
	n := (int(b[0])<<8 | int(b[1])) % maxMs
	time.Sleep(time.Duration(n) * time.Millisecond)
}

// grantUseEvery is how often the time of a grant's last use is written. Each
// request used to write it, all to one row: when the database was slow they
// queued there and held the connections that other requests needed.
const grantUseEvery = time.Minute

func (s *Signer) recordGrantUse(ctx context.Context, keyPubkey, clientPubkey string) error {
	id, now := keyPubkey+clientPubkey, time.Now()
	if last, ok := s.grantUses.Load(id); ok && now.Sub(last.(time.Time)) < grantUseEvery {
		return nil
	}
	s.grantUses.Store(id, now)
	return s.storage.UpdatePermissionLastUsed(ctx, keyPubkey, clientPubkey)
}

func (s *Signer) handleSignEvent(ctx context.Context, targetPubkey, privateKey, clientPubkey string, params []string, perm *storage.Permission) (string, error) {
	if len(params) < 1 {
		return "", errors.New("missing event parameter")
	}

	var event nostr.Event
	if err := json.Unmarshal([]byte(params[0]), &event); err != nil {
		return "", fmt.Errorf("invalid event: %w", err)
	}
	if IsConfirmProof(event.Tags) {
		return "", errConfirmProof
	}

	// Check if kind is allowed
	if len(perm.AllowedKinds) > 0 {
		allowed := false
		for _, k := range perm.AllowedKinds {
			if k == event.Kind {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("kind %d not allowed", event.Kind)
		}
	}

	disposable := s.keyIsDisposable(ctx, targetPubkey)
	defer applyBaseJitter()
	if disposable {
		if reason, blocked := disposableKindRefusal[event.Kind]; blocked {
			return "", errors.New(reason)
		}
		stripFingerprintTags(&event)
		defer applyDisposableJitter()
	}

	// FROST-user key dispatch: instead of ECDSA signing with a local
	// private key, route through the user-cosigner ceremony (P4d).
	// The user's browser produces its partial sig via WASM; the signer
	// combines with its own partial to yield a canonical BIP-340 sig.
	//
	// Requires: (1) the NIP-46 session carrying a non-empty vault_token
	// so the signer can decrypt its share, (2) the FROST user share
	// row present, (3) the user's browser reachable via the cosign
	// channel (P4c). If any prerequisite is unmet, surface an error
	// that a client can render meaningfully.
	if key, keyErr := s.storage.GetKeyByPubkey(ctx, targetPubkey); keyErr == nil && key != nil && key.KeyType == storage.KeyTypeFrostUser {
		return s.handleFrostUserSignEvent(ctx, key, clientPubkey, &event)
	}

	// Set pubkey and sign (non-FROST path)
	event.PubKey = targetPubkey
	if err := event.Sign(privateKey); err != nil {
		return "", fmt.Errorf("signing failed: %w", err)
	}

	// Return signed event as JSON
	data, err := json.Marshal(event)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// P4c cosign wire kinds (docs/frost-cosigning-design.md §2.2). Both
// ephemeral, both NIP-44-encrypted between the signer and the user's
// session ephemeral pubkey.
const (
	KindCosignRequest  = 24135
	KindCosignResponse = 24136
)

// CosignRequestPayload is the plaintext-before-NIP-44 form of the
// signer → browser cosign request.
type CosignRequestPayload struct {
	V                int              `json:"v"`
	EventToSign      *nostr.Event     `json:"event_to_sign"`
	EventID          string           `json:"event_id"`
	SignerCommitment CosignCommitment `json:"signer_commitment"`
	SessionID        string           `json:"session_id"`
	KeyID            string           `json:"key_id"`
}

// CosignCommitment is the on-the-wire form of a FROST nonce pair
// commitment (D, E) — 33-byte compressed-SEC1 hex on each.
type CosignCommitment struct {
	Hiding  string `json:"hiding"`
	Binding string `json:"binding"`
}

// CosignResponsePayload is the plaintext-before-NIP-44 form of the
// browser → signer cosign response.
type CosignResponsePayload struct {
	V                int              `json:"v"`
	Approved         bool             `json:"approved"`
	Reason           string           `json:"reason,omitempty"`
	UserCommitment   CosignCommitment `json:"user_commitment,omitempty"`
	PartialSignature string           `json:"partial_signature_hex,omitempty"`
}

// publishCosignRequest sends a kind:24135 cosign request to the user's
// browser via the key's relays. Content is NIP-44 encrypted for
// clientPubkey (browser session ephemeral). The signer signs the event
// with a fresh ephemeral keypair generated per cosign session so no
// long-lived signer identity is tied to the cosign channel.
//
// Returns the ephemeral signer pubkey (which the caller uses when
// setting up the response subscription filter).
func (s *Signer) publishCosignRequest(ctx context.Context, payload *CosignRequestPayload, clientPubkey string, relays []string) (string, error) {
	// Fresh ephemeral keypair for this cosign session.
	sk := nostr.GeneratePrivateKey()
	signerPubkey, err := nostr.GetPublicKey(sk)
	if err != nil {
		return "", fmt.Errorf("derive cosign signer pubkey: %w", err)
	}

	// Serialize + NIP-44 encrypt payload for the browser.
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal cosign payload: %w", err)
	}
	convKey, err := nip44.GenerateConversationKey(clientPubkey, sk)
	if err != nil {
		return "", fmt.Errorf("nip44 conversation key: %w", err)
	}
	ciphertext, err := nip44.Encrypt(string(plaintext), convKey)
	if err != nil {
		return "", fmt.Errorf("nip44 encrypt: %w", err)
	}

	// Build + sign the cosign-request event.
	event := &nostr.Event{
		PubKey:    signerPubkey,
		CreatedAt: nostr.Now(),
		Kind:      KindCosignRequest,
		Tags: nostr.Tags{
			{"p", clientPubkey},
			{"session", payload.SessionID},
			{"key_id", payload.KeyID},
		},
		Content: ciphertext,
	}
	if err := event.Sign(sk); err != nil {
		return "", fmt.Errorf("sign cosign event: %w", err)
	}

	// Publish to the user's relays. On failure of ALL relays, propagate.
	if len(relays) == 0 {
		return "", errors.New("no relays configured for cosign channel")
	}
	pubCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	published := 0
	for _, relayURL := range relays {
		if err := s.relayClient.PublishToRelay(pubCtx, relayURL, event); err != nil {
			slog.Warn("cosign publish failed on relay", "relay_host", relayURL, "error", err)
			continue
		}
		published++
	}
	if published == 0 {
		return "", errors.New("failed to publish cosign request to any relay")
	}
	slog.Info("published cosign request",
		"session_id", payload.SessionID,
		"key_id", payload.KeyID,
		"client_pubkey", shorten.ID(clientPubkey),
		"published_to", published,
	)
	return signerPubkey, nil
}

// waitForCosignResponse subscribes to kind:24136 events tagged with the
// signer's ephemeral pubkey and the matching session ID, waits for one
// (or timeout), NIP-44 decrypts and returns the parsed payload.
func (s *Signer) waitForCosignResponse(ctx context.Context, signerEphemeralSK, signerEphemeralPK, sessionID string, relays []string, timeout time.Duration) (*CosignResponsePayload, error) {
	_ = relays // Client.Subscribe uses all connected relays; user's relay set is a subset via existing connect logic
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	filters := nostr.Filters{
		{
			Kinds: []int{KindCosignResponse},
			Tags: nostr.TagMap{
				"p":       []string{signerEphemeralPK},
				"session": []string{sessionID},
			},
		},
	}

	respCh := make(chan *nostr.Event, 1)
	s.relayClient.Subscribe(waitCtx, filters, func(ev *nostr.Event) {
		select {
		case respCh <- ev:
		default:
		}
	})

	select {
	case <-waitCtx.Done():
		return nil, fmt.Errorf("cosign wait timeout: %w", waitCtx.Err())
	case ev := <-respCh:
		convKey, err := nip44.GenerateConversationKey(ev.PubKey, signerEphemeralSK)
		if err != nil {
			return nil, fmt.Errorf("nip44 conversation key: %w", err)
		}
		plaintext, err := safe.DecryptNIP44(ev.Content, convKey)
		if err != nil {
			return nil, fmt.Errorf("nip44 decrypt: %w", err)
		}
		var resp CosignResponsePayload
		if err := json.Unmarshal([]byte(plaintext), &resp); err != nil {
			return nil, fmt.Errorf("unmarshal cosign response: %w", err)
		}
		if resp.V != 1 {
			return nil, fmt.Errorf("unsupported cosign response version: %d", resp.V)
		}
		return &resp, nil
	}
}

// handleFrostUserSignEvent routes a NIP-46 sign_event for a FROST-user
// key through the browser cosigning ceremony (docs/frost-cosigning-design.md).
//
// Current state (P4d):
//  1. Assembles UserCosignSetup from storage — this WOULD decrypt the
//     signer's share via the user's vault_token stashed on the NIP-46
//     session at handleConnect time.
//  2. Calls UserSignerCoordinator.BeginCosign to generate the signer's
//     commitment.
//  3. WOULD publish kind:24135 to the user's relays and wait for the
//     kind:24136 response (P4c wire, next commit).
//  4. Once the browser responds, WOULD call CompleteCosign to combine
//     partials into a canonical 64-byte BIP-340 signature.
//  5. Attaches the signature to the event and returns.
//
// Steps 3+4 are the P4c/P4e piece. Until then we return a clear error
// AFTER doing the setup work so that any errors in the setup path
// (missing FROST share row, missing vault_token, etc.) surface
// immediately and don't wait until the relay wire ships.
func (s *Signer) handleFrostUserSignEvent(ctx context.Context, key *storage.Key, clientPubkey string, event *nostr.Event) (string, error) {
	// For FROST cosigning we DON'T talk to the NIP-46 client (Damus etc);
	// we talk to the browser running the signer admin UI, which
	// registered its ephemeral pubkey via
	// POST /api/v1/frost/cosign-listener/register. If no listener has
	// registered for this key's owner, the user's browser isn't
	// currently listening and the sign request cannot complete.
	_ = clientPubkey // reserved for future per-connection dispatch
	listenerPubkey, ok := s.cosignListenerRegistry.Load(key.OwnerID)
	if !ok {
		return "", errors.New("FROST key owner has no active cosign listener; open the signer admin UI in a browser tab first")
	}
	// Downstream code uses listenerPubkey for the p-tag; replace the
	// clientPubkey local so the rest of the function reads naturally.
	clientPubkey = listenerPubkey.(string)

	share, err := s.storage.GetFrostUserShareByKeyID(ctx, key.ID)
	if err != nil {
		return "", fmt.Errorf("frost user share not found for key %s: %w", shorten.ID(key.Pubkey), err)
	}
	if len(share.EncryptedUserShareAtDkg) == 0 || share.UserVerificationShareHex == "" {
		return "", fmt.Errorf("frost user share for %s predates recovery-material support; cannot cosign", shorten.ID(key.Pubkey))
	}

	vaultToken := s.lookupVaultTokenForKey(ctx, key.Pubkey)
	if vaultToken == "" {
		return "", fmt.Errorf("FROST key %s: no active web session with vault_token — log into signer.cloistr.xyz first", shorten.ID(key.Pubkey))
	}

	// Compute event hash (BIP-340 sighash used for cosigning).
	event.PubKey = key.Pubkey
	rawID := event.GetID()
	if rawID == "" {
		return "", errors.New("failed to compute event id")
	}
	eventHash, err := hex.DecodeString(rawID)
	if err != nil || len(eventHash) != 32 {
		return "", fmt.Errorf("invalid event id (need 32-byte hex): %w", err)
	}

	// Decrypt signer's share via user's vault encryptor.
	sharePlain, err := s.decryptFrostShareForCosign(ctx, share.EncryptedShare, vaultToken, key.OwnerID)
	if err != nil {
		return "", fmt.Errorf("decrypt signer share: %w", err)
	}

	// Extract the joint pubkey (compressed form derivable from x-only Nostr pubkey).
	// Nostr pubkeys are x-only; we prepend 0x02 to lift to even-Y (matches DKG storage convention).
	jointPubkeyHex := "02" + key.Pubkey

	// Begin cosign session.
	begin, err := s.frostUserSigner.BeginCosign(frost.UserCosignSetup{
		KeyID:                    key.ID,
		JointPubkeyHex:           jointPubkeyHex,
		SignerShareScalar:        sharePlain,
		SignerVerificationShare:  share.VerificationShare,
		UserVerificationShareHex: share.UserVerificationShareHex,
		EventHash:                eventHash,
	})
	if err != nil {
		return "", fmt.Errorf("begin cosign: %w", err)
	}

	// Build cosign-request payload for the browser.
	payload := &CosignRequestPayload{
		V:           1,
		EventToSign: event,
		EventID:     rawID,
		SignerCommitment: CosignCommitment{
			Hiding:  begin.SignerCommitmentHidingHex,
			Binding: begin.SignerCommitmentBindingHex,
		},
		SessionID: begin.SessionID,
		KeyID:     key.ID,
	}

	// Publish + wait for response over relays.
	relays := s.relaysFor(key.Pubkey)
	if len(relays) == 0 {
		return "", errors.New("no relays configured for FROST cosign channel")
	}
	signerEphemeralSK := nostr.GeneratePrivateKey()
	signerEphemeralPK, err := nostr.GetPublicKey(signerEphemeralSK)
	if err != nil {
		return "", fmt.Errorf("derive cosign ephemeral pubkey: %w", err)
	}
	// Override the payload signer identity: publish uses fresh ephemeral.
	// We use one keypair for the whole session so the response subscription
	// filter can match on p:signerEphemeralPK.
	// (publishCosignRequest generates its own SK; we re-inline here to
	// share the same SK with the waiter.)
	plaintext, _ := json.Marshal(payload)
	convKey, err := nip44.GenerateConversationKey(clientPubkey, signerEphemeralSK)
	if err != nil {
		return "", fmt.Errorf("nip44 conversation key: %w", err)
	}
	ciphertext, err := nip44.Encrypt(string(plaintext), convKey)
	if err != nil {
		return "", fmt.Errorf("nip44 encrypt: %w", err)
	}
	requestEvent := &nostr.Event{
		PubKey:    signerEphemeralPK,
		CreatedAt: nostr.Now(),
		Kind:      KindCosignRequest,
		Tags: nostr.Tags{
			{"p", clientPubkey},
			{"session", begin.SessionID},
			{"key_id", key.ID},
		},
		Content: ciphertext,
	}
	if err := requestEvent.Sign(signerEphemeralSK); err != nil {
		return "", fmt.Errorf("sign cosign event: %w", err)
	}
	pubCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	published := 0
	for _, relayURL := range relays {
		if err := s.relayClient.PublishToRelay(pubCtx, relayURL, requestEvent); err == nil {
			published++
		}
	}
	if published == 0 {
		return "", errors.New("failed to publish cosign request to any user relay")
	}
	slog.Info("cosign request published", "session_id", begin.SessionID, "key_id", key.ID, "relays", published)

	// Wait for response.
	resp, err := s.waitForCosignResponse(ctx, signerEphemeralSK, signerEphemeralPK, begin.SessionID, relays, 45*time.Second)
	if err != nil {
		return "", fmt.Errorf("cosign response: %w", err)
	}
	if !resp.Approved {
		reason := resp.Reason
		if reason == "" {
			reason = "denied by user"
		}
		return "", fmt.Errorf("cosign denied: %s", reason)
	}

	// Complete cosign — combines partials into a 64-byte BIP-340 sig.
	sigBytes, err := s.frostUserSigner.CompleteCosign(frost.CompleteCosignInput{
		SessionID:                begin.SessionID,
		UserCommitmentHidingHex:  resp.UserCommitment.Hiding,
		UserCommitmentBindingHex: resp.UserCommitment.Binding,
		UserPartialSignatureHex:  resp.PartialSignature,
	})
	if err != nil {
		return "", fmt.Errorf("complete cosign: %w", err)
	}

	// Attach signature to event, return signed JSON.
	event.ID = rawID
	event.Sig = hex.EncodeToString(sigBytes)
	data, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// decryptFrostShareForCosign decrypts the signer's Vault-encrypted FROST
// share using the user's transit token. Returns the raw 32-byte scalar.
func (s *Signer) decryptFrostShareForCosign(ctx context.Context, encryptedShare []byte, vaultToken, ownerID string) ([]byte, error) {
	_ = ctx
	_ = vaultToken
	_ = ownerID
	// TODO: bridge to the user's Vault transit encryptor. For P4c end-to-end
	// with in-memory encryption backends (dev/test), the existing
	// s.encryptor.Decrypt path works if the share was written using it.
	if s.encryptor != nil {
		plaintext, err := s.encryptor.Decrypt(string(encryptedShare))
		if err != nil {
			return nil, err
		}
		return []byte(plaintext), nil
	}
	return encryptedShare, nil
}

// handleBatchSign signs multiple events in one request to reduce round-trips on rate-limited relays
// Cloistr extension: params is an array of JSON-encoded events
// Returns a JSON array of signed events in the same order
func (s *Signer) handleBatchSign(ctx context.Context, targetPubkey, privateKey string, params []string, perm *storage.Permission) (string, error) {
	if len(params) < 1 {
		return "", errors.New("missing events parameter")
	}

	signedEvents := make([]json.RawMessage, 0, len(params))

	disposable := s.keyIsDisposable(ctx, targetPubkey)
	defer applyBaseJitter()
	if disposable {
		defer applyDisposableJitter()
	}

	for i, param := range params {
		var event nostr.Event
		if err := json.Unmarshal([]byte(param), &event); err != nil {
			return "", fmt.Errorf("invalid event at index %d: %w", i, err)
		}
		if IsConfirmProof(event.Tags) {
			return "", errConfirmProof
		}

		// Check if kind is allowed
		if len(perm.AllowedKinds) > 0 {
			allowed := false
			for _, k := range perm.AllowedKinds {
				if k == event.Kind {
					allowed = true
					break
				}
			}
			if !allowed {
				return "", fmt.Errorf("kind %d not allowed at index %d", event.Kind, i)
			}
		}

		if disposable {
			if reason, blocked := disposableKindRefusal[event.Kind]; blocked {
				return "", fmt.Errorf("event at index %d: %s", i, reason)
			}
			stripFingerprintTags(&event)
		}

		// Set pubkey and sign
		event.PubKey = targetPubkey
		if err := event.Sign(privateKey); err != nil {
			return "", fmt.Errorf("signing failed at index %d: %w", i, err)
		}

		data, err := json.Marshal(event)
		if err != nil {
			return "", fmt.Errorf("failed to marshal signed event at index %d: %w", i, err)
		}
		signedEvents = append(signedEvents, data)
	}

	// Return array of signed events
	result, err := json.Marshal(signedEvents)
	if err != nil {
		return "", err
	}

	// Record batch size for performance metrics
	metrics.RecordBatchSignSize(len(signedEvents))

	return string(result), nil
}

func (s *Signer) handleNIP04Encrypt(ctx context.Context, targetPubkey, privateKey string, params []string) (string, error) {
	if len(params) < 2 {
		return "", errors.New("missing parameters (need pubkey and plaintext)")
	}

	if s.keyIsDisposable(ctx, targetPubkey) {
		return "", errors.New("disposable-mode key refuses nip04_encrypt (NIP-04 leaks recipient via p-tag); use nip44_encrypt with NIP-17 gift-wrap instead")
	}

	thirdPartyPubkey := params[0]
	plaintext := params[1]

	sharedSecret, err := nip04.ComputeSharedSecret(thirdPartyPubkey, privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to compute shared secret: %w", err)
	}

	ciphertext, err := nip04.Encrypt(plaintext, sharedSecret)
	if err != nil {
		return "", fmt.Errorf("encryption failed: %w", err)
	}

	return ciphertext, nil
}

func (s *Signer) handleNIP04Decrypt(privateKey string, params []string) (string, error) {
	if len(params) < 2 {
		return "", errors.New("missing parameters (need pubkey and ciphertext)")
	}

	thirdPartyPubkey := params[0]
	ciphertext := params[1]

	sharedSecret, err := nip04.ComputeSharedSecret(thirdPartyPubkey, privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to compute shared secret: %w", err)
	}

	plaintext, err := safe.DecryptNIP04(ciphertext, sharedSecret)
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

func (s *Signer) handleNIP44Encrypt(privateKey string, params []string) (string, error) {
	if len(params) < 2 {
		return "", errors.New("missing parameters (need pubkey and plaintext)")
	}

	thirdPartyPubkey := normalizePubkey(params[0])
	plaintext := params[1]

	conversationKey, err := nip44.GenerateConversationKey(thirdPartyPubkey, privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to generate conversation key: %w", err)
	}

	ciphertext, err := nip44.Encrypt(plaintext, conversationKey)
	if err != nil {
		return "", fmt.Errorf("encryption failed: %w", err)
	}

	return ciphertext, nil
}

func (s *Signer) handleNIP44Decrypt(privateKey string, params []string) (string, error) {
	if len(params) < 2 {
		return "", errors.New("missing parameters (need pubkey and ciphertext)")
	}

	thirdPartyPubkey := normalizePubkey(params[0])
	ciphertext := params[1]

	conversationKey, err := nip44.GenerateConversationKey(thirdPartyPubkey, privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to generate conversation key: %w", err)
	}

	plaintext, err := safe.DecryptNIP44(ciphertext, conversationKey)
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

func (s *Signer) sendResult(ctx context.Context, signerPubkey, privateKey, clientPubkey, sourceRelay, requestID, result string, useNIP44 bool) {
	response := NIP46Response{
		ID:     requestID,
		Result: result,
	}
	s.sendResponse(ctx, signerPubkey, privateKey, clientPubkey, sourceRelay, response, useNIP44)
}

func (s *Signer) sendError(ctx context.Context, signerPubkey, privateKey, clientPubkey, sourceRelay, requestID, errMsg string, useNIP44 bool) {
	response := NIP46Response{
		ID:    requestID,
		Error: errMsg,
	}
	s.sendResponse(ctx, signerPubkey, privateKey, clientPubkey, sourceRelay, response, useNIP44)
}

func (s *Signer) sendResponse(ctx context.Context, signerPubkey, privateKey, clientPubkey, sourceRelay string, response NIP46Response, useNIP44 bool) {
	sendStart := time.Now()

	data, err := json.Marshal(response)
	if err != nil {
		slog.Error("failed to marshal response", "error", err, "request_id", shorten.To(response.ID, 8))
		return
	}

	var encrypted string
	if useNIP44 {
		// Use NIP-44 encryption (normalize pubkey in case it has 02/03 prefix)
		conversationKey, err := nip44.GenerateConversationKey(normalizePubkey(clientPubkey), privateKey)
		if err != nil {
			slog.Error("failed to generate conversation key", "error", err)
			return
		}
		encrypted, err = nip44.Encrypt(string(data), conversationKey)
		if err != nil {
			slog.Error("failed to encrypt response with NIP-44", "error", err)
			return
		}
	} else {
		// Use NIP-04 encryption
		sharedSecret, err := nip04.ComputeSharedSecret(clientPubkey, privateKey)
		if err != nil {
			slog.Error("failed to compute shared secret", "error", err)
			return
		}
		encrypted, err = nip04.Encrypt(string(data), sharedSecret)
		if err != nil {
			slog.Error("failed to encrypt response with NIP-04", "error", err)
			return
		}
	}

	// Create response event
	event := nostr.Event{
		Kind:      KindNIP46Response,
		Content:   encrypted,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      nostr.Tags{{"p", clientPubkey}},
		PubKey:    signerPubkey,
	}

	if err := event.Sign(privateKey); err != nil {
		slog.Error("failed to sign response", "error", err)
		return
	}

	// Get or create per-key relay client for this signer key
	// This provides isolated rate limits per key
	keyRelays := s.relaysFor(signerPubkey)
	keyClient := s.keyRelayManager.GetClient(ctx, signerPubkey, privateKey, keyRelays)

	// Build list of relays to try for response
	// Respect user choice: if key has custom relays, use those; otherwise use config defaults
	var preferredRelays []string
	if len(keyRelays) > 0 {
		// User configured custom relays for this key - respect their choice
		preferredRelays = keyRelays
	} else {
		// Key uses defaults - we can prefer our relay (no rate limiting for kind:24133)
		preferredRelays = s.config.Relays
	}

	// Build final list: preferred relays first, source relay as fallback
	relaysToTry := make([]string, 0, len(preferredRelays)+1)
	sourceInPreferred := false
	for _, r := range preferredRelays {
		relaysToTry = append(relaysToTry, r)
		if r == sourceRelay {
			sourceInPreferred = true
		}
	}
	// Add source relay as fallback if not already in preferred list
	if !sourceInPreferred {
		relaysToTry = append(relaysToTry, sourceRelay)
	}

	// Try each relay until one succeeds
	publishStart := time.Now()
	var lastErr error
	var successRelay string
	for _, relay := range relaysToTry {
		if err := keyClient.PublishToRelay(ctx, relay, &event); err != nil {
			slog.Debug("publish attempt to relay failed",
				"request_id", shorten.To(response.ID, 8),
				"relay_host", relay,
				"error", err,
			)
			lastErr = err
			continue
		}
		successRelay = relay
		break
	}

	if successRelay == "" {
		slog.Error("failed to publish response to any relay",
			"request_id", shorten.To(response.ID, 8),
			"relays_tried", relaysToTry,
			"last_error", lastErr,
			"publish_ms", time.Since(publishStart).Milliseconds(),
		)
		return
	}

	slog.Info("sent response",
		"request_id", shorten.To(response.ID, 8),
		"relay_host", successRelay,
		"event_id", event.ID,
		"has_error", response.Error != "",
		"nip44", useNIP44,
		"encrypt_ms", publishStart.Sub(sendStart).Milliseconds(),
		"publish_ms", time.Since(publishStart).Milliseconds(),
	)
}

// errUnprefixedKey: a stored nsec with no format prefix is legacy plaintext
// (written by a signer that once ran without ENCRYPTION_KEY) or unknown. It is
// never loaded as-is; re-store it encrypted first.
var errUnprefixedKey = errors.New("stored key has no encryption prefix (plaintext or unknown format); refused")

// serverHeldKey decrypts a server-held ("enc:") key. User-held formats are
// handled by the callers before this; anything else is refused.
func (s *Signer) serverHeldKey(material string) (string, error) {
	if !crypto.IsEncrypted(material) {
		return "", errUnprefixedKey
	}
	if s.encryptor == nil {
		return "", errors.New("no encryptor for a server-held key")
	}
	pt, err := s.encryptor.Decrypt(material)
	if err != nil {
		return "", fmt.Errorf("decrypt server-held key: %w", err)
	}
	return pt, nil
}

// resolveSigningKey returns the private key for pubkey, loading it from storage
// if this process has not got it in memory.
//
// # WHY THIS EXISTS
//
// s.keys is a PER-PROCESS map. It is populated at startup, and by RegisterKey
// at login — which is documented "runtime, not persisted". cloistr-signer runs
// with 2 replicas and no session affinity, so a key unlocked on pod A simply
// does not exist on pod B.
//
// Measured in production 2026-08-25, same 30-minute window:
//
//	pod 4vcrl:  5 nostrconnect responses sent,  2 "key not found"
//	pod qbhtp:  0 nostrconnect responses sent,  4 "key not found"
//
// So whether a user's sign-in worked was a coin flip on which pod took the
// request. POST /nostrconnect/session returned 200 either way, then the
// responder found no key and returned silently, and the browser waited 30s for
// an ack that was never going to come.
//
// Falling back to storage makes any replica able to answer for any
// server-held key. It deliberately applies the SAME rules as the startup
// loader: user-held keys (Vault transit or a passphrase-derived KEK) cannot be
// decrypted server-side by design and are reported as unavailable rather than
// being passed through as if the ciphertext were the key.
func (s *Signer) resolveSigningKey(ctx context.Context, pubkey string) (string, bool) {
	s.keysLock.RLock()
	privateKey, ok := s.keys[pubkey]
	s.keysLock.RUnlock()
	if ok && privateKey != "" {
		return privateKey, true
	}

	key, err := s.storage.GetKeyByPubkey(ctx, pubkey)
	if err != nil || key == nil || key.EncryptedNsec == "" {
		return "", false
	}

	material := key.EncryptedNsec
	if method := crypto.DetectEncryptionMethod(material); method.UserHeld() {
		// Unavailable to this process without the user, unless a live session
		// seal ("stay signed in") can restore it. Not an error to shout about;
		// the caller decides how to surface it.
		return s.restoreUserHeldKey(ctx, pubkey)
	}
	decrypted, decErr := s.serverHeldKey(material)
	if decErr != nil {
		slog.Error("key not loaded on demand", "pubkey", shorten.ID(pubkey), "error", decErr)
		return "", false
	}
	material = decrypted

	// Cache so the next request on this pod takes the fast path.
	s.keysLock.Lock()
	s.keys[pubkey] = material
	s.keysLock.Unlock()

	slog.Info("loaded key on demand (not in this pod's memory)", "pubkey", shorten.ID(pubkey))
	return material, true
}

// SendNostrConnectResponse sends a connect response to a client for nostrconnect:// flow
func (s *Signer) SendNostrConnectResponse(ctx context.Context, signerPubkey, clientPubkey, relayURL, secret string) {
	privateKey, ok := s.resolveSigningKey(ctx, signerPubkey)
	if !ok {
		// Returning silently here is what stranded the browser for 30s: the
		// session had already been approved with a 200, so the client sat
		// waiting for an ack that was never sent. Log loudly enough to alert on.
		slog.Error("key not found for nostrconnect, client will get NO response",
			"pubkey", shorten.ID(signerPubkey),
			"client", shorten.ID(clientPubkey),
			"hint", "user-held key not unlocked on this replica, or key missing from storage")
		return
	}

	// Build connect response
	// Per NIP-46/nostr-tools: result MUST be the secret for validation
	// The client checks: response.result === uri.searchParams.get('secret')
	response := NIP46Response{
		ID:     secret,
		Result: secret,
	}

	data, err := json.Marshal(response)
	if err != nil {
		slog.Error("failed to marshal nostrconnect response", "error", err)
		return
	}

	// Use NIP-44 encryption (modern standard per NIP-46 spec)
	// Primal and other modern clients expect NIP-44
	conversationKey, err := nip44.GenerateConversationKey(clientPubkey, privateKey)
	if err != nil {
		slog.Error("failed to generate conversation key for nostrconnect", "error", err)
		return
	}

	encrypted, err := nip44.Encrypt(string(data), conversationKey)
	if err != nil {
		slog.Error("failed to encrypt nostrconnect response", "error", err)
		return
	}

	// Create response event
	event := nostr.Event{
		Kind:      KindNIP46Response,
		Content:   encrypted,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      nostr.Tags{{"p", clientPubkey}},
		PubKey:    signerPubkey,
	}

	if err := event.Sign(privateKey); err != nil {
		slog.Error("failed to sign nostrconnect response", "error", err)
		return
	}

	// A signer with no relay client cannot deliver the ack. Crashing here would
	// take the whole process down over one client's connect attempt, so refuse
	// loudly instead — this is the same "client will get NO response" class as
	// a locked key, and must be as visible.
	if s.relayClient == nil {
		slog.Error("no relay client; nostrconnect ack cannot be sent, client will get NO response",
			"relay_host", relayURL, "client", shorten.ID(clientPubkey))
		return
	}

	// Publish to the specified relay
	if err := s.relayClient.PublishToRelay(ctx, relayURL, &event); err != nil {
		slog.Error("failed to publish nostrconnect response", "relay_host", relayURL, "error", err)
		return
	}

	slog.Info("sent nostrconnect response",
		"to", shorten.ID(clientPubkey),
		"relay_host", relayURL, // as the client requested it
		"dialed_relay", s.relayClient.DialURL(relayURL),
		"event_id", event.ID,
		"signer_pubkey", signerPubkey,
	)
}

const defaultReadyDeadline = 180 * time.Second

// stopFinishTimeout has to fit in what the pod's termination grace leaves after
// the drain and the HTTP shutdown (see main).
const stopFinishTimeout = 4 * time.Second

// MarkStartupLoadDone says every key restore of this start has finished. Start
// cannot say so itself: user-held keys are restored afterwards, by the API
// handler (RestoreKeysOnStartup).
func (s *Signer) MarkStartupLoadDone() { s.startupLoadDone.Store(true) }

func (s *Signer) subscriptionPending(pubkey string) {
	s.pendingSubsMu.Lock()
	defer s.pendingSubsMu.Unlock()
	if s.pendingSubs == nil {
		s.pendingSubs = make(map[string]struct{})
	}
	s.pendingSubs[pubkey] = struct{}{}
}

func (s *Signer) subscriptionSettled(pubkey string) {
	s.pendingSubsMu.Lock()
	defer s.pendingSubsMu.Unlock()
	delete(s.pendingSubs, pubkey)
}

// IsReady reports whether this replica can take over signing: the startup key
// restores are done and a relay has confirmed every restored key's
// subscription. During a rolling update the old replica keeps running until
// this is true, so a premature yes leaves nobody listening.
//
// ReadyDeadlineSeconds after Start it says yes regardless, with one WARN, so a
// single broken key or relay cannot keep a replica out forever. Once ready it
// stays ready: a later sign-in opening a subscription must not undo it.
func (s *Signer) IsReady() bool {
	if s.ready.Load() {
		return true
	}
	loaded := s.startupLoadDone.Load()
	s.pendingSubsMu.Lock()
	pending := len(s.pendingSubs)
	s.pendingSubsMu.Unlock()

	if loaded && pending == 0 {
		if s.ready.CompareAndSwap(false, true) {
			slog.Info("signer ready: keys restored and subscribed", "seconds", int(time.Since(s.startedAt).Seconds()))
		}
		return true
	}

	deadline := defaultReadyDeadline
	if s.config != nil && s.config.ReadyDeadlineSeconds > 0 {
		deadline = time.Duration(s.config.ReadyDeadlineSeconds) * time.Second
	}
	if s.startedAt.IsZero() || time.Since(s.startedAt) < deadline {
		return false
	}
	if s.ready.CompareAndSwap(false, true) {
		slog.Warn("readiness deadline reached; serving anyway",
			"key_restore_done", loaded, "keys_not_subscribed", pending)
	}
	return true
}

// GetStatus returns the current signer status
func (s *Signer) GetStatus() map[string]interface{} {
	var connectedRelays []string
	reached := false
	if s.relayClient != nil {
		reached = s.relayClient.Reached()
		connectedRelays = s.config.MapRelaysToPublic(s.relayClient.GetConnectedRelays())
	}
	return map[string]interface{}{
		"keys_loaded":      s.loadedKeyCount(),
		"connected_relays": connectedRelays,
		"relays_reached":   reached,
	}
}

// SetServiceKey sets the signer's OWN identity, used for messages the service
// itself authors. It is deliberately separate from the custody keys in s.keys:
// those belong to users and exist only to be remote-signed with under NIP-46.
//
// Mirrors admin.Handler.SetSignerKey, and is wired from the same source in
// cmd/signer/main.go with the same precedence (RelayAuthKey, else the stored
// signer identity), so there is one service identity and not two.
func (s *Signer) SetServiceKey(pubkey, privateKey string) {
	s.servicePubkey = pubkey
	s.servicePriv = privateKey
}

// buildAdminNotification encrypts `message` to `adminPubkey` and returns the
// signed kind:4 event carrying it.
//
// Split out of notifyAdminsOfPendingRequest so that the property audit finding
// #31 turned on -- WHOSE KEY SIGNS THIS -- is assertable in a test without a
// live relay. The relay client is a concrete type, so the publish path itself
// cannot be mocked without an interface change to a live identity service; the
// authorship decision, which is the part that was wrong, is entirely here.
func (s *Signer) buildAdminNotification(adminPubkey, message string) (*nostr.Event, error) {
	if s.servicePubkey == "" || s.servicePriv == "" {
		return nil, fmt.Errorf("no service key configured")
	}

	sharedSecret, err := nip04.ComputeSharedSecret(adminPubkey, s.servicePriv)
	if err != nil {
		return nil, fmt.Errorf("compute shared secret: %w", err)
	}

	encrypted, err := nip04.Encrypt(message, sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}

	// Authored by the SERVICE. The user's pubkey still appears inside the
	// encrypted body, because that is what the admin needs in order to act on
	// the request; it must not appear as the author.
	event := &nostr.Event{
		Kind:      4, // Encrypted Direct Message
		Content:   encrypted,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      nostr.Tags{{"p", adminPubkey}},
		PubKey:    s.servicePubkey,
	}
	if err := event.Sign(s.servicePriv); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return event, nil
}

// notifyAdminsOfPendingRequest sends a DM to all admins about a pending authorization request.
//
// IT IS SIGNED WITH THE SERVICE'S OWN KEY, NEVER THE USER'S. Audit finding #31,
// 2026-09-06: this function used to set PubKey to the user's pubkey and sign
// with the user's custody key -- the key the bunker holds only in order to
// remote-sign what the user's client asks for. The result was that the service
// composed an activity log of a user's signing session, authored AS that user,
// and published it. The user's client never requested that event and never saw
// it, which is the exact inverse of "client-side publishing always".
//
// The disclosure was not only to the admin. kind:4 encrypts the body and not
// the envelope, so any reader of the relay saw a message from that user's
// identity to an operator admin key, timestamped -- and delivery follows the
// ADMIN's declared relay preferences, which are not necessarily ours.
//
// Nothing about the notification itself needed the user's key: the recipient is
// an admin and the author should be the service. admin.Handler.sendDM was
// already doing it correctly with the same key this now uses.
func (s *Signer) notifyAdminsOfPendingRequest(ctx context.Context, targetPubkey, clientPubkey string, request *NIP46Request) {
	// FAIL CLOSED. With no service identity there is no key this message may
	// legitimately be signed with, and the one thing that must never happen is
	// falling back to the user's. Mirrors admin.Handler.broadcastToAdmins.
	if s.servicePubkey == "" || s.servicePriv == "" {
		slog.Warn("cannot notify admins of pending request: no service key configured; " +
			"notification skipped rather than signed with the user's key")
		return
	}

	// Build notification message
	var eventKindInfo string
	if request.Method == "sign_event" && len(request.Params) > 0 {
		var event nostr.Event
		if err := json.Unmarshal([]byte(request.Params[0]), &event); err == nil {
			eventKindInfo = fmt.Sprintf(" (kind: %d)", event.Kind)
		}
	}

	message := fmt.Sprintf(`🔐 Authorization Request

Client: %s
Key: %s
Method: %s%s
Time: %s

To approve this request, use the API:
POST /api/v1/requests/{id}/approve

To deny:
POST /api/v1/requests/{id}/deny`,
		clientPubkey,
		targetPubkey,
		request.Method,
		eventKindInfo,
		time.Now().UTC().Format(time.RFC3339),
	)

	// Send DM to each admin
	for _, adminPubkey := range s.config.Auth.AdminPubkeys {
		if adminPubkey == "" {
			continue
		}

		// Compute shared secret for NIP-04 encryption, service key <-> admin
		built, err := s.buildAdminNotification(adminPubkey, message)
		if err != nil {
			slog.Error("failed to build admin notification",
				"admin", shorten.ID(adminPubkey),
				"error", err,
			)
			continue
		}
		event := *built

		// Get admin's relay preferences for DM delivery
		var relaysToPublish []string
		if s.relayPrefs != nil {
			prefs, err := s.relayPrefs.GetRelayPrefs(ctx, adminPubkey)
			if err == nil && prefs.HasRelays() {
				// For DMs, publish to admin's all relays (both read and write)
				// This ensures the DM reaches their inbox regardless of read/write split
				relaysToPublish = prefs.AllRelays()
				slog.Debug("using admin relay preferences",
					"admin", shorten.ID(adminPubkey),
					"relays", relaysToPublish,
					"source", prefs.Source,
				)
			}
		}

		// Publish the DM to admin's preferred relays, or fall back to configured relays
		var published bool
		if len(relaysToPublish) > 0 {
			for _, relayURL := range relaysToPublish {
				if err := s.relayClient.PublishToRelay(ctx, relayURL, &event); err != nil {
					slog.Debug("failed to publish to admin relay",
						"admin", shorten.ID(adminPubkey),
						"relay_host", relayURL,
						"error", err,
					)
					continue
				}
				published = true
			}
		}

		// Fall back to configured relays if admin relay prefs failed or weren't available
		if !published {
			if err := s.relayClient.Publish(ctx, &event); err != nil {
				slog.Error("failed to publish admin notification",
					"admin", shorten.ID(adminPubkey),
					"error", err,
				)
				continue
			}
		}

		slog.Info("sent authorization notification to admin",
			"admin", shorten.ID(adminPubkey),
			"client", shorten.ID(clientPubkey),
			"used_prefs", len(relaysToPublish) > 0 && published,
		)
	}
}

// ApproveRequest processes an approved pending authorization request
func (s *Signer) ApproveRequest(requestID string, pendingReq *storage.PendingRequest) {
	s.pendingCtxLock.RLock()
	reqCtx, exists := s.pendingCtx[requestID]
	s.pendingCtxLock.RUnlock()

	if !exists {
		slog.Warn("approve request: context not found, request may have expired", "request_id", requestID)
		return
	}

	// Signal approval
	select {
	case reqCtx.resultChan <- authResult{approved: true, perm: reqCtx.perm}:
		slog.Info("request approved", "request_id", requestID)
	default:
		slog.Warn("approve request: could not send result, channel may be closed", "request_id", requestID)
	}
}

// DenyRequest sends a denial response for a pending authorization request
func (s *Signer) DenyRequest(requestID string, pendingReq *storage.PendingRequest) {
	s.pendingCtxLock.RLock()
	reqCtx, exists := s.pendingCtx[requestID]
	s.pendingCtxLock.RUnlock()

	if !exists {
		slog.Warn("deny request: context not found, request may have expired", "request_id", requestID)
		return
	}

	// Signal denial
	select {
	case reqCtx.resultChan <- authResult{approved: false}:
		slog.Info("request denied", "request_id", requestID)
	default:
		slog.Warn("deny request: could not send result, channel may be closed", "request_id", requestID)
	}
}

// storePendingContext stores the context for a pending authorization request
func (s *Signer) storePendingContext(requestID string, ctx *pendingRequestContext) {
	s.pendingCtxLock.Lock()
	defer s.pendingCtxLock.Unlock()
	s.pendingCtx[requestID] = ctx
}

// removePendingContext removes the context for a pending authorization request
func (s *Signer) removePendingContext(requestID string) {
	s.pendingCtxLock.Lock()
	defer s.pendingCtxLock.Unlock()
	delete(s.pendingCtx, requestID)
}

// waitForAuthorization creates a pending request and waits for approval/denial
func (s *Signer) waitForAuthorization(ctx context.Context, reqCtx *pendingRequestContext, timeout time.Duration) (bool, *storage.Permission, error) {
	// Generate a unique request ID
	requestID := fmt.Sprintf("%s:%s:%d", shorten.To(reqCtx.targetPubkey, 8), shorten.To(reqCtx.clientPubkey, 8), time.Now().UnixNano())

	// Extract event kind if this is a sign_event request
	var eventKind *int
	if reqCtx.request.Method == "sign_event" && len(reqCtx.request.Params) > 0 {
		var event nostr.Event
		if err := json.Unmarshal([]byte(reqCtx.request.Params[0]), &event); err == nil {
			kind := event.Kind
			eventKind = &kind
		}
	}

	// Create pending request in storage
	pendingReq := &storage.PendingRequest{
		ID:           requestID,
		KeyPubkey:    reqCtx.targetPubkey,
		ClientPubkey: reqCtx.clientPubkey,
		Method:       reqCtx.request.Method,
		Params:       make(map[string]interface{}),
		EventKind:    eventKind,
		ExpiresAt:    time.Now().Add(timeout),
		CreatedAt:    time.Now(),
	}

	// Store params (first param if present)
	if len(reqCtx.request.Params) > 0 {
		pendingReq.Params["0"] = reqCtx.request.Params[0]
	}

	if err := s.storage.CreatePendingRequest(ctx, pendingReq); err != nil {
		return false, nil, fmt.Errorf("failed to create pending request: %w", err)
	}

	// Create result channel
	reqCtx.resultChan = make(chan authResult, 1)

	// Store context for later retrieval
	s.storePendingContext(requestID, reqCtx)
	defer func() {
		s.removePendingContext(requestID)
		// Clean up storage
		_ = s.storage.DeletePendingRequest(ctx, requestID)
	}()

	slog.Info("waiting for authorization",
		"request_id", requestID,
		"client", shorten.ID(reqCtx.clientPubkey),
		"timeout", timeout,
	)

	// Poll the database as a fallback for cross-replica approvals. When the
	// approve API lands on a different replica, the in-memory channel never
	// fires, but the permission IS saved to the database. A 2s poll catches
	// this without hammering the DB.
	pollTicker := time.NewTicker(2 * time.Second)
	defer pollTicker.Stop()
	deadline := time.After(timeout)

	for {
		select {
		case result := <-reqCtx.resultChan:
			return result.approved, result.perm, nil
		case <-pollTicker.C:
			// Only a grant saved since the request began ("remember" on
			// another replica) answers it. A grant that already existed is
			// why the request is waiting, never its answer.
			if reqCtx.perm != nil {
				continue
			}
			perm, err := s.grantFor(ctx, reqCtx.targetPubkey, reqCtx.clientPubkey)
			if err == nil && s.isMethodAllowed(perm, reqCtx.request.Method) && !s.shouldRequireApproval(ctx, reqCtx.targetPubkey, perm) {
				slog.Info("cross-replica approval detected via DB poll",
					"request_id", requestID,
					"client", shorten.ID(reqCtx.clientPubkey),
				)
				return true, perm, nil
			}
		case <-deadline:
			return false, nil, fmt.Errorf("authorization timeout")
		case <-ctx.Done():
			return false, nil, ctx.Err()
		}
	}
}
