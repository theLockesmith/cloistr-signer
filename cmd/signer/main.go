package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/relayprefs"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/admin"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/api"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/audit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/claim"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/discovery"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/keyloc"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nostr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/ratelimit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/seal"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/sessionstore"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/web"
	gonostr "github.com/nbd-wtf/go-nostr"
)

func main() {
	// Setup structured logging
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	slog.Info("starting coldforge-signer")

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}
	if err := cfg.Validate(); err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}

	// Initialize storage backend
	store, err := storage.New(cfg.Storage)
	if err != nil {
		slog.Error("failed to initialize storage", "error", err)
		os.Exit(1)
	}

	// Back user sessions with Dragonfly (CACHE_URL) instead of the shared camelot
	// Postgres. Session create/read sits on the login and every-authenticated-
	// request hot path; camelot's inherent write latency there stalls logins for
	// seconds (edge 502). Dragonfly is in-cluster, HA, sub-ms. Graceful fallback:
	// if CACHE_URL is unset or Dragonfly is unreachable at startup, sessions stay
	// in Postgres (functional, just slow). Wrapped before defer so Close covers it.
	if cfg.CacheURL != "" {
		if wrapped, werr := sessionstore.New(store, cfg.CacheURL); werr != nil {
			slog.Warn("Dragonfly session store unavailable; using Postgres-backed sessions", "error", werr)
		} else {
			store = wrapped
			slog.Info("user sessions backed by Dragonfly", "url_present", true)
		}
	}
	defer store.Close()

	// Route all outbound Nostr relay connections through Tor if configured.
	// Uses process-wide HTTP_PROXY / HTTPS_PROXY / ALL_PROXY env vars,
	// which coder/websocket (transitively via go-nostr) respects. This
	// is the "all outbound through Tor" mode - per-key gating requires
	// the upstream dialer hook work documented in TorConfig.
	// Every relay connection is checked against one address policy: our own
	// configured relays, and public wss:// addresses that do not bypass the egress
	// proxy. Websocket dials use http.DefaultClient, so redirects are checked there.
	{
		own := append([]string{}, cfg.Relays...)
		for internal, public := range cfg.RelayPublicMappings {
			own = append(own, internal, public)
		}
		noProxy := os.Getenv("NO_PROXY")
		if noProxy == "" {
			noProxy = os.Getenv("no_proxy")
		}
		relayaddr.Use(relayaddr.NewPolicy(own, noProxy))
		// Process-wide: every caller of http.DefaultClient (or http.Get and
		// friends) from here on inherits this check, and has redirects to
		// private, internal or plain-http addresses refused. Code that needs
		// such a redirect must use its own http.Client.
		http.DefaultClient.CheckRedirect = relayaddr.CheckRedirect
	}

	if cfg.Tor.SOCKS5URL != "" {
		os.Setenv("HTTP_PROXY", cfg.Tor.SOCKS5URL)
		os.Setenv("HTTPS_PROXY", cfg.Tor.SOCKS5URL)
		os.Setenv("ALL_PROXY", cfg.Tor.SOCKS5URL)
		slog.Info("Tor egress enabled - all outbound relay traffic routes through SOCKS5", "url", cfg.Tor.SOCKS5URL)
	}

	// Initialize relay client
	relayClient := nostr.NewClient(cfg.Relays)

	// Set public URL mappings for NIP-42 auth (maps internal K8s URLs to public URLs)
	if len(cfg.RelayPublicMappings) > 0 {
		relayClient.SetPublicURLMappings(cfg.RelayPublicMappings)
	}

	// Initialize encryptor for key encryption at rest. ENCRYPTION_KEY is
	// required: without it the signer would store new keys in plaintext and
	// could not read its own (encrypted) identity, so it refuses to start.
	encryptor, err := newRequiredEncryptor(cfg.Storage.EncryptionKey)
	if err != nil {
		slog.Error("refusing to start", "error", err)
		os.Exit(1)
	}
	slog.Info("key encryption enabled")

	// Load or generate signer identity keypair
	// This is a dedicated key for the signer itself (NIP-42 auth, admin DMs, etc.)
	// A new identity is generated ONLY when none is stored; any failure to read
	// or decrypt the stored one stops the signer rather than overwriting it.
	signerPrivkey, signerPubkey, err := loadOrGenerateSignerIdentity(context.Background(), store, encryptor)
	if err != nil {
		slog.Error("refusing to start: signer identity unavailable", "error", err)
		os.Exit(1)
	}

	// Set auth key for NIP-42 relay authentication
	// Priority: RELAY_AUTH_KEY env var > signer identity
	if cfg.RelayAuthKey != "" {
		relayClient.SetAuthKey(cfg.RelayAuthKey)
		slog.Info("NIP-42 relay auth enabled with explicit key")
	} else if signerPrivkey != "" {
		relayClient.SetAuthKey(signerPrivkey)
		slog.Info("NIP-42 relay auth enabled with signer identity", "pubkey", shorten.ID(signerPubkey))
	} else {
		slog.Warn("no relay auth key available for NIP-42 auth")
	}

	// Initialize discovery client (optional - nil if URL not configured)
	var discoveryClient *discovery.Client
	if cfg.Discovery.URL != "" {
		discoveryClient = discovery.NewClient(discovery.Config{
			URL:       cfg.Discovery.URL,
			Timeout:   time.Duration(cfg.Discovery.Timeout) * time.Second,
			MaxRelays: cfg.Discovery.MaxRelays,
		})
	}

	// Initialize relay selector with discovery and fallback relays
	relaySelector := discovery.NewSelector(discovery.SelectorConfig{
		Discovery:      discoveryClient,
		FallbackRelays: cfg.Relays,
		MaxRelays:      5, // Default max relays in bunker URI
	})

	// Initialize relay preferences client for user relay discovery
	// Used to deliver DMs to admins' preferred relays
	relayPrefsClient, err := newRelayPrefsClient()
	if err != nil {
		slog.Error("invalid relay preferences configuration", "error", err)
		os.Exit(1)
	}
	if err := relayPrefsClient.Validate(); err != nil {
		slog.Warn("relay preferences client has no sources configured, using defaults", "error", err)
	}

	// Initialize audit logger
	var auditLogger audit.Logger
	if cfg.Audit.Enabled {
		auditLogger = audit.NewMemoryLogger(cfg.Audit.MaxEvents)
		slog.Info("audit logging enabled", "backend", cfg.Audit.Backend, "max_events", cfg.Audit.MaxEvents)
	} else {
		slog.Info("audit logging disabled")
	}

	// Initialize Vault client for per-user key encryption
	var vaultClient *vault.Client
	if cfg.Vault.Enabled && cfg.Vault.Address != "" {
		var err error
		vaultClient, err = vault.NewClient(&vault.Config{
			Address:    cfg.Vault.Address,
			Token:      cfg.Vault.Token,
			MountPath:  cfg.Vault.MountPath,
			SkipVerify: cfg.Vault.SkipVerify,
		})
		if err != nil {
			slog.Error("failed to initialize vault client", "error", err)
			os.Exit(1)
		}
		// Verify Vault is reachable
		if err := vaultClient.HealthCheck(context.Background()); err != nil {
			slog.Warn("vault health check failed - per-user key encryption unavailable", "error", err)
			vaultClient = nil
		} else {
			slog.Info("vault client initialized", "address", cfg.Vault.Address)
		}
	}

	// Initialize NIP-46 signer
	nip46Signer := signer.New(cfg, store, relayClient, encryptor, relaySelector, relayPrefsClient, auditLogger)

	// Cross-replica request-claim coordination via Dragonfly (CACHE_URL). With
	// >1 replica this ensures exactly one replica answers each NIP-46 request;
	// without CACHE_URL it is disabled (correct for a single replica). Connection
	// failure is non-fatal — the signer degrades to per-replica processing.
	requestClaimer, err := claim.New(cfg.CacheURL, time.Duration(cfg.RequestClaimTTLSeconds)*time.Second)
	if err != nil {
		slog.Warn("request-claim coordination unavailable; running without it", "error", err)
	} else if requestClaimer != nil {
		nip46Signer.SetClaimer(requestClaimer)
		defer requestClaimer.Close()
	} else {
		slog.Info("request-claim coordination disabled (no CACHE_URL)")
	}

	// Initialize HTTP API
	apiHandler := api.NewHandler(cfg, nip46Signer, store, encryptor, vaultClient)

	// Rate limiter for the recovery endpoint (/api/v1/recovery/challenge).
	// Prefer Redis/Dragonfly so the limit is cluster-wide across all replicas.
	// Fall back to in-process memory with a warning: limits will multiply by the
	// replica count, so the effective ceiling is N * configured value.
	var recoveryLimiter ratelimit.Limiter
	if cfg.CacheURL != "" {
		rl, rlErr := ratelimit.NewRedis(cfg.CacheURL, "signer:rl:")
		if rlErr != nil {
			slog.Warn("recovery rate limiter: Redis init failed, falling back to memory (per-replica)", "error", rlErr)
			recoveryLimiter = ratelimit.NewMemory()
		} else {
			slog.Info("recovery rate limiter: Redis-backed (cluster-wide)")
			recoveryLimiter = rl
		}
	} else {
		slog.Warn("recovery rate limiter: using memory backend (per-replica; accurate only with a single replica)")
		recoveryLimiter = ratelimit.NewMemory()
	}
	apiHandler.SetLimiter(recoveryLimiter)

	// IP hasher for per-IP rate limiting. Created unconditionally — it is cheap
	// and the handler only consults it when TrustedProxyHeader is configured.
	// IP hasher for the per-IP limits. With a replica-shared secret every pod
	// maps an address to the same bucket (one budget, not one per pod). The
	// base is derived from SIGNER_FORWARD_SECRET under its own label, so the
	// forward secret itself is never used as an HMAC key for IPs.
	var authIPHasher *ratelimit.IPHasher
	if len(cfg.ForwardSecret) >= 32 {
		mac := hmac.New(sha256.New, []byte(cfg.ForwardSecret))
		mac.Write([]byte("cloistr-signer ip-bucket base v1"))
		authIPHasher = ratelimit.NewSharedIPHasher(mac.Sum(nil), cfg.Recovery.IPSecretRotation, nil)
		slog.Info("per-IP limits: shared IP hash across replicas")
	} else if ipHasher, ihErr := ratelimit.NewIPHasher(cfg.Recovery.IPSecretRotation); ihErr != nil {
		slog.Warn("recovery rate limiter: failed to create IP hasher; per-IP limiting disabled", "error", ihErr)
	} else {
		authIPHasher = ipHasher
		slog.Warn("per-IP limits: no shared secret (SIGNER_FORWARD_SECRET); each replica counts separately")
	}
	if authIPHasher != nil {
		apiHandler.SetIPHasher(authIPHasher)
	}

	// Initialize Web UI
	webHandler, err := web.New(cfg, store, nip46Signer, nip46Signer, discoveryClient)
	if err != nil {
		slog.Error("failed to initialize web handler", "error", err)
		os.Exit(1)
	}
	// The legacy web sign-in shares the API sign-in's attempt limits.
	webHandler.SetAuthLimits(recoveryLimiter, authIPHasher)

	// Create HTTP server
	mux := http.NewServeMux()
	apiHandler.RegisterRoutes(mux)
	webHandler.RegisterRoutes(mux)

	// Prometheus metrics: on a separate in-cluster listener when
	// METRICS_ADDRESS is set, otherwise on the public mux (legacy).
	metricsServer := metrics.Setup(mux, cfg.Server.MetricsAddress)
	if metricsServer != nil {
		go func() {
			slog.Info("metrics listener enabled", "address", metricsServer.Addr)
			if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("metrics listener error", "error", err)
			}
		}()
	} else {
		slog.Warn("metrics served on the public port; set METRICS_ADDRESS to keep them in-cluster")
	}

	// Wrap with metrics middleware, then with CORS middleware for
	// cross-subdomain SSO (unified-auth-design §5). CORS wraps metrics so that
	// preflight OPTIONS requests get the ACAO headers before any metric
	// recording. NIP-05 sets its own Access-Control-Allow-Origin: * and is not
	// affected because CORSMiddleware only activates on /api/v1/* paths.
	handler := api.CORSMiddleware(cfg)(metrics.Middleware(mux))

	server := &http.Server{
		Addr:         cfg.Server.Address,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start relay connections
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Retry account-deletion objects that could not be deleted yet (e.g. a
	// Vault transit key before the signer policy allows deleting it).
	go apiHandler.RunRetainedDeletionSweep(ctx)

	// Keep the signer's Vault token alive for the life of the process. Vault
	// service tokens have a finite lease; without renewal the token expires
	// (default 768h) and every transit-key op 403s, silently breaking per-user
	// key provisioning. Pair with a periodic token minted by the Atlas playbook.
	if vaultClient != nil {
		go vaultClient.StartTokenRenewal(ctx)
	}

	if err := nip46Signer.Start(ctx); err != nil {
		slog.Error("failed to start signer", "error", err)
		os.Exit(1)
	}

	// Restore Vault-encrypted keys for users with active sessions. Without
	// this, a pod restart wipes the in-memory key map and signing silently
	// breaks for every user until they each log out and back in.
	go apiHandler.RestoreVaultKeysOnStartup(context.Background())

	// Keep each live session's per-user Vault token alive. A session outlives
	// the token it was issued by roughly ten to one, and the token cannot be
	// re-minted without the user's password, so without renewal every session
	// eventually loses Vault access while still looking signed in.
	go apiHandler.StartUserTokenRenewal(ctx)

	// "Stay signed in": restore sealed keys now and on every replica pass, so a
	// deploy doesn't lock out users who chose to stay signed in.
	configureStaySignedIn(apiHandler, cfg, vaultClient)
	go apiHandler.RunStaySignedIn(ctx)

	// Initialize admin handler for DM-based management
	adminHandler := admin.New(cfg, store, relayClient, relayPrefsClient, nip46Signer, nip46Signer)
	adminHandler.SetEncryptor(encryptor)

	// Set the admin communication key using signer identity
	// One service identity, shared by everything the service itself authors.
	// nip46Signer needs it for the pending-authorization notification, which
	// used to be signed with the requesting USER's custody key (audit #31).
	if cfg.RelayAuthKey != "" {
		pubkey, err := gonostr.GetPublicKey(cfg.RelayAuthKey)
		if err == nil {
			adminHandler.SetSignerKey(pubkey, cfg.RelayAuthKey)
			nip46Signer.SetServiceKey(pubkey, cfg.RelayAuthKey)
			slog.Info("admin handler using explicit relay auth key", "pubkey", shorten.ID(pubkey))
		}
	} else if signerPrivkey != "" {
		adminHandler.SetSignerKey(signerPubkey, signerPrivkey)
		nip46Signer.SetServiceKey(signerPubkey, signerPrivkey)
		slog.Info("admin handler using signer identity", "pubkey", shorten.ID(signerPubkey))
	} else {
		// Not fatal: admin notifications are optional. But say so, because the
		// alternative used to be silently signing as the user.
		slog.Warn("no service identity available; admin notifications disabled")
	}

	// Start admin DM listener
	if err := adminHandler.Start(ctx); err != nil {
		slog.Warn("failed to start admin handler", "error", err)
	}

	// Initialize distributed DKG and remote signer if switched on, encryption is enabled and we have a signer identity
	if !cfg.DistributedFrost {
		slog.Info("distributed FROST off: not listening for key generation or co-sign messages")
	} else if encryptor != nil && signerPrivkey != "" {
		frostEncAdapter := &frostEncryptorAdapter{enc: encryptor}

		// Initialize distributed DKG
		distributedDKG, err := frost.NewDistributedDKG(store, frostEncAdapter, relayClient, signerPrivkey)
		if err != nil {
			slog.Warn("failed to initialize distributed DKG", "error", err)
		} else {
			apiHandler.SetDistributedDKG(distributedDKG)
			// Start listening for DKG messages
			go func() {
				if err := distributedDKG.StartDMListener(ctx); err != nil {
					slog.Warn("distributed DKG listener stopped", "error", err)
				}
			}()
			slog.Info("distributed DKG enabled", "pubkey", shorten.ID(signerPubkey))
		}

		// Initialize remote signer for distributed signing
		remoteSigner, err := frost.NewRemoteSigner(store, frostEncAdapter, relayClient, signerPrivkey)
		if err != nil {
			slog.Warn("failed to initialize remote signer", "error", err)
		} else {
			apiHandler.SetRemoteSigner(remoteSigner)
			// Start listening for signing messages
			go func() {
				if err := remoteSigner.StartListener(ctx); err != nil {
					slog.Warn("remote signer listener stopped", "error", err)
				}
			}()
			slog.Info("distributed FROST signing enabled", "pubkey", shorten.ID(signerPubkey))
		}
	}

	// Periodic cleanup of expired storage records (privacy-architecture §3.6:
	// retention sweep). Without this, expired sessions, requests, and bunker
	// secrets accumulate indefinitely even though their expires_at has passed.
	// Hourly cadence balances DB pressure against retention-window slack.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				if err := store.CleanExpiredSessions(cleanupCtx); err != nil {
					slog.Warn("cleanup expired sessions failed", "error", err)
				}
				if err := store.CleanExpiredRequests(cleanupCtx); err != nil {
					slog.Warn("cleanup expired requests failed", "error", err)
				}
				if err := store.CleanExpiredUserSessions(cleanupCtx); err != nil {
					slog.Warn("cleanup expired user sessions failed", "error", err)
				}
				if err := store.CleanExpiredBunkerSecrets(cleanupCtx); err != nil {
					slog.Warn("cleanup expired bunker secrets failed", "error", err)
				}
				// Recovery challenges are retained past expiry so a replay is
				// rejected as spent rather than looking like an unknown nonce;
				// the sweep drops them once that no longer matters (24h).
				if n, err := store.DeleteExpiredRecoveryChallenges(cleanupCtx); err != nil {
					slog.Warn("cleanup expired recovery challenges failed", "error", err)
				} else if n > 0 {
					slog.Info("cleaned expired recovery challenges", "count", n)
				}
				cancel()
			}
		}
	}()

	// Cover-traffic emitter (privacy-architecture §3.11): publishes ephemeral
	// NIP-17-shaped decoys to relays of keys with cover_traffic enabled, on a
	// randomized 15-30 minute cadence. Decoys are signed by one-time-use
	// ephemeral keys, never by user signing material.
	coverEmitter := signer.NewCoverTrafficEmitter(store, relayClient)
	go coverEmitter.Run(ctx)

	// Send boot notification to admins (async)
	go func() {
		// Give relays a moment to connect
		time.Sleep(2 * time.Second)
		adminHandler.SendBootNotification(ctx)
	}()

	// Start HTTP server in goroutine
	go func() {
		slog.Info("starting HTTP server", "address", cfg.Server.Address)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("HTTP server error", "error", err)
			os.Exit(1)
		}
	}()

	// Cross-replica forwarding: a session request that lands on a replica not
	// holding the user's key is forwarded to the one that does.
	var forwardServer *http.Server
	var keyLocations *keyloc.Registry
	stopKeyLocationRefresh := func() {}
	if cfg.ForwardSecret != "" && cfg.CacheURL != "" {
		self, err := keyloc.SelfAddr(cfg.PodIP, cfg.ForwardPort)
		if err != nil {
			slog.Error("cross-replica forwarding disabled: cannot determine pod address", "error", err)
		} else if reg, err := keyloc.NewFromURL(cfg.CacheURL, self); err != nil {
			slog.Error("cross-replica forwarding disabled: key-location registry unavailable", "error", err)
		} else if err := apiHandler.SetForwarding([]byte(cfg.ForwardSecret), reg); err != nil {
			slog.Error("cross-replica forwarding disabled", "error", err)
		} else {
			keyLocations = reg
			refreshCtx, stopRefresh := context.WithCancel(ctx)
			stopKeyLocationRefresh = stopRefresh
			go reg.Run(refreshCtx, nip46Signer.LoadedKeyPubkeys)
			forwardServer = &http.Server{
				Addr:         ":" + cfg.ForwardPort,
				Handler:      apiHandler.ForwardHandler(),
				ReadTimeout:  10 * time.Second,
				WriteTimeout: 15 * time.Second,
			}
			go func() {
				slog.Info("cross-replica forwarding enabled", "self", self)
				if err := forwardServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					slog.Error("forward listener error", "error", err)
				}
			}()
		}
	} else {
		slog.Info("cross-replica forwarding disabled (needs SIGNER_FORWARD_SECRET and CACHE_URL)")
	}

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	// Drain: fail readiness so Kubernetes stops routing here, but keep serving
	// what is already routed until the endpoint change has propagated. Closing
	// at once turns that propagation lag into 502/503s at the edge.
	drain := time.Duration(cfg.ShutdownDrainSeconds) * time.Second
	slog.Info("shutting down: draining", "seconds", cfg.ShutdownDrainSeconds)
	apiHandler.StartDraining()
	time.Sleep(drain)

	// Graceful shutdown with timeout. Budget against the pod's 45s grace:
	// preStop 5s + drain 10s + this 25s = 40s, leaving 5s before SIGKILL.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer shutdownCancel()

	// Drop this pod's key-location records before it goes away, so another
	// replica does not try to forward to a pod that no longer exists. Stop the
	// refresher first so it cannot re-publish them.
	stopKeyLocationRefresh()
	if keyLocations != nil {
		if err := keyLocations.ForgetAll(shutdownCtx, nip46Signer.LoadedKeyPubkeys()...); err != nil {
			slog.Warn("failed to drop key-location records on shutdown", "error", err)
		} else {
			slog.Info("dropped key-location records on shutdown")
		}
	}

	// Let in-flight HTTP and forwarded requests finish while the signer can
	// still sign them. Both servers close concurrently so forwarded requests
	// get the full window rather than whatever the main server leaves; the
	// signer (relay connections) stops last.
	var closing sync.WaitGroup
	closing.Add(1)
	go func() {
		defer closing.Done()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("server shutdown error", "error", err)
		}
	}()
	if forwardServer != nil {
		closing.Add(1)
		go func() {
			defer closing.Done()
			if err := forwardServer.Shutdown(shutdownCtx); err != nil {
				slog.Error("forward server shutdown error", "error", err)
			}
		}()
	}
	if metricsServer != nil {
		closing.Add(1)
		go func() {
			defer closing.Done()
			if err := metricsServer.Shutdown(shutdownCtx); err != nil {
				slog.Error("metrics server shutdown error", "error", err)
			}
		}()
	}
	closing.Wait()
	nip46Signer.Stop()

	slog.Info("shutdown complete")
}

const signerIdentityKey = "signer_identity_privkey"

// loadOrGenerateSignerIdentity loads the signer's dedicated identity keypair from storage,
// or generates a new one if it doesn't exist. This key is used for NIP-42 relay auth
// and admin DM communication.
func loadOrGenerateSignerIdentity(ctx context.Context, store storage.Storage, encryptor *crypto.Encryptor) (privkey, pubkey string, err error) {
	if encryptor == nil {
		return "", "", errors.New("no encryptor: ENCRYPTION_KEY is required")
	}
	stored, err := store.GetSetting(ctx, signerIdentityKey)
	switch {
	case err == nil:
		return loadStoredSignerIdentity(ctx, store, encryptor, stored)
	case !errors.Is(err, storage.ErrSettingNotFound):
		// A read error is not "no identity": regenerating here would overwrite it.
		return "", "", fmt.Errorf("read signer identity: %w", err)
	}

	// No identity stored yet: generate one and store it encrypted.
	privkey = gonostr.GeneratePrivateKey()
	pubkey, err = gonostr.GetPublicKey(privkey)
	if err != nil {
		return "", "", fmt.Errorf("derive pubkey from generated key: %w", err)
	}
	encrypted, err := encryptor.Encrypt(privkey)
	if err != nil {
		return "", "", fmt.Errorf("encrypt signer identity: %w", err)
	}
	if err := store.SetSetting(ctx, signerIdentityKey, encrypted); err != nil {
		return "", "", fmt.Errorf("store signer identity: %w", err)
	}
	slog.Info("generated new signer identity", "pubkey", pubkey)
	return privkey, pubkey, nil
}

// loadStoredSignerIdentity decrypts and validates a stored identity. It never
// replaces it: a stored value that will not decrypt or is not a valid key is an
// error (wrong or rotated ENCRYPTION_KEY, corrupted row), never a reason to
// generate a new identity. A legacy plaintext identity, written by a signer that
// once ran without ENCRYPTION_KEY, is kept and re-stored encrypted.
func loadStoredSignerIdentity(ctx context.Context, store storage.Storage, encryptor *crypto.Encryptor, stored string) (string, string, error) {
	privkey := stored
	if crypto.IsEncrypted(stored) {
		decrypted, err := encryptor.Decrypt(stored)
		if err != nil {
			return "", "", fmt.Errorf("decrypt stored signer identity (wrong ENCRYPTION_KEY?): %w", err)
		}
		privkey = decrypted
	}
	pubkey, err := gonostr.GetPublicKey(privkey)
	if err != nil {
		return "", "", fmt.Errorf("stored signer identity is not a valid key: %w", err)
	}
	if !crypto.IsEncrypted(stored) {
		encrypted, err := encryptor.Encrypt(privkey)
		if err != nil {
			return "", "", fmt.Errorf("encrypt legacy plaintext signer identity: %w", err)
		}
		if err := store.SetSetting(ctx, signerIdentityKey, encrypted); err != nil {
			return "", "", fmt.Errorf("re-store legacy plaintext signer identity encrypted: %w", err)
		}
		slog.Warn("signer identity was stored in plaintext; re-stored encrypted", "pubkey", pubkey)
	}
	slog.Info("loaded signer identity", "pubkey", pubkey)
	return privkey, pubkey, nil
}

// newRequiredEncryptor builds the at-rest encryptor. An empty key is an error:
// there is no plaintext mode.
func newRequiredEncryptor(key string) (*crypto.Encryptor, error) {
	if key == "" {
		return nil, errors.New("ENCRYPTION_KEY is not set; the signer will not store keys unencrypted")
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		return nil, fmt.Errorf("invalid ENCRYPTION_KEY: %w", err)
	}
	return enc, nil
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

// newRelayPrefsClient builds the relay preferences client from the
// environment. cloistr-common v0.4.0 has no built-in Cloistr URLs, so a missing
// USE_CLOISTR_FALLBACK, or a missing RELAYPREFS_CLOISTR_DISCOVERY /
// RELAYPREFS_CLOISTR_RELAY with the fallback on, is an error naming the
// variable, and the signer refuses to start.
func newRelayPrefsClient() (*relayprefs.Client, error) {
	return relayprefs.NewClientFromEnv()
}

// configureStaySignedIn builds the SESSION_SEALER sealer. A sealer that can't be
// built (no Vault, unwritable key file) falls back to none -- session-only, as
// before -- rather than stopping the signer.
func configureStaySignedIn(h *api.Handler, cfg *config.Config, vaultClient *vault.Client) {
	ss := cfg.StaySignedIn
	var transit seal.Transit
	if vaultClient != nil {
		transit = vaultClient
	}
	s, err := seal.FromConfig(ss.Sealer, ss.Keyfile, ss.VaultKey, transit)
	if err != nil {
		slog.Error("stay signed in: sealer unavailable; offering session-only sign-in", "sealer", ss.Sealer, "error", err)
		s = seal.None{}
	}
	h.SetSealer(s)
	if v, ok := s.(*seal.Vault); ok && vaultClient != nil {
		h.SetSealRotator(vaultClient)
		slog.Info("stay signed in: vault sealer", "transit_key", v.Key())
	} else if k, ok := s.(*seal.Keyfile); ok {
		slog.Info("stay signed in: keyfile sealer", "path", ss.Keyfile, "fingerprint", k.Fingerprint())
		if cfg.SealKeyfileBesideDB() {
			slog.Warn("stay signed in: SESSION_SEAL_KEYFILE is on the database's volume; a snapshot of it can open every seal. Move the key file to its own volume or secret.",
				"keyfile", ss.Keyfile, "database", cfg.Storage.DSN)
		}
	} else {
		slog.Info("stay signed in: sealer none (session-only; split sealing available)", "split", ss.Split)
	}
}
