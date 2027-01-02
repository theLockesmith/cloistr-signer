package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/buildinfo"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/audit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/bunker"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/frost"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/logintime"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/nip05"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/ratelimit"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/relayaddr"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/safe"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/signer"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/authguard"
)

// Handler manages HTTP API endpoints
type Handler struct {
	appSecrets       atomic.Pointer[[]appSecret] // see SetAppSecrets
	config           *config.Config
	signer           *signer.Signer
	storage          storage.Storage
	authConfig       *auth.Config
	encryptor        *crypto.Encryptor
	vaultClient      *vault.Client // For per-user key encryption via Vault transit
	frostCoordinator *frost.Coordinator
	frostKeyGen      *frost.KeyGenerator
	distributedDKG   *frost.DistributedDKG
	remoteSigner     *frost.RemoteSigner
	userDKG          *frost.UserDKG      // FROST 2-of-N user-cosigner DKG (docs/frost-2-of-n-design.md)
	webauthn         *webauthn.WebAuthn  // nil when WebAuthn config is incomplete (e.g. no RPID)
	limiter          ratelimit.Limiter   // rate limiter for unauthenticated endpoints (nil = no limiting)
	ipHasher         *ratelimit.IPHasher // rotating HMAC hasher for per-IP keys (nil = IP limiting disabled)
	keyLoads         keyLoadTracker      // key unlocks in flight on this replica (see key_load_tracker.go)
	forward          *forwarder          // cross-replica session forwarding (nil = disabled, see forward.go)
	routeBudget      time.Duration       // answerInTime deadline; 0 = defaultRouteBudget (tests shorten it)
	accountVault     accountVault        // Vault deletions for account deletion (nil = Vault disabled)
	vaultToken       vaultTokenStatuser  // the signer's own Vault token, for /health (nil = Vault disabled)
	draining         atomic.Bool         // set on SIGTERM; fails readiness while in-flight work finishes
	stay             *staySignedIn       // "stay signed in" session seals (nil = not wired; see stay_signed_in.go)
	stayNow          func() time.Time    // clock for sliding sessions; nil = time.Now (tests override)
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

// isVaultForbidden reports whether an error from the Vault client came from a
// 403 permission-denied response. Used by the login handler to distinguish
// "user record missing → try to provision" (retriable) from "user is
// locked-out or ACL-denied" (not retriable — provisioning cannot fix it and
// costs 3-5s of raft-write latency on the current cluster). Vault surfaces
// these as errors of the form: `authentication failed (status 403): ...` or
// `vault error (status 403): ...`, formatted by the client wrappers in
// internal/vault/vault.go. String match is sufficient — the wrapper is the
// only source of that text.
func isVaultForbidden(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "status 403")
}

// passwordNeeded: a sign-in that lasts longer than its Vault token (31 days, see
// vault.userTokenHardMax) goes on signing, but cannot open or store a key in
// Vault. Not a 401: the sign-in itself is fine.
const passwordNeeded = "you have been signed in for a long time, and this needs your password again: please sign out, sign in with your password, and try once more"

// vaultTokenEnded answers a request that Vault refused because the sign-in's
// token has ended, and reports whether it did. Any other err is the caller's.
func (h *Handler) vaultTokenEnded(w http.ResponseWriter, err error, userID string) bool {
	if !isVaultForbidden(err) {
		return false
	}
	slog.Info("the sign-in's vault token has ended; asked for the password", "user_id", userID)
	h.errorResponseCode(w, http.StatusConflict, "password_needed", passwordNeeded)
	return true
}

// getUserSessionAwaitingVaultToken fetches a session, polling briefly if its
// VaultToken is still empty. Used by the on-demand key-load path to bridge
// the race between async-login's response and its background Vault userpass
// call finishing. Poll interval 200ms, max ~15s (matches the observed Vault
// userpass upper bound). Returns as soon as VaultToken is non-empty, or when
// the timeout is exceeded / ctx is cancelled — the caller distinguishes
// "still empty after wait" from "session missing" via session.VaultToken.
func (h *Handler) getUserSessionAwaitingVaultToken(ctx context.Context, sessionID string) (*storage.UserSession, error) {
	const (
		pollInterval = 200 * time.Millisecond
		maxWait      = 15 * time.Second
	)
	deadline := time.Now().Add(maxWait)
	for {
		session, err := h.storage.GetUserSession(ctx, sessionID)
		if err != nil || session == nil {
			return session, err
		}
		if session.VaultToken != "" || time.Now().After(deadline) {
			return session, nil
		}
		select {
		case <-ctx.Done():
			return session, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// populateVaultTokenAsync runs off the login critical path. It authenticates
// the user to Vault userpass, applies the same "provision on drift, skip on
// 403" logic the sync path used, and writes the resulting token to the
// existing session record. Non-fatal: any failure just leaves the session's
// VaultToken empty and lets on-demand key-load surface the problem when the
// user actually tries to sign.
//
// 30s ceiling: 15s AuthenticateUserpass + optional 15s ProvisionUser + retry.
// Vault userpass raft-consensus writes on the current cluster peak around 9s
// on success; the ceiling is a runaway backstop, not the expected duration.
func (h *Handler) populateVaultTokenAsync(sessionID, userID, username, password string) {
	// Fully off the login critical path (login already responded), so we can
	// afford to be patient: userpass login mints a token, which is a Vault
	// raft-consensus write, and under write contention a single attempt can
	// exceed the per-request timeout. A one-shot attempt that times out would
	// poison this session's VaultToken for its entire lifetime — the password
	// isn't retained, so nothing can re-mint the token until the next login,
	// and every sign attempt on this session then fails (nostrconnect 30s
	// timeout). The generous ceiling bounds the retry loop below.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var vaultToken string
	vaultAuth, err := h.authenticateUserpassWithRetry(ctx, userID, password)
	if err != nil {
		if isVaultForbidden(err) {
			slog.Info("async vault auth returned 403; skipping provision fallback", "user_id", userID)
			return
		}
		// A timeout is transient Vault slowness, NOT a missing user. Do not
		// provision on timeout: ProvisionUser issues several more raft writes
		// (transit key + policy + userpass account) and re-auths, piling load
		// onto an already-slow Vault and making the contention worse. Leave the
		// token empty; the next login retries cleanly.
		if vault.IsTimeout(err) {
			slog.Warn("async vault auth kept timing out after retries; leaving session token empty", "user_id", userID)
			return
		}
		// A missing userpass login is also what an account being deleted
		// looks like. Never provision for an account that is gone, and check
		// again afterwards: if the deletion removed the row meanwhile, undo
		// what was provisioned. The deletion repeats its Vault deletions after
		// removing the row, so every ordering of the two ends with nothing
		// left (see deleteAccount).
		if h.accountGone(ctx, userID) {
			slog.Info("async vault auth failed for a deleted account; not provisioning", "user_id", userID)
			return
		}
		slog.Info("async vault auth failed, attempting to provision", "user_id", userID, "error", err)
		provisionErr := h.vaultClient.ProvisionUser(ctx, userID, username, password)
		// Re-check even when provisioning failed: it may have written some
		// objects before failing. Own context, since ctx may be what expired.
		rctx, rcancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer rcancel()
		state := h.accountState(rctx, userID)
		switch state {
		case accountDeleted:
			slog.Warn("account deleted while its Vault login was provisioned; removing it", "user_id", userID, "provision_error", provisionErr)
			h.deleteUserVaultObjects(rctx, userID)
		case accountUnknown:
			// Treat it as gone: remove the login and policy now (a sign-in
			// re-creates them if the account lives on). Not the transit key:
			// for a live account it decrypts the stored keys. The sweep below
			// settles all three once the account's state is known.
			slog.Warn("could not confirm the account exists after provisioning its Vault login; removing the login and policy", "user_id", userID, "provision_error", provisionErr)
			for _, o := range h.userVaultObjects(userID) {
				if o.path == transitObject(userID) {
					continue
				}
				if err := vaultCall(rctx, o.del); err != nil {
					slog.Warn("could not remove a provisioned Vault object; retained", "user_id", userID, "object", o.path, "error", err)
				}
			}
		}
		// A failed provision (a timed-out write can still land later) or an
		// unknown answer may leave objects for an account that is gone:
		// record them all for the sweep, which deletes them only once the
		// account is certainly gone and drops them while it exists.
		if provisionErr != nil || state == accountUnknown {
			reason := "sign-in provisioning: account state unknown"
			if provisionErr != nil {
				reason = "sign-in provisioning failed: " + provisionErr.Error()
			}
			h.retainUserVaultObjects(rctx, userID, reason)
		}
		if state != accountExists {
			return
		}
		if provisionErr != nil {
			slog.Warn("async provision vault user failed", "error", provisionErr, "user_id", userID)
			return
		}
		vaultAuth, err = h.vaultClient.AuthenticateUserpass(ctx, userID, password)
		if err != nil {
			slog.Warn("async vault auth still failed after provisioning", "error", err, "user_id", userID)
			return
		}
		slog.Info("async vault auth successful after provisioning", "user_id", userID)
	} else {
		slog.Debug("async vault authentication successful", "user_id", userID, "lease_duration", vaultAuth.LeaseDuration)
	}
	vaultToken = vaultAuth.Token

	// Persist the token on the session that the login response already issued.
	// If the session was deleted (user logged out mid-goroutine) or expired,
	// UpdateUserSessionVaultToken returns ErrSessionNotFound — non-fatal.
	if err := h.storage.UpdateUserSessionVaultToken(ctx, sessionID, vaultToken); err != nil {
		slog.Warn("async vault token persist failed", "error", err, "session_id", shorten.To(sessionID, 8))
		return
	}

	// Eager pre-load of the user's Vault-encrypted signing keys into the
	// signer runtime. Uses context.Background() so a subsequent request
	// context cancellation can't wipe the load partway through. Keys still
	// lazy-load on demand if this hasn't finished before the first sign
	// request arrives.
	go h.loadUserVaultKeys(context.Background(), userID, vaultToken)
}

// authenticateUserpassWithRetry authenticates to Vault userpass, retrying with
// exponential backoff on transient timeouts. Userpass login is a raft-consensus
// write; a single attempt can exceed the per-request timeout under write
// contention, which is the observed cause of account-specific intermittent
// login failures. Because the only caller runs off the login critical path,
// retrying costs the user nothing and turns a poisoned session (no Vault token
// for its whole life) into an eventual success.
//
// Only timeouts are retried. A 403 or any other non-timeout error is returned
// immediately so the caller's skip/provision logic runs without extra delay.
func (h *Handler) authenticateUserpassWithRetry(ctx context.Context, userID, password string) (*vault.AuthResponse, error) {
	const maxAttempts = 4
	backoff := 500 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		auth, err := h.vaultClient.AuthenticateUserpass(ctx, userID, password)
		if err == nil {
			if attempt > 1 {
				slog.Info("async vault auth succeeded on retry", "user_id", userID, "attempt", attempt)
			}
			return auth, nil
		}
		lastErr = err
		if !vault.IsTimeout(err) {
			return nil, err // 403 / bad-creds / missing-user: don't spin, let caller decide
		}
		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return nil, lastErr
}

// NewHandler creates a new API handler
func NewHandler(cfg *config.Config, signer *signer.Signer, store storage.Storage, encryptor *crypto.Encryptor, vaultClient *vault.Client) *Handler {
	// Create FROST components if encryptor is available
	var frostCoord *frost.Coordinator
	var frostKG *frost.KeyGenerator
	if encryptor != nil {
		adapter := &frostEncryptorAdapter{enc: encryptor}
		frostCoord = frost.NewCoordinator(store, adapter)
		frostKG = frost.NewKeyGenerator(adapter)
	}

	// Initialize WebAuthn. RPID and at least one origin are required; skip
	// gracefully if not configured (e.g. unit tests with in-memory storage).
	var wa *webauthn.WebAuthn
	if cfg.WebAuthn.RPID != "" && len(cfg.WebAuthn.RPOrigins) > 0 {
		waCfg := &webauthn.Config{
			RPID:                  cfg.WebAuthn.RPID,
			RPDisplayName:         cfg.WebAuthn.RPDisplayName,
			RPOrigins:             cfg.WebAuthn.RPOrigins,
			AttestationPreference: protocol.PreferNoAttestation,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				ResidentKey:      protocol.ResidentKeyRequirementPreferred,
				UserVerification: protocol.VerificationPreferred,
			},
			Timeouts: webauthn.TimeoutsConfig{
				Login: webauthn.TimeoutConfig{
					Enforce: true,
					Timeout: 5 * time.Minute,
				},
				Registration: webauthn.TimeoutConfig{
					Enforce: true,
					Timeout: 5 * time.Minute,
				},
			},
		}
		var err error
		wa, err = webauthn.New(waCfg)
		if err != nil {
			slog.Error("failed to initialize WebAuthn — passkey endpoints will be unavailable", "error", err)
			wa = nil
		} else {
			slog.Info("WebAuthn initialized", "rpid", cfg.WebAuthn.RPID, "origins", len(cfg.WebAuthn.RPOrigins))
		}
	}

	h := &Handler{
		config:  cfg,
		signer:  signer,
		storage: store,
		authConfig: &auth.Config{
			JWTSecret:         cfg.Auth.JWTSecret,
			JWTIssuer:         "coldforge-signer",
			TokenExpiry:       time.Duration(cfg.Auth.JWTExpiry) * time.Hour,
			BcryptCost:        auth.DefaultBcryptCost,
			LockoutDuration:   time.Duration(cfg.Auth.LockoutMinutes) * time.Minute,
			MaxFailedAttempts: cfg.Auth.MaxFailedLogins,
			MFAIssuer:         cfg.Auth.MFAIssuer,
		},
		encryptor:        encryptor,
		vaultClient:      vaultClient,
		frostCoordinator: frostCoord,
		frostKeyGen:      frostKG,
		userDKG:          frost.NewUserDKG(),
		webauthn:         wa,
	}
	if vaultClient != nil {
		h.accountVault = vaultClient
		h.vaultToken = vaultClient
	}
	return h
}

// SetDistributedDKG sets the distributed DKG coordinator (called after nostr client is ready)
func (h *Handler) SetDistributedDKG(dkg *frost.DistributedDKG) {
	h.distributedDKG = dkg
}

// SetRemoteSigner sets the remote signing coordinator (called after nostr client is ready)
func (h *Handler) SetRemoteSigner(rs *frost.RemoteSigner) {
	h.remoteSigner = rs
}

// SetLimiter wires in a rate limiter for unauthenticated endpoints.
// Called from main after the handler is constructed so existing call sites
// need no changes. A nil limiter (the zero value) skips all rate limiting.
func (h *Handler) SetLimiter(l ratelimit.Limiter) { h.limiter = l }

// SetIPHasher wires in the rotating HMAC hasher used for per-IP rate limiting.
// Only meaningful when cfg.Recovery.TrustedProxyHeader is set; the handler
// checks that field before consulting the hasher.
func (h *Handler) SetIPHasher(ih *ratelimit.IPHasher) { h.ipHasher = ih }

// handleRetired answers API routes that no longer exist. They stay registered so
// that the web UI's catch-all does not answer them with a page.
func (h *Handler) handleRetired(w http.ResponseWriter, r *http.Request) {
	h.errorResponse(w, http.StatusGone, "this endpoint has been retired")
}

// RegisterRoutes registers all HTTP routes
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// Health endpoints
	mux.HandleFunc("/health", h.handleHealth)
	mux.HandleFunc("/health/live", h.handleLive)
	mux.HandleFunc("/health/ready", h.handleReady)

	// Build identity (commit, ref, pipeline, builtAt), public and uncached, so
	// a deploy can be checked against the pipeline that built it. An exact
	// path, so it wins over the web UI's "/" catch-all.
	mux.Handle("/version.json", buildinfo.Handler())

	// Key management. The /api/v1/keys/ handler is registered below with a
	// wrapper that also handles the P7 Path A migration path.
	mux.HandleFunc("/api/v1/keys", h.handleKeys)

	// Policy management
	mux.HandleFunc("/api/v1/policies", h.handleRetired)
	mux.HandleFunc("/api/v1/policies/", h.handleRetired)

	// Token management
	mux.HandleFunc("/api/v1/tokens", h.handleRetired)
	mux.HandleFunc("/api/v1/tokens/", h.handleRetired)

	// Pending requests (authorization)
	mux.HandleFunc("/api/v1/requests", h.handleRequests)
	mux.HandleFunc("/api/v1/requests/", h.handleRequestByID)

	// User management
	mux.HandleFunc("/api/v1/users/register", h.handleUserRegister)
	mux.HandleFunc("/api/v1/users/login", h.handleUserLogin)
	mux.HandleFunc("/api/v1/users/logout", h.handleUserLogout) // sign out everywhere
	mux.HandleFunc("/api/v1/users/session/logout", h.handleSessionLogout)
	mux.HandleFunc("/api/v1/users/stay-signed-in/options", h.handleStaySignedInOptions)
	mux.HandleFunc("/api/v1/users/stay-signed-in", h.handleStaySignedIn)
	mux.HandleFunc("/api/v1/users/session/unseal", h.handleSessionUnseal)
	mux.HandleFunc("/api/v1/users/session/refresh", h.handleSessionRefresh)
	mux.HandleFunc("/api/v1/users/session", h.handleSessionState)
	mux.HandleFunc("/api/v1/session", h.handleSessionProbe) // signed-in probe for the shared login UI
	mux.HandleFunc("/api/v1/users/me", h.handleUserMe)
	mux.HandleFunc("/api/v1/users/password", h.handleUserChangePassword)

	// Account recovery by nsec proof of possession. Unauthenticated by necessity —
	// the whole point is that the caller has lost the password. Authority comes
	// from a signature over a server-issued single-use challenge (see recovery.go).
	mux.HandleFunc("/api/v1/recovery/challenge", h.handleRecoveryChallenge)
	mux.HandleFunc("/api/v1/recovery/complete", h.handleRecoveryComplete)
	// Opt-out lives behind normal auth: only the account holder changes their own
	// posture, and re-enabling recovery must not be reachable from a recovery.
	mux.HandleFunc("/api/v1/users/recovery", h.handleRecoverySettings)
	mux.HandleFunc("/api/v1/users/mfa/setup", h.handleMFASetup)
	mux.HandleFunc("/api/v1/users/mfa/verify", h.handleMFAVerify)
	mux.HandleFunc("/api/v1/users/mfa/disable", h.handleMFADisable)
	mux.HandleFunc("/api/v1/users/sessions", h.handleUserSessions)

	// Passkey (WebAuthn) — registration requires an active session;
	// discoverable login (/login/begin + /login/finish) is unauthenticated.
	mux.HandleFunc("/api/v1/users/passkey/register/begin", h.handlePasskeyRegisterBegin)
	mux.HandleFunc("/api/v1/users/passkey/register/finish", h.handlePasskeyRegisterFinish)
	mux.HandleFunc("/api/v1/users/passkey/login/begin", h.handlePasskeyLoginBegin)
	mux.HandleFunc("/api/v1/users/passkey/login/finish", h.handlePasskeyLoginFinish)

	// Lightning / LNURL-auth (LUD-04).
	// challenge + status + callback: unauthenticated (wallet and poller endpoints).
	// link/challenge + keys: authentication required.
	mux.HandleFunc("/api/v1/users/lightning/challenge", h.handleLightningChallenge)
	mux.HandleFunc("/api/v1/lnurl-auth/callback", h.handleLNURLAuthCallback)
	mux.HandleFunc("/api/v1/users/lightning/status", h.handleLightningStatus)
	mux.HandleFunc("/api/v1/users/lightning/confirm", h.handleLightningConfirm)
	mux.HandleFunc("/api/v1/users/lightning/link/challenge", h.handleLightningLinkChallenge)
	mux.HandleFunc("/api/v1/users/lightning/keys", h.handleLightningKeys)
	mux.HandleFunc("/api/v1/users/lightning/keys/", h.handleLightningKeyByID)

	// Status
	mux.HandleFunc("/api/v1/status", h.handleStatus)

	// Bunker URI
	mux.HandleFunc("/api/v1/bunker/", h.handleBunkerConnect)

	// Nostrconnect (client-initiated connection)
	mux.HandleFunc("/api/v1/nostrconnect", h.answerInTime("nostrconnect", h.handleNostrConnect))
	// SSO: auto-approve nostrconnect with stored consent (unified-auth-design §5)
	mux.HandleFunc("/api/v1/nostrconnect/session", h.answerInTime("nostrconnect/session", h.handleNostrConnectSession))
	// SSO: revoke all app consents and NIP-46 permissions for the caller
	mux.HandleFunc("/api/v1/nostrconnect/revoke", h.answerInTime("nostrconnect/revoke", h.handleNostrConnectRevoke))

	// NIP-05
	mux.HandleFunc("/.well-known/nostr.json", h.handleNIP05)

	// Audit logs
	mux.HandleFunc("/api/v1/audit", h.handleAuditLogs)

	// Admin - Platform user management
	mux.HandleFunc("/api/v1/admin/users", h.handleAdminUsers)
	mux.HandleFunc("/api/v1/admin/users/", h.handleAdminUserByPubkey)
	mux.HandleFunc("/api/v1/admin/services", h.handleAdminServices)

	// FROST threshold signing
	mux.HandleFunc("/api/v1/frost/keys", h.handleFrostKeys)
	mux.HandleFunc("/api/v1/frost/keys/", h.handleFrostKeyByID)
	mux.HandleFunc("/api/v1/frost/shares/", h.handleFrostShares)

	// FROST distributed DKG
	mux.HandleFunc("/api/v1/frost/dkg", h.handleFrostDKG)
	mux.HandleFunc("/api/v1/frost/dkg/", h.handleFrostDKGByID)

	// FROST 2-of-N user-cosigner DKG (docs/frost-2-of-n-design.md §4.2)
	mux.HandleFunc("/api/v1/frost/user-dkg/round1", h.handleFrostUserDKGRound1)
	mux.HandleFunc("/api/v1/frost/user-dkg/round2", h.handleFrostUserDKGRound2)
	mux.HandleFunc("/api/v1/frost/user-dkg/finalize", h.handleFrostUserDKGFinalize)
	// FROST lost-device recovery (design doc §6.4) - returns the at-DKG
	// signer_share_for_user (decrypted server-side via the user's Vault
	// token) plus the user-reported verification share for client-side
	// reconstruction validation.
	mux.HandleFunc("/api/v1/frost/user-dkg/recovery/", h.handleFrostUserDKGRecovery)

	// P4e: browser-side cosign listener registers its ephemeral pubkey
	// so the signer knows where to p-tag kind:24135 cosign requests.
	mux.HandleFunc("/api/v1/frost/cosign-listener/register", h.handleFrostCosignListenerRegister)

	// FROST direct-sign for the SPA's own admin ops (P7 Path C +
	// admin sign flow). Two-round HTTP handshake keyed by user
	// auth + key_id; reuses UserSignerCoordinator internals.
	mux.HandleFunc("/api/v1/frost/sign/round1", h.handleFrostSignRound1)
	mux.HandleFunc("/api/v1/frost/sign/round2", h.handleFrostSignRound2)

	// FROST P5: cross-device share transfer for keys that lack a
	// phrase-derived share (Path A/B migrations). Upload the share
	// AES-GCM-encrypted under a pairing-password-derived KEK; the
	// signer relays the ciphertext to the destination device.
	mux.HandleFunc("/api/v1/frost/share-transfer/upload", h.handleFrostShareTransferUpload)
	mux.HandleFunc("/api/v1/frost/share-transfer/", h.handleFrostShareTransferDownload)

	// P7 Path A: convert an existing user-owned local (Vault-encrypted-
	// nsec) key to FROST-user (2-of-2) shape without changing the pubkey.
	// See docs/frost-2-of-n-design.md §13.2.
	// Route pattern: POST /api/v1/keys/{keyId}/frost-migrate
	mux.HandleFunc("/api/v1/keys/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/frost-migrate") {
			h.handleFrostMigratePathA(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/export") {
			h.handleKeyExport(w, r)
			return
		}
		h.handleKeyByID(w, r)
	})

	// P7 Path B: interactive additive split for keys NOT currently in
	// the signer. Two-round protocol; nsec never leaves the browser.
	// See docs/frost-2-of-n-design.md §13.2 Path B.
	mux.HandleFunc("/api/v1/keys/frost-migrate-b/init", h.handleFrostMigrateBInit)
	mux.HandleFunc("/api/v1/keys/frost-migrate-b/finalize", h.handleFrostMigrateBFinalize)
}

// Health check response
type HealthResponse struct {
	Status     string `json:"status"`
	Timestamp  string `json:"timestamp"`
	VaultToken string `json:"vault_token,omitempty"` // ok | low | unknown | invalid; empty when Vault is disabled
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	vaultToken, _ := vaultTokenHealth(h.vaultToken)
	h.jsonResponse(w, http.StatusOK, HealthResponse{
		Status:     "ok",
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		VaultToken: vaultToken,
	})
}

func (h *Handler) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	h.jsonResponse(w, http.StatusOK, HealthResponse{
		Status:    "ok",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *Handler) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.draining.Load() {
		h.jsonResponse(w, http.StatusServiceUnavailable, HealthResponse{
			Status:    "not ready - shutting down",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return
	}
	if vaultToken, ready := vaultTokenHealth(h.vaultToken); !ready {
		h.jsonResponse(w, http.StatusServiceUnavailable, HealthResponse{
			Status:     "not ready - vault token expired or invalid",
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			VaultToken: vaultToken,
		})
		return
	}
	status := h.signer.GetStatus()
	relays := status["connected_relays"].([]string)
	// Once a relay was reached, one that goes away does not take the pod out: that
	// would hit every pod at once, and sign-in and the pages do not need the relay.
	if reached, _ := status["relays_reached"].(bool); len(relays) == 0 && !reached {
		h.jsonResponse(w, http.StatusServiceUnavailable, HealthResponse{
			Status:    "not ready - no relay connections",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return
	}
	if !h.signer.IsReady() {
		h.jsonResponse(w, http.StatusServiceUnavailable, HealthResponse{
			Status:    "not ready - key subscriptions still starting",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return
	}

	h.jsonResponse(w, http.StatusOK, HealthResponse{
		Status:    "ok",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

// Key management endpoints

type CreateKeyRequest struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key,omitempty"` // Optional - generate if not provided (for local keys)
	BunkerURI  string `json:"bunker_uri,omitempty"`  // For proxy keys - bunker:// URI to upstream signer
	KeyType    string `json:"key_type,omitempty"`    // "local" or "proxy" (default: local)
	// SingleGrant: one live grant per slot, a new client displacing the
	// previous one (the fleet's role keys). Default false: one grant per app.
	// Fixed at creation. See storage.Key.SingleGrant.
	SingleGrant bool `json:"single_grant,omitempty"`
}

type KeyResponse struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Pubkey          string    `json:"pubkey"`
	KeyType         string    `json:"key_type,omitempty"`        // "local" or "proxy"
	UpstreamPubkey  string    `json:"upstream_pubkey,omitempty"` // For proxy keys
	RequireApproval bool      `json:"require_approval"`
	DisposableMode  bool      `json:"disposable_mode"`
	CoverTraffic    bool      `json:"cover_traffic"`
	TorEgress       bool      `json:"tor_egress"`
	Relays          []string  `json:"relays,omitempty"` // Custom relays for this key
	CreatedAt       time.Time `json:"created_at"`
	IsPrimary       bool      `json:"is_primary"`
	SingleGrant     bool      `json:"single_grant"`
}

func (h *Handler) handleKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.handleListKeys(w, r)
	case http.MethodPost:
		h.handleCreateKey(w, r)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleKeyByID(w http.ResponseWriter, r *http.Request) {
	// Parse path: /api/v1/keys/{id} or /api/v1/keys/{id}/permissions or /api/v1/keys/{id}/permissions/{pubkey}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/keys/")
	parts := strings.Split(path, "/")

	if len(parts) == 0 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "missing key id")
		return
	}

	keyID := parts[0]

	if len(parts) == 1 {
		// /api/v1/keys/{id}
		switch r.Method {
		case http.MethodGet:
			h.handleGetKey(w, r, keyID)
		case http.MethodPatch:
			h.handleUpdateKey(w, r, keyID)
		case http.MethodDelete:
			h.handleDeleteKey(w, r, keyID)
		default:
			h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	if len(parts) == 2 && parts[1] == "primary" {
		// /api/v1/keys/{id}/primary
		switch r.Method {
		case http.MethodPut:
			h.handleSetPrimaryKey(w, r, keyID)
		default:
			h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	if len(parts) >= 2 && parts[1] == "permissions" {
		if len(parts) == 2 {
			// /api/v1/keys/{id}/permissions
			switch r.Method {
			case http.MethodGet:
				h.handleListPermissions(w, r, keyID)
			case http.MethodPost:
				h.handleSetPermission(w, r, keyID)
			default:
				h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}

		if len(parts) == 4 && parts[3] == "renew" {
			// /api/v1/keys/{id}/permissions/{pubkey}/renew
			if r.Method != http.MethodPost {
				h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleRenewPermission(w, r, keyID, parts[2])
			return
		}

		if len(parts) == 3 {
			// /api/v1/keys/{id}/permissions/{pubkey}
			pubkey := parts[2]
			switch r.Method {
			case http.MethodPatch:
				h.handleUpdatePermissionName(w, r, keyID, pubkey)
			case http.MethodDelete:
				h.handleDeletePermission(w, r, keyID, pubkey)
			default:
				h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}
	}

	h.errorResponse(w, http.StatusNotFound, "not found")
}

func (h *Handler) handleListKeys(w http.ResponseWriter, r *http.Request) {
	// Get authenticated user
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// List only keys owned by this user
	keys, err := h.storage.ListKeys(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to list keys")
		return
	}

	response := make([]KeyResponse, len(keys))
	for i, key := range keys {
		response[i] = KeyResponse{
			ID:              key.ID,
			Name:            key.Name,
			Pubkey:          key.Pubkey,
			KeyType:         key.KeyType,
			UpstreamPubkey:  key.UpstreamPubkey,
			RequireApproval: key.RequireApproval,
			DisposableMode:  key.DisposableMode,
			CoverTraffic:    key.CoverTraffic,
			TorEgress:       key.TorEgress,
			Relays:          key.Relays,
			CreatedAt:       key.CreatedAt,
			IsPrimary:       key.IsPrimary,
			SingleGrant:     key.SingleGrant,
		}
	}

	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	// Get authenticated user
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req CreateKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if nip05.IsReserved(req.Name) {
		h.errorResponse(w, http.StatusBadRequest, nip05.ReservedNameError)
		return
	}

	// Handle proxy keys differently
	if req.KeyType == storage.KeyTypeProxy || req.BunkerURI != "" {
		h.handleCreateProxyKey(w, r, req)
		return
	}

	var privateKey string
	var pubkey string

	if req.PrivateKey != "" {
		// Use provided private key - handle both nsec and hex formats
		privateKey = strings.TrimSpace(req.PrivateKey)

		if strings.HasPrefix(privateKey, "nsec1") {
			// Decode nsec (bech32) to hex
			prefix, value, err := nip19.Decode(privateKey)
			if err != nil || prefix != "nsec" {
				h.errorResponse(w, http.StatusBadRequest, "invalid nsec format")
				return
			}
			privateKey = value.(string)
		}

		pk, err := nostr.GetPublicKey(privateKey)
		if err != nil {
			h.errorResponse(w, http.StatusBadRequest, "invalid private key")
			return
		}
		pubkey = pk
	} else {
		// Generate new keypair
		privateKey = nostr.GeneratePrivateKey()
		pk, err := nostr.GetPublicKey(privateKey)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to generate key")
			return
		}
		pubkey = pk
	}

	// Encrypt the private key - prefer Vault if user has a valid session
	encryptedKey := privateKey
	encryptionMethod := "local"

	// Try Vault encryption first (per-user keys)
	vaultEncryptor := h.getUserVaultEncryptor(r.Context(), claims)
	if vaultEncryptor != nil {
		encrypted, err := vaultEncryptor.Encrypt(privateKey)
		if h.vaultTokenEnded(w, err, claims.UserID) {
			return
		}
		if err != nil {
			slog.Error("failed to encrypt private key with vault", "error", err, "user_id", claims.UserID)
			h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
			return
		}
		encryptedKey = encrypted
		encryptionMethod = "vault"
		slog.Debug("encrypted key with vault transit", "user_id", claims.UserID)
	} else if h.encryptor != nil {
		// Fall back to local encryption
		encrypted, err := h.encryptor.Encrypt(privateKey)
		if err != nil {
			slog.Error("failed to encrypt private key", "error", err)
			h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
			return
		}
		encryptedKey = encrypted
	} else {
		// Never store a private key in plaintext.
		slog.Error("no encryptor available; refusing to store key unencrypted")
		h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
		return
	}

	key := &storage.Key{
		ID:               pubkey[:16],
		Name:             req.Name,
		Pubkey:           pubkey,
		KeyType:          storage.KeyTypeLocal,
		EncryptedNsec:    encryptedKey,
		EncryptionMethod: encryptionMethod,
		CreatedAt:        time.Now(),
		OwnerID:          claims.UserID,
		SingleGrant:      req.SingleGrant,
	}

	if err := h.storage.CreateKey(r.Context(), key); err != nil {
		if err == storage.ErrKeyExists {
			h.errorResponse(w, http.StatusConflict, "key already exists")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to create key")
		return
	}

	// Register key with signer for immediate use
	h.signer.RegisterKey(pubkey, privateKey)

	slog.Info("created key", "pubkey", shorten.ID(pubkey))

	h.jsonResponse(w, http.StatusCreated, KeyResponse{
		ID:              key.ID,
		Name:            key.Name,
		Pubkey:          key.Pubkey,
		KeyType:         key.KeyType,
		RequireApproval: key.RequireApproval,
		DisposableMode:  key.DisposableMode,
		CoverTraffic:    key.CoverTraffic,
		TorEgress:       key.TorEgress,
		Relays:          key.Relays,
		CreatedAt:       key.CreatedAt,
		IsPrimary:       key.IsPrimary,
		SingleGrant:     key.SingleGrant,
	})
}

// handleCreateProxyKey creates a proxy key that forwards to an upstream signer
func (h *Handler) handleCreateProxyKey(w http.ResponseWriter, r *http.Request, req CreateKeyRequest) {
	// Get authenticated user for ownership
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	if req.BunkerURI == "" {
		h.errorResponse(w, http.StatusBadRequest, "bunker_uri is required for proxy keys")
		return
	}

	// Parse the bunker URI to extract upstream pubkey
	uri, err := bunker.Parse(req.BunkerURI)
	if err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid bunker URI: "+err.Error())
		return
	}

	for _, relay := range uri.Relays {
		if err := relayaddr.Allowed(relay); err != nil {
			h.errorResponse(w, http.StatusBadRequest, "relay "+strconv.Quote(relay)+": "+err.Error())
			return
		}
	}

	// Only a remote upstream is supported. Every use is checked again.
	if err := h.signer.RequireRemoteUpstream(r.Context(), uri.SignerPubkey); err != nil {
		h.errorResponse(w, http.StatusForbidden, err.Error())
		return
	}

	// Generate a local keypair for NIP-46 communication
	localPrivateKey := nostr.GeneratePrivateKey()
	localPubkey, err := nostr.GetPublicKey(localPrivateKey)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate local key")
		return
	}

	// Encrypt the local private key - prefer Vault if user has a valid session
	encryptedKey := localPrivateKey
	encryptionMethod := "local"

	// Try Vault encryption first (per-user keys)
	vaultEncryptor := h.getUserVaultEncryptor(r.Context(), claims)
	if vaultEncryptor != nil {
		encrypted, err := vaultEncryptor.Encrypt(localPrivateKey)
		if h.vaultTokenEnded(w, err, claims.UserID) {
			return
		}
		if err != nil {
			slog.Error("failed to encrypt private key with vault", "error", err, "user_id", claims.UserID)
			h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
			return
		}
		encryptedKey = encrypted
		encryptionMethod = "vault"
	} else if h.encryptor != nil {
		// Fall back to local encryption
		encrypted, err := h.encryptor.Encrypt(localPrivateKey)
		if err != nil {
			slog.Error("failed to encrypt private key", "error", err)
			h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
			return
		}
		encryptedKey = encrypted
	} else {
		// Never store a private key in plaintext.
		slog.Error("no encryptor available; refusing to store key unencrypted")
		h.errorResponse(w, http.StatusInternalServerError, "failed to encrypt key")
		return
	}

	key := &storage.Key{
		ID:               localPubkey[:16],
		Name:             req.Name,
		Pubkey:           localPubkey, // Local pubkey for NIP-46 communication
		KeyType:          storage.KeyTypeProxy,
		EncryptedNsec:    encryptedKey,
		EncryptionMethod: encryptionMethod,
		BunkerURI:        req.BunkerURI,
		UpstreamPubkey:   uri.SignerPubkey, // The upstream signer's pubkey
		CreatedAt:        time.Now(),
		OwnerID:          claims.UserID,
		SingleGrant:      req.SingleGrant,
	}

	if err := h.storage.CreateKey(r.Context(), key); err != nil {
		if err == storage.ErrKeyExists {
			h.errorResponse(w, http.StatusConflict, "key already exists")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to create key")
		return
	}

	// Register the proxy key with signer for NIP-46 handling
	h.signer.RegisterProxyKey(localPubkey, localPrivateKey, req.BunkerURI)

	slog.Info("created proxy key",
		"local_pubkey", shorten.ID(localPubkey),
		"upstream_pubkey", shorten.ID(uri.SignerPubkey),
	)

	h.jsonResponse(w, http.StatusCreated, KeyResponse{
		ID:              key.ID,
		Name:            key.Name,
		Pubkey:          key.Pubkey,
		KeyType:         key.KeyType,
		UpstreamPubkey:  key.UpstreamPubkey,
		RequireApproval: key.RequireApproval,
		DisposableMode:  key.DisposableMode,
		CoverTraffic:    key.CoverTraffic,
		TorEgress:       key.TorEgress,
		Relays:          key.Relays,
		CreatedAt:       key.CreatedAt,
		IsPrimary:       key.IsPrimary,
		SingleGrant:     key.SingleGrant,
	})
}

func (h *Handler) handleGetKey(w http.ResponseWriter, r *http.Request, id string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	key, err := h.storage.GetKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership - user can only access their own keys
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	h.jsonResponse(w, http.StatusOK, KeyResponse{
		ID:              key.ID,
		Name:            key.Name,
		Pubkey:          key.Pubkey,
		KeyType:         key.KeyType,
		UpstreamPubkey:  key.UpstreamPubkey,
		RequireApproval: key.RequireApproval,
		DisposableMode:  key.DisposableMode,
		CoverTraffic:    key.CoverTraffic,
		TorEgress:       key.TorEgress,
		Relays:          key.Relays,
		CreatedAt:       key.CreatedAt,
		IsPrimary:       key.IsPrimary,
		SingleGrant:     key.SingleGrant,
	})
}

type UpdateKeyRequest struct {
	Name            *string  `json:"name,omitempty"`
	RequireApproval *bool    `json:"require_approval,omitempty"`
	DisposableMode  *bool    `json:"disposable_mode,omitempty"`
	CoverTraffic    *bool    `json:"cover_traffic,omitempty"`
	TorEgress       *bool    `json:"tor_egress,omitempty"`
	Relays          []string `json:"relays,omitempty"` // Custom relays for this key (empty = use global config)
}

func (h *Handler) handleUpdateKey(w http.ResponseWriter, r *http.Request, id string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req UpdateKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Get existing key
	key, err := h.storage.GetKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership - user can only update their own keys
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	// Apply updates
	if req.Name != nil {
		// A key that already has a reserved name can still be saved with it.
		if *req.Name != key.Name && nip05.IsReserved(*req.Name) {
			h.errorResponse(w, http.StatusBadRequest, nip05.ReservedNameError)
			return
		}
		key.Name = *req.Name
	}
	if req.RequireApproval != nil {
		key.RequireApproval = *req.RequireApproval
	}
	if req.DisposableMode != nil {
		key.DisposableMode = *req.DisposableMode
	}
	if req.CoverTraffic != nil {
		key.CoverTraffic = *req.CoverTraffic
	}
	if req.TorEgress != nil {
		key.TorEgress = *req.TorEgress
	}
	if req.Relays != nil {
		for _, relay := range req.Relays {
			if err := relayaddr.Allowed(relay); err != nil {
				h.errorResponse(w, http.StatusBadRequest, "relay "+strconv.Quote(relay)+": "+err.Error())
				return
			}
		}
		key.Relays = req.Relays
	}

	// Save updates
	if err := h.storage.UpdateKey(r.Context(), key); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to update key")
		return
	}

	slog.Info("updated key", "id", id, "require_approval", key.RequireApproval, "disposable_mode", key.DisposableMode, "relays", len(key.Relays))

	h.jsonResponse(w, http.StatusOK, KeyResponse{
		ID:              key.ID,
		Name:            key.Name,
		Pubkey:          key.Pubkey,
		RequireApproval: key.RequireApproval,
		DisposableMode:  key.DisposableMode,
		CoverTraffic:    key.CoverTraffic,
		TorEgress:       key.TorEgress,
		Relays:          key.Relays,
		CreatedAt:       key.CreatedAt,
		IsPrimary:       key.IsPrimary,
		SingleGrant:     key.SingleGrant,
	})
}

func (h *Handler) handleDeleteKey(w http.ResponseWriter, r *http.Request, id string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Get key to verify ownership before deletion
	key, err := h.storage.GetKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership - user can only delete their own keys
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	if err := h.storage.DeleteKey(r.Context(), id); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to delete key")
		return
	}

	slog.Info("deleted key", "id", id, "owner", claims.UserID)
	w.WriteHeader(http.StatusNoContent)
}

// handleSetPrimaryKey makes a key the account's identity key.
//
// PUT /api/v1/keys/{id}/primary
//
// This is deliberately its own endpoint rather than a field on PATCH
// /api/v1/keys/{id}. Promoting a key changes the pubkey that IS the user on the
// platform and the only key that can authorise an nsec password recovery, so it
// should not be something a client can do by accident while renaming a key or
// editing its relay list. handleUpdateKey does not touch IsPrimary.
//
// Proxy keys are refused: the signer does not hold their nsec, so the user could
// not produce the recovery proof their own identity key is supposed to give
// them, and reconcilePlatformIdentity would register an identity this signer
// cannot sign for.
func (h *Handler) handleSetPrimaryKey(w http.ResponseWriter, r *http.Request, id string) {
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	key, err := h.storage.GetKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Not-found rather than forbidden: do not confirm the key exists to
	// someone who does not own it.
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	if key.IsProxy() {
		h.errorResponse(w, http.StatusBadRequest, "a proxy key cannot be the identity key: this signer does not hold its private key")
		return
	}

	if err := h.storage.SetPrimaryKey(r.Context(), claims.UserID, id); err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to set primary key")
		return
	}

	// The platform identity follows the primary key, so re-register it now
	// rather than leaving the old pubkey authoritative until the next login.
	if user, err := h.storage.GetUser(r.Context(), claims.UserID); err == nil && user != nil {
		h.reconcilePlatformIdentity(r.Context(), user)
	}

	slog.Info("primary key changed", "key_id", id, "pubkey", shorten.ID(key.Pubkey), "owner", claims.UserID)
	h.jsonResponse(w, http.StatusOK, map[string]any{
		"id":         key.ID,
		"pubkey":     key.Pubkey,
		"is_primary": true,
	})
}

// Permission management endpoints

type SetPermissionRequest struct {
	UserPubkey   string   `json:"user_pubkey"`
	Methods      []string `json:"methods"`
	AllowedKinds []int    `json:"allowed_kinds,omitempty"`
	// Slot is the connection the grant belongs to (default or publisher).
	// Empty keeps an existing grant's slot, or means default for a new one.
	Slot string `json:"slot,omitempty"`
	// ExpiresAt empty keeps an existing grant's expiry; a new grant without
	// one never expires.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Replace must be true to displace another client's active grant in the
	// same slot. Without it the request is refused, never applied silently.
	Replace bool `json:"replace,omitempty"`
}

type PermissionResponse struct {
	KeyID        string   `json:"key_id"`
	UserPubkey   string   `json:"user_pubkey"`
	Methods      []string `json:"methods"`
	AllowedKinds []int    `json:"allowed_kinds,omitempty"`
	PolicyID     string   `json:"policy_id,omitempty"`
	Slot         string   `json:"slot"`
	// What the key's owner knows the app by. AppName and AppURL are what the app
	// said about itself; CustomName is the owner's own label.
	AppName    string     `json:"app_name,omitempty"`
	AppURL     string     `json:"app_url,omitempty"`
	CustomName string     `json:"custom_name,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// ApprovedFrom is the Cloistr page that connected itself, e.g.
	// "tasks.cloistr.xyz"; WithSignIn says that it ends with that sign-in.
	ApprovedFrom string `json:"approved_from,omitempty"`
	WithSignIn   bool   `json:"with_sign_in,omitempty"`
}

func (h *Handler) handleListPermissions(w http.ResponseWriter, r *http.Request, keyID string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Get the key to get the full pubkey
	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	perms, err := h.storage.ListPermissions(r.Context(), key.Pubkey)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to list permissions")
		return
	}
	// Without those whose sign-in is over: they give no access any more.
	if sessions, err := h.storage.ListUserSessions(r.Context(), claims.UserID); err != nil {
		slog.Warn("list permissions: cannot tell ended sign-ins; listing all", "user_id", claims.UserID, "error", err)
	} else {
		live := map[string]bool{"": true}
		for _, s := range sessions {
			live[s.ID] = true
		}
		perms = slices.DeleteFunc(perms, func(p *storage.Permission) bool { return !live[p.SessionID] })
	}

	response := make([]PermissionResponse, len(perms))
	for i, perm := range perms {
		response[i] = PermissionResponse{
			KeyID:        perm.KeyID,
			UserPubkey:   perm.UserPubkey,
			Methods:      perm.Methods,
			AllowedKinds: perm.AllowedKinds,
			PolicyID:     perm.PolicyID,
			Slot:         perm.Slot,
			AppName:      perm.AppName,
			AppURL:       perm.AppURL,
			CustomName:   perm.CustomName,
			CreatedAt:    &perm.CreatedAt,
			LastUsedAt:   perm.LastUsedAt,
			ExpiresAt:    perm.ExpiresAt,
			ApprovedFrom: perm.ApprovedFrom,
			WithSignIn:   perm.SessionID != "",
		}
	}

	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleSetPermission(w http.ResponseWriter, r *http.Request, keyID string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req SetPermissionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Validate pubkey format
	if len(req.UserPubkey) != 64 || !isLowerHex(req.UserPubkey) {
		h.errorResponse(w, http.StatusBadRequest, "invalid pubkey format")
		return
	}

	// Get key to verify it exists
	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	if req.Slot != "" {
		if err := storage.ValidateSlot(req.Slot); err != nil {
			h.errorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		h.errorResponse(w, http.StatusBadRequest, "expires_at is in the past")
		return
	}

	var perm *storage.Permission
	existing, err := h.storage.GetPermission(r.Context(), key.Pubkey, req.UserPubkey)
	if err != nil && !errors.Is(err, storage.ErrNotAuthorized) {
		// ErrPermissionExpired wraps ErrNotAuthorized: a lapsed grant is
		// re-granted below. Anything else is a storage failure, never "no grant".
		h.errorResponse(w, http.StatusInternalServerError, "failed to get permission")
		return
	}
	if err == nil {
		// Amend this client's live grant in place: its slot, expiry and app
		// metadata stay unless the request names them.
		if req.Slot != "" && req.Slot != existing.Slot {
			h.errorResponse(w, http.StatusConflict, fmt.Sprintf(
				"this client's grant is in slot %q; revoke it before granting it slot %q", existing.Slot, req.Slot))
			return
		}
		amended := *existing
		amended.Methods = req.Methods
		amended.AllowedKinds = req.AllowedKinds
		if req.ExpiresAt != nil {
			// A named expiry is fixed: it no longer slides with use.
			amended.ExpiresAt = req.ExpiresAt
			amended.SlidingExpiry = false
		}
		perm = &amended
	} else {
		perms, err := h.storage.ListPermissions(r.Context(), key.Pubkey)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to list permissions")
			return
		}
		// A lapsed grant for this client keeps its slot when re-granted; the
		// upsert would otherwise move it to whatever this request implies.
		slot := req.Slot
		for _, p := range perms {
			if p.UserPubkey == req.UserPubkey {
				if slot != "" && slot != p.Slot {
					h.errorResponse(w, http.StatusConflict, fmt.Sprintf(
						"this client's grant is in slot %q; revoke it before granting it slot %q", p.Slot, slot))
					return
				}
				slot = p.Slot
			}
		}
		if slot == "" {
			slot = storage.SlotDefault
		}
		perm = &storage.Permission{
			KeyID:        key.Pubkey,
			UserPubkey:   req.UserPubkey,
			Slot:         slot,
			Methods:      req.Methods,
			AllowedKinds: req.AllowedKinds,
			ExpiresAt:    req.ExpiresAt,
		}
	}

	// A new grant would displace any other client's live grant in the same
	// slot (one connection per slot per key). Without replace it is stored only
	// if the slot is free, checked atomically with the write, so a role's
	// everyday grant is never revoked as a side effect, even by a concurrent
	// request.
	store := h.storage.SetPermission
	if !req.Replace {
		store = h.storage.SetPermissionIfSlotFree
	}
	if err := store(r.Context(), perm); err != nil {
		if errors.Is(err, storage.ErrSlotOccupied) {
			h.errorResponse(w, http.StatusConflict, fmt.Sprintf(
				"slot %q already holds another client's grant; send replace=true to revoke it", perm.Slot))
			return
		}
		h.setPermissionFailed(w, perm.KeyID, perm.UserPubkey, err)
		return
	}

	slog.Info("set permission",
		"key", keyID,
		"client", shorten.ID(req.UserPubkey),
		"methods", req.Methods,
	)

	h.jsonResponse(w, http.StatusOK, PermissionResponse{
		KeyID:        perm.KeyID,
		UserPubkey:   perm.UserPubkey,
		Methods:      perm.Methods,
		AllowedKinds: perm.AllowedKinds,
		PolicyID:     perm.PolicyID,
		Slot:         perm.Slot,
	})
}

func (h *Handler) handleDeletePermission(w http.ResponseWriter, r *http.Request, keyID, pubkey string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Get key to verify it exists and get full pubkey
	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	// The consent too: with it, a removed app would be let back in without asking.
	// It goes first: if this fails, the app is still listed and can be tried again.
	if err := h.storage.RevokeAppConsent(r.Context(), claims.UserID, pubkey); err != nil && !errors.Is(err, storage.ErrConsentNotFound) {
		slog.Error("failed to revoke app consent", "key", keyID, "client", shorten.ID(pubkey), "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to delete permission")
		return
	}
	if err := h.storage.DeletePermission(r.Context(), key.Pubkey, pubkey); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to delete permission")
		return
	}
	slog.Info("deleted permission", "key", keyID, "client", shorten.ID(pubkey))
	w.WriteHeader(http.StatusNoContent)
}

// maxGrantRenewal caps how far one renewal can push a grant's expiry, measured
// from NOW. A caller renewing on a schedule keeps a grant alive indefinitely only
// while it keeps a live session; stop renewing and the grant lapses within this.
const maxGrantRenewal = 30 * 24 * time.Hour

type RenewPermissionRequest struct {
	// Days to extend from now. Omitted or 0 means the maximum (30).
	Days int `json:"days,omitempty"`
}

// handleRenewPermission lets a key's OWNER extend a live grant on that key.
//
// It exists so that long-running clients (the fleet's role keys) do not need a
// person to re-approve every grant on a timer. It grants the owner nothing they
// could not already do: the owner can approve a fresh grant on their own key at
// any time. What it deliberately cannot do:
//   - widen a grant: methods and allowed kinds are untouched;
//   - revive a grant that was revoked, displaced, or has already lapsed;
//   - work without a live owner session: validateAuthHeader rejects a revoked or
//     expired session, so ending the owner's session, or changing their
//     password, stops every renewal at once;
//   - extend beyond maxGrantRenewal from now, or shorten a grant.
func (h *Handler) handleRenewPermission(w http.ResponseWriter, r *http.Request, keyID, pubkey string) {
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req RenewPermissionRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // empty body = maximum
	}
	if req.Days < 0 {
		h.errorResponse(w, http.StatusBadRequest, "days must not be negative")
		return
	}
	extend := maxGrantRenewal
	if req.Days > 0 && time.Duration(req.Days)*24*time.Hour < maxGrantRenewal {
		extend = time.Duration(req.Days) * 24 * time.Hour
	}

	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil || key == nil || key.OwnerID != claims.UserID {
		// Same answer for "no such key" and "not yours": do not confirm existence.
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	perm, err := h.storage.GetPermission(r.Context(), key.Pubkey, pubkey)
	if err != nil || perm == nil {
		h.errorResponse(w, http.StatusConflict, "grant is expired, revoked or missing; approve a new one")
		return
	}
	if perm.ExpiresAt == nil {
		h.errorResponse(w, http.StatusBadRequest, "grant does not expire; nothing to renew")
		return
	}

	newExpiry := time.Now().Add(extend).UTC().Truncate(time.Second)
	if !newExpiry.After(*perm.ExpiresAt) {
		// Never shorten. Already later than a renewal would set: report it as is.
		h.jsonResponse(w, http.StatusOK, map[string]interface{}{"expires_at": perm.ExpiresAt.UTC(), "renewed": false})
		return
	}

	if err := h.storage.RenewPermission(r.Context(), key.Pubkey, pubkey, newExpiry); err != nil {
		if errors.Is(err, storage.ErrPermissionExpired) {
			h.errorResponse(w, http.StatusConflict, "grant is expired, revoked or missing; approve a new one")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to renew grant")
		return
	}

	slog.Info("grant renewed by key owner",
		"key", shorten.ID(key.Pubkey),
		"client", pubkey[:min(16, len(pubkey))]+"...",
		"owner", claims.UserID,
		"old_expires_at", perm.ExpiresAt.UTC(),
		"new_expires_at", newExpiry,
	)
	h.jsonResponse(w, http.StatusOK, map[string]interface{}{"expires_at": newExpiry, "renewed": true})
}

type UpdatePermissionNameRequest struct {
	CustomName string `json:"custom_name"`
}

func (h *Handler) handleUpdatePermissionName(w http.ResponseWriter, r *http.Request, keyID, pubkey string) {
	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req UpdatePermissionNameRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Get key to verify it exists and get full pubkey
	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	if err := h.storage.UpdatePermissionName(r.Context(), key.Pubkey, pubkey, req.CustomName); err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "permission not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to update permission name")
		return
	}

	slog.Info("updated permission name", "key", keyID, "client", shorten.ID(pubkey))
	h.jsonResponse(w, http.StatusOK, map[string]string{"status": "updated"})
}

// Policy management endpoints

// Token management endpoints

// Pending request (authorization) endpoints

type PendingRequestResponse struct {
	ID           string                 `json:"id"`
	KeyPubkey    string                 `json:"key_pubkey"`
	ClientPubkey string                 `json:"client_pubkey"`
	Method       string                 `json:"method"`
	Params       map[string]interface{} `json:"params,omitempty"`
	EventKind    *int                   `json:"event_kind,omitempty"`
	ExpiresAt    time.Time              `json:"expires_at"`
	CreatedAt    time.Time              `json:"created_at"`
}

func (h *Handler) handleRequests(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.handleListRequests(w, r)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleRequestByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/requests/")
	parts := strings.Split(path, "/")

	if len(parts) == 0 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "missing request id")
		return
	}

	requestID := parts[0]

	// Check for /approve or /deny action
	if len(parts) >= 2 {
		switch parts[1] {
		case "approve":
			if r.Method == http.MethodPost {
				h.handleApproveRequest(w, r, requestID)
				return
			}
		case "deny":
			if r.Method == http.MethodPost {
				h.handleDenyRequest(w, r, requestID)
				return
			}
		}
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleGetRequest(w, r, requestID)
	case http.MethodDelete:
		h.handleDenyRequest(w, r, requestID) // DELETE = deny
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// requireRequestOwner authenticates the caller and verifies they own the
// signing key a pending NIP-46 request is addressed to.
//
// A pending request is an instruction to use somebody's key. Reading one
// exposes its params, approving one can mint a persistent permission, and
// denying one destroys it — so all three are acts only the key's owner may
// perform. Before this existed these handlers took no identity at all and a
// request id was the entire credential.
//
// Failures are written by this function; callers return immediately when ok
// is false. A key owned by somebody else yields the same 404 as a request
// that does not exist, so this cannot be used to probe which ids are live.
func (h *Handler) requireRequestOwner(w http.ResponseWriter, r *http.Request, keyPubkey, notFoundMsg string) bool {
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return false
	}

	key, err := h.storage.GetKeyByPubkey(r.Context(), keyPubkey)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, notFoundMsg)
			return false
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return false
	}

	if key.OwnerID != claims.UserID {
		slog.Warn("rejected pending-request access for non-owner",
			"user_id", claims.UserID,
			"key", shorten.ID(keyPubkey),
		)
		h.errorResponse(w, http.StatusNotFound, notFoundMsg)
		return false
	}

	return true
}

func (h *Handler) handleListRequests(w http.ResponseWriter, r *http.Request) {
	keyPubkey := r.URL.Query().Get("key_pubkey")

	var requests []*storage.PendingRequest
	if keyPubkey != "" {
		// Only the owner of this key may see what is queued against it.
		if !h.requireRequestOwner(w, r, keyPubkey, "key not found") {
			return
		}

		reqs, err := h.storage.ListPendingRequests(r.Context(), keyPubkey)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to list requests")
			return
		}
		requests = reqs
	} else {
		// No explicit key_pubkey: scope to the authenticated user's own keys.
		// The signer UI (Dashboard/Requests) polls /requests with no param — return
		// pending requests across every key this session owns instead of a 400.
		// (The explicit-key path above is unchanged; this branch is purely additive.)
		claims, err := h.validateAuthHeader(r)
		if err != nil {
			h.errorResponse(w, http.StatusUnauthorized, "key_pubkey query parameter or a valid session required")
			return
		}
		keys, err := h.storage.ListKeys(r.Context(), claims.UserID)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to list keys")
			return
		}
		for _, key := range keys {
			reqs, err := h.storage.ListPendingRequests(r.Context(), key.Pubkey)
			if err != nil {
				h.errorResponse(w, http.StatusInternalServerError, "failed to list requests")
				return
			}
			requests = append(requests, reqs...)
		}
	}

	response := make([]PendingRequestResponse, len(requests))
	for i, req := range requests {
		response[i] = PendingRequestResponse{
			ID:           req.ID,
			KeyPubkey:    req.KeyPubkey,
			ClientPubkey: req.ClientPubkey,
			Method:       req.Method,
			Params:       req.Params,
			EventKind:    req.EventKind,
			ExpiresAt:    req.ExpiresAt,
			CreatedAt:    req.CreatedAt,
		}
	}
	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleGetRequest(w http.ResponseWriter, r *http.Request, id string) {
	req, err := h.storage.GetPendingRequest(r.Context(), id)
	if err != nil {
		if err == storage.ErrRequestNotFound || err == storage.ErrRequestExpired {
			h.errorResponse(w, http.StatusNotFound, "request not found or expired")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get request")
		return
	}

	// The response carries the request's params. Owner only.
	if !h.requireRequestOwner(w, r, req.KeyPubkey, "request not found or expired") {
		return
	}

	h.jsonResponse(w, http.StatusOK, PendingRequestResponse{
		ID:           req.ID,
		KeyPubkey:    req.KeyPubkey,
		ClientPubkey: req.ClientPubkey,
		Method:       req.Method,
		Params:       req.Params,
		EventKind:    req.EventKind,
		ExpiresAt:    req.ExpiresAt,
		CreatedAt:    req.CreatedAt,
	})
}

type ApproveRequestInput struct {
	Methods      []string   `json:"methods,omitempty"`       // Methods to allow (default: requested method only)
	AllowedKinds []int      `json:"allowed_kinds,omitempty"` // Kinds to allow for sign_event
	Remember     bool       `json:"remember"`                // Create persistent permission
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`    // Permission expiration (if remember=true)
	Slot         string     `json:"slot,omitempty"`          // Grant slot: "default" or "publisher"
}

func (h *Handler) handleApproveRequest(w http.ResponseWriter, r *http.Request, requestID string) {
	var input ApproveRequestInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		// Allow empty body (approve with defaults)
		input = ApproveRequestInput{}
	}

	pendingReq, err := h.storage.GetPendingRequest(r.Context(), requestID)
	if err != nil {
		if err == storage.ErrRequestNotFound || err == storage.ErrRequestExpired {
			h.errorResponse(w, http.StatusNotFound, "request not found or expired")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get request")
		return
	}

	// Approving is what mints a persistent permission on somebody's key.
	// Owner only.
	if !h.requireRequestOwner(w, r, pendingReq.KeyPubkey, "request not found or expired") {
		return
	}

	// If remember is true, create a persistent permission
	if input.Remember {
		methods := input.Methods
		if len(methods) == 0 {
			methods = []string{pendingReq.Method}
		}

		// Always include connect
		hasConnect := false
		for _, m := range methods {
			if m == "connect" {
				hasConnect = true
				break
			}
		}
		if !hasConnect {
			methods = append(methods, "connect")
		}

		slot := input.Slot
		if slot == "" {
			slot = storage.SlotDefault
		}
		if err := storage.ValidateSlot(slot); err != nil {
			h.errorResponse(w, http.StatusBadRequest, err.Error())
			return
		}

		perm := &storage.Permission{
			KeyID:        pendingReq.KeyPubkey,
			UserPubkey:   pendingReq.ClientPubkey,
			Slot:         slot,
			Methods:      methods,
			AllowedKinds: input.AllowedKinds,
			ExpiresAt:    input.ExpiresAt,
		}

		if err := h.storage.SetPermission(r.Context(), perm); err != nil {
			h.setPermissionFailed(w, perm.KeyID, perm.UserPubkey, err)
			return
		}
	}

	// Delete the pending request
	if err := h.storage.DeletePendingRequest(r.Context(), requestID); err != nil {
		slog.Warn("failed to delete pending request", "id", requestID, "error", err)
	}

	// Notify the signer to process the approved request
	h.signer.ApproveRequest(requestID, pendingReq)

	slog.Info("approved request",
		"id", requestID,
		"client", shorten.ID(pendingReq.ClientPubkey),
		"remember", input.Remember,
	)

	h.jsonResponse(w, http.StatusOK, map[string]string{
		"message": "request approved",
		"id":      requestID,
	})
}

func (h *Handler) handleDenyRequest(w http.ResponseWriter, r *http.Request, requestID string) {
	pendingReq, err := h.storage.GetPendingRequest(r.Context(), requestID)
	if err != nil {
		if err == storage.ErrRequestNotFound || err == storage.ErrRequestExpired {
			h.errorResponse(w, http.StatusNotFound, "request not found or expired")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get request")
		return
	}

	// Denying destroys somebody else's pending request. Owner only.
	if !h.requireRequestOwner(w, r, pendingReq.KeyPubkey, "request not found or expired") {
		return
	}

	// Delete the pending request
	if err := h.storage.DeletePendingRequest(r.Context(), requestID); err != nil {
		slog.Warn("failed to delete pending request", "id", requestID, "error", err)
	}

	// Notify the signer to deny the request
	h.signer.DenyRequest(requestID, pendingReq)

	slog.Info("denied request",
		"id", requestID,
		"client", shorten.ID(pendingReq.ClientPubkey),
	)

	h.jsonResponse(w, http.StatusOK, map[string]string{
		"message": "request denied",
		"id":      requestID,
	})
}

// Helper to generate random IDs
func generateID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp-based ID
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}

// User management endpoints

type RegisterRequest struct {
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	Password string `json:"password"`
	// ImportNsec optionally imports an existing key (nsec or hex) as the user's
	// initial signing key. When empty, a fresh keypair is generated so the new
	// account can sign immediately (no "account with zero keys" dead end).
	ImportNsec string `json:"import_nsec,omitempty"`
}

// createInitialSigningKey provisions a signing key for a newly registered user
// so they aren't left with an account that can't sign anything. importPriv may
// be an nsec/hex private key to import, or "" to generate a fresh keypair. The
// key is local-encrypted: registration runs before the user has a session, so
// no per-user Vault encryptor is available yet.
func (h *Handler) createInitialSigningKey(ctx context.Context, ownerID, name, importPriv, passphrase string) (*storage.Key, error) {
	var privateKey, pubkey string
	if strings.TrimSpace(importPriv) != "" {
		privateKey = strings.TrimSpace(importPriv)
		if strings.HasPrefix(privateKey, "nsec1") {
			prefix, value, err := nip19.Decode(privateKey)
			if err != nil || prefix != "nsec" {
				return nil, fmt.Errorf("invalid nsec format")
			}
			privateKey = value.(string)
		}
		pk, err := nostr.GetPublicKey(privateKey)
		if err != nil {
			return nil, fmt.Errorf("invalid private key")
		}
		pubkey = pk
	} else {
		privateKey = nostr.GeneratePrivateKey()
		pk, err := nostr.GetPublicKey(privateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to generate key: %w", err)
		}
		pubkey = pk
	}

	// Wrap under the registrant's passphrase, not the server key.
	//
	// There is no per-user Vault encryptor at this point in registration -- the
	// account was provisioned moments ago and no userpass token has been minted --
	// so the passphrase KEK is the only user-held option available here. It is
	// also the only one that ever applies to this key: loadUserVaultKeys skips
	// anything that isn't already Vault ciphertext, so nothing migrates a
	// registration key into Vault later. A key written under the server's
	// ENCRYPTION_KEY here stays server-decryptable for its entire life.
	//
	// This does not introduce a new recovery cliff. The password is already
	// cryptographically load-bearing: it is the Vault userpass credential, so a
	// user who forgets it loses access to Vault-wrapped keys just the same. See
	// crypto/passphrase_encryptor.go and cloistr-password-reset-recovery-gap.
	//
	// The server-held encryptor remains only as a last resort for callers with no
	// passphrase in hand, and is loud about it.
	encryptedKey := privateKey
	encryptionMethod := string(crypto.EncryptionMethodLocal)
	switch {
	case passphrase != "":
		pe, err := crypto.NewPassphraseEncryptor(passphrase)
		if err != nil {
			return nil, fmt.Errorf("failed to derive key encryptor: %w", err)
		}
		enc, err := pe.Encrypt(privateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt key: %w", err)
		}
		encryptedKey = enc
		encryptionMethod = string(crypto.EncryptionMethodPassphrase)
	case h.encryptor != nil:
		slog.Warn("initial signing key wrapped with the server-held key: no passphrase supplied",
			"owner_id", ownerID, "note", "server can decrypt this key")
		enc, err := h.encryptor.Encrypt(privateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt key: %w", err)
		}
		encryptedKey = enc
	default:
		// Never store the raw private key.
		return nil, errors.New("no passphrase and no encryptor: refusing to store the initial key unencrypted")
	}

	key := &storage.Key{
		ID:               pubkey[:16],
		Name:             name,
		Pubkey:           pubkey,
		KeyType:          storage.KeyTypeLocal,
		EncryptedNsec:    encryptedKey,
		EncryptionMethod: encryptionMethod,
		CreatedAt:        time.Now(),
		OwnerID:          ownerID,
	}
	if err := h.storage.CreateKey(ctx, key); err != nil {
		return nil, err
	}
	h.signer.RegisterKey(pubkey, privateKey)
	return key, nil
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	MFACode  string `json:"mfa_code,omitempty"`
	// StaySignedIn: "session" (default), "1d", "30d" or "until_signout". How long
	// the unlocked key survives a signer restart. See stay_signed_in.go.
	StaySignedIn string `json:"stay_signed_in,omitempty"`
	// StaySignedInSplit asks for split sealing: the browser keeps half of the
	// sealing key, so only this browser can restore the key after a restart.
	StaySignedInSplit bool `json:"stay_signed_in_split,omitempty"`
}

type LoginResponse struct {
	Token        string             `json:"token"`
	ExpiresAt    time.Time          `json:"expires_at"`
	User         UserResponse       `json:"user"`
	MFARequired  bool               `json:"mfa_required,omitempty"`
	StaySignedIn *StaySignedInGrant `json:"stay_signed_in,omitempty"`
}

type UserResponse struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	// Pubkey is the user's canonical Nostr identity: their Primary signing key's
	// pubkey (Option A identity model). Falls back to the derived platform pubkey
	// only when the user has zero signing keys. The HKDF-derived platform pubkey is
	// no longer surfaced to clients — once a signing key exists it is the sole
	// identity and the derived pubkey is de-registered (see reconcilePlatformIdentity).
	Pubkey     string `json:"pubkey,omitempty"`
	MFAEnabled bool   `json:"mfa_enabled"`
	// IsAdmin: the account may use the admin pages (see isAdminClaims).
	IsAdmin   bool       `json:"is_admin"`
	CreatedAt time.Time  `json:"created_at"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	// Renewed is set by GET /users/me when it has extended the sign-in and the
	// caller sent its token in a header, without a cookie to renew.
	Renewed *RenewedToken `json:"renewed,omitempty"`
}

// RenewedToken replaces the token of the request; the old one ends earlier.
type RenewedToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type MFASetupResponse struct {
	Secret      string   `json:"secret"`
	QRCodeURL   string   `json:"qr_code_url"`
	BackupCodes []string `json:"backup_codes"`
}

// Registration makes a run of database and Vault calls. Under a slow Vault one
// took over 15 s in production (2026-12-11), past the server's WriteTimeout:
// the account was created, but net/http dropped the connection unanswered and
// the proxy answered the caller with a 502 (and a retry got 409). So, as for
// account deletion, registration sets its own write deadline and bounds its
// work inside it. Vault provisioning is best-effort (a sign-in provisions what
// is missing), so it gets a limit of its own that leaves time for the account's
// signing key and the reply.
var (
	registerTimeout      = 90 * time.Second // the registration's whole budget
	registerWriteMargin  = 10 * time.Second // time left after it to write the reply
	registerVaultTimeout = 30 * time.Second // Vault provisioning's share of it
)

func (h *Handler) handleUserRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	extendWriteDeadline(w, registerTimeout+registerWriteMargin, "registration")
	ctx, cancel := context.WithTimeout(r.Context(), registerTimeout)
	defer cancel()

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Validate input
	if req.Username == "" || len(req.Username) < 3 {
		h.errorResponse(w, http.StatusBadRequest, "username must be at least 3 characters")
		return
	}
	if strings.Contains(req.Username, ":") {
		h.errorResponse(w, http.StatusBadRequest, "username may not contain ':'")
		return
	}
	if req.Password == "" || len(req.Password) < 8 {
		h.errorResponse(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}

	// Check if username exists
	if _, err := h.storage.GetUserByUsername(ctx, req.Username); err == nil {
		h.errorResponse(w, http.StatusConflict, "username already exists")
		return
	}

	// Check if email exists (if provided)
	if req.Email != "" {
		if _, err := h.storage.GetUserByEmail(ctx, req.Email); err == nil {
			h.errorResponse(w, http.StatusConflict, "email already exists")
			return
		}
	}

	// Hash password
	passwordHash, err := auth.HashPassword(req.Password, h.authConfig.BcryptCost)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	// Generate user ID
	userID, err := auth.GenerateUserID()
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate user ID")
		return
	}

	// Derive identity pubkey deterministically from user ID
	// Every signer user gets a Nostr identity for cross-service authorization
	identityPubkey, err := h.storage.DeriveUserPubkey(ctx, userID)
	if err != nil {
		slog.Error("failed to derive identity pubkey", "error", err, "user_id", userID)
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate identity")
		return
	}

	// Create user
	now := time.Now()
	user := &storage.User{
		ID:           userID,
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: passwordHash,
		Pubkey:       identityPubkey,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := h.storage.CreateUser(ctx, user); err != nil {
		if err == storage.ErrUserExists {
			h.errorResponse(w, http.StatusConflict, "user already exists")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to create user")
		return
	}

	// Provision Vault resources for the user (transit key, policy, userpass account)
	// This enables per-user key encryption where only the user can decrypt their keys
	if h.vaultClient != nil && h.config.Vault.Enabled {
		vctx, vcancel := context.WithTimeout(ctx, registerVaultTimeout)
		err := h.vaultClient.ProvisionUser(vctx, userID, req.Username, req.Password)
		vcancel()
		if err != nil {
			// Log the error but don't fail registration - Vault can be provisioned later
			// However, key operations will fail until Vault is properly set up
			slog.Error("failed to provision vault user", "error", err, "user_id", userID)
		} else {
			slog.Info("vault user provisioned", "user_id", userID)
		}
	}

	// Provision an initial signing key so the new account can actually sign
	// (an account with zero signing keys is a dead end). Best-effort: on failure
	// we log and still return success — the user can create a key later.
	// The Primary key is the user's identity under the Option A model.
	var primaryKey *storage.Key
	if key, err := h.createInitialSigningKey(ctx, userID, "Primary", req.ImportNsec, req.Password); err != nil {
		slog.Warn("failed to create initial signing key", "error", err, "user_id", userID)
	} else {
		primaryKey = key
		// "Primary" above is only a default display name the user may rename.
		// What actually makes this the identity key is the attribute, set here.
		if err := h.storage.SetPrimaryKey(ctx, userID, key.ID); err != nil {
			slog.Warn("failed to flag initial key as primary", "error", err, "user_id", userID, "key_id", key.ID)
		} else {
			key.IsPrimary = true
		}
		slog.Info("created initial signing key", "user_id", userID, "pubkey", shorten.ID(key.Pubkey))
	}

	// Register the platform identity for cross-service authorization (Option A).
	// With a signing key, reconcile makes that key the sole platform identity and
	// de-registers the derived platform pubkey. Without one (key creation failed
	// above), fall back to registering the derived pubkey so the account still has
	// a usable platform identity until a key is created. Best-effort: platform
	// linking is supplementary and never fails registration.
	if primaryKey != nil {
		h.reconcilePlatformIdentity(ctx, user)
	} else if err := h.storage.EnsurePlatformUser(ctx, user.Pubkey); err != nil {
		slog.Warn("failed to ensure platform user", "error", err, "pubkey", shorten.ID(user.Pubkey))
	}

	// Under Option A the account's identity is its signing key; user.Pubkey is
	// the derived platform key that reconcile retires once a key exists.
	// Logging only the latter made the two look like a mismatch.
	signingPubkey := ""
	if primaryKey != nil {
		signingPubkey = primaryKey.Pubkey
	}
	if signingPubkey != "" {
		slog.Info("user registered", "user_id", userID,
			"signing_pubkey", shorten.ID(signingPubkey), "derived_pubkey", shorten.ID(user.Pubkey))
	} else {
		slog.Info("user registered", "user_id", userID,
			"derived_pubkey", shorten.ID(user.Pubkey), "signing_pubkey", "none")
	}

	h.jsonResponse(w, http.StatusCreated, UserResponse{
		ID:         user.ID,
		Username:   user.Username,
		Email:      user.Email,
		MFAEnabled: user.MFAEnabled,
		CreatedAt:  user.CreatedAt,
	})
}

func (h *Handler) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Times each step and writes the sign-in's log line on the way out (after
	// the deferred attempt.End below, so the guard's refund write is counted).
	lt := logintime.Start()
	defer lt.Finish()

	if h.authConfig.JWTSecret == "" {
		lt.Fail("not_configured")
		h.errorResponse(w, http.StatusServiceUnavailable, "authentication not configured")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		lt.Fail("bad_request")
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !validStayChoice(req.StaySignedIn) {
		lt.Fail("bad_request")
		h.errorResponse(w, http.StatusBadRequest, "stay_signed_in must be session, 1d, 30d or until_signout")
		return
	}

	guard := h.authGuard()
	lt.Step("decode")
	attempt, ok := guard.Begin(r, req.Username)
	lt.Step("guard")
	if !ok {
		lt.Fail("rate_limited")
		h.errorResponse(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return
	}
	defer func() {
		lt.Step("handler")
		attempt.End(r.Context())
		lt.Step("guard_end")
	}()

	// Get user
	user, err := h.storage.GetUserByUsername(r.Context(), req.Username)
	lt.Step("user_lookup")
	if err != nil {
		// Don't reveal whether user exists
		lt.Fail("unknown_user")
		attempt.Fail(r.Context(), nil, "unknown user")
		h.errorResponse(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Check if account is locked
	if user.LockedUntil != nil && time.Now().Before(*user.LockedUntil) {
		lt.Fail("locked")
		h.errorResponse(w, http.StatusForbidden, "account locked")
		return
	}

	// Verify password
	passwordOK := auth.VerifyPassword(req.Password, user.PasswordHash)
	lt.Step("bcrypt")
	if !passwordOK {
		lt.Fail("password")
		attempt.Fail(r.Context(), user, "password")
		h.errorResponse(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Check MFA if enabled
	if user.MFAEnabled {
		if req.MFACode == "" {
			// Return indication that MFA is required
			lt.Fail("mfa_required")
			h.jsonResponse(w, http.StatusOK, LoginResponse{MFARequired: true})
			return
		}

		// A valid TOTP code, or a backup code (consumed on use).
		mfaErr := guard.CheckMFA(r.Context(), user, req.MFACode)
		lt.Step("mfa")
		if mfaErr != nil && !authguard.CodeCounts(mfaErr) {
			lt.Fail("mfa_not_counted")
			h.codeNotCounted(w, mfaErr)
			return
		}
		if mfaErr != nil {
			lt.Fail("mfa")
			attempt.Fail(r.Context(), user, "mfa")
			h.errorResponse(w, http.StatusUnauthorized, "invalid MFA code")
			return
		}
	}

	// Reset failed login attempts. Non-critical bookkeeping against camelot, so
	// it runs off the login critical path: a camelot write-latency spike here
	// otherwise stalls the login response (measured up to ~11s even after
	// sessions moved to Dragonfly). Detached context; failure is logged and
	// self-heals on the next successful login.
	go func(userID string) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := h.storage.ResetFailedLogins(ctx, userID); err != nil {
			slog.Warn("async reset failed-logins failed", "error", err, "user_id", userID)
		}
	}(user.ID)

	// Lazily migrate the platform identity to the signing key (Option A): retires
	// the derived platform pubkey for pre-Option-A / fallback accounts on their
	// next login. Runs OFF the login critical path: it does idempotent bookkeeping
	// on the shared platform users/user_service_access tables (contended by other
	// services), so under load its latency must not land on the login response —
	// synchronously it turned slow shared-table writes into 10-20s logins and edge
	// 502s. Detached context (r.Context() is canceled once we respond) and a
	// snapshot of user (the handler mutates the original below via UpdateUser).
	reconcileUser := *user
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		h.reconcilePlatformIdentity(ctx, &reconcileUser)
	}()

	lt.Step("async_bookkeeping")

	// Generate session ID first (needed for JWT)
	sessionID, _ := auth.GenerateSessionID()

	// Stay signed in: decided now, because the sign-in's lifetime follows the
	// choice (and a split half must go back in this response). Applied once the
	// keys are unlocked below. Session-only keeps the default lifetime.
	stay, stayResp := h.grantStaySignedIn(req.StaySignedIn, req.StaySignedInSplit)

	// Generate JWT with session ID (so we can retrieve Vault token later)
	token, expiresAt, err := auth.GenerateJWTWithSession(h.authConfig, user.ID, user.Username, sessionID)
	if err == nil && stay != nil {
		token, expiresAt, err = auth.GenerateJWTWithSessionUntil(h.authConfig, user.ID, user.Username, sessionID, stay.expiresAt)
	}
	if err != nil {
		lt.Fail("token_error")
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	// Create session WITHOUT the Vault token — it will be populated by the
	// async goroutine below. Async login (2026-07-11 unified-auth §10.4 revisit):
	// userpass login on the OpenBao cluster takes 1-9s (raft-consensus writes
	// on the success path), which made synchronous logins user-visibly slow
	// and edge-gateway-borderline. The Vault token is only used for later
	// key operations; on-demand key-load (57878d4) already handles a
	// missing-token window on the NIP-46 sign path, and ensureNostrConnectKeyLoaded
	// now does a bounded wait so a key request that arrives WHILE the goroutine
	// is still running does not silently fail.
	//
	// Privacy-architecture §3.6: we do not retain per-session or per-login IPs.
	// IPAddress and LastLoginIP intentionally left empty; if/when we need
	// session-location UX, it'll be derived from short-window encrypted
	// telemetry the user can decrypt, not from operator-readable retention.
	session := &storage.UserSession{
		ID:         sessionID,
		UserID:     user.ID,
		Token:      token[:16], // Store prefix for revocation check
		VaultToken: "",         // Filled by populateVaultTokenAsync
		OpensKey:   true,
		UserAgent:  r.UserAgent(),
		ExpiresAt:  expiresAt,
		CreatedAt:  time.Now(),
	}
	h.storage.CreateUserSession(r.Context(), session)
	lt.Step("session_create")
	if !guard.ConfirmSession(r.Context(), user, sessionID) {
		lt.Fail("password_changed")
		h.errorResponse(w, http.StatusUnauthorized, "please sign in again")
		return
	}
	lt.Step("password_recheck")

	// Kick off Vault userpass auth in the background. Uses context.Background()
	// (not r.Context()) because r.Context() is cancelled when the response is
	// sent; we need the goroutine to keep running independently. Password
	// captured in closure — same lifetime as the sync-flow local var was.
	if h.vaultClient != nil && h.config.Vault.Enabled {
		go func(userID, username, password string) {
			h.populateVaultTokenAsync(sessionID, userID, username, password)
			// Vault-wrapped keys are loaded at the end of the call above. The other
			// replicas are told before the sealing, which takes seconds.
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			h.publishLoadedKeys(ctx)
			h.sealSessionKeys(ctx, userID, sessionID, stay)
			h.relockIfSignedOut(ctx, userID)
		}(user.ID, user.Username, req.Password)
	}

	// Load passphrase-wrapped ("pbk:") keys. Independent of Vault: this is the
	// only path that makes a registration key usable, since createInitialSigningKey
	// wraps under the passphrase and nothing migrates those into Vault. Detached
	// context for the same reason as above -- r.Context() dies with the response --
	// and off the critical path because PBKDF2 at 600k iterations is not something
	// to put in front of a login response.
	// Drain any legacy server-held keys first, then load the passphrase-wrapped
	// set. Order matters: re-wrapping turns an "enc:" key into a "pbk:" one, and
	// the re-wrap hands it to the runtime itself, so the load pass that follows
	// simply finds nothing left to do for it.
	// Registered before the goroutine starts, so a session request that arrives
	// right after this login response sees the unlock as in flight and waits.
	unlockDone := h.keyLoads.begin(user.ID)
	go func(userID, passphrase string) {
		defer unlockDone()
		// Each step gets its own budget. They used to share one 30s context, and
		// a user with many keys spent it in the first step: staging, 75 keys,
		// the legacy re-wrap timed out after 35 and the passphrase load then
		// failed to even list the keys, so none of them loaded.
		step := func(f func(ctx context.Context)) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f(ctx)
		}
		step(func(ctx context.Context) {
			if n := h.rewrapLegacyLocalKeys(ctx, userID, passphrase); n > 0 {
				slog.Info("migrated legacy server-held keys at login", "user_id", userID, "count", n)
			}
		})
		step(func(ctx context.Context) {
			h.loadUserPassphraseKeys(ctx, userID, passphrase)
			h.publishLoadedKeys(ctx)
		})
		step(func(ctx context.Context) {
			h.sealSessionKeys(ctx, userID, sessionID, stay)
			h.relockIfSignedOut(ctx, userID)
			h.publishLoadedKeys(ctx)
		})
	}(user.ID, req.Password)

	// Update last login. LastLoginIP intentionally not set (see above). Like the
	// failed-login reset, this is non-critical bookkeeping against camelot and
	// must not sit on the login critical path — it was the last remaining
	// synchronous camelot write there.
	now := time.Now()
	user.LastLoginAt = &now
	go func(userID string) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := h.storage.UpdateLastLogin(ctx, userID, now); err != nil {
			slog.Warn("async last-login update failed", "error", err, "user_id", userID)
		}
	}(user.ID)

	// Logged by lt.Finish once the response is written, with duration_ms.
	lt.Succeed("user_id", user.ID)

	// Set parent-domain session cookie so other *.cloistr.xyz subdomains share
	// the auth session (cross-subdomain SSO, unified-auth-design §5).
	// When CookieDomain is empty (dev/localhost) the Domain attribute is omitted
	// and the browser scopes the cookie to the issuing host only.
	http.SetCookie(w, h.newAuthCookie(token, expiresAt))

	// Split mode from a browser: the half goes in an HttpOnly cookie only.
	if stay != nil && stay.half != nil && isBrowserRequest(r) {
		http.SetCookie(w, h.splitHalfCookie(stay))
		stayResp.SplitHalf = ""
	}

	// The same identity users/me reports: the web app's header needs it at
	// once to show the account menu. A lookup failure only leaves it out.
	identity, err := h.identityPubkey(r.Context(), user.ID)
	if err != nil {
		slog.Warn("login: identity pubkey", "user_id", user.ID, "error", err)
		identity = ""
	}

	h.jsonResponse(w, http.StatusOK, LoginResponse{
		Token:     token,
		ExpiresAt: expiresAt,
		User: UserResponse{
			ID:         user.ID,
			Username:   user.Username,
			Email:      user.Email,
			Pubkey:     identity,
			MFAEnabled: user.MFAEnabled,
			IsAdmin:    h.isAdminUser(user),
			CreatedAt:  user.CreatedAt,
			LastLogin:  user.LastLoginAt,
		},
		StaySignedIn: stayResp,
	})

	// The eager Vault-key pre-load that used to live here is now the tail of
	// populateVaultTokenAsync — it needs the async-fetched token, and running
	// it there keeps the login response fast. Keys still lazy-load on demand
	// via ensureNostrConnectKeyLoaded if the pre-load hasn't finished yet.
}

// handleUserLogout: POST /api/v1/users/logout signs the account out
// EVERYWHERE: every session and its Vault token, every seal, the loaded keys
// and every app consent. To end only the caller's own login, use
// POST /api/v1/users/session/logout (handleSessionLogout).
//
// An app connected with a link works again after the next sign-in, which loads
// the key. ?apps=disconnect removes every app's grant and unused connect link too.
func (h *Handler) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Logout is idempotent: always clear the parent-domain cookie, even if the
	// caller has no signer session (e.g. logged in via nostrconnect, not password).
	// Returning 401 here would leave the .cloistr.xyz cookie set and make "sign out"
	// appear not to work. Server-side cleanup runs only when a session exists.
	disconnectApps := r.URL.Query().Get("apps") == "disconnect"
	claims, err := h.validateAuthHeader(r)
	if err != nil && disconnectApps {
		h.errorResponse(w, http.StatusUnauthorized, "your apps were not disconnected: please sign in and try again")
		return
	}
	if err != nil {
		h.clearBrowserCookies(w, r, claims, started)
		h.jsonResponse(w, http.StatusOK, map[string]string{"message": "logged out"})
		return
	}

	ctx, cancel := signOutContext(r)
	defer cancel()

	// The apps go first: if that fails the person is still signed in and can try
	// again. And once more at the end, for one that a session still alive then
	// connected in between.
	if disconnectApps {
		appsCtx, cancelApps := context.WithTimeout(ctx, disconnectAppsFor)
		err := h.disconnectAllApps(appsCtx, claims.UserID)
		cancelApps()
		if errors.Is(err, context.DeadlineExceeded) {
			if left, countErr := h.countApps(ctx, claims.UserID); countErr == nil && left > 0 {
				slog.Info("sign out everywhere: more apps than fit in one request, nobody signed out", "user_id", claims.UserID, "apps_left", left)
				h.errorResponseCode(w, http.StatusConflict, "apps_left", fmt.Sprintf(
					"You have many connected apps, and %d are left. You are still signed in: press Sign Out Everywhere again to go on.", left))
				return
			}
		}
		if err != nil {
			slog.Error("sign out everywhere: apps not disconnected, nobody signed out", "user_id", claims.UserID, "error", err)
			h.errorResponse(w, http.StatusInternalServerError, "not every app could be disconnected, so you are still signed in; please try again")
			return
		}
	}

	ended, err := h.signOutEverywhere(ctx, claims.UserID, "signed out")
	if disconnectApps {
		err = errors.Join(err, h.disconnectAllApps(ctx, claims.UserID))
	}
	// While the sessions live, so does the cookie: without it a second try would
	// find nobody signed in and answer that all is well.
	if ended {
		h.clearBrowserCookies(w, r, claims, started)
	}
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "could not sign out everywhere, please try again")
		return
	}

	slog.Info("signed out everywhere", "user_id", claims.UserID, "apps_disconnected", disconnectApps)
	h.jsonResponse(w, http.StatusOK, map[string]string{"message": "logged out successfully"})
}

// disconnectAppsFor bounds the removal of the apps in one sign-out everywhere, so
// that there is time left for the sign-out itself. A variable for the tests.
var disconnectAppsFor = 6 * time.Second

// countApps counts the grants on userID's keys.
func (h *Handler) countApps(ctx context.Context, userID string) (int, error) {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, k := range keys {
		perms, err := h.storage.ListPermissions(ctx, k.Pubkey)
		if err != nil {
			return 0, err
		}
		n += len(perms)
	}
	return n, nil
}

// disconnectAllApps removes every app's access to all of userID's keys.
func (h *Handler) disconnectAllApps(ctx context.Context, userID string) error {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return err
	}
	return h.deleteAppAccess(ctx, userID, keys)
}

// signOutEverywhere ends everything that keeps anyone signed in to userID or
// acting for them: sessions, Vault tokens, seals, app consents and loaded keys.
// ended reports whether the sessions are gone; err also covers the rest.
func (h *Handler) signOutEverywhere(ctx context.Context, userID, why string) (ended bool, err error) {
	// The sessions go first: they are what keeps anyone signed in, and what a
	// key restore running beside this looks at. The keys go last.
	_, endErr := h.endSessions(ctx, userID, "")

	// This ends "stay signed in": drop every seal and lock those keys.
	h.revokeUserSeals(ctx, userID, why)

	// Revoke all SSO app consents so cross-subdomain apps must re-consent
	// after next login (unified-auth-design §5 central logout).
	consentErr := h.storage.RevokeAllAppConsents(ctx, userID)

	// Unregister user's Vault-encrypted keys from signer runtime
	keysErr := h.unloadUserKeysEverywhere(ctx, userID)

	err = errors.Join(endErr, consentErr, keysErr, h.endAppSessions(ctx, userID))
	if err != nil {
		slog.Error("sign out everywhere: not complete", "user_id", userID, "reason", why, "error", err)
	}
	return endErr == nil, err
}

// handleSessionLogout: POST /api/v1/users/session/logout ends only the session
// the presented token belongs to: its row, its Vault token and its own
// stay-signed-in seals, plus this browser's auth and split-half cookies.
// Other sessions, their seals and app consents are left alone, and so are the
// loaded keys, unless this was the account's last live session: then the keys
// are unloaded and locked as signing out everywhere does. Idempotent: no token, a dead token or a session-less token (config
// admin) still answers 200 and clears the cookies.
func (h *Handler) handleSessionLogout(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// In the address, not in a header: a page signs out while it closes, and a
	// preflight could lose that request. A page may know several of the person's
	// keys. A name that is no key is never read as "no name": without a name the
	// session of whoever is signed in ends.
	names, named := r.URL.Query()["account"]
	if len(names) > maxNamedAccounts {
		h.errorResponse(w, http.StatusBadRequest, "too many accounts named")
		return
	}
	for i, name := range names {
		if b, err := hex.DecodeString(name); err != nil || len(b) != 32 {
			h.errorResponse(w, http.StatusBadRequest, "account must be a pubkey of 64 hex characters")
			return
		}
		names[i] = strings.ToLower(name)
	}
	claims, err := h.validateAuthHeader(r)
	account := ""
	if err == nil && named {
		var matchErr error
		account, matchErr = h.matchAccount(r.Context(), claims.UserID, names)
		if matchErr != nil {
			slog.Error("session logout: check the named account", "user_id", claims.UserID, "error", matchErr)
			h.errorResponse(w, http.StatusInternalServerError, "could not end the session")
			return
		}
		if account == "" {
			h.errorResponseCode(w, http.StatusConflict, "account_mismatch", "somebody else is signed in here")
			return
		}
	}

	// The cookie goes with the session, not before (see handleUserLogout).
	done := func() {
		h.clearBrowserCookies(w, r, claims, started)
		answer := map[string]string{"message": "signed out of this session"}
		if account != "" {
			answer["account"] = account
		}
		h.jsonResponse(w, http.StatusOK, answer)
	}
	if err != nil || claims.SessionID == "" {
		done()
		return
	}
	ctx, cancel := signOutContext(r)
	defer cancel()
	if err := h.EndSession(ctx, claims.UserID, claims.SessionID); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "could not end the session")
		return
	}
	done()
}

const maxNamedAccounts = 20

// matchAccount returns the first of names that userID is known by, or "": any of
// their keys, threshold keys included, or with no keys the derived identity.
func (h *Handler) matchAccount(ctx context.Context, userID string, names []string) (string, error) {
	own := map[string]bool{}
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		own[k.Pubkey] = true
	}
	threshold, err := h.storage.ListFrostKeysByOwner(ctx, userID)
	if err != nil {
		return "", err
	}
	for _, k := range threshold {
		own[k.Pubkey] = true
	}
	identity, err := h.identityPubkey(ctx, userID)
	if err != nil {
		return "", err
	}
	own[identity] = true
	for _, name := range names {
		if own[name] {
			return name, nil
		}
	}
	return "", nil
}

// EndSession signs userID out of one session: the session, its Vault token and
// its seals, and the loaded keys if it was the last live one. It returns nil for
// a session that is gone already, and an error only while the session lives on.
func (h *Handler) EndSession(ctx context.Context, userID, sessionID string) error {
	sess, err := h.storage.GetUserSession(ctx, sessionID)
	if errors.Is(err, storage.ErrSessionNotFound) || err == nil && sess.UserID != userID {
		return nil
	}
	if err != nil {
		slog.Error("session logout: read session", "user_id", userID, "session_id", shorten.To(sessionID, 8), "error", err)
		return err
	}
	// The session first: a slow Vault must not keep it alive.
	if err := h.storage.DeleteUserSession(ctx, sess.ID); err != nil {
		slog.Error("session logout: delete session", "user_id", userID, "session_id", shorten.To(sess.ID, 8), "error", err)
		return err
	}
	if _, err := h.storage.DeleteSessionSealsBySession(ctx, sess.ID); err != nil {
		slog.Error("session logout: delete seals", "session_id", shorten.To(sess.ID, 8), "error", err)
	}
	h.revokeVaultTokens(ctx, []*storage.UserSession{sess})
	slog.Info("signed out of one session", "user_id", userID, "session_id", shorten.To(sess.ID, 8))
	if !h.hasLiveSession(ctx, userID) {
		h.revokeUserSeals(ctx, userID, "last session signed out")
		_ = h.unloadUserKeysEverywhere(ctx, userID) // logged there; the session itself is gone
		slog.Info("last session signed out: keys unloaded", "user_id", userID)
	}
	return nil
}

// hasLiveSession reports whether userID still has an unexpired sign-in
// session. A lookup failure counts as none, so keys are unloaded rather than
// left unlocked; another live session reloads them on demand.
func (h *Handler) hasLiveSession(ctx context.Context, userID string) bool {
	sessions, err := h.storage.ListUserSessions(ctx, userID)
	if err != nil {
		slog.Warn("session logout: list remaining sessions", "user_id", userID, "error", err)
		return false
	}
	now := time.Now()
	for _, s := range sessions {
		if s.ExpiresAt.After(now) {
			return true
		}
	}
	return false
}

// resolveSigningPubkey returns the user's canonical signing pubkey under the
// Option A identity model: the key flagged IsPrimary. It is "" only when the user
// has no signing keys; the identity is then the derived platform pubkey (see
// identityPubkey). When storage cannot answer it returns the error, never "":
// falling back then would give the account a different identity.
//
// This used to mean "the key whose Name is 'Primary', else the oldest key".
// Name is a display string the user can edit, so a rename silently moved both
// the account identity and the nsec-recovery anchor, and two keys could claim
// the title at once. It is now an attribute the user sets deliberately
// (PUT /api/v1/keys/{id}/primary), with at most one per owner enforced by a
// partial unique index.
//
// The oldest-key fallback is retained ONLY for rows the backfill could not
// reach — a key with no owner_id, or a storage backend that has not run the
// migration. It is a safety net, not the selection rule.
func (h *Handler) resolveSigningPubkey(ctx context.Context, userID string) (string, error) {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("list signing keys: %w", err)
	}
	if len(keys) == 0 {
		return "", nil
	}
	chosen := keys[len(keys)-1] // oldest key (last in DESC list)
	for _, k := range keys {
		if k.IsPrimary {
			chosen = k
			break
		}
	}
	return chosen.Pubkey, nil
}

// identityPubkey is the pubkey an account is known by to every Cloistr service:
// its signing key, or with no keys the platform pubkey the signer derives from
// the account ID. Services grant access on this answer, so it must only ever be
// a pubkey the signer itself can vouch for. The pubkey column of the account row
// is not one: never report or act on it as identity.
func (h *Handler) identityPubkey(ctx context.Context, userID string) (string, error) {
	if pk, err := h.resolveSigningPubkey(ctx, userID); err != nil || pk != "" {
		return pk, err
	}
	return h.storage.DeriveUserPubkey(ctx, userID)
}

// reconcilePlatformIdentity makes the user's signing key the sole platform
// identity (Option A). Once a real signing key exists it is registered for
// cross-service authorization and the HKDF-derived platform pubkey
// (user.Pubkey) is de-registered from the platform users table. The derived
// pubkey is retained on the signer_web_accounts row as the zero-keys bootstrap
// fallback. Best-effort and idempotent: a no-op when the user has no signing
// keys, and RemovePlatformUser is guarded against removing a pubkey that still
// holds service grants.
func (h *Handler) reconcilePlatformIdentity(ctx context.Context, user *storage.User) {
	signingPubkey, err := h.resolveSigningPubkey(ctx, user.ID)
	if err != nil {
		slog.Warn("reconcile: failed to resolve signing pubkey", "error", err, "user_id", user.ID)
		return
	}
	if signingPubkey == "" {
		return
	}
	if err := h.storage.EnsurePlatformUser(ctx, signingPubkey); err != nil {
		slog.Warn("reconcile: failed to ensure signing platform user", "error", err, "user_id", user.ID)
	}
	derived, err := h.storage.DeriveUserPubkey(ctx, user.ID)
	if err != nil {
		slog.Warn("reconcile: failed to derive platform pubkey", "error", err, "user_id", user.ID)
		return
	}
	if derived != signingPubkey {
		if err := h.storage.RemovePlatformUser(ctx, derived); err != nil {
			slog.Warn("reconcile: failed to de-register derived platform pubkey", "error", err, "user_id", user.ID)
		}
	}
}

func (h *Handler) handleUserMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}
	if r.Method == http.MethodDelete {
		h.handleSelfDelete(w, r, claims)
		return
	}
	// Every Cloistr app calls this with the shared cookie, so it is where an
	// "until I sign out" session is renewed (and its cookie re-issued).
	var renewed *RenewedToken
	if tok, exp, err := h.slideSession(r.Context(), claims, false); err == nil {
		h.renewAuthCookie(w, r, claims, tok, exp)
		if _, err := r.Cookie("auth_token"); err != nil {
			renewed = &RenewedToken{Token: tok, ExpiresAt: exp}
		}
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}

	signingPubkey, err := h.identityPubkey(r.Context(), user.ID)
	if err != nil {
		slog.Error("users/me: identity pubkey", "user_id", user.ID, "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to resolve identity")
		return
	}

	h.jsonResponse(w, http.StatusOK, UserResponse{
		ID:         user.ID,
		Username:   user.Username,
		Email:      user.Email,
		Pubkey:     signingPubkey,
		MFAEnabled: user.MFAEnabled,
		IsAdmin:    h.isAdminUser(user),
		CreatedAt:  user.CreatedAt,
		LastLogin:  user.LastLoginAt,
		Renewed:    renewed,
	})
}

// ChangePasswordRequest is the body for PUT /api/v1/users/password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handleUserChangePassword changes the authenticated user's password. It
// verifies the current password before applying the new one, mirroring the
// register handler's validation (new password must be >= 8 chars).
func (h *Handler) handleUserChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if len(req.NewPassword) < 8 {
		h.errorResponse(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}

	// The shared settings attempt limit, checked before the password.
	attempt := h.settingsAttempt(w, r, user.ID)
	if attempt == nil {
		return
	}
	defer attempt.End(r.Context())

	// Verify the current password before allowing a change.
	if !auth.VerifyPassword(req.CurrentPassword, user.PasswordHash) {
		attempt.Wrong()
		h.errorResponse(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}

	hash, err := auth.HashPassword(req.NewPassword, h.authConfig.BcryptCost)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	// Re-wrap any passphrase-encrypted key material BEFORE committing the new password.
	// The KEK for those keys is derived from the passphrase, so changing the password
	// without re-wrapping would render the user's own keys permanently unreadable.
	// Ordering matters: on failure here the password is left unchanged, so the account
	// and its keys stay consistent under the old passphrase.
	rollbackKeys, rewrapped, err := h.rewrapPassphraseKeys(r.Context(), user.ID, req.CurrentPassword, req.NewPassword)
	if err != nil {
		slog.Error("password change aborted: key re-wrap failed",
			"user_id", user.ID, "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to re-encrypt key material; password unchanged")
		return
	}

	if err := h.storage.UpdatePassword(r.Context(), user.ID, hash); err != nil {
		// Keys are already re-wrapped under the NEW passphrase but the account still
		// has the OLD one. Roll the keys back or the user loses access to them.
		if rollbackKeys != nil {
			if rbErr := rollbackKeys(); rbErr != nil {
				slog.Error("CRITICAL: password update failed AND key rollback failed; "+
					"keys are wrapped under a passphrase the account does not have",
					"user_id", user.ID, "rollback_error", rbErr)
			}
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to update password")
		return
	}

	// Vault's userpass copy has to follow the change. Without this the account
	// authenticates to the signer with the new password and to Vault with the old
	// one, so populateVaultTokenAsync fails on every subsequent login and every
	// vault:-wrapped key silently stops loading. Reported, not fatal: the password
	// and the passphrase-wrapped keys are already consistent at this point, and
	// failing the request would leave the caller unsure which half applied.
	if !h.resetVaultCredential(r.Context(), user.ID, req.NewPassword) && h.vaultClient != nil && h.config.Vault.Enabled {
		slog.Error("password changed but vault credential update failed; vault-wrapped keys will not load until this is fixed",
			"user_id", user.ID)
	}

	// A password change ends every other sign-in. A user who changes it after a
	// compromise must not leave the attacker a session, and with stay signed in a
	// session can carry a sealed key that outlives deploys. So: delete every other
	// session, drop every seal (locking those keys here and on the replica holding
	// them), then unlock again with the new password and re-seal only this session,
	// with the same mode and expiry, under fresh seals. A pre-change seal (or split
	// half) never opens anything afterwards.
	ctx, cancel := signOutContext(r)
	defer cancel()
	stay, stayResp := h.regrantForSession(ctx, claims.SessionID)
	ended, endErr := h.endSessions(ctx, user.ID, claims.SessionID)
	dropped := h.revokeUserSeals(ctx, user.ID, "password changed")
	endErr = errors.Join(endErr, h.unloadUserKeysEverywhere(ctx, user.ID), h.endAppSessions(ctx, user.ID))
	if h.stay != nil {
		var vaultToken string
		if cur, err := h.storage.GetUserSession(ctx, claims.SessionID); err == nil && cur != nil {
			vaultToken = cur.VaultToken
		}
		// Same shape as the login unlock: registered before the goroutine so a key
		// request that arrives meanwhile waits for it.
		unlockDone := h.keyLoads.begin(user.ID)
		go func(userID, sessionID, passphrase, vaultToken string) {
			defer unlockDone()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			h.loadUserPassphraseKeys(ctx, userID, passphrase)
			h.loadUserVaultKeys(ctx, userID, vaultToken)
			h.publishLoadedKeys(ctx)
			h.sealSessionKeys(ctx, userID, sessionID, stay)
			h.relockIfSignedOut(ctx, userID)
			h.publishLoadedKeys(ctx)
		}(user.ID, claims.SessionID, req.NewPassword, vaultToken)
	}

	if stay != nil && stay.half != nil && isBrowserRequest(r) {
		http.SetCookie(w, h.splitHalfCookie(stay))
		stayResp.SplitHalf = ""
	} else {
		http.SetCookie(w, clearSplitHalfCookie())
	}

	slog.Info("password changed", "user_id", user.ID, "keys_rewrapped", rewrapped,
		"sessions_ended", ended, "seals_dropped", dropped, "resealed", stay != nil)

	if endErr != nil {
		h.errorResponse(w, http.StatusInternalServerError,
			"your password is changed, but not every other sign-in could be ended; please sign out everywhere")
		return
	}
	h.jsonResponse(w, http.StatusOK, ChangePasswordResponse{Message: "password changed successfully", StaySignedIn: stayResp})
}

// ChangePasswordResponse answers PUT /api/v1/users/password. StaySignedIn is set
// when this session's keys were re-sealed; in split mode for a non-browser client
// it carries the NEW split half (the old one no longer opens anything).
type ChangePasswordResponse struct {
	Message      string             `json:"message"`
	StaySignedIn *StaySignedInGrant `json:"stay_signed_in,omitempty"`
}

// rewrapPassphraseKeys re-encrypts every passphrase-wrapped key this user owns from the
// old passphrase to the new one, and returns a rollback func restoring the previous
// ciphertext.
//
// Keys encrypted with a passphrase-derived KEK (crypto.PassphraseEncryptor, "pbk:") are
// readable only via the user's passphrase -- by design, the server cannot decrypt them
// alone. That means a password change MUST re-wrap them or the material is lost for
// good, with no operator recovery path.
//
// Vault- and local-encrypted keys are untouched: Vault holds its own wrapping key, and
// the local encryptor uses a server-held key. Neither is tied to the passphrase.
//
// Semantics are all-or-nothing. Every re-encryption is computed in memory first, so a
// bad passphrase or corrupt ciphertext aborts before anything is persisted. If a write
// fails partway, already-written keys are restored before returning.
func (h *Handler) rewrapPassphraseKeys(ctx context.Context, userID, oldPassphrase, newPassphrase string) (rollback func() error, count int, err error) {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return nil, 0, fmt.Errorf("list keys: %w", err)
	}

	// Compute every re-wrap before persisting any of it. Everything lands in the
	// pbk2: format under one fresh user salt, so the next login derives once.
	type pending struct {
		key   *storage.Key
		oldCT string // the ciphertext that actually decrypted: what rollback restores
		newCT string
	}
	var (
		todo     []pending
		oldPE    *crypto.PassphraseEncryptor
		newPE    *crypto.PassphraseEncryptor
		verifier *crypto.PassphraseEncryptor
		newSalt  []byte
	)
	for _, k := range keys {
		if k == nil || !crypto.IsPassphraseEncrypted(k.EncryptedNsec) {
			continue
		}
		if oldPE == nil {
			if oldPE, err = crypto.NewPassphraseEncryptor(oldPassphrase); err != nil {
				return nil, 0, fmt.Errorf("old passphrase: %w", err)
			}
			if newPE, err = crypto.NewPassphraseEncryptor(newPassphrase); err != nil {
				return nil, 0, fmt.Errorf("new passphrase: %w", err)
			}
			// Separate instance: its check re-derives the KEK instead of reusing
			// newPE's cached one, so a bad derivation cannot verify itself.
			if verifier, err = crypto.NewPassphraseEncryptor(newPassphrase); err != nil {
				return nil, 0, fmt.Errorf("new passphrase: %w", err)
			}
			if newSalt, err = crypto.NewUserSalt(); err != nil {
				return nil, 0, err
			}
		}
		readable := k.EncryptedNsec
		plaintext, derr := oldPE.Decrypt(readable)
		if derr != nil {
			if prev, perr := h.storage.GetKeyPrevCiphertext(ctx, k.ID); perr == nil && prev != "" {
				if pt, err := oldPE.Decrypt(prev); err == nil {
					plaintext, readable, derr = pt, prev, nil
				}
			}
		}
		if derr != nil {
			return nil, 0, fmt.Errorf("re-wrap key %s: re-wrap failed to decrypt under old passphrase: %w", k.ID, derr)
		}
		newCT, err := newPE.EncryptWithUserSalt(plaintext, newSalt)
		if err != nil {
			return nil, 0, fmt.Errorf("re-wrap key %s: %w", k.ID, err)
		}
		if got, err := verifier.Decrypt(newCT); err != nil || got != plaintext {
			return nil, 0, fmt.Errorf("re-wrap key %s: new ciphertext did not decrypt back to the key", k.ID)
		}
		todo = append(todo, pending{key: k, oldCT: readable, newCT: newCT})
	}
	if len(todo) == 0 {
		return nil, 0, nil
	}

	// Persist, tracking what has been written so it can be undone. UpdateKeyEncryption,
	// not UpdateKey: the SQL backends' UpdateKey never writes encrypted_nsec, so a
	// re-wrap saved through it was silently dropped (only MemoryStorage kept it).
	passphraseMethod := string(crypto.EncryptionMethodPassphrase)
	var written []pending
	restore := func() error {
		var firstErr error
		for _, p := range written {
			p.key.EncryptedNsec = p.oldCT
			if err := h.storage.UpdateKeyEncryption(ctx, p.key.ID, p.oldCT, passphraseMethod); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}

	for _, p := range todo {
		p.key.EncryptedNsec = p.newCT
		if err := h.storage.UpdateKeyEncryption(ctx, p.key.ID, p.newCT, passphraseMethod); err != nil {
			if rbErr := restore(); rbErr != nil {
				slog.Error("key re-wrap rollback failed; some keys may be wrapped under the new passphrase",
					"user_id", userID, "rollback_error", rbErr)
			}
			return nil, 0, fmt.Errorf("persist re-wrapped key %s: %w", p.key.ID, err)
		}
		written = append(written, p)
	}

	return restore, len(written), nil
}

func (h *Handler) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}

	if user.MFAEnabled {
		h.errorResponse(w, http.StatusConflict, "MFA already enabled")
		return
	}

	// Generate MFA secret
	secret, url, err := auth.GenerateMFASecret(h.authConfig.MFAIssuer, user.Username)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate MFA secret")
		return
	}

	// Generate backup codes
	codes, hashes, err := auth.GenerateBackupCodes(auth.DefaultBackupCodeCount)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate backup codes")
		return
	}

	// Store secret and backup codes (not enabled until verified)
	user.MFASecret = secret
	user.BackupCodes = hashes
	if err := h.storage.UpdateUser(r.Context(), user); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to update user")
		return
	}

	h.jsonResponse(w, http.StatusOK, MFASetupResponse{
		Secret:      secret,
		QRCodeURL:   url,
		BackupCodes: codes, // Return plaintext codes only once
	})
}

type MFAVerifyRequest struct {
	Code string `json:"code"`
}

func (h *Handler) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}

	if user.MFASecret == "" {
		h.errorResponse(w, http.StatusBadRequest, "MFA not set up")
		return
	}

	// The shared settings attempt limit, checked before the code.
	attempt := h.settingsAttempt(w, r, user.ID)
	if attempt == nil {
		return
	}
	defer attempt.End(r.Context())

	// Validate the code
	if err := h.authGuard().CheckTOTP(r.Context(), user, req.Code); err != nil && !authguard.CodeCounts(err) {
		h.codeNotCounted(w, err)
		return
	} else if err != nil {
		attempt.Wrong()
		h.errorResponse(w, http.StatusUnauthorized, "invalid MFA code")
		return
	}

	// Enable MFA
	user.MFAEnabled = true
	if err := h.storage.UpdateUser(r.Context(), user); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to enable MFA")
		return
	}

	slog.Info("MFA enabled", "user_id", user.ID)

	h.jsonResponse(w, http.StatusOK, map[string]string{"message": "MFA enabled successfully"})
}

func (h *Handler) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var req MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}

	if !user.MFAEnabled {
		h.errorResponse(w, http.StatusBadRequest, "MFA not enabled")
		return
	}

	// The shared settings attempt limit, checked before the code.
	attempt := h.settingsAttempt(w, r, user.ID)
	if attempt == nil {
		return
	}
	defer attempt.End(r.Context())

	// Require current MFA code to disable
	if err := h.authGuard().CheckTOTP(r.Context(), user, req.Code); err != nil && !authguard.CodeCounts(err) {
		h.codeNotCounted(w, err)
		return
	} else if err != nil {
		attempt.Wrong()
		h.errorResponse(w, http.StatusUnauthorized, "invalid MFA code")
		return
	}

	// Disable MFA
	user.MFAEnabled = false
	user.MFASecret = ""
	user.BackupCodes = nil
	user.BackupCodesUsed = 0
	if err := h.storage.UpdateUser(r.Context(), user); err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to disable MFA")
		return
	}

	slog.Info("MFA disabled", "user_id", user.ID)

	h.jsonResponse(w, http.StatusOK, map[string]string{"message": "MFA disabled successfully"})
}

type SessionResponse struct {
	ID        string    `json:"id"`
	UserAgent string    `json:"user_agent,omitempty"`
	IPAddress string    `json:"ip_address,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

func (h *Handler) handleUserSessions(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	switch r.Method {
	case http.MethodGet:
		sessions, err := h.storage.ListUserSessions(r.Context(), claims.UserID)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to list sessions")
			return
		}

		response := make([]SessionResponse, len(sessions))
		for i, s := range sessions {
			response[i] = SessionResponse{
				ID:        s.ID,
				UserAgent: s.UserAgent,
				IPAddress: s.IPAddress,
				ExpiresAt: s.ExpiresAt,
				CreatedAt: s.CreatedAt,
			}
		}
		h.jsonResponse(w, http.StatusOK, response)

	case http.MethodDelete:
		// Ends every session, this one included, so the caller is signed out too:
		// clear its cookies the way sign-out does.
		ctx, cancel := signOutContext(r)
		defer cancel()
		if _, err := h.endSessions(ctx, claims.UserID, ""); err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "could not end all sessions, please try again")
			return
		}
		h.revokeUserSeals(ctx, claims.UserID, "all sessions revoked")
		keysErr := h.unloadUserKeysEverywhere(ctx, claims.UserID)
		keysErr = errors.Join(keysErr, h.endAppSessions(ctx, claims.UserID))
		h.clearBrowserCookies(w, r, claims, started)
		if keysErr != nil {
			h.errorResponse(w, http.StatusInternalServerError, "all sessions are ended, but your keys may not be locked everywhere yet; sign in and sign out everywhere again")
			return
		}
		h.jsonResponse(w, http.StatusOK, map[string]string{"message": "all sessions revoked"})

	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// requestToken returns the bearer token (API clients) or, failing that, the
// auth_token cookie (web UI). Empty when the request carries neither.
func requestToken(r *http.Request) string {
	if parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2); len(parts) == 2 && parts[0] == "Bearer" && parts[1] != "" {
		return parts[1]
	}
	if cookie, err := r.Cookie("auth_token"); err == nil {
		return cookie.Value
	}
	return ""
}

// validateAuthHeader validates the Authorization header or auth cookie and returns JWT claims
func (h *Handler) validateAuthHeader(r *http.Request) (*auth.JWTClaims, error) {
	token := requestToken(r)
	if token == "" {
		return nil, auth.ErrInvalidToken
	}

	claims, err := auth.ValidateJWT(h.authConfig, token)
	if err != nil {
		return nil, err
	}

	if err := h.ensureSessionLive(r.Context(), claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// ensureSessionLive rejects a JWT whose server-side session has been deleted.
//
// # WHY THIS EXISTS
//
// JWT validation is stateless: signature plus expiry, nothing else. So until
// this check existed, SIGNING OUT DID NOT REVOKE ANYTHING. handleUserLogout
// does the right things — deletes every session, revokes Vault tokens, revokes
// SSO app consents — but a token already issued kept working for the remainder
// of its 24h life (auth.DefaultTokenExpiry) because nothing ever asked whether
// its session still existed.
//
// The visible symptom: sign out of mail.cloistr.xyz, open signer.cloistr.xyz,
// and you are still signed in. Each origin holds its own JWT in its own
// localStorage, which no other origin can clear, and the signer's initAuth
// trusts that local token first. Clearing the shared .cloistr.xyz cookie could
// never reach it. Revocation has to be server-side; there is no client-side fix.
//
// The session row is created at login with ExpiresAt set to the JWT's OWN
// expiry, so this can never log anyone out earlier than the token would have
// died anyway. It only closes the gap between "logged out" and "token expired".
//
// FAILS OPEN on infrastructure errors, deliberately. Sessions live in
// Dragonfly; treating an unreachable session store as "everyone is logged out"
// would turn a cache blip into a total outage of the identity service every
// other Cloistr service authenticates against. Only a definitive
// ErrSessionNotFound — the record is gone or expired — rejects.
//
// A token with no SessionID is refused: every sign-in creates a session row,
// and a token without one could not be ended.
func (h *Handler) ensureSessionLive(ctx context.Context, claims *auth.JWTClaims) error {
	if claims == nil || claims.SessionID == "" {
		return auth.ErrInvalidToken
	}

	_, err := h.storage.GetUserSession(ctx, claims.SessionID)
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrSessionNotFound) {
		slog.Info("refused: this sign-in has ended",
			"session_id", shorten.To(claims.SessionID, 8), "user_id", claims.UserID)
		return auth.ErrInvalidToken
	}

	slog.Warn("session liveness check failed; allowing request",
		"error", err, "session_id", shorten.To(claims.SessionID, 8))
	return nil
}

// getSessionVaultToken retrieves the Vault token from the user's session.
// Returns empty string if Vault is disabled, session not found, or no token.
func (h *Handler) getSessionVaultToken(ctx context.Context, claims *auth.JWTClaims) string {
	if h.vaultClient == nil || !h.config.Vault.Enabled {
		return ""
	}
	if claims.SessionID == "" {
		return ""
	}

	session, err := h.storage.GetUserSession(ctx, claims.SessionID)
	if err != nil {
		slog.Debug("failed to get session for vault token", "error", err, "session_id", shorten.To(claims.SessionID, 8))
		return ""
	}

	return session.VaultToken
}

// getUserVaultEncryptor returns a VaultEncryptor for the user if Vault is enabled and they have a token.
// Falls back to nil if Vault is not configured or user has no Vault token.
func (h *Handler) getUserVaultEncryptor(ctx context.Context, claims *auth.JWTClaims) *crypto.VaultEncryptor {
	vaultToken := h.getSessionVaultToken(ctx, claims)
	if vaultToken == "" {
		return nil
	}
	return crypto.NewVaultEncryptor(h.vaultClient, claims.UserID, vaultToken)
}

// loadUserVaultKeys loads and registers a user's Vault-encrypted keys into the signer runtime.
// This is called when a user logs in to make their keys available for NIP-46 signing.
// ensureNostrConnectKeyLoaded loads a single Vault-encrypted signing key into
// the signer runtime ON DEMAND when it isn't already present. This is the
// durable fix for cookie-SSO and post-restart nostrconnect: Vault-encrypted
// keys aren't loaded at startup and are wiped on pod restart, and the cookie
// SSO path has no password login to trigger a load — so SendNostrConnectResponse
// would hit "key not found" and the client would time out. Uses the
// authenticated user's session-stored Vault token to decrypt just this key.
// Returns true if the key is (now) loaded. No-op for already-loaded or
// non-Vault keys.
func (h *Handler) ensureNostrConnectKeyLoaded(ctx context.Context, sessionID, userID string, key *storage.Key) bool {
	if h.signer.IsKeyLoaded(key.Pubkey) {
		return true
	}
	// A live "stay signed in" seal restores the key with no Vault token needed.
	if h.restoreSealedKey(ctx, key.Pubkey) {
		return true
	}
	if h.vaultClient == nil || !crypto.IsVaultEncrypted(key.EncryptedNsec) {
		return h.signer.IsKeyLoaded(key.Pubkey)
	}
	if sessionID == "" {
		return false
	}
	// Wait up to ~15s for the async login goroutine (populateVaultTokenAsync)
	// to populate the session's VaultToken. This handles the race between the
	// login response and a very-fast follow-up sign request. In steady state
	// the token is already there and the loop exits on the first read;
	// polling only matters when we caught the sub-second window between login
	// return and Vault userpass completion.
	session, err := h.getUserSessionAwaitingVaultToken(ctx, sessionID)
	if err != nil || session == nil || session.VaultToken == "" {
		slog.Warn("on-demand key load: no usable session Vault token", "user_id", userID, "error", err)
		return false
	}
	vaultEncryptor := crypto.NewVaultEncryptor(h.vaultClient, userID, session.VaultToken)
	privateKey, ok := h.openVaultKey(ctx, vaultEncryptor, key)
	if !ok {
		slog.Warn("on-demand key load: decrypt failed", "user_id", userID, "pubkey", shorten.ID(key.Pubkey))
		return false
	}
	if key.IsProxy() {
		h.signer.RegisterProxyKey(key.Pubkey, privateKey, key.BunkerURI)
	} else {
		h.signer.RegisterKey(key.Pubkey, privateKey)
	}
	slog.Info("on-demand loaded vault key for nostrconnect", "user_id", userID, "pubkey", shorten.ID(key.Pubkey))
	return !h.relockIfSignedOut(ctx, userID)
}

// rewrapLegacyLocalKeys drains the server-held ("enc:") keys that predate
// passphrase wrapping, re-wrapping each under the user's passphrase on their next
// login. It returns the number of keys migrated.
//
// This is the only workable shape for the migration: re-wrapping needs the user's
// passphrase, and the server never holds it outside an authenticated request. So
// it cannot be a batch job -- it has to ride the login that supplies the secret.
// Accounts that never log in keep their legacy ciphertext, which is exactly the
// status quo for them and no worse.
//
// Safety properties, in order of how badly each would hurt:
//
//   - The stored ciphertext is replaced only after the new wrapping has been
//     produced, so a failure anywhere leaves the original intact and the next
//     login simply retries.
//   - The decrypted key is verified to derive the pubkey it is filed under before
//     anything is written. A key that fails that check is left alone and reported
//     rather than "migrated" into unreadable material.
//   - Idempotent by construction: a migrated key is "pbk:" and no longer matches
//     the legacy filter.
//
// The key is registered in the signer runtime here because it is about to stop
// being loadable at boot: "enc:" keys are server-decryptable and so are loaded by
// signer.Start(), while "pbk:" keys are user-held and deliberately skipped. This
// call is the handover.
func (h *Handler) rewrapLegacyLocalKeys(ctx context.Context, userID, passphrase string) int {
	if h.encryptor == nil || passphrase == "" {
		return 0
	}

	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Error("failed to list user keys for legacy re-wrap", "error", err, "user_id", userID)
		return 0
	}

	pe, err := crypto.NewPassphraseEncryptor(passphrase)
	if err != nil {
		return 0
	}
	// Straight to pbk2: under one salt for this pass: one derivation for the
	// batch instead of one per key (75 keys used to outlast the login's budget).
	// If the user already has pbk2: keys under another salt, the load that
	// follows moves the minority onto the majority salt, with both KEKs cached.
	var (
		salt     []byte
		verifier *crypto.PassphraseEncryptor
	)

	migrated := 0
	for _, key := range keys {
		// Legacy server-held ciphertext only. Vault and passphrase keys are
		// user-held already; unprefixed values are not ours to touch.
		if !crypto.IsEncrypted(key.EncryptedNsec) {
			continue
		}

		privateKey, err := h.encryptor.Decrypt(key.EncryptedNsec)
		if err != nil {
			slog.Error("legacy re-wrap: decrypt failed, leaving key as-is",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey), "error", err)
			continue
		}
		if derived, derr := nostr.GetPublicKey(privateKey); derr != nil || derived != key.Pubkey {
			slog.Error("legacy re-wrap: decrypted key does not derive its stored pubkey, leaving key as-is",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey))
			continue
		}

		if salt == nil {
			if salt, err = crypto.NewUserSalt(); err != nil {
				return migrated
			}
			// Independent instance: the check re-derives the KEK rather than
			// trusting the one pe cached while encrypting.
			if verifier, err = crypto.NewPassphraseEncryptor(passphrase); err != nil {
				return migrated
			}
		}
		newCiphertext, err := pe.EncryptWithUserSalt(privateKey, salt)
		if err != nil {
			slog.Error("legacy re-wrap: re-encrypt failed, leaving key as-is",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey), "error", err)
			continue
		}
		// The server-held copy is replaced, not retained (retaining it would keep
		// the key server-decryptable), so the replacement must be proven first.
		if got, err := verifier.Decrypt(newCiphertext); err != nil || got != privateKey {
			slog.Error("legacy re-wrap: new ciphertext did not decrypt back to the key, leaving key as-is",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey))
			continue
		}
		wctx, cancel := context.WithTimeout(context.Background(), passphraseStoreTimeout)
		err = h.storage.UpdateKeyEncryption(wctx, key.ID, newCiphertext, string(crypto.EncryptionMethodPassphrase))
		cancel()
		if err != nil {
			slog.Error("legacy re-wrap: persisting new ciphertext failed, original retained",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey), "error", err)
			continue
		}

		// Now user-held, so no longer loaded at boot -- hand it to the runtime.
		if key.IsProxy() {
			h.signer.RegisterProxyKey(key.Pubkey, privateKey, key.BunkerURI)
		} else {
			h.signer.RegisterKey(key.Pubkey, privateKey)
		}
		migrated++
		slog.Info("re-wrapped legacy server-held key under the user's passphrase",
			"user_id", userID, "pubkey", shorten.ID(key.Pubkey))
	}

	return migrated
}

// loadUserPassphraseKeys decrypts the user's passphrase-wrapped ("pbk:") keys and
// registers them in the signer runtime. It is the passphrase-KEK counterpart of
// loadUserVaultKeys, and exists for the same reason: user-held key material is
// undecryptable at boot by design, so it has to be loaded at login.
//
// Residency is bounded exactly as the Vault path already is. The passphrase lives
// only for this call -- it is not stored on the session, and nothing persists a
// derived KEK -- so this adds no key-material lifetime beyond what a login already
// has. The decrypted private key lands in the same runtime map as every other
// loaded key and is evicted on logout.
func (h *Handler) loadUserPassphraseKeys(ctx context.Context, userID, passphrase string) {
	if passphrase == "" {
		return
	}

	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Error("failed to list user keys for passphrase loading", "error", err, "user_id", userID)
		return
	}

	// Built once and caches the KEK per salt: PBKDF2 at 600k iterations is
	// deliberately expensive, and every pbk2: key shares the user's salt, so a
	// user with any number of pbk2: keys pays for one derivation here.
	pe, err := crypto.NewPassphraseEncryptor(passphrase)
	if err != nil {
		return
	}
	var readable []loadedPassphraseKey // keys whose CURRENT ciphertext decrypted
	loadedCount := 0
	for _, key := range keys {
		if !crypto.IsPassphraseEncrypted(key.EncryptedNsec) {
			continue
		}
		privateKey, err := pe.Decrypt(key.EncryptedNsec)
		viaPrev := false
		if err != nil {
			privateKey, viaPrev, err = h.decryptRetainedCiphertext(pe, key, err)
		}
		if err != nil {
			// Expected for keys wrapped under a previous passphrase that a
			// password change failed to re-wrap; not fatal for the others.
			slog.Warn("failed to decrypt passphrase-wrapped key",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey), "error", err)
			continue
		}
		// Registered before any re-wrap below: a key signs as soon as it is read.
		if key.IsProxy() {
			h.signer.RegisterProxyKey(key.Pubkey, privateKey, key.BunkerURI)
		} else {
			h.signer.RegisterKey(key.Pubkey, privateKey)
		}
		loadedCount++

		if viaPrev {
			// Both copies are left exactly as they are. Re-wrapping would make the
			// unreadable current copy the retained one and lose the good copy.
			slog.Error("passphrase-wrapped key readable only from its retained previous ciphertext; not re-wrapping",
				"user_id", userID, "pubkey", shorten.ID(key.Pubkey))
			continue
		}
		readable = append(readable, loadedPassphraseKey{key: key, plaintext: privateKey})
	}

	if loadedCount > 0 {
		slog.Info("loaded passphrase-wrapped keys for user", "user_id", userID, "count", loadedCount)
	}

	// The user salt comes only from keys that actually decrypted, so a corrupt
	// ciphertext can never choose the salt the others move to.
	userSalt := userPassphraseSalt(readable)
	var todo []loadedPassphraseKey
	for _, t := range readable {
		if needsUserSaltRewrap(t.key.EncryptedNsec, userSalt) {
			todo = append(todo, t)
		}
	}
	if len(todo) > 0 {
		h.rewrapToUserSalt(userID, passphrase, pe, userSalt, todo)
	}
}

// loadedPassphraseKey is a key the loader read and may re-wrap.
type loadedPassphraseKey struct {
	key       *storage.Key
	plaintext string
}

// passphraseStoreTimeout bounds each storage call the loader makes after its
// initial listing. Those calls get their own context rather than the caller's: a
// first login with many pbk: keys spends a derivation per key and can run past
// the caller's deadline before it reaches them.
const passphraseStoreTimeout = 10 * time.Second

// decryptRetainedCiphertext tries the ciphertext a key held before its last
// re-wrap, for when the current one will not decrypt. It returns the original
// error when there is no retained copy or it does not decrypt either.
func (h *Handler) decryptRetainedCiphertext(pe *crypto.PassphraseEncryptor, key *storage.Key, currentErr error) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), passphraseStoreTimeout)
	defer cancel()
	prev, err := h.storage.GetKeyPrevCiphertext(ctx, key.ID)
	if err != nil || prev == "" {
		return "", false, currentErr
	}
	pt, err := pe.Decrypt(prev)
	if err != nil {
		return "", false, currentErr
	}
	return pt, true, nil
}

// userPassphraseSalt returns the salt the user's readable pbk2: keys share: the most
// common one if earlier logins raced and left more than one, ties broken by byte
// order so every replica picks the same. Nil if the user has no pbk2: key yet.
func userPassphraseSalt(keys []loadedPassphraseKey) []byte {
	counts := make(map[string]int)
	for _, t := range keys {
		k := t.key
		if k == nil || !crypto.IsPassphraseEncryptedV2(k.EncryptedNsec) {
			continue
		}
		if salt, err := crypto.PassphraseSalt(k.EncryptedNsec); err == nil {
			counts[string(salt)]++
		}
	}
	var best string
	bestN := 0
	for salt, n := range counts {
		if n > bestN || (n == bestN && salt < best) {
			best, bestN = salt, n
		}
	}
	if bestN == 0 {
		return nil
	}
	return []byte(best)
}

// needsUserSaltRewrap reports whether a passphrase-wrapped key is not yet in the
// pbk2: format under the user's salt.
func needsUserSaltRewrap(ciphertext string, userSalt []byte) bool {
	if !crypto.IsPassphraseEncryptedV2(ciphertext) {
		return true
	}
	salt, err := crypto.PassphraseSalt(ciphertext)
	return err == nil && userSalt != nil && !bytes.Equal(salt, userSalt)
}

// rewrapToUserSalt moves keys the loader just read onto the pbk2: format under
// the user's salt (a fresh one if the user has no pbk2: key yet).
//
// The stored copy is never destroyed: each new ciphertext is decrypted back and
// compared with the key before anything is written, and RewrapKeyCiphertext
// keeps the old ciphertext as the key's previous one in the same write, only if
// the key still holds it. A failure or an interruption at any point leaves every
// key readable, in whichever format it was in, and the next login resumes.
func (h *Handler) rewrapToUserSalt(userID, passphrase string, pe *crypto.PassphraseEncryptor, userSalt []byte, todo []loadedPassphraseKey) {
	if userSalt == nil {
		var err error
		if userSalt, err = crypto.NewUserSalt(); err != nil {
			slog.Error("pbk2 re-wrap skipped: no user salt", "user_id", userID, "error", err)
			return
		}
	}
	// Separate instance, so the check re-derives the KEK instead of trusting the
	// one pe cached while encrypting.
	verifier, err := crypto.NewPassphraseEncryptor(passphrase)
	if err != nil {
		return
	}
	method := string(crypto.EncryptionMethodPassphrase)

	done := 0
	for _, t := range todo {
		newCT, err := pe.EncryptWithUserSalt(t.plaintext, userSalt)
		if err != nil {
			slog.Error("pbk2 re-wrap: encrypt failed, key left as-is",
				"user_id", userID, "pubkey", shorten.ID(t.key.Pubkey), "error", err)
			continue
		}
		if got, err := verifier.Decrypt(newCT); err != nil || got != t.plaintext {
			slog.Error("pbk2 re-wrap: new ciphertext did not decrypt back to the key, key left as-is",
				"user_id", userID, "pubkey", shorten.ID(t.key.Pubkey))
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), passphraseStoreTimeout)
		err = h.storage.RewrapKeyCiphertext(ctx, t.key.ID, t.key.EncryptedNsec, newCT, method)
		cancel()
		switch {
		case errors.Is(err, storage.ErrCiphertextChanged):
			slog.Info("pbk2 re-wrap: key changed since it was read, left to its new writer",
				"user_id", userID, "pubkey", shorten.ID(t.key.Pubkey))
		case err != nil:
			slog.Warn("pbk2 re-wrap: write failed, key left as-is",
				"user_id", userID, "pubkey", shorten.ID(t.key.Pubkey), "error", err)
		default:
			done++
		}
	}
	slog.Info("re-wrapped passphrase keys under the user salt",
		"user_id", userID, "rewrapped", done, "attempted", len(todo))
}

func (h *Handler) loadUserVaultKeys(ctx context.Context, userID, vaultToken string) {
	if h.vaultClient == nil || vaultToken == "" {
		return
	}

	// Get user's keys
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Error("failed to list user keys for vault loading", "error", err, "user_id", userID)
		return
	}

	// Create Vault encryptor for this user
	vaultEncryptor := crypto.NewVaultEncryptor(h.vaultClient, userID, vaultToken)

	loadedCount := 0
	for _, key := range keys {
		// Only process Vault-encrypted keys
		if !crypto.IsVaultEncrypted(key.EncryptedNsec) {
			continue
		}

		privateKey, ok := h.openVaultKey(ctx, vaultEncryptor, key)
		if !ok {
			continue
		}

		// Register with signer
		if key.IsProxy() {
			h.signer.RegisterProxyKey(key.Pubkey, privateKey, key.BunkerURI)
		} else {
			h.signer.RegisterKey(key.Pubkey, privateKey)
		}
		loadedCount++
	}

	if loadedCount > 0 {
		slog.Info("loaded vault-encrypted keys for user", "user_id", userID, "count", loadedCount)
		h.relockIfSignedOut(ctx, userID)
	}
}

// userTokenRenewInterval is how often live sessions' Vault tokens are renewed.
// Comfortably inside the 24h token period so a renewal can fail three times
// running and the token still survives.
const userTokenRenewInterval = 6 * time.Hour

// StartUserTokenRenewal keeps every live session's per-user Vault token alive.
//
// Without it a user's Vault token expired long before their session did — the
// session runs for JWT_EXPIRY hours (720 = 30 days in production) while the
// token was capped at 72h — and nothing could re-mint it, because minting needs
// the PASSWORD and only the login handler ever has one. The user stayed signed
// in on a perfectly valid cookie while every key decrypt 403'd, so signing
// failed and the client retried forever.
//
// Intended to run in a goroutine; returns when ctx is cancelled. The first pass
// is deferred by one interval because RestoreKeysOnStartup already runs
// one at boot.
func (h *Handler) StartUserTokenRenewal(ctx context.Context) {
	if h.vaultClient == nil {
		return
	}
	slog.Info("user vault token renewal started", "interval", userTokenRenewInterval)

	ticker := time.NewTicker(userTokenRenewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		h.refreshUserVaultTokens(ctx)
	}
}

// endedSessions is a store that keeps an ended session until its Vault token is
// taken care of. Stores without it delete ended sessions themselves; their tokens
// end a day later, for want of renewal.
type endedSessions interface {
	// TakeEndedUserSessions removes the user's sessions that ran out and returns
	// them. Each is returned to one caller only.
	TakeEndedUserSessions(ctx context.Context, userID string) ([]*storage.UserSession, error)
}

// refreshUserVaultTokens migrates userpass roles to periodic tokens and renews
// the Vault token on every live session. Safe to call repeatedly: the migration
// short-circuits once a role is already periodic, and renewing a healthy token
// just extends its lease.
//
// A token that has ALREADY lapsed cannot be revived here — Vault answers 403.
// That session's keys stay undecryptable until the user logs in again, which is
// the one path that holds a password. The 403 is logged per user so the
// condition is visible in logs rather than only as a failed sign.
func (h *Handler) refreshUserVaultTokens(ctx context.Context) {
	if h.vaultClient == nil {
		return
	}

	users, err := h.storage.ListUsers(ctx)
	if err != nil {
		slog.Error("user vault token refresh: failed to list users", "error", err)
		return
	}

	var migrated, renewed, expired, refusedEarly, failed, skippedDead, endedCount int32
	sem := make(chan struct{}, h.vaultRefreshConcurrency())
	var wg sync.WaitGroup
	for _, user := range users {
		user := user
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			// Migrate the role first so the NEXT token this user is issued is
			// periodic. Existing tokens keep the ceiling they were minted with.
			changed, err := h.vaultClient.EnsureUserpassTokenLife(ctx, user.ID)
			if err != nil {
				slog.Warn("userpass token life migration failed", "user_id", user.ID, "error", err)
			} else if changed {
				atomic.AddInt32(&migrated, 1)
				slog.Info("userpass role migrated to the current token life", "user_id", user.ID)
			}

			// A sign-in that ran out takes its token with it; nobody else would.
			if ended, ok := h.storage.(endedSessions); ok {
				over, err := ended.TakeEndedUserSessions(ctx, user.ID)
				if err != nil {
					slog.Warn("could not collect ended sign-ins", "user_id", user.ID, "error", err)
				}
				atomic.AddInt32(&endedCount, int32(len(over)))
				h.revokeVaultTokens(ctx, over)
			}

			// ListUserSessions already excludes expired sessions, so no Vault
			// call is ever made for one.
			sessions, err := h.storage.ListUserSessions(ctx, user.ID)
			if err != nil {
				slog.Warn("user vault token refresh: failed to list sessions", "user_id", user.ID, "error", err)
				return
			}

			// Several live sessions can carry the same token; renew each distinct
			// one once rather than per session.
			seen := make(map[string]bool, len(sessions))
			userExpired := 0
			defer func() {
				if userExpired > 0 {
					slog.Info("sign-ins whose vault token has expired; each needs a new sign-in to open vault keys",
						"user_id", user.ID, "count", userExpired)
				}
			}()
			for _, sess := range sessions {
				if sess.VaultToken == "" || seen[sess.VaultToken] {
					continue
				}
				seen[sess.VaultToken] = true

				if sess.VaultTokenDeadAt != nil {
					atomic.AddInt32(&skippedDead, 1)
					continue
				}

				lease, err := h.vaultClient.RenewToken(ctx, sess.VaultToken)
				if err != nil {
					if isVaultForbidden(err) {
						atomic.AddInt32(&expired, 1)
						h.noteVaultRefusal(ctx, sess, sessions, &refusedEarly)
						userExpired++
					} else {
						atomic.AddInt32(&failed, 1)
						slog.Warn("user vault token renewal failed", "user_id", user.ID, "session_id", shorten.To(sess.ID, 8), "error", err)
					}
					continue
				}
				atomic.AddInt32(&renewed, 1)
				// No lease in the answer: the longest possible one, so that an
				// earlier recorded end does not outlive this renewal.
				left := maxUserTokenLease
				if lease > 0 {
					left = time.Duration(lease) * time.Second
				}
				h.recordVaultLeaseEnd(ctx, sess.VaultToken, sessions, time.Now().Add(left))
				slog.Debug("user vault token renewed", "user_id", user.ID, "session_id", shorten.To(sess.ID, 8), "lease_seconds", lease)
			}
		}()
	}
	wg.Wait()

	if tried := renewed + expired + failed; refusedEarly > 20 && refusedEarly*2 > tried {
		slog.Error("vault refuses most user tokens that should still be valid; suspect Vault, not the tokens",
			"refused_early", refusedEarly, "tried", tried)
	}
	slog.Info("user vault token refresh complete",
		"users", len(users),
		"roles_migrated", migrated,
		"tokens_renewed", renewed,
		"tokens_expired", expired,
		"refused_early", refusedEarly,
		"renew_failures", failed,
		"skipped_dead", skippedDead,
		"ended_sign_ins", endedCount,
	)
}

const (
	// maxUserTokenLease is the longest a user's Vault token can live without a
	// successful renewal: 24h today, 72h for roles from before periodic tokens.
	maxUserTokenLease = 72 * time.Hour
	// vaultLeaseGrace allows for clock differences with Vault.
	vaultLeaseGrace = time.Hour
)

// noteVaultRefusal handles a 403 on renewing sess's token. A 403 alone proves
// nothing: a policy error or a Vault restore refuses live tokens too, and a
// token marked dead is not tried again, which would keep that person's keys out
// of every later start. So a token is marked only if refused after its lease
// ended. If the end is unknown, the longest possible one is recorded now, and a
// refusal after that marks it.
func (h *Handler) noteVaultRefusal(ctx context.Context, sess *storage.UserSession, sessions []*storage.UserSession, early *int32) {
	now := time.Now()
	switch end := sess.VaultTokenLeaseEnd; {
	case end == nil:
		h.recordVaultLeaseEnd(ctx, sess.VaultToken, sessions, now.Add(maxUserTokenLease))
	case now.After(end.Add(vaultLeaseGrace)):
		// Every session holding this token, or a restore would pick the next
		// one and try the same dead token.
		for _, other := range sessions {
			if other.VaultToken != sess.VaultToken {
				continue
			}
			if err := h.storage.MarkUserSessionVaultDead(ctx, other.ID, other.VaultToken); err != nil {
				slog.Warn("failed to mark session's vault token dead", "user_id", other.UserID, "session_id", shorten.To(other.ID, 8), "error", err)
			}
		}
	default:
		atomic.AddInt32(early, 1)
	}
}

// recordVaultLeaseEnd stores when token's lease ends on every session holding it.
func (h *Handler) recordVaultLeaseEnd(ctx context.Context, token string, sessions []*storage.UserSession, end time.Time) {
	for _, s := range sessions {
		if s.VaultToken != token {
			continue
		}
		if err := h.storage.SetUserSessionVaultLeaseEnd(ctx, s.ID, token, end); err != nil {
			slog.Warn("failed to record vault token lease end", "user_id", s.UserID, "session_id", shorten.To(s.ID, 8), "error", err)
		}
	}
}

// vaultRefreshConcurrency is how many users' Vault work runs at once, in case
// of a zero/unset config (e.g. a test building a Handler directly).
func (h *Handler) vaultRefreshConcurrency() int {
	if h.config == nil || h.config.VaultRefreshConcurrency <= 0 {
		return 8
	}
	return h.config.VaultRefreshConcurrency
}

// restoreRetryEvery is the pause before asking an unavailable Vault again; it
// doubles with every try, up to a minute.
var restoreRetryEvery = 5 * time.Second

// RestoreKeysOnStartup runs both startup restores, Vault sessions and "stay
// signed in" seals, and then lets the signer report ready (Signer.IsReady).
//
// While Vault cannot be asked, it does not: the replica this one replaces has
// the keys and must stay. The signer's own deadline ends that wait.
//
// Renewing every session's token comes after ready: one account can hold
// thousands, which took 15 minutes in production, and no key waits for it. Users
// still without their keys are then tried once more, all their tokens this time.
func (h *Handler) RestoreKeysOnStartup(ctx context.Context) {
	if h.vaultClient == nil && h.config.Vault.Enabled {
		slog.Error("startup vault restore: no Vault client, keys cannot be restored")
		h.reconcileSeals(ctx)
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Goes on past the deadline: the keys are still missing then. But a user
		// who cannot be decided on while Vault is well must not hold up the rest.
		tries, givenUp := map[string]int{}, map[string]bool{}
		for wait := restoreRetryEvery; ; wait = min(2*wait, time.Minute) {
			undecided, err := h.restoreVaultKeys(ctx, maxRestoreTokens, givenUp)
			if err == nil && len(undecided) > 0 && h.vaultClient.HealthCheck(ctx) == nil {
				undecided = slices.DeleteFunc(undecided, func(userID string) bool {
					tries[userID]++
					if tries[userID] < restoreUserTries {
						return false
					}
					slog.Error("startup vault restore: giving up on a user for now", "user_id", userID, "tries", tries[userID])
					givenUp[userID] = true
					return true
				})
			}
			if err == nil && len(undecided) == 0 {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
	go func() { defer wg.Done(); h.reconcileSeals(ctx) }()
	wg.Wait()
	h.signer.MarkStartupLoadDone()
	h.refreshUserVaultTokens(ctx)
	if undecided, err := h.restoreVaultKeys(ctx, 0, nil); err != nil || len(undecided) > 0 {
		slog.Error("startup vault restore: ended with users undecided", "users", len(undecided), "error", err)
	}
}

// restoreUserTries is how often a start tries a user it cannot decide on although
// Vault is well.
const restoreUserTries = 5

// maxRestoreTokens is how many of a user's tokens a restore tries.
const maxRestoreTokens = 5

// vaultUnavailable reports an error in which Vault did not decide anything: no
// answer, a server error or a rate limit.
func vaultUnavailable(err error) bool {
	return err != nil && (!strings.Contains(err.Error(), "status 4") || strings.Contains(err.Error(), "status 429"))
}

// liveVaultToken returns the token of the newest of sessions (newest first)
// that Vault still renews, or "" if there is none among the first limit tokens
// (0: all). Renewing also keeps a token that is close to its end alive for the
// restore. An error means Vault could not be asked.
func (h *Handler) liveVaultToken(ctx context.Context, sessions []*storage.UserSession, limit int) (string, error) {
	tried := make(map[string]bool)
	for _, sess := range sessions {
		token := sess.VaultToken
		if token == "" || tried[token] || sess.VaultTokenDeadAt != nil {
			continue
		}
		if limit > 0 && len(tried) == limit {
			break
		}
		tried[token] = true
		_, err := h.vaultClient.RenewToken(ctx, token)
		if vaultUnavailable(err) {
			return "", err
		}
		if !isVaultForbidden(err) {
			return token, nil // not refused: it may still open the keys
		}
	}
	return "", nil
}

// restoreOutcome is what a restore did for one user.
type restoreOutcome int

const (
	restoreNothing     restoreOutcome = iota // no Vault key, or no session with a token
	restoreLoaded                            // all Vault keys are loaded
	restoreFailed                            // no live token, or a key did not open
	restoreUnavailable                       // Vault or the store could not be asked
)

// restoreVaultKeys loads the Vault-encrypted keys of every user who has a live
// session, using the Vault token stored with it. Without this, a pod restart
// leaves every user's keys un-subscribed at the relay layer until each user
// re-logs-in, silently breaking NIP-46 signing. Users whose keys are loaded
// already cost no Vault call, users in skip are passed over. It returns the users
// it could not decide on, because Vault or the store could not be asked.
func (h *Handler) restoreVaultKeys(ctx context.Context, tokenLimit int, skip map[string]bool) (undecided []string, err error) {
	if h.vaultClient == nil {
		return nil, nil
	}
	users, err := h.storage.ListUsers(ctx)
	if err != nil {
		slog.Error("startup vault restore: failed to list users", "error", err)
		return nil, err
	}

	var count [restoreUnavailable + 1]atomic.Int32
	var mu sync.Mutex
	sem := make(chan struct{}, h.vaultRefreshConcurrency())
	var wg sync.WaitGroup
	for _, user := range users {
		if skip[user.ID] {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			outcome := h.restoreUserVaultKeys(ctx, user.ID, tokenLimit)
			count[outcome].Add(1)
			if outcome == restoreUnavailable {
				mu.Lock()
				undecided = append(undecided, user.ID)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	slog.Info("startup vault restore complete",
		"users_restored", count[restoreLoaded].Load(),
		"users_failed", count[restoreFailed].Load(),
		"users_vault_unavailable", count[restoreUnavailable].Load(),
		"users_nothing_to_restore", count[restoreNothing].Load(),
		"users_given_up", len(skip),
		"users_total", len(users),
	)
	return undecided, nil
}

func (h *Handler) restoreUserVaultKeys(ctx context.Context, userID string, tokenLimit int) restoreOutcome {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Warn("startup vault restore: failed to list keys", "user_id", userID, "error", err)
		return restoreUnavailable
	}
	keys = slices.DeleteFunc(keys, func(k *storage.Key) bool { return !crypto.IsVaultEncrypted(k.EncryptedNsec) })
	if len(keys) == 0 {
		return restoreNothing
	}
	allLoaded := func() bool {
		return !slices.ContainsFunc(keys, func(k *storage.Key) bool { return !h.signer.IsKeyLoaded(k.Pubkey) })
	}
	if allLoaded() {
		return restoreLoaded
	}

	sessions, err := h.storage.ListUserSessions(ctx, userID)
	if err != nil {
		slog.Warn("startup vault restore: failed to list sessions", "user_id", userID, "error", err)
		return restoreUnavailable
	}
	if !slices.ContainsFunc(sessions, func(s *storage.UserSession) bool { return s.VaultToken != "" && s.VaultTokenDeadAt == nil }) {
		return restoreNothing
	}
	// Newest first; not every store returns them that way.
	slices.SortStableFunc(sessions, func(a, b *storage.UserSession) int { return b.CreatedAt.Compare(a.CreatedAt) })
	token, err := h.liveVaultToken(ctx, sessions, tokenLimit)
	if err != nil {
		slog.Warn("startup vault restore: Vault could not be asked", "user_id", userID, "error", err)
		return restoreUnavailable
	}
	if token != "" {
		h.loadUserVaultKeysCount(ctx, userID, token)
		if h.relockIfSignedOut(ctx, userID) {
			return restoreNothing
		}
	}
	if !allLoaded() {
		slog.Warn("startup vault restore: keys not restored", "user_id", userID, "live_token", token != "")
		return restoreFailed
	}
	return restoreLoaded
}

// loadUserVaultKeysCount is loadUserVaultKeys but returns the count of keys
// registered.
// Verifies the decrypted private key derives the expected pubkey before
// registering, so a corrupt decrypt does not silently register a key that
// will then fail every signing request.
func (h *Handler) loadUserVaultKeysCount(ctx context.Context, userID, vaultToken string) int {
	if h.vaultClient == nil || vaultToken == "" {
		return 0
	}

	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Error("failed to list user keys for vault loading", "error", err, "user_id", userID)
		return 0
	}

	vaultEncryptor := crypto.NewVaultEncryptor(h.vaultClient, userID, vaultToken)
	loaded := 0
	for _, key := range keys {
		if !crypto.IsVaultEncrypted(key.EncryptedNsec) {
			continue
		}
		privateKey, ok := h.openVaultKey(ctx, vaultEncryptor, key)
		if !ok {
			continue
		}
		if key.IsProxy() {
			h.signer.RegisterProxyKey(key.Pubkey, privateKey, key.BunkerURI)
		} else {
			h.signer.RegisterKey(key.Pubkey, privateKey)
		}
		loaded++
	}
	if loaded > 0 {
		slog.Info("startup vault restore: loaded keys for user",
			"user_id", userID, "count", loaded)
	}
	return loaded
}

// openVaultKey decrypts a vault-encrypted key and checks that it derives the
// stored pubkey (see decryptVaultKey). A key that opens only through the
// legacy raw-plaintext path is re-wrapped into the current format on the way
// (see rewrapLegacyVaultKey).
func (h *Handler) openVaultKey(ctx context.Context, enc *crypto.VaultEncryptor, key *storage.Key) (string, bool) {
	privateKey, legacy, ok := decryptVaultKey(ctx, enc, key)
	if ok && legacy {
		h.rewrapLegacyVaultKey(ctx, enc, key, privateKey)
	}
	return privateKey, ok
}

// rewrapLegacyVaultKey re-encrypts a legacy raw-plaintext Vault key in the
// current (base64-wrapped) format. The new ciphertext must decrypt through the
// standard path to a key that derives the stored pubkey BEFORE anything is
// written; otherwise the row is left as it is. The write is a compare-and-swap
// on the old ciphertext that keeps it as the previous ciphertext, so a failed
// or raced re-wrap never costs the only readable copy. Failures are logged and
// never stop the key from loading.
func (h *Handler) rewrapLegacyVaultKey(ctx context.Context, enc *crypto.VaultEncryptor, key *storage.Key, privateKey string) {
	short := shorten.ID(key.Pubkey)
	newCT, err := enc.EncryptWithContext(ctx, privateKey)
	if err != nil {
		slog.Warn("legacy vault key: re-wrap skipped, encrypt failed; row left as is",
			"key_id", key.ID, "pubkey", short, "error", err)
		return
	}
	back, derr := enc.DecryptWithContext(ctx, newCT)
	derived := ""
	if derr == nil {
		derived, _ = nostr.GetPublicKey(back)
	}
	if derr != nil || derived != key.Pubkey {
		slog.Error("legacy vault key: re-wrap skipped, new ciphertext did not round-trip to this key; row left as is",
			"key_id", key.ID, "pubkey", short, "decrypt_error", derr)
		return
	}
	if err := h.storage.RewrapKeyCiphertext(ctx, key.ID, key.EncryptedNsec, newCT, "vault"); err != nil {
		if errors.Is(err, storage.ErrCiphertextChanged) {
			slog.Info("legacy vault key: already re-wrapped elsewhere", "key_id", key.ID, "pubkey", short)
			return
		}
		slog.Warn("legacy vault key: re-wrap not stored; row left as is",
			"key_id", key.ID, "pubkey", short, "error", err)
		return
	}
	slog.Info("legacy vault key re-wrapped to the current format", "key_id", key.ID, "pubkey", short)
}

// decryptVaultKey decrypts a vault-encrypted key and verifies that the
// resulting private key derives the stored pubkey. A first generation of
// cmd/migrate sent the raw hex private key as Vault's `plaintext` field
// without base64-wrapping it; Vault stored and returns those keys verbatim,
// so the standard base64-decoding path produces garbage. For those keys it
// falls back to reading Vault's plaintext field directly, and reports
// legacy=true so the caller can re-wrap the key.
func decryptVaultKey(ctx context.Context, enc *crypto.VaultEncryptor, key *storage.Key) (privateKeyHex string, legacy bool, ok bool) {
	// Standard path: Vault plaintext is base64-encoded.
	privateKey, err := enc.DecryptWithContext(ctx, key.EncryptedNsec)
	if err == nil {
		if derived, derr := nostr.GetPublicKey(privateKey); derr == nil && derived == key.Pubkey {
			return privateKey, false, true
		}
	}

	// Fallback: legacy cmd/migrate stored the raw hex string as Vault's
	// plaintext field. Read it back without base64-decoding.
	rawPrivateKey, rerr := enc.DecryptRawWithContext(ctx, key.EncryptedNsec)
	if rerr != nil {
		slog.Error("failed to decrypt vault key (raw fallback also failed)",
			"pubkey", shorten.ID(key.Pubkey), "primary_error", err, "raw_error", rerr)
		return "", false, false
	}
	if derived, derr := nostr.GetPublicKey(rawPrivateKey); derr == nil && derived == key.Pubkey {
		slog.Warn("recovered vault key via legacy raw-plaintext path (cmd/migrate format)",
			"key_id", key.ID, "pubkey", shorten.ID(key.Pubkey))
		return rawPrivateKey, true, true
	}

	slog.Error("decrypted vault key does not derive expected pubkey",
		"stored_pubkey", shorten.ID(key.Pubkey),
		"std_privkey_len", len(privateKey),
		"raw_privkey_len", len(rawPrivateKey),
		"std_err", err,
	)
	return "", false, false
}

// safeShortPrefix returns the first 16 chars of s, or "<empty>" / "<short:N>"
// when the input is too short or empty - used to safely log diagnostics
// without leaking key material.
func safeShortPrefix(s string) string {
	if s == "" {
		return "<empty>"
	}
	if len(s) < 16 {
		return fmt.Sprintf("<short:%d>", len(s))
	}
	return shorten.ID(s)
}

// unloadUserVaultKeys removes a user's Vault-encrypted keys from the signer runtime.
// This is called when a user logs out to remove their keys from memory.
func (h *Handler) unloadUserVaultKeys(ctx context.Context, userID string) (pubkeys []string) {
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		slog.Error("failed to list user keys for unloading", "error", err, "user_id", userID)
		return nil
	}
	for _, key := range keys {
		// Only what the user has to unlock; keys the server opens itself stay.
		if !crypto.DetectEncryptionMethod(key.EncryptedNsec).UserHeld() {
			continue
		}
		h.signer.UnregisterKey(key.Pubkey)
		h.forgetKeyLocation(ctx, key.Pubkey)
		pubkeys = append(pubkeys, key.Pubkey)
	}
	if len(pubkeys) > 0 {
		slog.Info("unloaded the user's keys", "user_id", userID, "count", len(pubkeys))
	}
	return pubkeys
}

// Status endpoint

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Status exposes keys_loaded count and connected_relays. Privacy-architecture
	// §3.10 forbids unauthenticated enumeration of signer holdings, so require
	// auth: unauthenticated callers get a minimal "alive" response that doesn't
	// leak counts or relay identities. Use /health for unauthenticated probes.
	if _, err := h.validateAuthHeader(r); err != nil {
		h.jsonResponse(w, http.StatusOK, map[string]interface{}{"ok": true})
		return
	}
	status := h.signer.GetStatus()
	h.jsonResponse(w, http.StatusOK, status)
}

// Bunker URI endpoints

// BunkerSecretLifetime is how long a connect link's one-time secret stays
// usable. Whoever presents it first gets a full grant, so it is short: the
// link is meant to be pasted into an app straight away.
const BunkerSecretLifetime = 10 * time.Minute

type BunkerConnectResponse struct {
	// ExpiresAt is when the link stops working, if it has not been used.
	ExpiresAt    time.Time `json:"expires_at"`
	BunkerURI    string    `json:"bunker_uri"`
	SignerPubkey string    `json:"signer_pubkey"`
	Relays       []string  `json:"relays"`
	Secret       string    `json:"secret,omitempty"`
}

func (h *Handler) handleBunkerConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Get authenticated user for ownership check
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Parse key ID from path: /api/v1/bunker/{keyID}
	keyID := strings.TrimPrefix(r.URL.Path, "/api/v1/bunker/")
	if keyID == "" {
		h.errorResponse(w, http.StatusBadRequest, "missing key ID")
		return
	}

	// Get the key
	key, err := h.storage.GetKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Verify ownership - only allow bunker URI generation for owned keys
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusNotFound, "key not found")
		return
	}

	// Generate secret
	secretBytes := make([]byte, 16)
	rand.Read(secretBytes)
	secret := fmt.Sprintf("%x", secretBytes)

	// Store the secret for validation on connect
	bunkerSecret := &storage.BunkerSecret{
		ID:        generateID(),
		KeyPubkey: key.Pubkey,
		Secret:    secret,
		ExpiresAt: time.Now().Add(BunkerSecretLifetime),
		CreatedAt: time.Now(),
	}
	if err := h.storage.CreateBunkerSecret(r.Context(), bunkerSecret); err != nil {
		slog.Error("failed to store bunker secret", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate bunker URI")
		return
	}

	// Build bunker URI
	// bunker://<pubkey>?relay=<relay>&secret=<secret>
	// Use discovery-aware relay selection
	relays := h.signer.GetRelaysForBunker(r.Context(), key)
	params := make([]string, 0, len(relays)+1)
	for _, relay := range relays {
		params = append(params, "relay="+relay)
	}
	params = append(params, "secret="+secret)

	bunkerURI := fmt.Sprintf("bunker://%s?%s", key.Pubkey, strings.Join(params, "&"))

	slog.Info("generated bunker URI", "key", keyID, "pubkey", shorten.ID(key.Pubkey))

	h.jsonResponse(w, http.StatusOK, BunkerConnectResponse{
		BunkerURI:    bunkerURI,
		SignerPubkey: key.Pubkey,
		Relays:       relays,
		Secret:       secret,
		ExpiresAt:    bunkerSecret.ExpiresAt,
	})
}

// Nostrconnect endpoint (client-initiated connection)

type NostrConnectRequest struct {
	URI   string `json:"uri"`
	KeyID string `json:"key_id"`
}

type NostrConnectResponse struct {
	Success      bool   `json:"success"`
	AppName      string `json:"app_name,omitempty"`
	AppURL       string `json:"app_url,omitempty"`
	AppImage     string `json:"app_image,omitempty"`
	ClientPubkey string `json:"client_pubkey"`
}

func (h *Handler) handleNostrConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Approving a nostrconnect:// URI grants an app signing authority over a
	// key, so the caller must be authenticated (Bearer token or auth_token
	// cookie) and — verified after the key is loaded — must own that key.
	ctx, timer := logintime.StartConnect(r.Context())
	defer timer.Finish()
	r = r.WithContext(ctx)
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}
	logintime.Step(ctx, "auth")

	var req NostrConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.URI == "" {
		h.errorResponse(w, http.StatusBadRequest, "uri is required")
		return
	}

	if req.KeyID == "" {
		h.errorResponse(w, http.StatusBadRequest, "key_id is required")
		return
	}

	// Parse nostrconnect:// URI
	// Format: nostrconnect://<client-pubkey>?relay=<relay>&secret=<secret>&name=<name>&url=<url>&image=<image>
	// Note: bunker:// URIs are for apps to connect TO us, not for us to process
	if strings.HasPrefix(req.URI, "bunker://") {
		h.errorResponse(w, http.StatusBadRequest, "bunker:// URIs are for apps to use - paste a nostrconnect:// URI from the app instead")
		return
	}
	if !strings.HasPrefix(req.URI, "nostrconnect://") {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI - must start with nostrconnect://")
		return
	}

	// Parse the URI
	uriWithoutScheme := strings.TrimPrefix(req.URI, "nostrconnect://")
	parts := strings.SplitN(uriWithoutScheme, "?", 2)
	if len(parts) == 0 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI - missing client pubkey")
		return
	}

	clientPubkey := parts[0]
	if !validClientPubkey(clientPubkey) {
		h.errorResponse(w, http.StatusBadRequest, "invalid client pubkey: must be a 64-char hex x-only secp256k1 public key")
		return
	}

	// Parse query parameters
	var relay, secret, appName, appURL, appImage string
	if len(parts) > 1 {
		params := strings.Split(parts[1], "&")
		for _, param := range params {
			kv := strings.SplitN(param, "=", 2)
			if len(kv) != 2 {
				continue
			}
			key := kv[0]
			value := kv[1]
			// URL decode the value
			if decoded, err := urlDecode(value); err == nil {
				value = decoded
			}
			switch key {
			case "relay":
				relay = value
			case "secret":
				secret = value
			case "name":
				appName = value
			case "url":
				appURL = value
			case "image":
				appImage = value
			}
		}
	}

	if relay == "" {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI - missing relay")
		return
	}
	if err := relayaddr.Allowed(relay); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI - "+err.Error())
		return
	}

	// Get the key
	key, err := h.storage.GetKey(r.Context(), req.KeyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	// Ownership check: the authenticated user must own the key they are
	// authorizing an app to sign with. Without this, any caller who knows a
	// key_id (pubkey[:16]) could grant a client signing authority over it.
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusForbidden, "key does not belong to the authenticated user")
		return
	}

	// Load the signing key on-demand if it isn't already in the runtime map, so
	// SendNostrConnectResponse can sign + publish the ack (else the client times out).
	logintime.Step(ctx, "key_read")
	h.ensureNostrConnectKeyLoaded(r.Context(), claims.SessionID, claims.UserID, key)

	// The user approved explicitly in this form, so the holder records consent
	// rather than asking again.
	fwdBody, _ := json.Marshal(map[string]any{"uri": req.URI, "key_id": req.KeyID, "consent": true, "by_hand": true})
	if !h.keyHereOrAnswered(w, r, claims, key, clientPubkey, fwdBody) {
		return
	}
	logintime.Step(ctx, "key_unlock")

	// The user approved explicitly in this form: record consent exactly as the
	// forwarded path (and /nostrconnect/session) does, so later silent
	// re-approval does not depend on which replica took the form.
	if err := h.approveNostrConnect(r, key, true, "", clientPubkey, relay, secret, appName, appURL, appImage); err != nil {
		h.setPermissionFailed(w, key.Pubkey, clientPubkey, err)
		return
	}

	slog.Info("nostrconnect established",
		"client", shorten.ID(clientPubkey),
		"key", req.KeyID,
		"relay_host", relay,
	)

	h.jsonResponse(w, http.StatusOK, NostrConnectResponse{
		Success:      true,
		AppName:      appName,
		AppURL:       appURL,
		AppImage:     appImage,
		ClientPubkey: clientPubkey,
	})
}

// approveNostrConnect stores permission and sends the NIP-46 connect response.
// It is the shared approval path used by both the manual nostrconnect handler
// and the SSO auto-approval handler (handleNostrConnectSession).
//
// recordConsent also notes the owner's consent for the client. Both writes wait for
// the database's disk, so they run side by side, and the app hears that it is
// connected as soon as the grant is there. A consent that could not be noted does
// not stop the connection: it is only asked for again.
func (h *Handler) approveNostrConnect(r *http.Request, key *storage.Key, recordConsent bool, sessionID, clientPubkey, relay, secret, appName, appURL, appImage string) error {
	ctx := r.Context()
	perm := &storage.Permission{
		KeyID:      key.Pubkey,
		UserPubkey: clientPubkey,
		Methods:    []string{"connect", "sign_event", "get_public_key", "nip44_encrypt", "nip44_decrypt", "cloistr_ecdh_tag"},
		AppName:    appName,
		AppURL:     appURL,
		AppImage:   appImage,
		SessionID:  sessionID,
	}
	// Only a page that connected itself is known by the address of the request. An
	// app approved in the form is a stranger's: the address is that of the form.
	if sessionID != "" {
		perm.ApprovedFrom = h.approvedFrom(r)
	}
	noted := make(chan struct{})
	go func() {
		defer close(noted)
		defer safe.Recover("recording an app consent")
		if !recordConsent {
			return
		}
		if err := h.storage.RecordAppConsent(ctx, key.OwnerID, clientPubkey, appName); err != nil {
			slog.Warn("failed to record app consent", "error", err)
		}
	}()
	defer func() {
		<-noted
		logintime.Step(ctx, "consent_write_rest")
	}()
	err := h.storage.SetPermission(ctx, perm)
	logintime.Step(ctx, "grant_write")
	if err != nil {
		return err
	}
	h.signer.SendNostrConnectResponse(ctx, key.Pubkey, clientPubkey, relay, secret)
	logintime.Step(ctx, "ack")
	logintime.Succeed(ctx)
	return nil
}

// approvedFrom returns the host of the page that made the request, if it is one of
// ours. A page cannot forge the Origin header, but a program that holds the sign-in
// can: it is a hint for the person where the connection was made, never proof.
func (h *Handler) approvedFrom(r *http.Request) string {
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || u.Scheme != "https" || !isAllowedOrigin(u.Scheme+"://"+u.Host, h.config) {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// keyHereOrAnswered makes sure that this replica can serve a connection to key,
// before anything is approved. Otherwise it answers the request and returns false:
// with the answer of the replica that holds the key (which gets fwdBody), or with
// 409 key_locked.
//
// A user-held key lives only in the memory of the replicas where it was opened.
// Approved without it, the connection would answer 200 and never send the ack: the
// app waited 30 seconds and then blamed the network. With key_locked it can ask for
// the password at once.
func (h *Handler) keyHereOrAnswered(w http.ResponseWriter, r *http.Request, claims *auth.JWTClaims, key *storage.Key, clientPubkey string, fwdBody []byte) bool {
	if !h.signer.IsKeyLoaded(key.Pubkey) {
		// Login answers before the key is unlocked; if that unlock is still
		// running on this replica, wait for it instead of refusing.
		h.keyLoads.wait(r.Context(), claims.UserID, keyUnlockWait)
	}
	if h.signer.IsKeyLoaded(key.Pubkey) {
		return true
	}
	if h.forward != nil && !isForwarded(r.Context()) {
		// Another replica may hold the key (the user's login ran there).
		fr := forwardedRequest{Authorization: r.Header.Get("Authorization"), Body: fwdBody, Origin: r.Header.Get("Origin")}
		if c, err := r.Cookie("auth_token"); err == nil {
			fr.AuthCookie = c.Value
		}
		status, body, err := h.forward.forwardSession(r.Context(), key.Pubkey, fr)
		if err == nil {
			slog.Info("nostrconnect forwarded to the replica holding the key",
				"client", shorten.ID(clientPubkey), "key", key.ID, "status", status)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return false
		}
		if !errors.Is(err, errNoHolder) {
			slog.Warn("nostrconnect forward failed; answering key_locked", "key", key.ID, "error", err)
		}
	}
	slog.Warn("nostrconnect refused: key not unlocked on this replica",
		"client", shorten.ID(clientPubkey), "key", key.ID, "user_id", claims.UserID)
	h.errorResponseCode(w, http.StatusConflict, "key_locked",
		"Your signing key is locked on this server. Sign in with your password to unlock it.")
	return false
}

// NostrConnectSessionRequest is the body for POST /api/v1/nostrconnect/session.
// The caller must hold a valid session (Bearer token or auth_token cookie).
type NostrConnectSessionRequest struct {
	URI     string `json:"uri"`               // nostrconnect:// URI from the connecting app
	KeyID   string `json:"key_id"`            // ID of the signing key to authorize
	Consent bool   `json:"consent,omitempty"` // If true, record consent and approve on first-time connections
	ByHand  bool   `json:"by_hand,omitempty"` // Set between replicas only: approved in the connect form
}

// NostrConnectSessionResponse is returned when consent_required is false (auto-approved).
type NostrConnectSessionResponse struct {
	Success         bool   `json:"success,omitempty"`
	ConsentRequired bool   `json:"consent_required,omitempty"`
	AppID           string `json:"app_id,omitempty"` // client pubkey; present when consent_required
	AppName         string `json:"app_name,omitempty"`
	AppURL          string `json:"app_url,omitempty"`
	AppImage        string `json:"app_image,omitempty"`
	ClientPubkey    string `json:"client_pubkey,omitempty"`
}

// handleNostrConnectSession handles POST /api/v1/nostrconnect/session.
//
// Flow (unified-auth-design §5):
//  1. Authenticated user posts a nostrconnect:// URI + key_id.
//  2. Parse the URI, verify key ownership.
//  3. HasAppConsent(user, clientPubkey)?
//     - Yes → approve immediately (silent re-auth).
//     - No + consent==true → record consent, then approve.
//     - No + consent==false → return 200 {consent_required:true, app_id, app_name}
//     so the client can display a consent prompt and re-POST with consent=true.
func (h *Handler) handleNostrConnectSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	ctx, timer := logintime.StartConnect(r.Context())
	defer timer.Finish()
	r = r.WithContext(ctx)
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}
	logintime.Step(ctx, "auth")

	// Kept as bytes: if another replica holds the key, this exact body is
	// forwarded to it (see forward.go).
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxForwardBody))
	if err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var req NostrConnectSessionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// Between replicas only: the next one would believe it from a browser too.
	if req.ByHand && !isForwarded(r.Context()) {
		req.ByHand = false
		rawBody, _ = json.Marshal(req)
	}
	if req.URI == "" {
		h.errorResponse(w, http.StatusBadRequest, "uri is required")
		return
	}
	if req.KeyID == "" {
		h.errorResponse(w, http.StatusBadRequest, "key_id is required")
		return
	}

	// Only nostrconnect:// URIs are accepted here; bunker:// is for outbound use.
	if strings.HasPrefix(req.URI, "bunker://") {
		h.errorResponse(w, http.StatusBadRequest, "bunker:// URIs are for apps to use; paste a nostrconnect:// URI")
		return
	}
	if !strings.HasPrefix(req.URI, "nostrconnect://") {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI — must start with nostrconnect://")
		return
	}

	// Parse nostrconnect:// URI (same logic as handleNostrConnect).
	uriWithoutScheme := strings.TrimPrefix(req.URI, "nostrconnect://")
	parts := strings.SplitN(uriWithoutScheme, "?", 2)
	if len(parts) == 0 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI — missing client pubkey")
		return
	}
	clientPubkey := parts[0]
	if !validClientPubkey(clientPubkey) {
		h.errorResponse(w, http.StatusBadRequest, "invalid client pubkey: must be a 64-char hex x-only secp256k1 public key")
		return
	}

	var relay, secret, appName, appURL, appImage string
	if len(parts) > 1 {
		for _, param := range strings.Split(parts[1], "&") {
			kv := strings.SplitN(param, "=", 2)
			if len(kv) != 2 {
				continue
			}
			val := kv[1]
			if decoded, err := urlDecode(val); err == nil {
				val = decoded
			}
			switch kv[0] {
			case "relay":
				relay = val
			case "secret":
				secret = val
			case "name":
				appName = val
			case "url":
				appURL = val
			case "image":
				appImage = val
			}
		}
	}
	if relay == "" {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI — missing relay")
		return
	}
	if err := relayaddr.Allowed(relay); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid URI — "+err.Error())
		return
	}

	// Verify key ownership — the caller must own the key they are authorizing.
	key, err := h.storage.GetKey(r.Context(), req.KeyID)
	if err != nil {
		if err == storage.ErrKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}
	if key.OwnerID != claims.UserID {
		h.errorResponse(w, http.StatusForbidden, "key does not belong to the authenticated user")
		return
	}

	// Load the signing key on-demand (cookie-SSO / post-restart have no password
	// login to have loaded it), so the approval below can actually sign+publish.
	logintime.Step(ctx, "key_read")
	h.ensureNostrConnectKeyLoaded(r.Context(), claims.SessionID, claims.UserID, key)

	if !h.keyHereOrAnswered(w, r, claims, key, clientPubkey, rawBody) {
		return
	}
	logintime.Step(ctx, "key_unlock")

	// This is how our own pages connect themselves: such a grant ends with the
	// sign-in that made it. One approved in the connect form, and forwarded here
	// by the replica that took it, is an app of the user's choice and stays.
	session := claims.SessionID
	if req.ByHand {
		session = ""
	}

	// Check consent: does this user already trust this app?
	hasConsent, err := h.storage.HasAppConsent(r.Context(), claims.UserID, clientPubkey)
	if err != nil {
		slog.Warn("failed to check app consent", "error", err)
		// Treat storage error as no-consent to avoid silent approval on failure.
		hasConsent = false
	}

	logintime.Step(ctx, "consent_read")

	switch {
	case hasConsent:
		// Silent re-auth: prior consent exists, approve immediately.
		if err := h.approveNostrConnect(r, key, false, session, clientPubkey, relay, secret, appName, appURL, appImage); err != nil {
			h.setPermissionFailed(w, key.Pubkey, clientPubkey, err)
			return
		}
		slog.Info("nostrconnect auto-approved (prior consent)",
			"client", shorten.ID(clientPubkey), "key", req.KeyID)
		h.jsonResponse(w, http.StatusOK, NostrConnectSessionResponse{
			Success:      true,
			AppName:      appName,
			AppURL:       appURL,
			AppImage:     appImage,
			ClientPubkey: clientPubkey,
		})

	case req.Consent:
		// First-time approval: user explicitly consented in the request.
		if err := h.approveNostrConnect(r, key, true, session, clientPubkey, relay, secret, appName, appURL, appImage); err != nil {
			h.setPermissionFailed(w, key.Pubkey, clientPubkey, err)
			return
		}
		slog.Info("nostrconnect approved with first-time consent",
			"client", shorten.ID(clientPubkey), "key", req.KeyID)
		h.jsonResponse(w, http.StatusOK, NostrConnectSessionResponse{
			Success:      true,
			AppName:      appName,
			AppURL:       appURL,
			AppImage:     appImage,
			ClientPubkey: clientPubkey,
		})

	case key.RequireApproval:
		// Opt-IN friction (unified-auth-design §9): this key is configured to
		// require explicit approval for new app connections. Ask the client to
		// show a consent prompt, then re-POST with consent=true.
		slog.Info("nostrconnect consent required (key requires approval)",
			"client", shorten.ID(clientPubkey), "user_id", claims.UserID)
		h.jsonResponse(w, http.StatusOK, NostrConnectSessionResponse{
			ConsentRequired: true,
			AppID:           clientPubkey,
			AppName:         appName,
		})

	default:
		// Opt-OUT default (unified-auth-design §9): a valid signer session is
		// the first-party gate, so auto-approve first-time connects silently
		// (zero friction for normies) and record consent so the app is listed
		// and revocable in Connected Apps. Users who want friction set
		// RequireApproval on their key (handled by the case above).
		if err := h.approveNostrConnect(r, key, true, session, clientPubkey, relay, secret, appName, appURL, appImage); err != nil {
			h.setPermissionFailed(w, key.Pubkey, clientPubkey, err)
			return
		}
		slog.Info("nostrconnect auto-approved (opt-out default)",
			"client", shorten.ID(clientPubkey), "key", req.KeyID)
		h.jsonResponse(w, http.StatusOK, NostrConnectSessionResponse{
			Success:      true,
			AppName:      appName,
			AppURL:       appURL,
			AppImage:     appImage,
			ClientPubkey: clientPubkey,
		})
	}
}

// handleNostrConnectRevoke handles POST /api/v1/nostrconnect/revoke.
//
// Revokes all SSO app consents for the authenticated user and removes all
// NIP-46 signing permissions for that user's keys. The caller stays logged
// in; this only ends active app connections.
//
// Optional body: {"app_id": "<client_pubkey>"}  — if present, revokes a
// single app; if absent (or empty string), revokes all apps.
func (h *Handler) handleNostrConnectRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var body struct {
		AppID string `json:"app_id,omitempty"`
	}
	// Body is optional; ignore decode errors (empty body = revoke all).
	json.NewDecoder(r.Body).Decode(&body) //nolint:errcheck

	userKeys, err := h.storage.ListKeys(r.Context(), claims.UserID)
	if err != nil {
		slog.Warn("revoke: failed to list user keys", "error", err, "user_id", claims.UserID)
		userKeys = nil
	}

	if body.AppID != "" {
		// Revoke a specific app.
		if rErr := h.storage.RevokeAppConsent(r.Context(), claims.UserID, body.AppID); rErr != nil && rErr != storage.ErrConsentNotFound {
			slog.Warn("revoke: failed to revoke app consent", "error", rErr, "app_id", body.AppID)
		}
		for _, k := range userKeys {
			if dErr := h.storage.DeletePermission(r.Context(), k.Pubkey, body.AppID); dErr != nil {
				slog.Debug("revoke: delete permission", "error", dErr, "key", shorten.ID(k.Pubkey), "app", shorten.ID(body.AppID))
			}
		}
		slog.Info("nostrconnect revoked for app", "app_id", shorten.ID(body.AppID), "user_id", claims.UserID)
		h.jsonResponse(w, http.StatusOK, map[string]string{"message": "app connection revoked"})
		return
	}

	// Revoke all apps.
	if rErr := h.storage.RevokeAllAppConsents(r.Context(), claims.UserID); rErr != nil {
		slog.Warn("revoke: failed to revoke all app consents", "error", rErr)
	}
	for _, k := range userKeys {
		perms, err := h.storage.ListPermissions(r.Context(), k.Pubkey)
		if err != nil {
			continue
		}
		for _, p := range perms {
			if dErr := h.storage.DeletePermission(r.Context(), k.Pubkey, p.UserPubkey); dErr != nil {
				slog.Debug("revoke: delete permission", "error", dErr)
			}
		}
	}
	slog.Info("all nostrconnect apps revoked", "user_id", claims.UserID)
	h.jsonResponse(w, http.StatusOK, map[string]string{"message": "all app connections revoked"})
}

// newAuthCookie builds a Secure HttpOnly Lax auth_token cookie.
// When cfg.Auth.CookieDomain is non-empty (e.g. ".cloistr.xyz" in prod), the
// Domain attribute is set so the cookie is shared across all *.cloistr.xyz
// subdomains (cross-subdomain SSO). When empty (dev/localhost), the Domain
// attribute is omitted and the browser scopes the cookie to the issuing host.
func (h *Handler) newAuthCookie(token string, expiresAt time.Time) *http.Cookie {
	c := &http.Cookie{
		Name:     "auth_token",
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	if h.config.Auth.CookieDomain != "" {
		c.Domain = h.config.Auth.CookieDomain
	}
	return c
}

// clearAuthCookie returns a cookie that immediately expires auth_token.
// The Domain attribute must match the one used when the cookie was set so that
// the browser actually removes the parent-domain cookie and not just a
// host-scoped shadow.
func (h *Handler) clearAuthCookie() *http.Cookie {
	c := &http.Cookie{
		Name:     "auth_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	if h.config.Auth.CookieDomain != "" {
		c.Domain = h.config.Auth.CookieDomain
	}
	return c
}

// urlDecode decodes a URL-encoded string
func urlDecode(s string) (string, error) {
	s = strings.ReplaceAll(s, "+", " ")
	result := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			var b byte
			_, err := fmt.Sscanf(s[i:i+3], "%%%02x", &b)
			if err == nil {
				result = append(result, b)
				i += 2
				continue
			}
		}
		result = append(result, s[i])
	}
	return string(result), nil
}

// NIP-05 endpoint

type NIP05Response struct {
	Names  map[string]string   `json:"names"`
	Relays map[string][]string `json:"relays,omitempty"`
}

func (h *Handler) handleNIP05(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	name := r.URL.Query().Get("name")

	response := NIP05Response{
		Names:  make(map[string]string),
		Relays: make(map[string][]string),
	}

	// Privacy hardening (privacy-architecture §3.10):
	// - Reject empty name queries. NIP-05 clients always query a specific
	//   name; the bulk-list form leaks the full set of users on this signer
	//   to anyone who can fetch /.well-known/nostr.json.
	// - Skip disposable-mode keys. Disposable keys are explicitly off the
	//   public discovery channel; surfacing them via NIP-05 would defeat
	//   their purpose.
	// - Skip keys with no user-set name. Falling back to the random key ID
	//   used to enumerate every key here, even unnamed ones. A key is only
	//   discoverable via NIP-05 if the owner named it.
	// The root name is never answered from a user's key either.
	if name == "" || name == nip05.RootName {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(response)
		return
	}

	keys, err := h.storage.ListAllKeys(r.Context())
	if err != nil {
		h.jsonResponse(w, http.StatusOK, response)
		return
	}

	// Key names are free text and not unique. When keys of different accounts
	// share one, it identifies nobody: answering with either would let an account
	// take over a name by copying it. Within one account the oldest key answers.
	var match *storage.Key
	for _, key := range keys {
		if key.DisposableMode {
			continue
		}
		if key.Name == "" {
			continue
		}
		if name != nip05.LocalPart(key.Name) {
			continue
		}

		if match != nil && match.OwnerID != key.OwnerID {
			match = nil
			break
		}
		if match == nil || key.CreatedAt.Before(match.CreatedAt) {
			match = key
		}
	}
	if match != nil {
		response.Names[name] = match.Pubkey
		// Use key-specific relays if configured, otherwise fall back to global config
		relays := match.Relays
		if len(relays) == 0 {
			relays = h.config.Relays
		}
		response.Relays[match.Pubkey] = relays
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	json.NewEncoder(w).Encode(response)
}

// Audit log endpoint

type AuditLogEntry struct {
	ID        string                 `json:"id"`
	Timestamp string                 `json:"timestamp"`
	Type      string                 `json:"type"`
	Actor     string                 `json:"actor,omitempty"`
	Target    string                 `json:"target,omitempty"`
	Action    string                 `json:"action,omitempty"`
	Success   bool                   `json:"success"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

// auditLogLimit caps the entries one GET /api/v1/audit returns.
const auditLogLimit = 100

// handleAuditLogs: GET /api/v1/audit. Requires sign-in. An admin sees every
// event; anyone else sees only their own (see auditEventOwner). The actor,
// target and type query filters narrow that further and never widen it.
func (h *Handler) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	isAdmin := h.isAdminClaims(r.Context(), claims)

	// Get audit logger from signer
	logger := h.signer.AuditLogger()
	if logger == nil {
		h.jsonResponse(w, http.StatusOK, []AuditLogEntry{})
		return
	}

	// Parse query parameters for filtering
	query := r.URL.Query()
	filter := &audit.Filter{
		Limit: auditLogLimit,
	}
	if !isAdmin {
		filter.Limit = 0 // the caller's own events are picked out below, then capped
	}

	if actor := query.Get("actor"); actor != "" {
		filter.Actor = actor
	}
	if target := query.Get("target"); target != "" {
		filter.Target = target
	}
	if eventType := query.Get("type"); eventType != "" {
		filter.Types = []audit.EventType{audit.EventType(eventType)}
	}

	// Query audit logs
	events, err := logger.Query(r.Context(), filter)
	if err != nil {
		slog.Error("failed to query audit logs", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to query audit logs")
		return
	}
	if !isAdmin {
		owns, err := h.auditEventOwner(r.Context(), claims.UserID)
		if err != nil {
			slog.Error("audit logs: caller's keys lookup failed", "user_id", claims.UserID, "error", err)
			h.errorResponse(w, http.StatusInternalServerError, "failed to query audit logs")
			return
		}
		own := make([]*audit.Event, 0, len(events))
		for _, ev := range events {
			if owns(ev) {
				own = append(own, ev)
				if len(own) == auditLogLimit {
					break
				}
			}
		}
		events = own
	}

	// Convert to response format
	entries := make([]AuditLogEntry, 0, len(events))
	for _, event := range events {
		entries = append(entries, AuditLogEntry{
			ID:        event.ID,
			Timestamp: event.Timestamp.Format(time.RFC3339),
			Type:      string(event.Type),
			Actor:     event.Actor,
			Target:    event.Target,
			Action:    event.Action,
			Success:   event.Success,
			Details:   event.Details,
		})
	}

	h.jsonResponse(w, http.StatusOK, entries)
}

// auditEventOwner returns a test for whether an audit event belongs to
// userID: the user acted (Actor), the user is the subject (Target), or the
// event is about one of the user's signing keys or Lightning wallet keys
// (Target holds the key's pubkey; sign events have the client as Actor).
func (h *Handler) auditEventOwner(ctx context.Context, userID string) (func(*audit.Event) bool, error) {
	mine := map[string]bool{}
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		mine[k.Pubkey] = true
	}
	lnKeys, err := h.storage.ListLightningKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, k := range lnKeys {
		mine[k.LinkingKey] = true
	}
	return func(ev *audit.Event) bool {
		return ev.Actor == userID || ev.Target == userID || (ev.Target != "" && mine[ev.Target])
	}, nil
}

// FROST threshold signing handlers

type CreateFrostKeyRequest struct {
	Name        string `json:"name"`
	Threshold   int    `json:"threshold"`    // t in t-of-n
	TotalShares int    `json:"total_shares"` // n in t-of-n
}

type FrostKeyResponse struct {
	ID          string    `json:"id"`
	Name        string    `json:"name,omitempty"`
	Pubkey      string    `json:"pubkey"`
	Threshold   int       `json:"threshold"`
	TotalShares int       `json:"total_shares"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by,omitempty"`
}

type FrostShareResponse struct {
	ID              string    `json:"id"`
	FrostKeyID      string    `json:"frost_key_id"`
	ShareIndex      int       `json:"share_index"`
	HolderPubkey    string    `json:"holder_pubkey,omitempty"`
	HolderBunkerURI string    `json:"holder_bunker_uri,omitempty"`
	IsLocal         bool      `json:"is_local"`
	CreatedAt       time.Time `json:"created_at"`
}

type FrostKeyDetailResponse struct {
	FrostKeyResponse
	Shares      []FrostShareResponse `json:"shares"`
	CanSign     bool                 `json:"can_sign"`
	LocalShares int                  `json:"local_shares"`
}

func (h *Handler) handleFrostKeys(w http.ResponseWriter, r *http.Request) {
	if h.frostKeyGen == nil || h.frostCoordinator == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "FROST not enabled (encryption key required)")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleListFrostKeys(w, r)
	case http.MethodPost:
		h.handleCreateFrostKey(w, r)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleListFrostKeys(w http.ResponseWriter, r *http.Request) {
	// Get authenticated user for ownership filtering
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// List only user's FROST keys
	keys, err := h.storage.ListFrostKeysByOwner(r.Context(), claims.UserID)
	if err != nil {
		slog.Error("failed to list FROST keys", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to list FROST keys")
		return
	}

	response := make([]FrostKeyResponse, len(keys))
	for i, key := range keys {
		response[i] = FrostKeyResponse{
			ID:          key.ID,
			Name:        key.Name,
			Pubkey:      key.Pubkey,
			Threshold:   key.Threshold,
			TotalShares: key.TotalShares,
			CreatedAt:   key.CreatedAt,
			CreatedBy:   key.CreatedBy,
		}
	}
	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleCreateFrostKey(w http.ResponseWriter, r *http.Request) {
	// Get authenticated user for ownership
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	var input CreateFrostKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if input.Threshold < 1 {
		h.errorResponse(w, http.StatusBadRequest, "threshold must be at least 1")
		return
	}
	if input.TotalShares < input.Threshold {
		h.errorResponse(w, http.StatusBadRequest, "total_shares must be >= threshold")
		return
	}

	// Generate FROST key and shares
	config := &frost.KeyGenConfig{
		Name:        input.Name,
		Threshold:   input.Threshold,
		TotalShares: input.TotalShares,
	}

	result, err := h.frostKeyGen.GenerateKey(config)
	if err != nil {
		slog.Error("failed to generate FROST key", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to generate FROST key")
		return
	}

	// Set owner from authenticated user
	result.FrostKey.OwnerID = claims.UserID

	// Store the key
	if err := h.storage.CreateFrostKey(r.Context(), result.FrostKey); err != nil {
		slog.Error("failed to store FROST key", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to store FROST key")
		return
	}

	// Store all shares
	for _, share := range result.Shares {
		if err := h.storage.CreateFrostShare(r.Context(), share); err != nil {
			slog.Error("failed to store FROST share", "error", err, "share_index", share.ShareIndex)
			// Continue storing other shares
		}
	}

	slog.Info("created FROST key",
		"id", result.FrostKey.ID,
		"pubkey", shorten.ID(result.FrostKey.Pubkey),
		"threshold", result.FrostKey.Threshold,
		"total_shares", result.FrostKey.TotalShares,
	)

	h.jsonResponse(w, http.StatusCreated, FrostKeyResponse{
		ID:          result.FrostKey.ID,
		Name:        result.FrostKey.Name,
		Pubkey:      result.FrostKey.Pubkey,
		Threshold:   result.FrostKey.Threshold,
		TotalShares: result.FrostKey.TotalShares,
		CreatedAt:   result.FrostKey.CreatedAt,
		CreatedBy:   result.FrostKey.CreatedBy,
	})
}

func (h *Handler) handleFrostKeyByID(w http.ResponseWriter, r *http.Request) {
	if h.frostKeyGen == nil || h.frostCoordinator == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "FROST not enabled (encryption key required)")
		return
	}

	// Parse key ID from URL
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/frost/keys/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "key ID required")
		return
	}
	keyID := parts[0]

	// Check for sub-resources (shares, export)
	if len(parts) > 1 {
		switch parts[1] {
		case "shares":
			h.handleFrostKeyShares(w, r, keyID)
			return
		case "export":
			if len(parts) > 2 {
				shareIndex := parts[2]
				h.handleExportFrostShare(w, r, keyID, shareIndex)
				return
			}
		case "sign":
			h.handleFrostSign(w, r, keyID)
			return
		}
	}

	switch r.Method {
	case http.MethodGet:
		h.handleGetFrostKey(w, r, keyID)
	case http.MethodDelete:
		h.handleDeleteFrostKey(w, r, keyID)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleGetFrostKey(w http.ResponseWriter, r *http.Request, id string) {
	// Get authenticated user for ownership verification
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	key, err := h.storage.GetFrostKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrFrostKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "FROST key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get FROST key")
		return
	}

	// Verify ownership
	if !h.mayUseFrostKey(r.Context(), claims, key) {
		h.errorResponse(w, http.StatusForbidden, "not authorized to access this FROST key")
		return
	}

	// Get shares
	shares, err := h.storage.ListFrostShares(r.Context(), id)
	if err != nil {
		slog.Error("failed to list FROST shares", "error", err)
		shares = []*storage.FrostShare{}
	}

	// Check if we can sign
	canSign, _ := h.frostCoordinator.CanSign(r.Context(), id)
	localShareCount, _ := h.frostCoordinator.GetAvailableShareCount(r.Context(), id)

	shareResponses := make([]FrostShareResponse, len(shares))
	for i, share := range shares {
		shareResponses[i] = FrostShareResponse{
			ID:              share.ID,
			FrostKeyID:      share.FrostKeyID,
			ShareIndex:      share.ShareIndex,
			HolderPubkey:    share.HolderPubkey,
			HolderBunkerURI: share.HolderBunkerURI,
			IsLocal:         share.IsLocal,
			CreatedAt:       share.CreatedAt,
		}
	}

	h.jsonResponse(w, http.StatusOK, FrostKeyDetailResponse{
		FrostKeyResponse: FrostKeyResponse{
			ID:          key.ID,
			Name:        key.Name,
			Pubkey:      key.Pubkey,
			Threshold:   key.Threshold,
			TotalShares: key.TotalShares,
			CreatedAt:   key.CreatedAt,
			CreatedBy:   key.CreatedBy,
		},
		Shares:      shareResponses,
		CanSign:     canSign,
		LocalShares: localShareCount,
	})
}

func (h *Handler) handleDeleteFrostKey(w http.ResponseWriter, r *http.Request, id string) {
	// Get authenticated user for ownership verification
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	// Get key to verify ownership
	key, err := h.storage.GetFrostKey(r.Context(), id)
	if err != nil {
		if err == storage.ErrFrostKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "FROST key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get FROST key")
		return
	}

	// Verify ownership
	if !h.mayUseFrostKey(r.Context(), claims, key) {
		h.errorResponse(w, http.StatusForbidden, "not authorized to delete this FROST key")
		return
	}

	err = h.storage.DeleteFrostKey(r.Context(), id)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to delete FROST key")
		return
	}

	slog.Info("deleted FROST key", "id", id, "user_id", claims.UserID)
	h.jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// mayUseFrostKey: the key's owner may; a key with no owner (made by distributed
// key generation) is the operator's, so only an admin may.
func (h *Handler) mayUseFrostKey(ctx context.Context, claims *auth.JWTClaims, key *storage.FrostKey) bool {
	if key.OwnerID == "" {
		return h.isAdminClaims(ctx, claims)
	}
	return key.OwnerID == claims.UserID
}

func (h *Handler) handleFrostKeyShares(w http.ResponseWriter, r *http.Request, keyID string) {
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}
	key, err := h.storage.GetFrostKey(r.Context(), keyID)
	if err != nil || !h.mayUseFrostKey(r.Context(), claims, key) {
		h.errorResponse(w, http.StatusNotFound, "FROST key not found")
		return
	}

	shares, err := h.storage.ListFrostShares(r.Context(), keyID)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to list shares")
		return
	}

	response := make([]FrostShareResponse, len(shares))
	for i, share := range shares {
		response[i] = FrostShareResponse{
			ID:              share.ID,
			FrostKeyID:      share.FrostKeyID,
			ShareIndex:      share.ShareIndex,
			HolderPubkey:    share.HolderPubkey,
			HolderBunkerURI: share.HolderBunkerURI,
			IsLocal:         share.IsLocal,
			CreatedAt:       share.CreatedAt,
		}
	}
	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleExportFrostShare(w http.ResponseWriter, r *http.Request, keyID string, shareIndexStr string) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	key, err := h.storage.GetFrostKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrFrostKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "FROST key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	if !h.mayUseFrostKey(r.Context(), claims, key) {
		h.errorResponse(w, http.StatusNotFound, "FROST key not found")
		return
	}

	if h.frostKeyGen == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "FROST not enabled")
		return
	}

	shareIndex, err := strconv.Atoi(shareIndexStr)
	if err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid share index")
		return
	}

	share, err := h.storage.GetFrostShareByKeyAndIndex(r.Context(), keyID, shareIndex)
	if err != nil {
		if err == storage.ErrFrostShareNotFound {
			h.errorResponse(w, http.StatusNotFound, "share not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to get share")
		return
	}

	// Create the bundle
	bundle, err := h.frostKeyGen.CreateShareBundle(key, share)
	if err != nil {
		slog.Error("failed to create share bundle", "error", err, "key_id", keyID, "share_index", shareIndex)
		h.errorResponse(w, http.StatusInternalServerError, "failed to create share bundle")
		return
	}

	slog.Info("exported FROST share", "key_id", keyID, "share_index", shareIndex, "user_id", claims.UserID)
	h.jsonResponse(w, http.StatusOK, bundle)
}

type FrostSignRequest struct {
	Message string `json:"message"` // Hex-encoded message to sign (32 bytes)
}

type FrostSignResponse struct {
	Signature string `json:"signature"` // Hex-encoded signature
	Pubkey    string `json:"pubkey"`    // The FROST key's public key
}

func (h *Handler) handleFrostSign(w http.ResponseWriter, r *http.Request, keyID string) {
	if r.Method != http.MethodPost {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	frostKey, err := h.storage.GetFrostKey(r.Context(), keyID)
	if err != nil {
		if err == storage.ErrFrostKeyNotFound {
			h.errorResponse(w, http.StatusNotFound, "FROST key not found")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to load key")
		return
	}
	if !h.mayUseFrostKey(r.Context(), claims, frostKey) {
		h.errorResponse(w, http.StatusNotFound, "FROST key not found")
		return
	}

	var input FrostSignRequest
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Decode hex message
	message, err := hex.DecodeString(input.Message)
	if err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid message: must be hex encoded")
		return
	}

	if len(message) != 32 {
		h.errorResponse(w, http.StatusBadRequest, "message must be 32 bytes (event hash)")
		return
	}

	var signature string

	// First try local signing (fast path - all shares local)
	canSignLocal, _ := h.frostCoordinator.CanSign(r.Context(), keyID)
	if canSignLocal {
		signature, err = h.frostCoordinator.SignEvent(r.Context(), keyID, message)
		if err != nil {
			slog.Error("FROST local signing failed", "error", err, "key_id", keyID)
			h.errorResponse(w, http.StatusInternalServerError, "signing failed")
			return
		}
	} else {
		// Need remote signing - check if RemoteSigner is available
		if h.remoteSigner == nil {
			h.errorResponse(w, http.StatusPreconditionFailed, "insufficient local shares and remote signing not enabled")
			return
		}

		// Build remote holders map from non-local shares
		shares, err := h.storage.ListFrostShares(r.Context(), keyID)
		if err != nil {
			h.errorResponse(w, http.StatusInternalServerError, "failed to list shares")
			return
		}

		remoteHolders := make(map[int]string)
		for _, share := range shares {
			if !share.IsLocal && share.HolderPubkey != "" {
				remoteHolders[share.ShareIndex] = share.HolderPubkey
			}
		}

		if len(remoteHolders) == 0 {
			h.errorResponse(w, http.StatusPreconditionFailed, "no remote share holders configured")
			return
		}

		slog.Info("initiating distributed FROST signing", "key_id", keyID, "remote_holders", len(remoteHolders))

		sigBytes, err := h.remoteSigner.SignWithRemoteShares(r.Context(), keyID, message, remoteHolders)
		if err != nil {
			slog.Error("FROST distributed signing failed", "error", err, "key_id", keyID)
			h.errorResponse(w, http.StatusInternalServerError, "distributed signing failed: "+err.Error())
			return
		}
		signature = hex.EncodeToString(sigBytes)
	}

	// Get the key to return the pubkey
	key, err := h.storage.GetFrostKey(r.Context(), keyID)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to get key")
		return
	}

	h.jsonResponse(w, http.StatusOK, FrostSignResponse{
		Signature: signature,
		Pubkey:    key.Pubkey,
	})
}

func (h *Handler) handleFrostShares(w http.ResponseWriter, r *http.Request) {
	// Handle share import
	if r.Method == http.MethodPost {
		h.handleImportFrostShare(w, r)
		return
	}
	h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (h *Handler) handleImportFrostShare(w http.ResponseWriter, r *http.Request) {
	// Authentication runs BEFORE the FROST-enabled check, matching
	// handleExportFrostShare, so an unauthenticated caller cannot learn whether
	// this instance has FROST at all.
	//
	// This handler previously took no identity whatsoever. Two consequences, both
	// measured: it created FROST keys with an EMPTY OwnerID, and the ownership
	// guards on signing and export read `OwnerID != "" && OwnerID != claims.UserID`,
	// so an empty owner skips the check entirely. Anyone could mint a key that any
	// authenticated account could then sign with or export. And when the key already
	// existed it wrote a share into it with no ownership test at all, which is an
	// unauthenticated write into somebody else's threshold key.
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	if h.frostKeyGen == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "FROST not enabled")
		return
	}

	var req struct {
		frost.ShareBundle
		// Proof is needed for a key that is not here yet: see verifyShareProof.
		Proof *nostr.Event `json:"proof"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid share bundle")
		return
	}
	bundle := req.ShareBundle

	checked, err := bundle.Check()
	if err != nil {
		h.errorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	pubkey := checked.Pubkey

	// Check if the FROST key already exists (by pubkey)
	existingKey, err := h.storage.GetFrostKeyByPubkey(r.Context(), pubkey)
	if err != nil && !errors.Is(err, storage.ErrFrostKeyNotFound) {
		h.errorResponse(w, http.StatusInternalServerError, "failed to look up FROST key")
		return
	}
	var newKey *storage.FrostKey
	var frostKeyID string

	if err == nil {
		// Key exists - it must be the caller's before anything is written into it.
		// Not-found rather than forbidden, so a stranger cannot confirm a key exists
		// by probing pubkeys.
		if existingKey.OwnerID != claims.UserID {
			h.errorResponse(w, http.StatusNotFound, "FROST key not found")
			return
		}
		frostKeyID = existingKey.ID
		// The bundle was checked against itself; it must also describe this key.
		if existingKey.Threshold != bundle.Threshold || existingKey.TotalShares != bundle.TotalShares ||
			!bytes.Equal(existingKey.GroupPublicKey, checked.GroupPublicKey) ||
			!bytes.Equal(existingKey.VerificationShares, checked.VerificationShares) {
			h.errorResponse(w, http.StatusBadRequest, "share does not belong to this key")
			return
		}

		// Check if share already exists
		existingShare, err := h.storage.GetFrostShareByKeyAndIndex(r.Context(), frostKeyID, bundle.ShareIndex)
		if err == nil && existingShare != nil {
			h.errorResponse(w, http.StatusConflict, "share already exists for this key and index")
			return
		}
	} else {
		// Key doesn't exist - create it, once the share is ready to store with it.
		// A new key needs a signature by that key.
		if !verifyShareProof(req.Proof, pubkey, claims.UserID, time.Now()) {
			h.errorResponse(w, http.StatusForbidden, "a fresh signature by the key being imported is required (proof)")
			return
		}
		frostKeyID = generateAPIID()
		newKey = &storage.FrostKey{
			ID:                 frostKeyID,
			Name:               "Imported " + shorten.To(pubkey, 8),
			Pubkey:             pubkey,
			Threshold:          bundle.Threshold,
			TotalShares:        bundle.TotalShares,
			GroupPublicKey:     checked.GroupPublicKey,
			VerificationShares: checked.VerificationShares,
			CreatedAt:          time.Now(),
			CreatedBy:          storage.FrostKeyImported, // never counts in SessionsEnded
			// OwnerID is the whole point of this change. Without it the key is
			// ownerless, and an ownerless key is exempt from the guards on signing
			// and export.
			OwnerID: claims.UserID,
		}
	}

	// Import the share
	share, err := h.frostKeyGen.ImportShare(frostKeyID, bundle.ShareIndex, checked.ShareData, true)
	if err != nil {
		slog.Error("failed to import share", "error", err, "key_id", frostKeyID)
		h.errorResponse(w, http.StatusInternalServerError, "failed to import share: "+err.Error())
		return
	}

	if newKey != nil {
		if err := h.storage.CreateFrostKey(r.Context(), newKey); err != nil {
			// A concurrent import of the same key got there first: the database
			// keeps one key per pubkey, so this one is a conflict, not a failure.
			if errors.Is(err, storage.ErrKeyExists) {
				h.errorResponse(w, http.StatusConflict, "FROST key already exists")
				return
			}
			slog.Error("failed to create FROST key", "error", err)
			h.errorResponse(w, http.StatusInternalServerError, "failed to create FROST key")
			return
		}
		slog.Info("created FROST key from import", "key_id", frostKeyID, "pubkey", shorten.ID(pubkey))
	}

	// Store the share
	if err := h.storage.CreateFrostShare(r.Context(), share); err != nil {
		slog.Error("failed to store share", "error", err, "key_id", frostKeyID)
		if newKey != nil {
			if err := h.storage.DeleteFrostKey(r.Context(), frostKeyID); err != nil {
				slog.Error("failed to remove the FROST key created for that share", "error", err, "key_id", frostKeyID)
			}
		}
		// The database keeps one share per key and index (UNIQUE frost_key_id,
		// share_index): a concurrent import that passed the check above as well
		// lands here, and is a conflict, not a failure.
		if errors.Is(err, storage.ErrFrostShareExists) {
			h.errorResponse(w, http.StatusConflict, "share already exists for this key and index")
			return
		}
		h.errorResponse(w, http.StatusInternalServerError, "failed to store share")
		return
	}

	slog.Info("imported FROST share", "key_id", frostKeyID, "share_index", bundle.ShareIndex)
	h.jsonResponse(w, http.StatusOK, FrostShareResponse{
		ID:         share.ID,
		FrostKeyID: frostKeyID,
		ShareIndex: share.ShareIndex,
		IsLocal:    share.IsLocal,
		CreatedAt:  share.CreatedAt,
	})
}

// generateAPIID creates a random 16-byte hex ID for API resources
func generateAPIID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Helper function for hex decoding
func hex_DecodeString(s string) ([]byte, error) {
	return hex.DecodeString(s)
}

// Admin - Platform user management handlers

// handleAdminUsers handles GET /api/v1/admin/users (list platform users)
func (h *Handler) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Validate auth and admin role
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Check admin role (get user from storage if not config-based admin)
	if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}

	// Parse pagination
	limit := 50
	offset := 0
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 && parsed <= 100 {
			limit = parsed
		}
	}
	if o := r.URL.Query().Get("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil && parsed >= 0 {
			offset = parsed
		}
	}

	users, total, err := h.storage.ListPlatformUsers(r.Context(), limit, offset)
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to list users")
		return
	}

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"users":  users,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// handleAdminUserByPubkey handles /api/v1/admin/users/{pubkey}/services/{service}
func (h *Handler) handleAdminUserByPubkey(w http.ResponseWriter, r *http.Request) {
	// Validate auth and admin role
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Check admin role
	if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}

	// Parse path: /api/v1/admin/users/{pubkey}/services/{service}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/users/")
	parts := strings.Split(path, "/")

	if len(parts) < 1 || parts[0] == "" {
		h.errorResponse(w, http.StatusBadRequest, "pubkey required")
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		// DELETE /api/v1/admin/users/{id}: the admin UI addresses users by ID.
		h.handleAdminDeleteUser(w, r, parts[0])
		return
	}
	pubkey := parts[0]

	// GET /api/v1/admin/users/{pubkey} - get user details
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		user, err := h.storage.GetPlatformUserAccess(r.Context(), pubkey)
		if err != nil {
			h.errorResponse(w, http.StatusNotFound, "user not found")
			return
		}

		h.jsonResponse(w, http.StatusOK, user)
		return
	}

	// /api/v1/admin/users/{pubkey}/services/{service}
	if len(parts) == 3 && parts[1] == "services" {
		serviceSlug := parts[2]

		switch r.Method {
		case http.MethodPut:
			// Grant service access
			if err := h.storage.GrantServiceAccess(r.Context(), pubkey, serviceSlug); err != nil {
				h.errorResponse(w, http.StatusInternalServerError, "failed to grant access")
				return
			}
			slog.Info("service access granted", "pubkey", shorten.ID(pubkey), "service", serviceSlug)
			h.jsonResponse(w, http.StatusOK, map[string]string{"status": "granted"})

		case http.MethodDelete:
			// Revoke service access
			if err := h.storage.RevokeServiceAccess(r.Context(), pubkey, serviceSlug); err != nil {
				h.errorResponse(w, http.StatusInternalServerError, "failed to revoke access")
				return
			}
			slog.Info("service access revoked", "pubkey", shorten.ID(pubkey), "service", serviceSlug)
			h.jsonResponse(w, http.StatusOK, map[string]string{"status": "revoked"})

		default:
			h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	h.errorResponse(w, http.StatusNotFound, "endpoint not found")
}

// handleAdminServices handles GET /api/v1/admin/services (list available services)
func (h *Handler) handleAdminServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Validate auth and admin role
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Check admin role
	if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}

	services, err := h.storage.ListServices(r.Context())
	if err != nil {
		h.errorResponse(w, http.StatusInternalServerError, "failed to list services")
		return
	}

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"services": services,
	})
}

// ============================================================================
// FROST Distributed DKG API
// ============================================================================

// DKGSessionResponse represents a DKG session in API responses
type DKGSessionResponse struct {
	ID           string     `json:"id"`
	Initiator    string     `json:"initiator"`
	Participants []string   `json:"participants"`
	Threshold    int        `json:"threshold"`
	TotalShares  int        `json:"total_shares"`
	Status       string     `json:"status"`
	Round        int        `json:"round"`
	StartedAt    time.Time  `json:"started_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
	FrostKeyID   string     `json:"frost_key_id,omitempty"`
	GroupPubkey  string     `json:"group_pubkey,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// InitDKGRequest is the request body for initiating a DKG session
type InitDKGRequest struct {
	Participants []string `json:"participants"`       // Nostr pubkeys of participants (including self)
	Threshold    int      `json:"threshold"`          // Minimum shares required to sign
	KeyName      string   `json:"key_name,omitempty"` // Optional name for the resulting key
}

func (h *Handler) handleFrostDKG(w http.ResponseWriter, r *http.Request) {
	// Creates and reads the operator's own multi-signer keys: admin only.
	if claims, err := h.validateAuthHeader(r); err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	} else if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}
	if h.distributedDKG == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "distributed DKG not enabled")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleListDKGSessions(w, r)
	case http.MethodPost:
		h.handleInitDKGSession(w, r)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleListDKGSessions(w http.ResponseWriter, r *http.Request) {
	sessions := h.distributedDKG.ListSessions()

	response := make([]DKGSessionResponse, len(sessions))
	for i, s := range sessions {
		response[i] = DKGSessionResponse{
			ID:           s.ID,
			Initiator:    s.Initiator,
			Participants: s.Participants,
			Threshold:    s.Threshold,
			TotalShares:  s.TotalShares,
			Status:       string(s.Status),
			Round:        s.Round,
			StartedAt:    s.StartedAt,
			CompletedAt:  s.CompletedAt,
			FrostKeyID:   s.FrostKeyID,
			GroupPubkey:  s.GroupPubkey,
			Error:        s.Error,
		}
	}

	h.jsonResponse(w, http.StatusOK, response)
}

func (h *Handler) handleInitDKGSession(w http.ResponseWriter, r *http.Request) {
	var req InitDKGRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if len(req.Participants) < 2 {
		h.errorResponse(w, http.StatusBadRequest, "at least 2 participants required for distributed DKG")
		return
	}

	if req.Threshold < 2 {
		h.errorResponse(w, http.StatusBadRequest, "threshold must be at least 2 for distributed DKG")
		return
	}

	if req.Threshold > len(req.Participants) {
		h.errorResponse(w, http.StatusBadRequest, "threshold cannot exceed number of participants")
		return
	}

	// Validate pubkeys
	for _, p := range req.Participants {
		if len(p) != 64 {
			h.errorResponse(w, http.StatusBadRequest, fmt.Sprintf("invalid pubkey length: %s", p))
			return
		}
	}

	session, err := h.distributedDKG.InitiateSession(r.Context(), req.Participants, req.Threshold, req.KeyName)
	if err != nil {
		slog.Error("failed to initiate DKG session", "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "failed to initiate DKG session: "+err.Error())
		return
	}

	slog.Info("initiated distributed DKG session",
		"session_id", session.ID,
		"participants", len(req.Participants),
		"threshold", req.Threshold,
	)

	h.jsonResponse(w, http.StatusCreated, DKGSessionResponse{
		ID:           session.ID,
		Initiator:    session.Initiator,
		Participants: session.Participants,
		Threshold:    session.Threshold,
		TotalShares:  session.TotalShares,
		Status:       string(session.Status),
		Round:        session.Round,
		StartedAt:    session.StartedAt,
	})
}

func (h *Handler) handleFrostDKGByID(w http.ResponseWriter, r *http.Request) {
	// Creates and reads the operator's own multi-signer keys: admin only.
	if claims, err := h.validateAuthHeader(r); err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "invalid or missing token")
		return
	} else if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}
	if h.distributedDKG == nil {
		h.errorResponse(w, http.StatusServiceUnavailable, "distributed DKG not enabled")
		return
	}

	// Parse session ID from URL
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/frost/dkg/")
	sessionID := strings.TrimSuffix(path, "/")
	if sessionID == "" {
		h.errorResponse(w, http.StatusBadRequest, "session ID required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleGetDKGSession(w, r, sessionID)
	default:
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleGetDKGSession(w http.ResponseWriter, r *http.Request, sessionID string) {
	session := h.distributedDKG.GetSession(sessionID)
	if session == nil {
		h.errorResponse(w, http.StatusNotFound, "DKG session not found")
		return
	}

	h.jsonResponse(w, http.StatusOK, DKGSessionResponse{
		ID:           session.ID,
		Initiator:    session.Initiator,
		Participants: session.Participants,
		Threshold:    session.Threshold,
		TotalShares:  session.TotalShares,
		Status:       string(session.Status),
		Round:        session.Round,
		StartedAt:    session.StartedAt,
		CompletedAt:  session.CompletedAt,
		FrostKeyID:   session.FrostKeyID,
		GroupPubkey:  session.GroupPubkey,
		Error:        session.Error,
	})
}

// Helper methods

func (h *Handler) jsonResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// errorResponseCode is errorResponse plus a stable machine-readable code, so a
// client can act on WHICH failure it was instead of pattern-matching prose.
//
// Added for "key_locked": a locked user-held key and an unreachable relay look
// identical to a browser otherwise, and conflating them is what showed a
// network error over a healthy signer.
func (h *Handler) errorResponseCode(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message, "code": code})
}

func (h *Handler) errorResponse(w http.ResponseWriter, status int, message string) {
	h.jsonResponse(w, status, map[string]string{"error": message})
}

// setPermissionFailed answers a grant write that failed with a 500, and logs
// the cause: the client only ever sees "failed to set permission".
func (h *Handler) setPermissionFailed(w http.ResponseWriter, keyPubkey, client string, err error) {
	slog.Error("failed to set permission", "key", shortPK(keyPubkey), "client", shortPK(client), "error", err)
	h.errorResponse(w, http.StatusInternalServerError, "failed to set permission")
}
