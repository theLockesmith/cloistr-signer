package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/crypto"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/shorten"
	"github.com/nbd-wtf/go-nostr"
)

var (
	ErrKeyNotFound   = errors.New("key not found")
	ErrKeyExists     = errors.New("key already exists")
	ErrNotAuthorized = errors.New("not authorized")
	// ErrPermissionExpired is returned when a permission row EXISTS and its
	// own expiry has passed. It wraps ErrNotAuthorized, so every caller that
	// tests errors.Is(err, ErrNotAuthorized) keeps working unchanged.
	//
	// The distinction is load-bearing and is not cosmetic logging. The NIP-46
	// request path treats a bare ErrNotAuthorized as "a client we have not
	// met", and on a key that does not require approval it answers that by
	// minting a temporary permission with Methods ["*"] and no kind limit. So
	// a grant whose expiry passes must not be allowed to look like a stranger:
	// it would be UPGRADED rather than revoked.
	ErrPermissionExpired = fmt.Errorf("permission expired: %w", ErrNotAuthorized)
	// ErrSignInEnded: the grant belonged to a web sign-in that is over.
	ErrSignInEnded          = fmt.Errorf("the sign-in of this grant has ended: %w", ErrNotAuthorized)
	ErrSessionNotFound      = errors.New("session not found")
	ErrPolicyNotFound       = errors.New("policy not found")
	ErrTokenNotFound        = errors.New("token not found")
	ErrTokenExpired         = errors.New("token expired")
	ErrTokenRedeemed        = errors.New("token already redeemed")
	ErrRequestNotFound      = errors.New("request not found")
	ErrRequestExpired       = errors.New("request expired")
	ErrUserNotFound         = errors.New("user not found")
	ErrUserExists           = errors.New("user already exists")
	ErrInvalidPassword      = errors.New("invalid password")
	ErrAccountLocked        = errors.New("account locked")
	ErrMFARequired          = errors.New("MFA verification required")
	ErrInvalidMFACode       = errors.New("invalid MFA code")
	ErrBunkerSecretInvalid  = errors.New("invalid bunker secret")
	ErrSettingNotFound      = errors.New("setting not found")
	ErrConsentNotFound      = errors.New("app consent not found")
	ErrLightningKeyNotFound = errors.New("lightning key not found")
	ErrLightningKeyExists   = errors.New("lightning key already exists")
)

// ErrSlotOccupied: SetPermissionIfSlotFree found another client's live grant in
// the slot (or lost a race for it) and stored nothing.
var ErrSlotOccupied = errors.New("slot already holds another client's live grant")

// KeyType represents the type of key storage
const (
	KeyTypeLocal     = "local"      // Key is stored locally (has EncryptedNsec)
	KeyTypeProxy     = "proxy"      // Key is proxied to upstream signer (has BunkerURI)
	KeyTypeFrostUser = "frost-user" // Key is FROST 2-of-N: signer holds one share, user device(s) hold the others. No full nsec exists anywhere. See docs/frost-2-of-n-design.md.
)

// Key represents a stored signing key
type Key struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Pubkey           string    `json:"pubkey"`
	KeyType          string    `json:"key_type"`                  // "local" or "proxy" (default: local)
	EncryptedNsec    string    `json:"-"`                         // For local keys: never exposed in JSON
	EncryptionMethod string    `json:"-"`                         // "local" (AES-GCM) or "vault" (Vault transit)
	BunkerURI        string    `json:"-"`                         // For proxy keys: bunker:// URI to upstream signer
	UpstreamPubkey   string    `json:"upstream_pubkey,omitempty"` // For proxy keys: pubkey of the upstream signer
	RequireApproval  bool      `json:"require_approval"`          // If true, requests need manual approval
	DisposableMode   bool      `json:"disposable_mode"`           // If true, signer enforces privacy guardrails: refuses identity-linking kinds (0/3/10002), refuses NIP-04 encrypt, strips client tags, jitters response timing
	CoverTraffic     bool      `json:"cover_traffic"`             // If true, signer emits ephemeral NIP-17 gift-wrap decoys to this key's relays at randomized intervals to mask online/offline presence (privacy-architecture §3.11 paid-tier behavior)
	TorEgress        bool      `json:"tor_egress"`                // If true, signer routes outbound relay connections for this key through the configured Tor SOCKS5 proxy (privacy-architecture §3.10)
	Relays           []string  `json:"relays,omitempty"`          // Custom relays for this key (nil = use global config)
	RelayMode        string    `json:"relay_mode,omitempty"`      // Relay selection: "auto", "manual", "discovery"
	CreatedAt        time.Time `json:"created_at"`
	CreatedBy        string    `json:"created_by"`
	OwnerID          string    `json:"owner_id"` // User who owns this key (for multi-user isolation)

	// IsPrimary marks this key as the account's identity key: the pubkey that
	// IS the user on the platform (Option A), and the only key accepted as
	// proof in nsec password recovery.
	//
	// This used to be inferred from Name == "Primary". Name is a display
	// string the user can edit freely, so renaming a key silently moved the
	// account identity and the recovery anchor, and nothing stopped two keys
	// from claiming it. At most one key per owner may have this set --
	// enforced by a partial unique index, not just by convention.
	IsPrimary bool `json:"is_primary"`

	// SingleGrant keeps at most one live grant per slot on this key: a new
	// client's grant displaces the previous holder's. It is for the fleet's
	// automated role keys (one agent per role). A user key (false) holds one
	// grant per signed-in app side by side, so signing in to a second app never
	// signs the first one out. Set when the key is created; UpdateKey leaves it.
	SingleGrant bool `json:"single_grant"`
}

// IsProxy returns true if this is a proxy key
func (k *Key) IsProxy() bool {
	return k.KeyType == KeyTypeProxy
}

const (
	SlotDefault   = "default"
	SlotPublisher = "publisher"
)

var ErrInvalidSlot = fmt.Errorf("invalid slot: must be %q or %q", SlotDefault, SlotPublisher)

func ValidateSlot(slot string) error {
	if slot != SlotDefault && slot != SlotPublisher {
		return ErrInvalidSlot
	}
	return nil
}

// Permission defines what a user can do with a key
type Permission struct {
	KeyID           string     `json:"key_id"`
	UserPubkey      string     `json:"user_pubkey"`
	Slot            string     `json:"slot"`
	Methods         []string   `json:"methods"`                 // "sign_event", "encrypt", "decrypt", "ping", etc.
	AllowedKinds    []int      `json:"allowed_kinds,omitempty"` // Empty = all kinds
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	PolicyID        string     `json:"policy_id,omitempty"`        // Source policy for usage tracking
	RequireApproval *bool      `json:"require_approval,omitempty"` // Override key's default (nil = use key default)
	DelegatePubkey  string     `json:"delegate_pubkey,omitempty"`  // Original requester in proxy chain (for audit)
	// App metadata - populated from nostrconnect:// URI or connect request
	AppName    string     `json:"app_name,omitempty"`
	AppURL     string     `json:"app_url,omitempty"`
	AppImage   string     `json:"app_image,omitempty"`
	CustomName string     `json:"custom_name,omitempty"` // User-defined label (overrides AppName in display)
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`

	// Takeover audit: when a new grant is issued for the same role key, the
	// previous grant is displaced (not deleted) so the audit trail is
	// preserved. A natural expiry has RevokedAt nil and ExpiresAt in the
	// past. A displacement has RevokedAt set to the moment the new grant
	// arrived, and RevokedBy set to the client pubkey that displaced it.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`

	// SlidingExpiry: each use of the grant moves ExpiresAt to SlidingGrantTTL
	// from now (written at most once per SlidingGrantRefreshEvery). A grant on
	// a user key stored with no expiry gets a sliding one; a grant given an
	// explicit expiry does not slide unless the caller sets this.
	SlidingExpiry bool `json:"sliding_expiry,omitempty"`

	// SessionID is the web sign-in that made this grant, for a page of ours that
	// connected itself: the grant is good only while that sign-in lives (see
	// Signer.grantFor). Empty for apps connected by a link or by hand.
	SessionID string `json:"-"`
	// ApprovedFrom is the host of the page the grant was approved on, from the
	// browser's Origin header. Empty if that is not known.
	ApprovedFrom string `json:"approved_from,omitempty"`
}

// FleetAccountUsername owns the fleet's automated role keys. The migration that
// introduced SingleGrant set it on that account's existing keys; new keys get it
// only when created with single_grant.
const FleetAccountUsername = "arbiter-fleet"

const (
	// SlidingGrantTTL is how long a sliding grant lives after its last use.
	SlidingGrantTTL = 30 * 24 * time.Hour
	// SlidingGrantRefreshEvery throttles the slide: the expiry is rewritten
	// only once it has fallen more than this far below a full SlidingGrantTTL.
	SlidingGrantRefreshEvery = 24 * time.Hour
)

// defaultSlidingExpiry gives a user-key grant stored with no expiry a sliding
// one, so an app nobody uses any more stops holding a grant.
func defaultSlidingExpiry(perm *Permission, now time.Time) {
	if perm.ExpiresAt == nil {
		expires := now.Add(SlidingGrantTTL)
		perm.ExpiresAt = &expires
		perm.SlidingExpiry = true
	}
}

// slideDue reports whether a use at now should move a grant's expiry: it
// slides, is still live, and has fallen more than SlidingGrantRefreshEvery
// below a full SlidingGrantTTL. An expired grant is never revived.
func slideDue(sliding bool, expiresAt *time.Time, now time.Time) bool {
	return sliding && expiresAt != nil && expiresAt.After(now) &&
		expiresAt.Before(now.Add(SlidingGrantTTL-SlidingGrantRefreshEvery))
}

// Session represents an active NIP-46 session
type Session struct {
	ID           string    `json:"id"`
	KeyID        string    `json:"key_id"`
	ClientPubkey string    `json:"client_pubkey"`
	Permissions  []string  `json:"permissions"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	// VaultToken (P4d) is the user's Vault transit token, copied from
	// their web-UI session at NIP-46 connection time. Needed to
	// decrypt FROST shares when a FROST-key sign_event arrives on
	// this session. Empty for sessions created without an active
	// web-UI login (e.g. bunker URI flow); FROST-key sign requests on
	// such sessions error with "connect via web UI for FROST".
	VaultToken string `json:"-"`
}

// Policy defines a reusable permission template
type Policy struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description,omitempty"`
	Rules       []*PolicyRule `json:"rules"`
	ExpiresAt   *time.Time    `json:"expires_at,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	CreatedBy   string        `json:"created_by,omitempty"`
}

// PolicyRule defines a single permission rule within a policy
type PolicyRule struct {
	ID           string `json:"id"`
	PolicyID     string `json:"policy_id"`
	Method       string `json:"method"` // "sign_event", "encrypt", "decrypt", "ping", "*"
	AllowedKinds []int  `json:"allowed_kinds,omitempty"`
	MaxUsage     int    `json:"max_usage,omitempty"` // 0 = unlimited
	CurrentUsage int    `json:"current_usage"`
}

// Token represents a one-time redeemable access token
type Token struct {
	ID         string     `json:"id"`
	PolicyID   string     `json:"policy_id"`
	KeyID      string     `json:"key_id"` // Which key this token grants access to
	ClientName string     `json:"client_name,omitempty"`
	CreatedBy  string     `json:"created_by,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RedeemedAt *time.Time `json:"redeemed_at,omitempty"`
	RedeemedBy string     `json:"redeemed_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// PendingRequest represents a NIP-46 request awaiting authorization
type PendingRequest struct {
	ID           string                 `json:"id"`
	KeyPubkey    string                 `json:"key_pubkey"`
	ClientPubkey string                 `json:"client_pubkey"`
	Method       string                 `json:"method"`
	Params       map[string]interface{} `json:"params,omitempty"`
	EventKind    *int                   `json:"event_kind,omitempty"` // For sign_event requests
	ExpiresAt    time.Time              `json:"expires_at"`
	CreatedAt    time.Time              `json:"created_at"`
}

// User represents a registered user account
type User struct {
	ID                  string     `json:"id"`
	Username            string     `json:"username"`
	Email               string     `json:"email,omitempty"`
	Pubkey              string     `json:"pubkey,omitempty"` // Nostr public key (hex)
	Role                string     `json:"role"`             // "admin" or "user"
	PasswordHash        string     `json:"-"`                // Never exposed in JSON
	MFASecret           string     `json:"-"`                // TOTP secret, never exposed
	MFAEnabled          bool       `json:"mfa_enabled"`
	BackupCodes         []string   `json:"-"` // Hashed backup codes
	BackupCodesUsed     int        `json:"backup_codes_used"`
	FailedLoginAttempts int        `json:"failed_login_attempts"`
	LockedUntil         *time.Time `json:"locked_until,omitempty"`
	LastLoginAt         *time.Time `json:"last_login_at,omitempty"`
	LastLoginIP         string     `json:"last_login_ip,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// IsAdmin returns true if the user has admin role
// RetainedDeletion is an object left behind by an account deletion because it
// could not be deleted at the time; see Storage.RecordRetainedDeletion.
type RetainedDeletion struct {
	UserID        string    `json:"user_id"`
	Object        string    `json:"object"`
	Reason        string    `json:"reason"`
	FirstFailedAt time.Time `json:"first_failed_at"`
	LastAttemptAt time.Time `json:"last_attempt_at"`
}

func (u *User) IsAdmin() bool {
	return u.Role == "admin"
}

// PlatformUser represents a user in the cloistr platform with service access info
type PlatformUser struct {
	Pubkey    string          `json:"pubkey"`
	Enabled   bool            `json:"enabled"`
	Services  []ServiceAccess `json:"services"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// ServiceAccess represents a user's access to a service
type ServiceAccess struct {
	ServiceID   string    `json:"service_id"`
	ServiceSlug string    `json:"service_slug"`
	ServiceName string    `json:"service_name"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// Service represents a service in the platform
type Service struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IsFree      bool   `json:"is_free"`
}

// UserSession represents an authenticated user session (JWT-based)
type UserSession struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	Token      string `json:"-"` // JWT token hash for revocation check
	VaultToken string `json:"-"` // User's Vault token for key operations (encrypted at rest)
	// P4e: browser-side cosign listener's ephemeral pubkey. Populated
	// via POST /api/v1/frost/cosign-listener/register when the SPA
	// starts up. Read at FROST-key sign_event time to determine the
	// p-tag on outgoing kind:24135 requests. Empty for sessions that
	// haven't registered yet.
	CosignListenerPubkey string     `json:"-"`
	UserAgent            string     `json:"user_agent,omitempty"`
	IPAddress            string     `json:"ip_address,omitempty"`
	RememberDevice       bool       `json:"remember_device"`         // If true, use extended expiry instead of inactivity timeout
	LastActivity         *time.Time `json:"last_activity,omitempty"` // Last request time for inactivity tracking
	ExpiresAt            time.Time  `json:"expires_at"`              // Absolute expiry (30 days for remember, or max session length)
	CreatedAt            time.Time  `json:"created_at"`
	// VaultTokenLeaseEnd is when VaultToken ends unless renewed; nil if unknown.
	VaultTokenLeaseEnd *time.Time `json:"vault_token_lease_end,omitempty"`
	// VaultTokenDeadAt is set once Vault refuses the token after its lease
	// ended, so later refresh passes skip it.
	VaultTokenDeadAt *time.Time `json:"vault_token_dead_at,omitempty"`
	// OpensKey: a password sign-in, which opens the account's keys on the replica that
	// took it. A passkey or a wallet opens none. Kept in the session cache only: the
	// database has no column for it, and only replicas that share the cache need it.
	OpensKey bool `json:"-"`
}

// SessionSeal is a sealed copy of a decrypted user key, kept so any replica can
// restore the key after a deploy ("stay signed in"). Sealed is opaque here; see
// internal/seal. One row per (session, key).
type SessionSeal struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	KeyID     string    `json:"key_id"`
	Pubkey    string    `json:"pubkey"`
	SessionID string    `json:"-"`
	Mode      string    `json:"mode"`    // vault, keyfile, split
	Sliding   bool      `json:"sliding"` // "until sign-out": renewed on use with its session
	Sealed    []byte    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// AppConsent records that a user has approved a cross-subdomain nostrconnect
// from a specific app (identified by its client pubkey). Once recorded, the
// signer auto-approves subsequent connections without prompting the user again.
// See unified-auth-design §5 ("first-time consent then silent").
type AppConsent struct {
	UserID     string    `json:"user_id"`
	AppID      string    `json:"app_id"` // nostrconnect client pubkey
	AppName    string    `json:"app_name,omitempty"`
	ApprovedAt time.Time `json:"approved_at"`
}

// PasskeyCredential represents a stored WebAuthn/passkey credential for a user.
// Corresponds to the signer_passkey_credentials table.
type PasskeyCredential struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	CredentialID []byte     `json:"-"`
	PublicKey    []byte     `json:"-"`
	AAGUID       []byte     `json:"-"`
	SignCount    uint32     `json:"sign_count"`
	Transport    []string   `json:"transport,omitempty"`
	Name         string     `json:"name"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// WebAuthnSession holds gob-encoded go-webauthn SessionData for an in-flight
// ceremony. user_id is NULL for discoverable (usernameless) login sessions.
// Corresponds to the signer_webauthn_sessions table.
type WebAuthnSession struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id,omitempty"` // empty for discoverable sessions
	Data      []byte    `json:"-"`                 // gob-encoded webauthn.SessionData
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// RecoveryChallenge is a single-use, expiring nonce the user signs with their
// Nostr key to prove key possession during account recovery.
//
// The challenge is server-issued rather than client-supplied on purpose. The
// NIP-07 login path lets the client pick its own challenge, which is tolerable
// there because a replayed proof only re-establishes a session the holder could
// obtain anyway. Recovery resets a credential, so a captured signature must not
// be replayable: the nonce is minted here, bound to one account, expires quickly,
// and is consumed atomically on first use.
//
// ID is the challenge value itself -- there is no separate handle, so a caller
// cannot present a challenge it did not receive.
type RecoveryChallenge struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
}

// ErrChallengeNotFound is returned when a recovery challenge is unknown, already
// consumed, or expired. Deliberately one error for all three: distinguishing them
// would tell an attacker whether a guessed nonce ever existed.
var ErrChallengeNotFound = errors.New("recovery challenge not found, already used, or expired")

// LightningKey represents a linked LNURL-auth linking key for a user.
// The linking key is a secp256k1 pubkey (33 bytes, hex-encoded) derived
// deterministically by the wallet from the domain per LUD-04 §4.
type LightningKey struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	LinkingKey string     `json:"linking_key"` // 33-byte compressed secp256k1 pubkey hex
	Name       string     `json:"name,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// ConfirmedAt: when the owner confirmed, at a Lightning login, that the
	// account this key opens is theirs. Nil until then (every key linked
	// before 2026-10-16 starts unconfirmed).
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
}

// LightningChallenge is an in-flight LNURL-auth (LUD-04) login or link. It is
// stored, not held in a pod's memory, because the three steps of a login
// (challenge, wallet callback, status poll) each reach whichever replica the
// load balancer picks.
type LightningChallenge struct {
	K1          string // 32-byte hex challenge the wallet signs; primary key
	SessionID   string // what the browser polls with
	Status      string // "pending" until a valid wallet callback, then "authenticated"
	UserID      string // set when authenticated
	BoundUserID string // link challenges: the signed-in user the key is linked to
	IsLink      bool
	LinkingKey  string // login challenges: the wallet key that signed it, set when authenticated
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// ErrLightningChallengeNotFound: no such challenge, it expired, or it was
// already used (each step is single-use).
var ErrLightningChallengeNotFound = errors.New("lightning challenge not found, expired or already used")

// BunkerSecret represents a secret for bunker:// URI validation
type BunkerSecret struct {
	ID        string     `json:"id"`
	KeyPubkey string     `json:"key_pubkey"` // The signer key this secret is for
	Secret    string     `json:"-"`          // The secret value (never exposed in JSON)
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"` // When the secret was used (one-time use)
}

// FrostKey represents a FROST threshold signing key
// The group public key is what gets used as the Nostr identity (npub)
type FrostKey struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name,omitempty"`
	Pubkey             string    `json:"pubkey"`       // Group public key (hex) - the Nostr identity
	Threshold          int       `json:"threshold"`    // t in t-of-n
	TotalShares        int       `json:"total_shares"` // n in t-of-n
	GroupPublicKey     []byte    `json:"-"`            // Encoded group public key (for FROST operations)
	VerificationShares []byte    `json:"-"`            // Encoded verification shares (for verifying partial sigs)
	CreatedAt          time.Time `json:"created_at"`
	CreatedBy          string    `json:"created_by,omitempty"`
	OwnerID            string    `json:"owner_id,omitempty"` // User who owns this FROST key (for per-user encryption)
}

// FrostUserShare is the signer-side share of a 2-of-N user-cosigner FROST
// identity. Distinct from FrostShare (which is for signer-to-signer DKG).
// One row per Key with KeyType == KeyTypeFrostUser. See
// docs/frost-2-of-n-design.md §3.1 for the storage shape and §3.3 for the
// share derivation.
//
// EncryptedShare is the signer's share scalar encrypted via the user's
// Vault transit key. The signer cannot decrypt without the user's Vault
// token (live session), and the share alone is useless without the user
// device's share - that's the "We Cannot Comply" inversion.
//
// VerificationShare is public material used to verify a user device's
// partial signature before combining. Safe to store unencrypted.
//
// RotationGeneration increments on share refresh (privacy-architecture
// §3.7 + FROST design §6.3). Lets the signer detect stale shares.
type FrostUserShare struct {
	ID                 string    `json:"id"`
	KeyID              string    `json:"key_id"`              // FK to Key.ID
	OwnerID            string    `json:"owner_id"`            // User who owns this identity (denormalized from Key for fast lookup)
	ShareIndex         int       `json:"share_index"`         // Signer's participant index (usually 2 for 2-of-N)
	EncryptedShare     []byte    `json:"-"`                   // Signer's share scalar, Vault-encrypted
	VerificationShare  []byte    `json:"-"`                   // Public verification material for the signer's partial sigs
	Threshold          int       `json:"threshold"`           // t in t-of-n (2 in the v1 design)
	TotalShares        int       `json:"total_shares"`        // n in t-of-n (>= 2; grows when user adds devices)
	RotationGeneration int       `json:"rotation_generation"` // Increments on share refresh
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	// Recovery materials (docs/frost-2-of-n-design.md §6.4). Populated at
	// DKG finalize for keys created post-P3e-b; older rows have them NULL
	// and cannot be recovered without re-DKG.
	//
	// EncryptedUserShareAtDkg: g(UserIndex) at DKG time, encrypted under
	// the user's Vault transit key. The signer wrote it, the user reads
	// it back during recovery via the user's Vault token. Operator alone
	// cannot decrypt it (consistent with We-Cannot-Comply §1.1).
	//
	// UserVerificationShareHex: the user's final-share·G computed by
	// the user at DKG time and reported to the signer. Public. Used
	// during recovery to verify that the reconstructed share is the
	// same one the joint pubkey was anchored to.
	EncryptedUserShareAtDkg  []byte `json:"-"`
	UserVerificationShareHex string `json:"-"`
}

// FrostShare represents a single share of a FROST key
// Shares can be local (stored encrypted) or remote (held by another signer)
type FrostShare struct {
	ID              string    `json:"id"`
	FrostKeyID      string    `json:"frost_key_id"`
	ShareIndex      int       `json:"share_index"`                 // 1 to n
	EncryptedShare  []byte    `json:"-"`                           // Local share (encrypted with AES-256-GCM)
	HolderPubkey    string    `json:"holder_pubkey,omitempty"`     // Remote holder's Nostr pubkey
	HolderBunkerURI string    `json:"holder_bunker_uri,omitempty"` // Remote holder's bunker:// URI
	IsLocal         bool      `json:"is_local"`
	PublicShare     []byte    `json:"-"` // Public key share for this participant
	CreatedAt       time.Time `json:"created_at"`
}

// ErrCiphertextChanged is returned by RewrapKeyCiphertext when the key no longer
// holds the ciphertext the caller re-wrapped (another login or a password change
// got there first). Nothing was written.
var ErrCiphertextChanged = errors.New("key ciphertext changed since it was read")

// Storage interface for key and session management
type Storage interface {
	// Key management
	CreateKey(ctx context.Context, key *Key) error
	GetKey(ctx context.Context, id string) (*Key, error)
	GetKeyByPubkey(ctx context.Context, pubkey string) (*Key, error)
	GetKeyByName(ctx context.Context, name string) (*Key, error)
	ListKeys(ctx context.Context, ownerID string) ([]*Key, error) // Filter by owner for user isolation
	ListAllKeys(ctx context.Context) ([]*Key, error)              // Admin only - no owner filter
	UpdateKey(ctx context.Context, key *Key) error
	// UpdateKeyEncryption replaces a key's ciphertext outright and clears any
	// retained previous ciphertext. Use it when the wrapping secret itself changes
	// (password change, recovery): the old copy must not outlive the old secret.
	UpdateKeyEncryption(ctx context.Context, keyID, encryptedNsec, encryptionMethod string) error
	// RewrapKeyCiphertext swaps in newCiphertext only if the key still holds
	// expectedOld, and keeps expectedOld as the key's previous ciphertext in the
	// same write, so an unreadable replacement never costs the only readable copy.
	// Returns ErrCiphertextChanged if the stored ciphertext is no longer expectedOld.
	RewrapKeyCiphertext(ctx context.Context, keyID, expectedOld, newCiphertext, encryptionMethod string) error
	// GetKeyPrevCiphertext returns the ciphertext RewrapKeyCiphertext retained, or
	// "" if there is none.
	GetKeyPrevCiphertext(ctx context.Context, keyID string) (string, error)
	DeleteKey(ctx context.Context, id string) error

	// SetPrimaryKey makes keyID the owner's identity key and clears the flag
	// from every other key they own, atomically. UpdateKey deliberately does
	// not touch is_primary, so this is the only way it changes -- which keeps
	// a routine rename or relay edit from moving the account identity.
	SetPrimaryKey(ctx context.Context, ownerID, keyID string) error

	// Permission management
	SetPermission(ctx context.Context, perm *Permission) error
	// SetPermissionIfSlotFree stores perm like SetPermission, but only when no
	// other client holds a live grant in its slot; otherwise ErrSlotOccupied and
	// nothing is written. Lapsed grants of other clients are still displaced.
	// The check and the write are one atomic step (the one-live-grant-per-slot
	// index in SQL backends), so two concurrent callers cannot both win.
	SetPermissionIfSlotFree(ctx context.Context, perm *Permission) error
	GetPermission(ctx context.Context, keyID, userPubkey string) (*Permission, error)
	ListPermissions(ctx context.Context, keyID string) ([]*Permission, error)
	DeletePermission(ctx context.Context, keyID, userPubkey string) error
	UpdatePermissionLastUsed(ctx context.Context, keyID, userPubkey string) error
	UpdatePermissionName(ctx context.Context, keyID, userPubkey, customName string) error
	// RenewPermission moves a LIVE grant's expiry to expiresAt. It changes nothing
	// else: methods and allowed kinds stay exactly as approved. A grant that is
	// revoked, already expired, or has no expiry is refused with ErrPermissionExpired
	// (a lapsed grant needs a fresh approval, not a revival).
	RenewPermission(ctx context.Context, keyID, userPubkey string, expiresAt time.Time) error

	// Session management
	CreateSession(ctx context.Context, session *Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	GetSessionByClient(ctx context.Context, keyID, clientPubkey string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error
	CleanExpiredSessions(ctx context.Context) error

	// Policy management
	CreatePolicy(ctx context.Context, policy *Policy) error
	GetPolicy(ctx context.Context, id string) (*Policy, error)
	ListPolicies(ctx context.Context) ([]*Policy, error)
	DeletePolicy(ctx context.Context, id string) error
	IncrementRuleUsage(ctx context.Context, ruleID string) error

	// Token management
	CreateToken(ctx context.Context, token *Token) error
	GetToken(ctx context.Context, id string) (*Token, error)
	ListTokens(ctx context.Context, keyID string) ([]*Token, error)
	RedeemToken(ctx context.Context, tokenID, redeemerPubkey string) (*Token, error)
	DeleteToken(ctx context.Context, id string) error

	// Pending request management
	CreatePendingRequest(ctx context.Context, req *PendingRequest) error
	GetPendingRequest(ctx context.Context, id string) (*PendingRequest, error)
	ListPendingRequests(ctx context.Context, keyPubkey string) ([]*PendingRequest, error)
	DeletePendingRequest(ctx context.Context, id string) error
	CleanExpiredRequests(ctx context.Context) error

	// User management
	CreateUser(ctx context.Context, user *User) error
	GetUser(ctx context.Context, id string) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByPubkey(ctx context.Context, pubkey string) (*User, error)
	ListUsers(ctx context.Context) ([]*User, error)
	// UpdateUser writes every field except the password: a caller holding a user
	// read before a password change must not put the old one back.
	UpdateUser(ctx context.Context, user *User) error
	UpdatePassword(ctx context.Context, userID, hash string) error
	UpdateLastLogin(ctx context.Context, userID string, at time.Time) error
	// RecordSignOut notes that userID signed out everywhere just now, and SignOuts
	// returns when each user last did, if after since. Every replica reads them.
	RecordSignOut(ctx context.Context, userID string) error
	// RecordSessionsEnded notes that all sign-ins of userID were ended on purpose: signed
	// out everywhere, password changed, account recovered. Not when the last one is
	// merely gone, as RecordSignOut does: other apps end their sign-ins by this.
	RecordSessionsEnded(ctx context.Context, userID string) error
	// SessionsEnded tells when every sign-in of the person with this signing key last
	// ended (signed out everywhere, password changed, account deleted), zero if never
	// that we know, and when the account was deleted, zero unless it was and nobody here
	// holds the key now. Counted are the signing keys known to be the person's, and the
	// derived key by which the apps know an account without one.
	SessionsEnded(ctx context.Context, pubkey string) (at, deletedAt time.Time, err error)
	// ForgetEndedAccounts removes what is left of accounts deleted EndedAccountKept ago.
	ForgetEndedAccounts(ctx context.Context, now time.Time) (int, error)
	SignOuts(ctx context.Context, since time.Time) (map[string]time.Time, error)
	// DeleteUser deletes the account with all its keys, threshold keys included:
	// everything or, on an error, nothing. CheckDeleteUser tells whether it would
	// work, and changes nothing.
	DeleteUser(ctx context.Context, id string) error
	CheckDeleteUser(ctx context.Context, id string) error
	IncrementFailedLogins(ctx context.Context, userID string) error
	// ConsumeBackupCode removes one hashed backup code if it is still stored
	// and counts it used, touching no other column (a full UpdateUser here
	// could overwrite a lockout written concurrently). Returns false when the
	// code is not stored, e.g. a concurrent request already consumed it.
	ConsumeBackupCode(ctx context.Context, userID, hashedCode string) (bool, error)
	// UseMFAStep records that a TOTP code of this time step was accepted, touching no
	// other column. False when one of this step or a later one was accepted before.
	UseMFAStep(ctx context.Context, userID string, step int64) (bool, error)
	ResetFailedLogins(ctx context.Context, userID string) error
	LockUser(ctx context.Context, userID string, until time.Time) error
	UnlockUser(ctx context.Context, userID string) error

	// Platform user management (cross-service authorization)
	EnsurePlatformUser(ctx context.Context, pubkey string) error
	// RemovePlatformUser de-registers a pubkey from the platform users table.
	// Used to retire the HKDF-derived platform pubkey once a real signing key
	// has become the user's identity (Option A). Must not remove a pubkey that
	// still holds service access grants.
	RemovePlatformUser(ctx context.Context, pubkey string) error
	DeriveUserPubkey(ctx context.Context, userID string) (string, error)
	ListPlatformUsers(ctx context.Context, limit, offset int) ([]*PlatformUser, int, error)
	GetPlatformUserAccess(ctx context.Context, pubkey string) (*PlatformUser, error)
	GrantServiceAccess(ctx context.Context, pubkey, serviceSlug string) error
	RevokeServiceAccess(ctx context.Context, pubkey, serviceSlug string) error
	ListServices(ctx context.Context) ([]*Service, error)

	// User session management
	CreateUserSession(ctx context.Context, session *UserSession) error
	GetUserSession(ctx context.Context, id string) (*UserSession, error)
	ListUserSessions(ctx context.Context, userID string) ([]*UserSession, error)
	// GetLatestUserSessionWithVaultToken returns the most recently created
	// unexpired session for userID that has a non-empty VaultToken, or nil
	// if none exists.
	GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*UserSession, error)
	UpdateUserSessionActivity(ctx context.Context, id string) error
	// UpdateUserSessionVaultToken populates the Vault token on an existing
	// session after an async login completes. Called from the login handler's
	// background goroutine (unified-auth-design async login) — the login
	// response is issued before Vault userpass finishes, so the session starts
	// with an empty VaultToken and this method fills it in when Vault answers.
	UpdateUserSessionVaultToken(ctx context.Context, id, vaultToken string) error
	// SetUserSessionVaultLeaseEnd records when vaultToken's lease ends, and
	// MarkUserSessionVaultDead that it is dead, so later passes skip it. Both do
	// nothing if the session holds another token by now. A new token
	// (UpdateUserSessionVaultToken) clears both. The session itself lives on:
	// it may still sign through a "stay signed in" seal.
	SetUserSessionVaultLeaseEnd(ctx context.Context, id, vaultToken string, end time.Time) error
	MarkUserSessionVaultDead(ctx context.Context, id, vaultToken string) error
	DeleteUserSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	CleanExpiredUserSessions(ctx context.Context) error

	// Session seals ("stay signed in"). Listing methods return unexpired rows only.
	UpsertSessionSeal(ctx context.Context, seal *SessionSeal) error
	ListLiveSessionSeals(ctx context.Context) ([]*SessionSeal, error)
	ListSessionSealsBySession(ctx context.Context, sessionID string) ([]*SessionSeal, error)
	ListSessionSealsByUser(ctx context.Context, userID string) ([]*SessionSeal, error)
	UpdateSessionSealBlob(ctx context.Context, id string, sealed []byte) error
	DeleteSessionSealsBySession(ctx context.Context, sessionID string) (int, error)
	DeleteSessionSealsByUser(ctx context.Context, userID string) (int, error)
	DeleteExpiredSessionSeals(ctx context.Context) (int, error)
	// ExtendSessionSeals moves the expiry of a session's seals (sliding sessions).
	ExtendSessionSeals(ctx context.Context, sessionID string, expiresAt time.Time) (int, error)
	// ExtendUserSession moves a sign-in session's expiry (sliding sessions).
	// ErrSessionNotFound if it doesn't exist or has expired.
	ExtendUserSession(ctx context.Context, id string, expiresAt time.Time) error

	// App consent management for cross-subdomain SSO (unified-auth-design §5).
	// AppID is the nostrconnect client pubkey from the nostrconnect:// URI.
	// First-time connections require consent; subsequent ones auto-approve.
	RecordAppConsent(ctx context.Context, userID, appID, appName string) error
	HasAppConsent(ctx context.Context, userID, appID string) (bool, error)
	ListAppConsents(ctx context.Context, userID string) ([]*AppConsent, error)

	// Account-deletion objects that could not be deleted yet (e.g. a Vault
	// transit key the signer's policy may not delete). Recorded by user ID so
	// a periodic sweep can finish them; cleared once deleted.
	RecordRetainedDeletion(ctx context.Context, userID, object, reason string) error
	ListRetainedDeletions(ctx context.Context) ([]*RetainedDeletion, error)
	ClearRetainedDeletion(ctx context.Context, userID, object string) error
	RevokeAppConsent(ctx context.Context, userID, appID string) error
	RevokeAllAppConsents(ctx context.Context, userID string) error

	// Bunker secret management
	CreateBunkerSecret(ctx context.Context, secret *BunkerSecret) error
	ValidateBunkerSecret(ctx context.Context, keyPubkey, secret string) (*BunkerSecret, error)
	DeleteBunkerSecret(ctx context.Context, id string) error
	// DeleteUnusedBunkerSecrets ends every connect link of a key not used yet.
	DeleteUnusedBunkerSecrets(ctx context.Context, keyPubkey string) error
	CleanExpiredBunkerSecrets(ctx context.Context) error
	// CapUnusedBunkerSecrets shortens every unused secret to at most maxAge
	// from its creation, and reports how many it shortened.
	CapUnusedBunkerSecrets(ctx context.Context, maxAge time.Duration) (int64, error)

	// Settings management (for signer identity, etc.)
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error

	// FROST key management
	CreateFrostKey(ctx context.Context, key *FrostKey) error
	GetFrostKey(ctx context.Context, id string) (*FrostKey, error)
	GetFrostKeyByPubkey(ctx context.Context, pubkey string) (*FrostKey, error)
	ListFrostKeys(ctx context.Context) ([]*FrostKey, error)
	ListFrostKeysByOwner(ctx context.Context, ownerID string) ([]*FrostKey, error)
	DeleteFrostKey(ctx context.Context, id string) error

	// FROST share management
	CreateFrostShare(ctx context.Context, share *FrostShare) error
	GetFrostShare(ctx context.Context, id string) (*FrostShare, error)
	GetFrostShareByKeyAndIndex(ctx context.Context, keyID string, index int) (*FrostShare, error)
	ListFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error)
	ListLocalFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error)
	DeleteFrostShare(ctx context.Context, id string) error

	// FROST 2-of-N user-cosigner share management (docs/frost-2-of-n-design.md).
	// One signer-held share per FROST-user Key; UpdateFrostUserShare is used
	// for share refresh / rotation.
	CreateFrostUserShare(ctx context.Context, share *FrostUserShare) error
	GetFrostUserShare(ctx context.Context, id string) (*FrostUserShare, error)
	GetFrostUserShareByKeyID(ctx context.Context, keyID string) (*FrostUserShare, error)
	ListFrostUserSharesByOwner(ctx context.Context, ownerID string) ([]*FrostUserShare, error)
	UpdateFrostUserShare(ctx context.Context, share *FrostUserShare) error
	DeleteFrostUserShare(ctx context.Context, id string) error
	// CompleteFrostMigration converts a local key to frost-user in ONE
	// transaction: it stores the signer share, flips key_type to frost-user
	// and wipes encrypted_nsec and any retained previous ciphertext. It acts
	// only while the key is still local and has no share; otherwise nothing
	// changes and it returns ErrFrostMigrationConflict (ErrKeyNotFound if the
	// key is gone). Any other failure also leaves nothing written.
	CompleteFrostMigration(ctx context.Context, share *FrostUserShare) error

	// Passkey (WebAuthn) credential management
	CreatePasskeyCredential(ctx context.Context, cred *PasskeyCredential) error
	GetPasskeyCredentialByCredentialID(ctx context.Context, credentialID []byte) (*PasskeyCredential, error)
	ListPasskeyCredentials(ctx context.Context, userID string) ([]*PasskeyCredential, error)
	UpdatePasskeyCredentialUsage(ctx context.Context, credentialID []byte, signCount uint32) error
	DeletePasskeyCredential(ctx context.Context, id string) error

	// WebAuthn session management (short-lived ceremony state)
	CreateWebAuthnSession(ctx context.Context, session *WebAuthnSession) error
	GetWebAuthnSession(ctx context.Context, id string) (*WebAuthnSession, error)
	DeleteWebAuthnSession(ctx context.Context, id string) error

	// Account-recovery challenges (nsec proof-of-possession).
	// ConsumeRecoveryChallenge MUST be atomic: it marks the challenge used and
	// returns it only if it was unused and unexpired, so two concurrent attempts
	// on one challenge cannot both succeed.
	CreateRecoveryChallenge(ctx context.Context, challenge *RecoveryChallenge) error
	ConsumeRecoveryChallenge(ctx context.Context, id string) (*RecoveryChallenge, error)
	DeleteExpiredRecoveryChallenges(ctx context.Context) (int, error)

	// Lightning key management (LNURL-auth LUD-04)
	CreateLightningKey(ctx context.Context, key *LightningKey) error
	GetLightningKeyByLinkingKey(ctx context.Context, linkingKey string) (*LightningKey, error)
	ListLightningKeys(ctx context.Context, userID string) ([]*LightningKey, error)
	UpdateLightningKeyLastUsed(ctx context.Context, id string) error
	DeleteLightningKey(ctx context.Context, id string) error
	ConfirmLightningKey(ctx context.Context, id string) error

	// LNURL-auth challenges, shared by every replica. Get* return only
	// unexpired challenges. AuthenticateLightningChallenge moves a pending
	// challenge to authenticated exactly once; ConsumeLightningChallenge
	// removes an authenticated one exactly once and returns its user. Both
	// return ErrLightningChallengeNotFound when the step was already taken
	// or the challenge expired.
	CreateLightningChallenge(ctx context.Context, c *LightningChallenge) error
	GetLightningChallenge(ctx context.Context, k1 string) (*LightningChallenge, error)
	GetLightningChallengeBySession(ctx context.Context, sessionID string) (*LightningChallenge, error)
	AuthenticateLightningChallenge(ctx context.Context, k1, userID, linkingKey string) error
	ConsumeLightningChallenge(ctx context.Context, sessionID string) (userID string, err error)
	CleanExpiredLightningChallenges(ctx context.Context) error

	// Lifecycle
	Close() error
}

// New creates a new storage backend based on configuration
func New(cfg config.StorageConfig) (Storage, error) {
	switch cfg.Type {
	case "memory", "":
		slog.Info("using in-memory storage (data will not persist across restarts)")
		return NewMemoryStorage(), nil
	case "postgres":
		if cfg.DSN == "" {
			return nil, fmt.Errorf("postgres storage requires DSN (DATABASE_URL)")
		}
		slog.Info("using PostgreSQL storage")
		return NewPostgresStorage(cfg.DSN)
	case "sqlite":
		path := cfg.DSN
		if path == "" {
			path = "cloistr-signer.db"
		}
		slog.Info("using SQLite storage", "file", path)
		return NewSQLiteStorage(path)
	default:
		return nil, fmt.Errorf("unknown storage type: %s", cfg.Type)
	}
}

// MemoryStorage is an in-memory implementation for development/testing
type MemoryStorage struct {
	mu                 sync.RWMutex
	mfaSteps           map[string]int64 // user ID -> time step of the last accepted TOTP code
	sessionsEnded      map[string]time.Time // user ID -> see RecordSessionsEnded
	endedAccounts      map[string]time.Time // signing key -> when its account was deleted
	keys               map[string]*Key
	keysByPubkey       map[string]*Key
	keysByName         map[string]*Key
	keyPrevCiphertext  map[string]string                 // key ID -> ciphertext retained by RewrapKeyCiphertext
	permissions        map[string]map[string]*Permission // keyID -> userPubkey -> Permission
	sessions           map[string]*Session
	policies           map[string]*Policy
	policyRules        map[string]*PolicyRule // ruleID -> PolicyRule
	tokens             map[string]*Token
	tokensByKey        map[string]map[string]*Token // keyID -> tokenID -> Token
	pendingRequests    map[string]*PendingRequest
	users              map[string]*User
	usersByUsername    map[string]*User
	retainedDeletions  map[string]*RetainedDeletion // key: userID + "|" + object
	usersByEmail       map[string]*User
	userSessions       map[string]*UserSession
	userSessionsByUser map[string]map[string]*UserSession // userID -> sessionID -> UserSession
	sessionSeals       map[string]*SessionSeal            // id -> SessionSeal
	bunkerSecrets      map[string]*BunkerSecret           // secret value -> BunkerSecret
	signOuts           map[string]time.Time               // user ID -> last signed out everywhere
	settings           map[string]string                  // key -> value
	// FROST threshold signing
	frostKeys           map[string]*FrostKey           // id -> FrostKey
	frostKeysByPubkey   map[string]*FrostKey           // pubkey -> FrostKey
	frostShares         map[string]*FrostShare         // id -> FrostShare
	frostSharesByKey    map[string]map[int]*FrostShare // keyID -> index -> FrostShare
	frostUserShares     map[string]*FrostUserShare     // id -> FrostUserShare
	frostUserShareByKey map[string]*FrostUserShare     // key_id -> FrostUserShare (one signer-held share per key)
	// App consents for cross-subdomain SSO (unified-auth-design §5)
	appConsents map[string]map[string]*AppConsent // userID -> appID -> AppConsent

	// WebAuthn / passkey storage
	passkeyCredentials   map[string]*PasskeyCredential   // id -> cred
	passkeyCredsByCredID map[string]*PasskeyCredential   // base64(credentialID) -> cred
	passkeyCredsByUser   map[string][]*PasskeyCredential // userID -> []cred
	webauthnSessions     map[string]*WebAuthnSession     // id -> session
	recoveryChallenges   map[string]*RecoveryChallenge   // challenge -> record

	// Lightning key storage (LNURL-auth LUD-04)
	lightningKeys             map[string]*LightningKey // id -> key
	lightningKeysByLinkingKey map[string]*LightningKey // linkingKey -> key

	lightningChallenges map[string]*LightningChallenge // k1 -> challenge
}

// NewMemoryStorage creates a new in-memory storage
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{
		keys:                make(map[string]*Key),
		keysByPubkey:        make(map[string]*Key),
		keysByName:          make(map[string]*Key),
		permissions:         make(map[string]map[string]*Permission),
		sessions:            make(map[string]*Session),
		policies:            make(map[string]*Policy),
		policyRules:         make(map[string]*PolicyRule),
		tokens:              make(map[string]*Token),
		tokensByKey:         make(map[string]map[string]*Token),
		pendingRequests:     make(map[string]*PendingRequest),
		users:               make(map[string]*User),
		usersByUsername:     make(map[string]*User),
		usersByEmail:        make(map[string]*User),
		userSessions:        make(map[string]*UserSession),
		userSessionsByUser:  make(map[string]map[string]*UserSession),
		sessionSeals:        make(map[string]*SessionSeal),
		bunkerSecrets:       make(map[string]*BunkerSecret),
		signOuts:            make(map[string]time.Time),
		settings:            make(map[string]string),
		frostKeys:           make(map[string]*FrostKey),
		frostKeysByPubkey:   make(map[string]*FrostKey),
		frostShares:         make(map[string]*FrostShare),
		frostSharesByKey:    make(map[string]map[int]*FrostShare),
		frostUserShares:     make(map[string]*FrostUserShare),
		frostUserShareByKey: make(map[string]*FrostUserShare),
		appConsents:         make(map[string]map[string]*AppConsent),

		passkeyCredentials:   make(map[string]*PasskeyCredential),
		passkeyCredsByCredID: make(map[string]*PasskeyCredential),
		passkeyCredsByUser:   make(map[string][]*PasskeyCredential),
		webauthnSessions:     make(map[string]*WebAuthnSession),
		recoveryChallenges:   make(map[string]*RecoveryChallenge),

		lightningKeys:             make(map[string]*LightningKey),
		lightningKeysByLinkingKey: make(map[string]*LightningKey),
	}
}

// cloneKey returns a copy of k that shares no mutable memory with it.
// MemoryStorage keeps its own copies and hands out copies, as the SQL
// backends do: a caller reading a key must never see it change under it
// when another request rewraps or updates the stored row.
func cloneKey(k *Key) *Key {
	c := *k
	if k.Relays != nil {
		c.Relays = append([]string(nil), k.Relays...)
	}
	return &c
}

// putKey stores k (already a private copy) under all three indexes.
func (m *MemoryStorage) putKey(k *Key) {
	m.keys[k.ID] = k
	m.keysByPubkey[k.Pubkey] = k
	if k.Name != "" {
		m.keysByName[k.Name] = k
	}
}

func (m *MemoryStorage) CreateKey(ctx context.Context, key *Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.keys[key.ID]; exists {
		return ErrKeyExists
	}
	if _, exists := m.keysByPubkey[key.Pubkey]; exists {
		return ErrKeyExists
	}

	m.putKey(cloneKey(key))
	return nil
}

func (m *MemoryStorage) GetKey(ctx context.Context, id string) (*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, exists := m.keys[id]
	if !exists {
		return nil, ErrKeyNotFound
	}
	return cloneKey(key), nil
}

func (m *MemoryStorage) GetKeyByPubkey(ctx context.Context, pubkey string) (*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, exists := m.keysByPubkey[pubkey]
	if !exists {
		return nil, ErrKeyNotFound
	}
	return cloneKey(key), nil
}

func (m *MemoryStorage) GetKeyByName(ctx context.Context, name string) (*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, exists := m.keysByName[name]
	if !exists {
		return nil, ErrKeyNotFound
	}
	return cloneKey(key), nil
}

func (m *MemoryStorage) ListKeys(ctx context.Context, ownerID string) ([]*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]*Key, 0)
	for _, key := range m.keys {
		if key.OwnerID == ownerID {
			keys = append(keys, cloneKey(key))
		}
	}
	return keys, nil
}

func (m *MemoryStorage) ListAllKeys(ctx context.Context) ([]*Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]*Key, 0, len(m.keys))
	for _, key := range m.keys {
		keys = append(keys, cloneKey(key))
	}
	return keys, nil
}

func (m *MemoryStorage) UpdateKey(ctx context.Context, key *Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.keys[key.ID]
	if !exists {
		return ErrKeyNotFound
	}

	// Write exactly the columns the SQL backends' UPDATE writes, and nothing
	// else. Storing the whole struct here once hid a production bug: a caller
	// that cleared EncryptedNsec through UpdateKey passed every memory-backed
	// test while Postgres kept the ciphertext. Pubkey, the secret, the owner,
	// IsPrimary, SingleGrant and the created_* fields each have their own call
	// or are set at creation only; RelayMode has no column at all.
	stored := cloneKey(existing)
	stored.Name = key.Name
	stored.RequireApproval = key.RequireApproval
	stored.DisposableMode = key.DisposableMode
	stored.CoverTraffic = key.CoverTraffic
	stored.TorEgress = key.TorEgress
	stored.Relays = append([]string(nil), key.Relays...)
	if key.Relays == nil {
		stored.Relays = nil
	}
	stored.KeyType = key.KeyType
	stored.BunkerURI = key.BunkerURI
	stored.UpstreamPubkey = key.UpstreamPubkey

	if existing.Name != stored.Name && existing.Name != "" {
		delete(m.keysByName, existing.Name)
	}
	m.putKey(stored)
	return nil
}

func (m *MemoryStorage) UpdateKeyEncryption(ctx context.Context, keyID, encryptedNsec, encryptionMethod string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.keys[keyID]
	if !exists {
		return ErrKeyNotFound
	}

	key := cloneKey(existing)
	key.EncryptedNsec = encryptedNsec
	key.EncryptionMethod = encryptionMethod
	m.putKey(key)
	delete(m.keyPrevCiphertext, keyID)
	return nil
}

func (m *MemoryStorage) RewrapKeyCiphertext(ctx context.Context, keyID, expectedOld, newCiphertext, encryptionMethod string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.keys[keyID]
	if !exists {
		return ErrKeyNotFound
	}
	if existing.EncryptedNsec != expectedOld {
		return ErrCiphertextChanged
	}
	if m.keyPrevCiphertext == nil {
		m.keyPrevCiphertext = make(map[string]string)
	}
	m.keyPrevCiphertext[keyID] = expectedOld
	key := cloneKey(existing)
	key.EncryptedNsec = newCiphertext
	key.EncryptionMethod = encryptionMethod
	m.putKey(key) // a new struct: copies already handed out never change
	return nil
}

func (m *MemoryStorage) GetKeyPrevCiphertext(ctx context.Context, keyID string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, exists := m.keys[keyID]; !exists {
		return "", ErrKeyNotFound
	}
	return m.keyPrevCiphertext[keyID], nil
}

func (m *MemoryStorage) DeleteKey(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteKeyLocked(id)
}

func (m *MemoryStorage) deleteKeyLocked(id string) error {
	key, exists := m.keys[id]
	if !exists {
		return ErrKeyNotFound
	}

	delete(m.keys, id)
	delete(m.keysByPubkey, key.Pubkey)
	delete(m.keyPrevCiphertext, id)
	if key.Name != "" {
		delete(m.keysByName, key.Name)
	}
	delete(m.permissions, id)
	m.dropSessionSealsLocked(func(sl *SessionSeal) bool { return sl.KeyID == id })
	return nil
}

// SetPrimaryKey makes keyID the owner's identity key, clearing the flag from
// their other keys. The SQL backends get atomicity from a transaction; here the
// write lock provides it.
func (m *MemoryStorage) SetPrimaryKey(ctx context.Context, ownerID, keyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	target, exists := m.keys[keyID]
	if !exists || target.OwnerID != ownerID {
		return ErrKeyNotFound
	}
	for _, k := range m.keys {
		if k.OwnerID == ownerID && k.IsPrimary != (k.ID == keyID) {
			c := cloneKey(k)
			c.IsPrimary = k.ID == keyID
			m.putKey(c)
		}
	}
	return nil
}

func (m *MemoryStorage) SetPermission(ctx context.Context, perm *Permission) error {
	return m.setPermission(perm, true)
}

func (m *MemoryStorage) SetPermissionIfSlotFree(ctx context.Context, perm *Permission) error {
	return m.setPermission(perm, false)
}

func (m *MemoryStorage) setPermission(perm *Permission, displaceLive bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// KeyID is the full pubkey, so check keysByPubkey
	key, exists := m.keysByPubkey[perm.KeyID]
	if !exists {
		return ErrKeyNotFound
	}

	if perm.Slot == "" {
		perm.Slot = SlotDefault
	}
	if err := ValidateSlot(perm.Slot); err != nil {
		return err
	}

	// Set CreatedAt if not already set
	if perm.CreatedAt.IsZero() {
		perm.CreatedAt = time.Now()
	}

	if m.permissions[perm.KeyID] == nil {
		m.permissions[perm.KeyID] = make(map[string]*Permission)
	}

	now := time.Now()
	if !key.SingleGrant {
		// A user key: one grant per app, side by side. Nothing is displaced.
		defaultSlidingExpiry(perm, now)
		m.permissions[perm.KeyID][perm.UserPubkey] = perm
		return nil
	}

	// Displace all other active grants on this key in the SAME slot.
	if !displaceLive {
		for pubkey, existing := range m.permissions[perm.KeyID] {
			lapsed := existing.ExpiresAt != nil && !existing.ExpiresAt.After(now)
			if pubkey != perm.UserPubkey && existing.RevokedAt == nil && existing.Slot == perm.Slot && !lapsed {
				return ErrSlotOccupied
			}
		}
	}
	for pubkey, existing := range m.permissions[perm.KeyID] {
		if pubkey != perm.UserPubkey && existing.RevokedAt == nil && existing.Slot == perm.Slot {
			existing.RevokedAt = &now
			existing.RevokedBy = perm.UserPubkey
		}
	}

	m.permissions[perm.KeyID][perm.UserPubkey] = perm
	return nil
}

func (m *MemoryStorage) GetPermission(ctx context.Context, keyID, userPubkey string) (*Permission, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	perms, exists := m.permissions[keyID]
	if !exists {
		return nil, ErrNotAuthorized
	}

	perm, exists := perms[userPubkey]
	if !exists {
		return nil, ErrNotAuthorized
	}

	if perm.RevokedAt != nil {
		return nil, ErrPermissionExpired
	}

	if perm.ExpiresAt != nil && time.Now().After(*perm.ExpiresAt) {
		return nil, ErrPermissionExpired
	}

	return perm, nil
}

func (m *MemoryStorage) ListPermissions(ctx context.Context, keyID string) ([]*Permission, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	perms, exists := m.permissions[keyID]
	if !exists {
		return []*Permission{}, nil
	}

	result := make([]*Permission, 0, len(perms))
	for _, perm := range perms {
		if perm.RevokedAt == nil {
			result = append(result, perm)
		}
	}
	return result, nil
}

func (m *MemoryStorage) DeletePermission(ctx context.Context, keyID, userPubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	perms, exists := m.permissions[keyID]
	if !exists {
		return nil
	}

	delete(perms, userPubkey)
	return nil
}

func (m *MemoryStorage) UpdatePermissionLastUsed(ctx context.Context, keyID, userPubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	perms, exists := m.permissions[keyID]
	if !exists {
		return nil
	}

	perm, exists := perms[userPubkey]
	if !exists {
		return nil
	}

	now := time.Now()
	perm.LastUsedAt = &now
	if perm.RevokedAt == nil && slideDue(perm.SlidingExpiry, perm.ExpiresAt, now) {
		expires := now.Add(SlidingGrantTTL)
		perm.ExpiresAt = &expires
	}
	return nil
}

func (m *MemoryStorage) RenewPermission(ctx context.Context, keyID, userPubkey string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	perm, ok := m.permissions[keyID][userPubkey]
	if !ok || perm.RevokedAt != nil || perm.ExpiresAt == nil || !time.Now().Before(*perm.ExpiresAt) {
		return ErrPermissionExpired
	}
	t := expiresAt
	perm.ExpiresAt = &t
	return nil
}

func (m *MemoryStorage) UpdatePermissionName(ctx context.Context, keyID, userPubkey, customName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	perms, exists := m.permissions[keyID]
	if !exists {
		return ErrKeyNotFound
	}

	perm, exists := perms[userPubkey]
	if !exists {
		return ErrKeyNotFound
	}

	perm.CustomName = customName
	return nil
}

func (m *MemoryStorage) CreateSession(ctx context.Context, session *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sessions[session.ID] = session
	return nil
}

func (m *MemoryStorage) GetSession(ctx context.Context, id string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	session, exists := m.sessions[id]
	if !exists {
		return nil, ErrSessionNotFound
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionNotFound
	}

	return session, nil
}

func (m *MemoryStorage) GetSessionByClient(ctx context.Context, keyID, clientPubkey string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, session := range m.sessions {
		if session.KeyID == keyID && session.ClientPubkey == clientPubkey {
			if time.Now().After(session.ExpiresAt) {
				continue
			}
			return session, nil
		}
	}
	return nil, ErrSessionNotFound
}

func (m *MemoryStorage) DeleteSession(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.sessions, id)
	return nil
}

func (m *MemoryStorage) CleanExpiredSessions(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for id, session := range m.sessions {
		if now.After(session.ExpiresAt) {
			delete(m.sessions, id)
		}
	}
	return nil
}

// Policy management

func (m *MemoryStorage) CreatePolicy(ctx context.Context, policy *Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.policies[policy.ID] = policy
	for _, rule := range policy.Rules {
		m.policyRules[rule.ID] = rule
	}
	return nil
}

func (m *MemoryStorage) GetPolicy(ctx context.Context, id string) (*Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	policy, exists := m.policies[id]
	if !exists {
		return nil, ErrPolicyNotFound
	}

	if policy.ExpiresAt != nil && time.Now().After(*policy.ExpiresAt) {
		return nil, ErrPolicyNotFound
	}

	return policy, nil
}

func (m *MemoryStorage) ListPolicies(ctx context.Context) ([]*Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	policies := make([]*Policy, 0, len(m.policies))
	now := time.Now()
	for _, policy := range m.policies {
		if policy.ExpiresAt == nil || now.Before(*policy.ExpiresAt) {
			policies = append(policies, policy)
		}
	}
	return policies, nil
}

func (m *MemoryStorage) DeletePolicy(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	policy, exists := m.policies[id]
	if !exists {
		return ErrPolicyNotFound
	}

	// Delete associated rules
	for _, rule := range policy.Rules {
		delete(m.policyRules, rule.ID)
	}
	delete(m.policies, id)
	return nil
}

func (m *MemoryStorage) IncrementRuleUsage(ctx context.Context, ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rule, exists := m.policyRules[ruleID]
	if !exists {
		return ErrPolicyNotFound
	}

	rule.CurrentUsage++
	return nil
}

// Token management

func (m *MemoryStorage) CreateToken(ctx context.Context, token *Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.tokens[token.ID] = token
	if m.tokensByKey[token.KeyID] == nil {
		m.tokensByKey[token.KeyID] = make(map[string]*Token)
	}
	m.tokensByKey[token.KeyID][token.ID] = token
	return nil
}

func (m *MemoryStorage) GetToken(ctx context.Context, id string) (*Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	token, exists := m.tokens[id]
	if !exists {
		return nil, ErrTokenNotFound
	}
	return token, nil
}

func (m *MemoryStorage) ListTokens(ctx context.Context, keyID string) ([]*Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keyTokens, exists := m.tokensByKey[keyID]
	if !exists {
		return []*Token{}, nil
	}

	tokens := make([]*Token, 0, len(keyTokens))
	for _, token := range keyTokens {
		tokens = append(tokens, token)
	}
	return tokens, nil
}

func (m *MemoryStorage) RedeemToken(ctx context.Context, tokenID, redeemerPubkey string) (*Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	token, exists := m.tokens[tokenID]
	if !exists {
		return nil, ErrTokenNotFound
	}

	if token.RedeemedAt != nil {
		return nil, ErrTokenRedeemed
	}

	if token.ExpiresAt != nil && time.Now().After(*token.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	now := time.Now()
	token.RedeemedAt = &now
	token.RedeemedBy = redeemerPubkey
	return token, nil
}

func (m *MemoryStorage) DeleteToken(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	token, exists := m.tokens[id]
	if !exists {
		return ErrTokenNotFound
	}

	delete(m.tokens, id)
	if keyTokens, exists := m.tokensByKey[token.KeyID]; exists {
		delete(keyTokens, id)
	}
	return nil
}

// Pending request management

func (m *MemoryStorage) CreatePendingRequest(ctx context.Context, req *PendingRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.pendingRequests[req.ID] = req
	return nil
}

func (m *MemoryStorage) GetPendingRequest(ctx context.Context, id string) (*PendingRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	req, exists := m.pendingRequests[id]
	if !exists {
		return nil, ErrRequestNotFound
	}

	if time.Now().After(req.ExpiresAt) {
		return nil, ErrRequestExpired
	}

	return req, nil
}

func (m *MemoryStorage) ListPendingRequests(ctx context.Context, keyPubkey string) ([]*PendingRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	requests := make([]*PendingRequest, 0)
	now := time.Now()
	for _, req := range m.pendingRequests {
		if req.KeyPubkey == keyPubkey && now.Before(req.ExpiresAt) {
			requests = append(requests, req)
		}
	}
	return requests, nil
}

func (m *MemoryStorage) DeletePendingRequest(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.pendingRequests, id)
	return nil
}

func (m *MemoryStorage) CleanExpiredRequests(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for id, req := range m.pendingRequests {
		if now.After(req.ExpiresAt) {
			delete(m.pendingRequests, id)
		}
	}
	return nil
}

// User management

// cloneUser returns an independent copy of u. MemoryStorage must never hand a
// caller a pointer into its own maps, and must never adopt a caller's pointer
// into them: the mutators below (ResetFailedLogins, LockUser, ...) write to the
// stored struct while holding m.mu, but a caller holding the same pointer reads
// it without the lock, which is a genuine data race.
//
// The concrete failure this fixes: handleUserLogin fires ResetFailedLogins in a
// goroutine and then snapshots the user (`reconcileUser := *user`) on the
// handler goroutine. With a shared pointer those are a concurrent write and
// read of the same User, and `go test -race` fails TestIntegration_UserIsolation.
//
// Reference fields are cloned too, so a caller appending to BackupCodes (the MFA
// backup-code path does exactly that) cannot reach into stored state.
func cloneUser(u *User) *User {
	if u == nil {
		return nil
	}
	c := *u
	if u.BackupCodes != nil {
		c.BackupCodes = append([]string(nil), u.BackupCodes...)
	}
	if u.LockedUntil != nil {
		t := *u.LockedUntil
		c.LockedUntil = &t
	}
	if u.LastLoginAt != nil {
		t := *u.LastLoginAt
		c.LastLoginAt = &t
	}
	return &c
}

func (m *MemoryStorage) CreateUser(ctx context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.users[user.ID]; exists {
		return ErrUserExists
	}
	if _, exists := m.usersByUsername[user.Username]; exists {
		return ErrUserExists
	}
	if user.Email != "" {
		if _, exists := m.usersByEmail[user.Email]; exists {
			return ErrUserExists
		}
	}

	stored := cloneUser(user)
	m.users[stored.ID] = stored
	m.usersByUsername[stored.Username] = stored
	if stored.Email != "" {
		m.usersByEmail[stored.Email] = stored
	}
	return nil
}

func (m *MemoryStorage) GetUser(ctx context.Context, id string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, exists := m.users[id]
	if !exists {
		return nil, ErrUserNotFound
	}
	return cloneUser(user), nil
}

func (m *MemoryStorage) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, exists := m.usersByUsername[username]
	if !exists {
		return nil, ErrUserNotFound
	}
	return cloneUser(user), nil
}

func (m *MemoryStorage) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, exists := m.usersByEmail[email]
	if !exists {
		return nil, ErrUserNotFound
	}
	return cloneUser(user), nil
}

func (m *MemoryStorage) GetUserByPubkey(ctx context.Context, pubkey string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, user := range m.users {
		if user.Pubkey == pubkey {
			return cloneUser(user), nil
		}
	}
	return nil, ErrUserNotFound
}

func (m *MemoryStorage) ListUsers(ctx context.Context) ([]*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	users := make([]*User, 0, len(m.users))
	for _, user := range m.users {
		users = append(users, cloneUser(user))
	}
	return users, nil
}

func (m *MemoryStorage) UpdateUser(ctx context.Context, user *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.users[user.ID]
	if !exists {
		return ErrUserNotFound
	}

	user.UpdatedAt = time.Now()
	stored := cloneUser(user)
	stored.PasswordHash = existing.PasswordHash

	// Re-point every index at the new stored copy. The by-username/by-email maps
	// have to be rewritten even when the value is unchanged: they previously kept
	// the pointer from the last write, so a rename-less update left them serving
	// a stale struct.
	if existing.Username != stored.Username {
		delete(m.usersByUsername, existing.Username)
	}
	m.usersByUsername[stored.Username] = stored

	if existing.Email != stored.Email && existing.Email != "" {
		delete(m.usersByEmail, existing.Email)
	}
	if stored.Email != "" {
		m.usersByEmail[stored.Email] = stored
	}

	m.users[stored.ID] = stored
	return nil
}

func (m *MemoryStorage) CheckDeleteUser(ctx context.Context, id string) error { return nil }

func (m *MemoryStorage) DeleteUser(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[id]
	if !exists {
		return ErrUserNotFound
	}

	gone := map[string]bool{} // ids and pubkeys of the keys
	if m.endedAccounts == nil {
		m.endedAccounts = map[string]time.Time{}
	}
	derived, err := m.DeriveUserPubkey(ctx, id)
	if err != nil {
		return err
	}
	m.endedAccounts[derived] = time.Now()
	for _, k := range m.frostKeys {
		if k.OwnerID == id {
			gone[k.ID], gone[k.Pubkey] = true, true
			if frostKeyProven(k) {
				m.endedAccounts[k.Pubkey] = time.Now()
			}
			_ = m.deleteFrostKeyLocked(k.ID)
		}
	}
	for _, k := range m.keys {
		if k.OwnerID == id {
			gone[k.ID], gone[k.Pubkey] = true, true
			m.endedAccounts[k.Pubkey] = time.Now()
			_ = m.deleteKeyLocked(k.ID)
		}
	}
	maps.DeleteFunc(m.sessions, func(_ string, s *Session) bool { return gone[s.KeyID] })
	maps.DeleteFunc(m.bunkerSecrets, func(_ string, s *BunkerSecret) bool { return gone[s.KeyPubkey] })
	maps.DeleteFunc(m.pendingRequests, func(_ string, r *PendingRequest) bool { return gone[r.KeyPubkey] })
	maps.DeleteFunc(m.tokens, func(_ string, k *Token) bool { return gone[k.KeyID] })
	for k := range gone {
		delete(m.permissions, k)
	}
	delete(m.settings, RecoveryOptOutPrefix+id)
	delete(m.users, id)
	delete(m.usersByUsername, user.Username)
	if user.Email != "" {
		delete(m.usersByEmail, user.Email)
	}

	// Delete user sessions
	if sessions, exists := m.userSessionsByUser[id]; exists {
		for sessionID := range sessions {
			delete(m.userSessions, sessionID)
		}
		delete(m.userSessionsByUser, id)
	}
	m.dropSessionSealsLocked(func(sl *SessionSeal) bool { return sl.UserID == id })

	return nil
}

func (m *MemoryStorage) UseMFAStep(_ context.Context, userID string, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[userID]; !exists {
		return false, ErrUserNotFound
	}
	if step <= m.mfaSteps[userID] {
		return false, nil
	}
	if m.mfaSteps == nil {
		m.mfaSteps = make(map[string]int64)
	}
	m.mfaSteps[userID] = step
	return true, nil
}

func (m *MemoryStorage) ConsumeBackupCode(ctx context.Context, userID, hashedCode string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return false, ErrUserNotFound
	}
	for i, c := range user.BackupCodes {
		if c == hashedCode {
			user.BackupCodes = append(user.BackupCodes[:i:i], user.BackupCodes[i+1:]...)
			user.BackupCodesUsed++
			user.UpdatedAt = time.Now()
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryStorage) IncrementFailedLogins(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}

	user.FailedLoginAttempts++
	user.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStorage) UpdatePassword(ctx context.Context, userID, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}
	user.PasswordHash = hash
	user.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStorage) UpdateLastLogin(ctx context.Context, userID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}
	user.LastLoginAt = &at
	return nil
}

func (m *MemoryStorage) RecordSignOut(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[userID] == nil {
		return ErrUserNotFound
	}
	m.signOuts[userID] = time.Now()
	return nil
}

func (m *MemoryStorage) RecordSessionsEnded(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[userID] == nil {
		return ErrUserNotFound
	}
	if m.sessionsEnded == nil {
		m.sessionsEnded = map[string]time.Time{}
	}
	m.sessionsEnded[userID] = time.Now()
	return nil
}

func (m *MemoryStorage) SessionsEnded(ctx context.Context, pubkey string) (at, deletedAt time.Time, err error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	owners := map[string]bool{}
	for _, k := range m.keys {
		owners[k.OwnerID] = owners[k.OwnerID] || k.Pubkey == pubkey
	}
	for _, k := range m.frostKeys {
		owners[k.OwnerID] = owners[k.OwnerID] || k.Pubkey == pubkey && frostKeyProven(k)
	}
	current := false
	for id, owns := range owners {
		if owns && m.users[id] != nil {
			current = true
			at = latest(at, m.sessionsEnded[id])
		}
	}
	for id, u := range m.users {
		if u.Pubkey != pubkey {
			continue // the field only finds the account, it proves nothing
		}
		if derived, err := m.DeriveUserPubkey(ctx, id); err != nil {
			return at, deletedAt, err
		} else if derived == pubkey {
			current = true
			at = latest(at, m.sessionsEnded[id])
		}
	}
	gone := m.endedAccounts[pubkey]
	at = latest(at, gone)
	if current {
		gone = time.Time{}
	}
	return at, gone, nil
}

func (m *MemoryStorage) ForgetEndedAccounts(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := len(m.endedAccounts)
	maps.DeleteFunc(m.endedAccounts, func(_ string, at time.Time) bool { return !at.After(now.Add(-EndedAccountKept)) })
	return before - len(m.endedAccounts), nil
}

func (m *MemoryStorage) SignOuts(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := maps.Clone(m.signOuts)
	maps.DeleteFunc(out, func(_ string, at time.Time) bool { return !at.After(since) })
	return out, nil
}

func (m *MemoryStorage) ResetFailedLogins(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}

	user.FailedLoginAttempts = 0
	user.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStorage) LockUser(ctx context.Context, userID string, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}

	user.LockedUntil = &until
	user.UpdatedAt = time.Now()
	return nil
}

func (m *MemoryStorage) UnlockUser(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	user, exists := m.users[userID]
	if !exists {
		return ErrUserNotFound
	}

	user.LockedUntil = nil
	user.FailedLoginAttempts = 0
	user.UpdatedAt = time.Now()
	return nil
}

// EnsurePlatformUser is a no-op for in-memory storage (no platform DB)
func (m *MemoryStorage) EnsurePlatformUser(ctx context.Context, pubkey string) error {
	// In-memory storage doesn't have platform integration
	slog.Debug("EnsurePlatformUser skipped (in-memory storage)", "pubkey", shorten.ID(pubkey))
	return nil
}

// RemovePlatformUser is a no-op for in-memory storage (no platform DB)
func (m *MemoryStorage) RemovePlatformUser(ctx context.Context, pubkey string) error {
	// In-memory storage doesn't have platform integration
	slog.Debug("RemovePlatformUser skipped (in-memory storage)", "pubkey", shorten.ID(pubkey))
	return nil
}

// DeriveUserPubkey generates a deterministic pubkey for testing
// In production (PostgresStorage), this uses HKDF with a persistent seed
func (m *MemoryStorage) DeriveUserPubkey(ctx context.Context, userID string) (string, error) {
	// For in-memory/testing: use a fixed test seed + HKDF
	// This is deterministic within a test run
	testSeed := "0000000000000000000000000000000000000000000000000000000000000000"
	pubkey, err := derivePubkeyFromSeed(testSeed, userID)
	if err != nil {
		return "", err
	}
	return pubkey, nil
}

// derivePubkeyFromSeed derives a pubkey from seed and user ID using HKDF
func derivePubkeyFromSeed(seedHex, userID string) (string, error) {
	privateKey, err := crypto.DeriveNostrKey(seedHex, userID, "cloistr-platform-identity")
	if err != nil {
		return "", err
	}
	return nostr.GetPublicKey(privateKey)
}

// ListPlatformUsers returns empty list for in-memory storage (no platform integration)
func (m *MemoryStorage) ListPlatformUsers(ctx context.Context, limit, offset int) ([]*PlatformUser, int, error) {
	return nil, 0, nil
}

// GetPlatformUserAccess returns nil for in-memory storage (no platform integration)
func (m *MemoryStorage) GetPlatformUserAccess(ctx context.Context, pubkey string) (*PlatformUser, error) {
	return nil, fmt.Errorf("platform not available in memory storage")
}

// GrantServiceAccess is a no-op for in-memory storage
func (m *MemoryStorage) GrantServiceAccess(ctx context.Context, pubkey, serviceSlug string) error {
	slog.Debug("GrantServiceAccess skipped (in-memory storage)", "pubkey", shorten.ID(pubkey), "service", serviceSlug)
	return nil
}

// RevokeServiceAccess is a no-op for in-memory storage
func (m *MemoryStorage) RevokeServiceAccess(ctx context.Context, pubkey, serviceSlug string) error {
	slog.Debug("RevokeServiceAccess skipped (in-memory storage)", "pubkey", shorten.ID(pubkey), "service", serviceSlug)
	return nil
}

// ListServices returns empty list for in-memory storage
func (m *MemoryStorage) ListServices(ctx context.Context) ([]*Service, error) {
	return nil, nil
}

// User session management

func (m *MemoryStorage) CreateUserSession(ctx context.Context, session *UserSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.userSessions[session.ID] = session
	if m.userSessionsByUser[session.UserID] == nil {
		m.userSessionsByUser[session.UserID] = make(map[string]*UserSession)
	}
	m.userSessionsByUser[session.UserID][session.ID] = session
	return nil
}

func (m *MemoryStorage) GetUserSession(ctx context.Context, id string) (*UserSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	session, exists := m.userSessions[id]
	if !exists {
		return nil, ErrSessionNotFound
	}

	if time.Now().After(session.ExpiresAt) {
		return nil, ErrSessionNotFound
	}

	// Return a snapshot copy, not the shared pointer: the update methods mutate
	// the stored struct in place under the write lock, so handing out the live
	// pointer would let callers read a field concurrently with a write (data
	// race). Postgres already returns a fresh struct per query — this matches it.
	sessionCopy := *session
	return &sessionCopy, nil
}

func (m *MemoryStorage) ListUserSessions(ctx context.Context, userID string) ([]*UserSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sessions := make([]*UserSession, 0)
	now := time.Now()
	if userSessions, exists := m.userSessionsByUser[userID]; exists {
		for _, session := range userSessions {
			if now.Before(session.ExpiresAt) {
				// Snapshot copy — see GetUserSession for why the live pointer is
				// not returned.
				sessionCopy := *session
				sessions = append(sessions, &sessionCopy)
			}
		}
	}
	return sessions, nil
}

func (m *MemoryStorage) GetLatestUserSessionWithVaultToken(ctx context.Context, userID string) (*UserSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	var latest *UserSession
	for _, session := range m.userSessionsByUser[userID] {
		if session.VaultToken == "" || !now.Before(session.ExpiresAt) {
			continue
		}
		if latest == nil || session.CreatedAt.After(latest.CreatedAt) {
			latest = session
		}
	}
	if latest == nil {
		return nil, nil
	}
	// Snapshot copy — see GetUserSession for why the live pointer is not returned.
	sessionCopy := *latest
	return &sessionCopy, nil
}

func (m *MemoryStorage) UpdateUserSessionActivity(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.userSessions[id]
	if !exists {
		return ErrSessionNotFound
	}

	now := time.Now()
	session.LastActivity = &now
	return nil
}

func (m *MemoryStorage) UpdateUserSessionVaultToken(ctx context.Context, id, vaultToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.userSessions[id]
	if !exists {
		return ErrSessionNotFound
	}

	session.VaultToken = vaultToken
	session.VaultTokenDeadAt = nil
	session.VaultTokenLeaseEnd = nil
	return nil
}

func (m *MemoryStorage) SetUserSessionVaultLeaseEnd(ctx context.Context, id, vaultToken string, end time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.userSessions[id]
	if !exists {
		return ErrSessionNotFound
	}
	if session.VaultToken == vaultToken {
		session.VaultTokenLeaseEnd = &end
	}
	return nil
}

func (m *MemoryStorage) MarkUserSessionVaultDead(ctx context.Context, id, vaultToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.userSessions[id]
	if !exists {
		return ErrSessionNotFound
	}

	if session.VaultToken == vaultToken {
		now := time.Now()
		session.VaultTokenDeadAt = &now
	}
	return nil
}

func (m *MemoryStorage) DeleteUserSession(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.userSessions[id]
	if !exists {
		return nil
	}

	delete(m.userSessions, id)
	if userSessions, exists := m.userSessionsByUser[session.UserID]; exists {
		delete(userSessions, id)
	}
	return nil
}

func (m *MemoryStorage) DeleteUserSessions(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if sessions, exists := m.userSessionsByUser[userID]; exists {
		for sessionID := range sessions {
			delete(m.userSessions, sessionID)
		}
		delete(m.userSessionsByUser, userID)
	}
	return nil
}

func (m *MemoryStorage) CleanExpiredUserSessions(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for id, session := range m.userSessions {
		if now.After(session.ExpiresAt) {
			delete(m.userSessions, id)
			if userSessions, exists := m.userSessionsByUser[session.UserID]; exists {
				delete(userSessions, id)
			}
		}
	}
	return nil
}

// Bunker secret management

func (m *MemoryStorage) CreateBunkerSecret(ctx context.Context, secret *BunkerSecret) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.bunkerSecrets[secret.Secret] = secret
	return nil
}

func (m *MemoryStorage) ValidateBunkerSecret(ctx context.Context, keyPubkey, secret string) (*BunkerSecret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	bs, exists := m.bunkerSecrets[secret]
	if !exists {
		return nil, ErrBunkerSecretInvalid
	}

	// Check if it's for the right key
	if bs.KeyPubkey != keyPubkey {
		return nil, ErrBunkerSecretInvalid
	}

	// Check if expired
	if time.Now().After(bs.ExpiresAt) {
		delete(m.bunkerSecrets, secret)
		return nil, ErrBunkerSecretInvalid
	}

	// Check if already used
	if bs.UsedAt != nil {
		return nil, ErrBunkerSecretInvalid
	}

	// Mark as used
	now := time.Now()
	bs.UsedAt = &now

	return bs, nil
}

func (m *MemoryStorage) CapUnusedBunkerSecrets(ctx context.Context, maxAge time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, bs := range m.bunkerSecrets {
		if limit := bs.CreatedAt.Add(maxAge); bs.UsedAt == nil && bs.ExpiresAt.After(limit) {
			bs.ExpiresAt = limit
			n++
		}
	}
	return n, nil
}

func (m *MemoryStorage) DeleteBunkerSecret(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Find and delete by ID
	for secret, bs := range m.bunkerSecrets {
		if bs.ID == id {
			delete(m.bunkerSecrets, secret)
			return nil
		}
	}
	return nil
}

func (m *MemoryStorage) DeleteUnusedBunkerSecrets(ctx context.Context, keyPubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.bunkerSecrets, func(_ string, bs *BunkerSecret) bool {
		return bs.KeyPubkey == keyPubkey && bs.UsedAt == nil
	})
	return nil
}

func (m *MemoryStorage) CleanExpiredBunkerSecrets(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for secret, bs := range m.bunkerSecrets {
		if now.After(bs.ExpiresAt) {
			delete(m.bunkerSecrets, secret)
		}
	}
	return nil
}

func (m *MemoryStorage) GetSetting(ctx context.Context, key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	value, exists := m.settings[key]
	if !exists {
		return "", ErrSettingNotFound
	}
	return value, nil
}

func (m *MemoryStorage) SetSetting(ctx context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.settings[key] = value
	return nil
}

// FROST key management

var ErrFrostKeyNotFound = errors.New("frost key not found")
var ErrFrostShareNotFound = errors.New("frost share not found")

// ErrFrostShareExists: the key already holds a share at that index.
var ErrFrostShareExists = errors.New("frost share already exists for this key and index")
var ErrFrostUserShareNotFound = errors.New("frost user share not found")
var ErrFrostUserShareExists = errors.New("frost user share already exists for this key")

// ErrFrostMigrationConflict: the key is no longer local, or already has a
// signer share, so another migration got there first. Nothing was changed.
var ErrFrostMigrationConflict = errors.New("key is already migrated to FROST or being migrated")

func (m *MemoryStorage) CreateFrostKey(ctx context.Context, key *FrostKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.frostKeys[key.ID]; exists {
		return errors.New("frost key already exists")
	}
	if _, exists := m.frostKeysByPubkey[key.Pubkey]; exists {
		return ErrKeyExists
	}

	m.frostKeys[key.ID] = key
	m.frostKeysByPubkey[key.Pubkey] = key
	return nil
}

func (m *MemoryStorage) GetFrostKey(ctx context.Context, id string) (*FrostKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, exists := m.frostKeys[id]
	if !exists {
		return nil, ErrFrostKeyNotFound
	}
	return key, nil
}

func (m *MemoryStorage) GetFrostKeyByPubkey(ctx context.Context, pubkey string) (*FrostKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, exists := m.frostKeysByPubkey[pubkey]
	if !exists {
		return nil, ErrFrostKeyNotFound
	}
	return key, nil
}

func (m *MemoryStorage) ListFrostKeys(ctx context.Context) ([]*FrostKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]*FrostKey, 0, len(m.frostKeys))
	for _, key := range m.frostKeys {
		keys = append(keys, key)
	}
	return keys, nil
}

func (m *MemoryStorage) ListFrostKeysByOwner(ctx context.Context, ownerID string) ([]*FrostKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]*FrostKey, 0)
	for _, key := range m.frostKeys {
		if key.OwnerID == ownerID {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (m *MemoryStorage) DeleteFrostKey(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteFrostKeyLocked(id)
}

func (m *MemoryStorage) deleteFrostKeyLocked(id string) error {
	key, exists := m.frostKeys[id]
	if !exists {
		return ErrFrostKeyNotFound
	}

	delete(m.frostKeys, id)
	delete(m.frostKeysByPubkey, key.Pubkey)
	delete(m.frostSharesByKey, id)
	return nil
}

// FROST share management

func (m *MemoryStorage) CreateFrostShare(ctx context.Context, share *FrostShare) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.frostShares[share.ID]; exists {
		return errors.New("frost share already exists")
	}

	// Check if a share with this index already exists for this key
	if shares, exists := m.frostSharesByKey[share.FrostKeyID]; exists {
		if _, exists := shares[share.ShareIndex]; exists {
			return ErrFrostShareExists
		}
	}

	m.frostShares[share.ID] = share
	if m.frostSharesByKey[share.FrostKeyID] == nil {
		m.frostSharesByKey[share.FrostKeyID] = make(map[int]*FrostShare)
	}
	m.frostSharesByKey[share.FrostKeyID][share.ShareIndex] = share
	return nil
}

func (m *MemoryStorage) GetFrostShare(ctx context.Context, id string) (*FrostShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	share, exists := m.frostShares[id]
	if !exists {
		return nil, ErrFrostShareNotFound
	}
	return share, nil
}

func (m *MemoryStorage) GetFrostShareByKeyAndIndex(ctx context.Context, keyID string, index int) (*FrostShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	shares, exists := m.frostSharesByKey[keyID]
	if !exists {
		return nil, ErrFrostShareNotFound
	}

	share, exists := shares[index]
	if !exists {
		return nil, ErrFrostShareNotFound
	}
	return share, nil
}

func (m *MemoryStorage) ListFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	shares, exists := m.frostSharesByKey[keyID]
	if !exists {
		return []*FrostShare{}, nil
	}

	result := make([]*FrostShare, 0, len(shares))
	for _, share := range shares {
		result = append(result, share)
	}
	return result, nil
}

func (m *MemoryStorage) ListLocalFrostShares(ctx context.Context, keyID string) ([]*FrostShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	shares, exists := m.frostSharesByKey[keyID]
	if !exists {
		return []*FrostShare{}, nil
	}

	result := make([]*FrostShare, 0)
	for _, share := range shares {
		if share.IsLocal {
			result = append(result, share)
		}
	}
	return result, nil
}

func (m *MemoryStorage) DeleteFrostShare(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	share, exists := m.frostShares[id]
	if !exists {
		return ErrFrostShareNotFound
	}

	delete(m.frostShares, id)
	if shares, exists := m.frostSharesByKey[share.FrostKeyID]; exists {
		delete(shares, share.ShareIndex)
	}
	return nil
}

// FROST 2-of-N user-cosigner share management (in-memory backend).

func (m *MemoryStorage) CreateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.frostUserShares[share.ID]; exists {
		return ErrFrostUserShareExists
	}
	if _, exists := m.frostUserShareByKey[share.KeyID]; exists {
		return ErrFrostUserShareExists
	}

	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now

	m.frostUserShares[share.ID] = share
	m.frostUserShareByKey[share.KeyID] = share
	return nil
}

func (m *MemoryStorage) GetFrostUserShare(ctx context.Context, id string) (*FrostUserShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	share, exists := m.frostUserShares[id]
	if !exists {
		return nil, ErrFrostUserShareNotFound
	}
	return share, nil
}

func (m *MemoryStorage) GetFrostUserShareByKeyID(ctx context.Context, keyID string) (*FrostUserShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	share, exists := m.frostUserShareByKey[keyID]
	if !exists {
		return nil, ErrFrostUserShareNotFound
	}
	return share, nil
}

func (m *MemoryStorage) ListFrostUserSharesByOwner(ctx context.Context, ownerID string) ([]*FrostUserShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*FrostUserShare, 0)
	for _, share := range m.frostUserShares {
		if share.OwnerID == ownerID {
			result = append(result, share)
		}
	}
	return result, nil
}

func (m *MemoryStorage) UpdateFrostUserShare(ctx context.Context, share *FrostUserShare) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.frostUserShares[share.ID]
	if !exists {
		return ErrFrostUserShareNotFound
	}

	// Preserve CreatedAt; refresh UpdatedAt.
	share.CreatedAt = existing.CreatedAt
	share.UpdatedAt = time.Now()

	m.frostUserShares[share.ID] = share
	m.frostUserShareByKey[share.KeyID] = share
	return nil
}

func (m *MemoryStorage) DeleteFrostUserShare(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	share, exists := m.frostUserShares[id]
	if !exists {
		return ErrFrostUserShareNotFound
	}

	delete(m.frostUserShares, id)
	delete(m.frostUserShareByKey, share.KeyID)
	return nil
}

// App consent management (MemoryStorage implementation).

func (m *MemoryStorage) RecordAppConsent(ctx context.Context, userID, appID, appName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.appConsents[userID]; !ok {
		m.appConsents[userID] = make(map[string]*AppConsent)
	}
	m.appConsents[userID][appID] = &AppConsent{
		UserID:     userID,
		AppID:      appID,
		AppName:    appName,
		ApprovedAt: time.Now(),
	}
	return nil
}

func (m *MemoryStorage) HasAppConsent(ctx context.Context, userID, appID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if byApp, ok := m.appConsents[userID]; ok {
		_, ok := byApp[appID]
		return ok, nil
	}
	return false, nil
}

func (m *MemoryStorage) ListAppConsents(ctx context.Context, userID string) ([]*AppConsent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	byApp, ok := m.appConsents[userID]
	if !ok {
		return []*AppConsent{}, nil
	}
	result := make([]*AppConsent, 0, len(byApp))
	for _, c := range byApp {
		result = append(result, c)
	}
	return result, nil
}

func (m *MemoryStorage) RevokeAppConsent(ctx context.Context, userID, appID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	byApp, ok := m.appConsents[userID]
	if !ok || byApp[appID] == nil {
		return ErrConsentNotFound
	}
	delete(byApp, appID)
	return nil
}

func (m *MemoryStorage) RevokeAllAppConsents(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.appConsents, userID)
	return nil
}

// ---- Passkey / WebAuthn memory implementations ----

func (m *MemoryStorage) CreatePasskeyCredential(ctx context.Context, cred *PasskeyCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := credKey(cred.CredentialID)
	m.passkeyCredentials[cred.ID] = cred
	m.passkeyCredsByCredID[key] = cred
	m.passkeyCredsByUser[cred.UserID] = append(m.passkeyCredsByUser[cred.UserID], cred)
	return nil
}

func (m *MemoryStorage) GetPasskeyCredentialByCredentialID(ctx context.Context, credentialID []byte) (*PasskeyCredential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cred, ok := m.passkeyCredsByCredID[credKey(credentialID)]
	if !ok {
		return nil, ErrUserNotFound // reuse sentinel; caller checks
	}
	return cred, nil
}

func (m *MemoryStorage) ListPasskeyCredentials(ctx context.Context, userID string) ([]*PasskeyCredential, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	creds := m.passkeyCredsByUser[userID]
	result := make([]*PasskeyCredential, len(creds))
	copy(result, creds)
	return result, nil
}

func (m *MemoryStorage) UpdatePasskeyCredentialUsage(ctx context.Context, credentialID []byte, signCount uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cred, ok := m.passkeyCredsByCredID[credKey(credentialID)]
	if !ok {
		return ErrUserNotFound
	}
	cred.SignCount = signCount
	now := time.Now()
	cred.LastUsedAt = &now
	return nil
}

func (m *MemoryStorage) DeletePasskeyCredential(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cred, ok := m.passkeyCredentials[id]
	if !ok {
		return nil
	}
	delete(m.passkeyCredentials, id)
	delete(m.passkeyCredsByCredID, credKey(cred.CredentialID))

	// Remove from user slice
	slice := m.passkeyCredsByUser[cred.UserID]
	updated := slice[:0]
	for _, c := range slice {
		if c.ID != id {
			updated = append(updated, c)
		}
	}
	m.passkeyCredsByUser[cred.UserID] = updated
	return nil
}

func (m *MemoryStorage) CreateWebAuthnSession(ctx context.Context, session *WebAuthnSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.webauthnSessions[session.ID] = session
	return nil
}

func (m *MemoryStorage) GetWebAuthnSession(ctx context.Context, id string) (*WebAuthnSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, ok := m.webauthnSessions[id]
	if !ok {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

func (m *MemoryStorage) DeleteWebAuthnSession(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.webauthnSessions, id)
	return nil
}

// ---- Recovery challenge memory implementations ----

func (m *MemoryStorage) CreateRecoveryChallenge(ctx context.Context, c *RecoveryChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	stored := *c
	m.recoveryChallenges[stored.ID] = &stored
	return nil
}

// ConsumeRecoveryChallenge marks the challenge used and returns it, but only if it
// was unused and unexpired. The check and the mark happen under one lock hold, so
// two concurrent attempts on the same challenge cannot both succeed.
func (m *MemoryStorage) ConsumeRecoveryChallenge(ctx context.Context, id string) (*RecoveryChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.recoveryChallenges[id]
	if !ok || c.UsedAt != nil || time.Now().After(c.ExpiresAt) {
		return nil, ErrChallengeNotFound
	}
	now := time.Now()
	c.UsedAt = &now

	out := *c
	return &out, nil
}

func (m *MemoryStorage) DeleteExpiredRecoveryChallenges(ctx context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	removed := 0
	for id, c := range m.recoveryChallenges {
		if now.After(c.ExpiresAt) {
			delete(m.recoveryChallenges, id)
			removed++
		}
	}
	return removed, nil
}

// ---- Lightning key memory implementations ----

func (m *MemoryStorage) CreateLightningKey(ctx context.Context, key *LightningKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.lightningKeysByLinkingKey[key.LinkingKey]; exists {
		return ErrLightningKeyExists
	}
	m.lightningKeys[key.ID] = key
	m.lightningKeysByLinkingKey[key.LinkingKey] = key
	return nil
}

func (m *MemoryStorage) GetLightningKeyByLinkingKey(ctx context.Context, linkingKey string) (*LightningKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.lightningKeysByLinkingKey[linkingKey]
	if !ok {
		return nil, ErrLightningKeyNotFound
	}
	return key, nil
}

func (m *MemoryStorage) ListLightningKeys(ctx context.Context, userID string) ([]*LightningKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*LightningKey, 0)
	for _, key := range m.lightningKeys {
		if key.UserID == userID {
			result = append(result, key)
		}
	}
	return result, nil
}

func (m *MemoryStorage) UpdateLightningKeyLastUsed(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key, ok := m.lightningKeys[id]
	if !ok {
		return ErrLightningKeyNotFound
	}
	now := time.Now()
	key.LastUsedAt = &now
	return nil
}

func (m *MemoryStorage) DeleteLightningKey(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key, ok := m.lightningKeys[id]
	if !ok {
		return ErrLightningKeyNotFound
	}
	delete(m.lightningKeys, id)
	delete(m.lightningKeysByLinkingKey, key.LinkingKey)
	return nil
}

func (m *MemoryStorage) ConfirmLightningKey(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.lightningKeys[id]
	if !ok {
		return ErrLightningKeyNotFound
	}
	if k.ConfirmedAt == nil {
		now := time.Now()
		k.ConfirmedAt = &now
	}
	return nil
}

func (m *MemoryStorage) CreateLightningChallenge(ctx context.Context, c *LightningChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lightningChallenges == nil {
		m.lightningChallenges = make(map[string]*LightningChallenge)
	}
	cp := *c
	if cp.Status == "" {
		cp.Status = "pending"
	}
	m.lightningChallenges[c.K1] = &cp
	return nil
}

func (m *MemoryStorage) liveLightningChallenge(match func(*LightningChallenge) bool) *LightningChallenge {
	now := time.Now()
	for _, c := range m.lightningChallenges {
		if match(c) && c.ExpiresAt.After(now) {
			return c
		}
	}
	return nil
}

func (m *MemoryStorage) GetLightningChallenge(ctx context.Context, k1 string) (*LightningChallenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if c := m.liveLightningChallenge(func(c *LightningChallenge) bool { return c.K1 == k1 }); c != nil {
		cp := *c
		return &cp, nil
	}
	return nil, ErrLightningChallengeNotFound
}

func (m *MemoryStorage) GetLightningChallengeBySession(ctx context.Context, sessionID string) (*LightningChallenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if c := m.liveLightningChallenge(func(c *LightningChallenge) bool { return c.SessionID == sessionID }); c != nil {
		cp := *c
		return &cp, nil
	}
	return nil, ErrLightningChallengeNotFound
}

func (m *MemoryStorage) AuthenticateLightningChallenge(ctx context.Context, k1, userID, linkingKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.liveLightningChallenge(func(c *LightningChallenge) bool { return c.K1 == k1 && c.Status == "pending" })
	if c == nil {
		return ErrLightningChallengeNotFound
	}
	c.Status, c.UserID, c.LinkingKey = "authenticated", userID, linkingKey
	return nil
}

func (m *MemoryStorage) ConsumeLightningChallenge(ctx context.Context, sessionID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.liveLightningChallenge(func(c *LightningChallenge) bool {
		return c.SessionID == sessionID && c.Status == "authenticated"
	})
	if c == nil {
		return "", ErrLightningChallengeNotFound
	}
	delete(m.lightningChallenges, c.K1)
	return c.UserID, nil
}

func (m *MemoryStorage) CleanExpiredLightningChallenges(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, c := range m.lightningChallenges {
		if !c.ExpiresAt.After(now) {
			delete(m.lightningChallenges, k)
		}
	}
	return nil
}

// credKey converts raw credential ID bytes to a map key string.
func credKey(b []byte) string {
	const hex = "0123456789abcdef"
	s := make([]byte, len(b)*2)
	for i, c := range b {
		s[i*2] = hex[c>>4]
		s[i*2+1] = hex[c&0xf]
	}
	return string(s)
}

func (m *MemoryStorage) Close() error {
	return nil
}

func (m *MemoryStorage) RecordRetainedDeletion(ctx context.Context, userID, object, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retainedDeletions == nil {
		m.retainedDeletions = make(map[string]*RetainedDeletion)
	}
	now := time.Now()
	k := userID + "|" + object
	if r, ok := m.retainedDeletions[k]; ok {
		r.Reason, r.LastAttemptAt = reason, now
		return nil
	}
	m.retainedDeletions[k] = &RetainedDeletion{UserID: userID, Object: object, Reason: reason, FirstFailedAt: now, LastAttemptAt: now}
	return nil
}

func (m *MemoryStorage) ListRetainedDeletions(ctx context.Context) ([]*RetainedDeletion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*RetainedDeletion, 0, len(m.retainedDeletions))
	for _, r := range m.retainedDeletions {
		c := *r
		out = append(out, &c)
	}
	return out, nil
}

func (m *MemoryStorage) ClearRetainedDeletion(ctx context.Context, userID, object string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.retainedDeletions, userID+"|"+object)
	return nil
}

func (m *MemoryStorage) CompleteFrostMigration(ctx context.Context, share *FrostUserShare) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.keys[share.KeyID]
	if !ok {
		return ErrKeyNotFound
	}
	if existing.KeyType != KeyTypeLocal {
		return ErrFrostMigrationConflict
	}
	if _, taken := m.frostUserShareByKey[share.KeyID]; taken {
		return ErrFrostMigrationConflict
	}
	if _, taken := m.frostUserShares[share.ID]; taken {
		return ErrFrostUserShareExists
	}

	now := time.Now()
	if share.CreatedAt.IsZero() {
		share.CreatedAt = now
	}
	share.UpdatedAt = now
	m.frostUserShares[share.ID] = share
	m.frostUserShareByKey[share.KeyID] = share

	key := cloneKey(existing)
	key.KeyType = KeyTypeFrostUser
	key.EncryptedNsec = ""
	key.EncryptionMethod = "vault"
	m.putKey(key)
	delete(m.keyPrevCiphertext, share.KeyID)
	return nil
}

// RecoveryOptOutPrefix, with an account's ID, names its setting "no recovery by key".
const RecoveryOptOutPrefix = "recovery_nsec_disabled:"

// deleteUserTx deletes an account and its keys in one transaction and reports
// whether the account was there. With commit false it only proves that the
// deletion works. ph is the placeholder of the database, in
// a form that may repeat; sessionsTable is where it keeps the apps' sessions.
func deleteUserTx(ctx context.Context, db *sql.DB, enc *crypto.Encryptor, id, derived, ph, sessionsTable string, commit bool) (found bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	// In the same transaction: a deletion without the record would leave the person's
	// sign-ins in other apps open, and nobody could tell afterwards.
	if err := recordEndedAccount(ctx, tx, enc, id, derived, ph); err != nil {
		return false, err
	}
	// What names a key without a foreign key goes before the keys: some of it
	// holds the key's id, some its pubkey.
	owned := `(SELECT id FROM signer_keys WHERE owner_id = ` + ph + ` UNION SELECT pubkey FROM signer_keys WHERE owner_id = ` + ph +
		` UNION SELECT id FROM signer_frost_keys WHERE owner_id = ` + ph + ` UNION SELECT pubkey FROM signer_frost_keys WHERE owner_id = ` + ph + `)`
	var rows int64
	for _, q := range []string{
		`DELETE FROM ` + sessionsTable + ` WHERE key_id IN ` + owned,
		`DELETE FROM signer_bunker_secrets WHERE key_pubkey IN ` + owned,
		`DELETE FROM signer_pending_requests WHERE key_pubkey IN ` + owned,
		`DELETE FROM signer_tokens WHERE key_id IN ` + owned,
		`DELETE FROM signer_permissions WHERE key_id IN ` + owned,
		`DELETE FROM signer_settings WHERE key = '` + RecoveryOptOutPrefix + `' || CAST(` + ph + ` AS TEXT)`,
		`DELETE FROM signer_frost_keys WHERE owner_id = ` + ph, // no cascade; the shares have one
		`DELETE FROM signer_keys WHERE owner_id = ` + ph,
		`DELETE FROM signer_web_accounts WHERE id = ` + ph,
	} {
		res, err := tx.ExecContext(ctx, q, id)
		if err != nil {
			return false, err
		}
		if rows, err = res.RowsAffected(); err != nil {
			return false, err
		}
	}
	if !commit {
		return rows > 0, nil
	}
	return rows > 0, tx.Commit()
}
