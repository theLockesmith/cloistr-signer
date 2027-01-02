package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all configuration for the signer service
type Config struct {
	Server                 ServerConfig      `yaml:"server"`
	Relays                 []string          `yaml:"relays"`
	RelayPublicMappings    map[string]string `yaml:"relay_public_mappings"` // Internal URL -> Public URL for bunker URIs
	RelayAuthKey           string            `yaml:"relay_auth_key"`        // Private key for NIP-42 relay auth (hex)
	MinPowDifficulty       int               `yaml:"min_pow_difficulty"`    // Minimum POW difficulty for publishing (0 = disabled)
	Storage                StorageConfig     `yaml:"storage"`
	Auth                   AuthConfig        `yaml:"auth"`
	WebAuthn               WebAuthnConfig    `yaml:"webauthn"`
	Vault                  VaultConfig       `yaml:"vault"`
	Audit                  AuditConfig       `yaml:"audit"`
	Service                ServiceConfig     `yaml:"service"`
	Proxy                  ProxyConfig       `yaml:"proxy"`
	Discovery              DiscoveryConfig   `yaml:"discovery"`
	Tor                    TorConfig         `yaml:"tor"`                       // Optional SOCKS5 egress for per-key Tor routing (privacy §3.5)
	Lightning              LightningConfig   `yaml:"lightning"`                 // LNURL-auth (LUD-04)
	CacheURL               string            `yaml:"cache_url"`                 // Dragonfly/Redis URL for cross-replica request-claim coordination (empty = disabled)
	RequestClaimTTLSeconds int               `yaml:"request_claim_ttl_seconds"` // TTL for a request claim (default 60)
	// Cross-replica forwarding of nostrconnect session requests to the replica
	// holding the user's unlocked key (see internal/api/forward.go). Disabled
	// unless ForwardSecret is set (>= 32 bytes, same on every replica) and
	// CacheURL is set (the key-location registry lives in Dragonfly).
	ForwardSecret string `yaml:"-"` // SIGNER_FORWARD_SECRET
	// AppSecrets lets other apps ask on AppPort whether a person's sign-ins have ended:
	// "app:secret,app:secret". From AppSecretsFile (SIGNER_APP_SECRETS_FILE), which is
	// read again when it changes, or else from SIGNER_APP_SECRETS, read at the start.
	// Neither set: nobody may ask, and AppPort stays closed.
	AppSecrets     string `yaml:"-"`
	AppSecretsFile string `yaml:"-"`
	AppPort        string `yaml:"-"` // SIGNER_APP_PORT, inside the cluster only (default 7779)
	// DistributedFrost turns on threshold key generation and signing together with
	// other signers (DISTRIBUTED_FROST_ENABLED). Off by default.
	DistributedFrost bool   `yaml:"distributed_frost"`
	ForwardPort      string `yaml:"forward_port"` // SIGNER_FORWARD_PORT, pod-to-pod listener (default 7778)
	// CallerLog logs each connecting address and first path segment once an
	// hour (SIGNER_CALLER_LOG=true), to map the signer's callers. Default off.
	CallerLog bool `yaml:"-"`
	// OpenFrostMigrateB keeps the retired frost-migrate-b routes open
	// (SIGNER_OPEN_FROST_MIGRATE_B=true; staging only). Default closed.
	OpenFrostMigrateB bool `yaml:"-"`
	// ShutdownDrainSeconds is how long the pod keeps serving after SIGTERM with
	// readiness failing, so traffic moves off it before it closes (SHUTDOWN_DRAIN_SECONDS, default 10).
	ShutdownDrainSeconds int `yaml:"shutdown_drain_seconds"`
	// ReadyDeadlineSeconds bounds how long /health/ready reports not-ready
	// while startup key restores and per-key subscriptions are unfinished
	// (SIGNER_READY_DEADLINE_SECONDS, default 180).
	ReadyDeadlineSeconds int `yaml:"-"`
	// VaultRefreshConcurrency bounds how many users' Vault token
	// renew/restore work runs at once during startup and the hourly refresh
	// (SIGNER_VAULT_REFRESH_CONCURRENCY, default 8).
	VaultRefreshConcurrency int            `yaml:"-"`
	PodIP                   string         `yaml:"-"`        // POD_IP (downward API); auto-detected when empty
	Recovery                RecoveryConfig `yaml:"recovery"` // Gating for the unauthenticated account-recovery endpoints
	// "Stay signed in": sealed copies of unlocked keys so a deploy doesn't lock
	// users out (internal/seal).
	StaySignedIn StaySignedInConfig `yaml:"stay_signed_in"`
}

// StaySignedInConfig configures session seals. See internal/seal for the modes and
// the trust line they draw.
type StaySignedInConfig struct {
	Sealer   string `yaml:"sealer"`    // SESSION_SEALER: vault | keyfile | none (default none)
	Keyfile  string `yaml:"keyfile"`   // SESSION_SEAL_KEYFILE (keyfile mode; created 0600 if missing). Keep it off the DB's volume.
	VaultKey string `yaml:"vault_key"` // SESSION_SEAL_VAULT_KEY: transit key (vault mode; default cloistr-signer-session-seal)
	MaxDays  int    `yaml:"max_days"`  // SESSION_SEAL_MAX_DAYS: longest a seal may live; 0 = up to the sign-in session's own expiry
	Split    bool   `yaml:"split"`     // SESSION_SEAL_SPLIT: offer split (browser-held half) sealing (default true)
	IdleDays int    `yaml:"idle_days"` // SESSION_IDLE_DAYS: "until I sign out" ends after this many idle days (default 90)
}

// RecoveryConfig gates /api/v1/recovery/challenge, which is unauthenticated by
// necessity and writes a row per request.
//
// Four independent layers, all applied together. None is a fallback for another:
// they bound different things, and a path that relaxes when one is unavailable
// would be a bypass an attacker simply claims.
//
//	PoW          prices each request in client CPU. Does not bound totals, and a
//	             targeted attacker pays it gladly -- its job is to keep the
//	             counters below from ever being approached by casual volume.
//	Per-username bounds grinding against one account. The only layer that stops a
//	             targeted attack.
//	Global       the absolute backstop on row growth, whatever shape the attacker
//	             takes. Deliberately generous: a global ceiling is also a global
//	             denial surface, so it is the fuse, not the switch.
//	Per-IP       bounds a single source. Defeated by distribution, and OFF unless
//	             TrustedProxyHeader is set -- see that field.
type RecoveryConfig struct {
	// PoWDifficulty is the required NIP-13 leading-zero bits on the request's
	// mined event. 0 disables the check.
	//
	// Ships at 0 on purpose: PoW is useless until a client mines it, and the
	// recovery UI does not exist yet. Enabling it before then locks everyone out
	// of the endpoint. Suggested value once there is a client: 16-18, BELOW
	// registration's 20-21. This runs for a user who has already lost their
	// password and may be on a phone; 20 bits there is a ten-second spinner at
	// the worst possible moment.
	PoWDifficulty int `yaml:"pow_difficulty"`

	// PerUsernameLimit / PerUsernameWindow bound challenge issuance per requested
	// username. Counted on the requested STRING, whether or not the account
	// exists -- counting only real accounts would make a tripped limit prove the
	// account exists, reintroducing the enumeration oracle the endpoint is built
	// to avoid.
	PerUsernameLimit  int           `yaml:"per_username_limit"`
	PerUsernameWindow time.Duration `yaml:"per_username_window"`

	// GlobalLimit / GlobalWindow bound issuance across the whole endpoint.
	GlobalLimit  int           `yaml:"global_limit"`
	GlobalWindow time.Duration `yaml:"global_window"`

	// PerIPLimit / PerIPWindow bound issuance per client address, keyed by a
	// rotating HMAC so no address is ever stored (see ratelimit.IPHasher).
	PerIPLimit  int           `yaml:"per_ip_limit"`
	PerIPWindow time.Duration `yaml:"per_ip_window"`

	// TrustedProxyHeader names the header carrying the real client IP, e.g.
	// "CF-Connecting-IP". EMPTY BY DEFAULT, which disables per-IP limiting
	// entirely.
	//
	// This is a trust decision, not a tuning knob. The header is only meaningful
	// if the signer cannot be reached except through the proxy that sets it;
	// otherwise any client can forge it and choose its own bucket, which is worse
	// than no per-IP limit at all. RemoteAddr is not used as a fallback for the
	// same reason it would be useless: behind the Cloudflare tunnel it is the
	// tunnel pod, so every user on earth would share one bucket.
	TrustedProxyHeader string `yaml:"trusted_proxy_header"`

	// IPSecretRotation is how often the IP-hashing secret is replaced. Shorter
	// means buckets are unlinkable sooner and limits reset sooner.
	IPSecretRotation time.Duration `yaml:"ip_secret_rotation"`
}

// LightningConfig holds LNURL-auth configuration.
type LightningConfig struct {
	// Domain is used as the callback domain in LNURL-auth URLs.
	// Defaults to "signer.cloistr.xyz". Override with LNURL_AUTH_DOMAIN env var.
	Domain string `yaml:"domain"`
	// ConfirmFirstLogin: a linking key's first Lightning login stops at "you
	// are signing in as <username>, is this your account?" and sets no cookie
	// until the user confirms (POST /api/v1/users/lightning/confirm). Defends
	// against link-mode login CSRF: an attacker links the victim's wallet key
	// to the attacker's own account (a swapped link QR), and the victim's
	// honest logins then open the attacker's account. Off by default until
	// the login UI handles the prompt. LIGHTNING_CONFIRM_FIRST_LOGIN=true.
	ConfirmFirstLogin bool `yaml:"confirm_first_login"`
}

// TorConfig holds Tor egress configuration.
//
// When SOCKS5URL is set (e.g. socks5h://cloistr-tor.cloistr.svc.cluster.local:9050),
// outbound relay connections for keys with tor_egress=true route through
// this proxy. The `socks5h` scheme forces DNS resolution through Tor
// (required - without it, hostname lookups leak circuit metadata).
//
// Runtime wiring status (2026-07-01): the Atlas cloistr-tor role
// deploys the proxy pod; this config field surfaces the endpoint. The
// go-nostr connection layer (nbd-wtf/go-nostr@v0.52.3/connection.go)
// does not currently expose a custom-dialer hook, so per-key SOCKS5
// routing requires either:
//
//	(a) HTTPS_PROXY/HTTP_PROXY/ALL_PROXY env vars on the signer process
//	    (routes ALL traffic through Tor, not per-key selectable)
//	(b) An upstream go-nostr patch to inject a custom http.Client into
//	    getConnectionOptions
//	(c) A local SOCKS5-terminating WebSocket proxy sidecar
//
// Follow-up commit will pick one - option (b) upstream patch is the
// preferred long-term path since per-key gating is the whole point of
// the tor_egress flag.
type TorConfig struct {
	SOCKS5URL string `yaml:"socks5_url"` // e.g. "socks5h://tor.cloistr.svc.cluster.local:9050"; empty = disabled
}

// DiscoveryConfig holds optional discovery service configuration
type DiscoveryConfig struct {
	URL             string `yaml:"url"`               // Discovery service URL (empty = disabled)
	Timeout         int    `yaml:"timeout"`           // Query timeout in seconds (default: 5)
	MaxRelays       int    `yaml:"max_relays"`        // Max relays from discovery (default: 3)
	IncludeInBunker bool   `yaml:"include_in_bunker"` // Include discovered relays in bunker URI (default: true)
}

// ProxyConfig holds proxy/chaining configuration
type ProxyConfig struct {
	Mode    string `yaml:"mode"`    // "internal" or "external" (default: internal)
	Timeout int    `yaml:"timeout"` // Timeout for upstream requests in seconds (default: 30)
}

// ServerConfig holds HTTP server configuration
type ServerConfig struct {
	Address string `yaml:"address"`
	// MetricsAddress (METRICS_ADDRESS, e.g. ":9100"): serve /metrics only on
	// this separate in-cluster listener. Empty keeps it on the public port.
	MetricsAddress string `yaml:"metrics_address"`
}

// StorageConfig holds storage backend configuration
type StorageConfig struct {
	Type          string `yaml:"type"` // "memory", "postgres", "sqlite"
	DSN           string `yaml:"dsn"`
	VaultURL      string `yaml:"vault_url"`
	EncryptionKey string `yaml:"encryption_key"` // 32-byte hex key for AES-256-GCM encryption
}

// IsAdminPubkey reports whether id is one of the configured admin pubkeys.
// This, or the stored admin role, is the only admin test: a username's
// "admin:" prefix is a label of the config-admin login and proves nothing
// (anyone could register "admin:mallory").
func (a *AuthConfig) IsAdminPubkey(id string) bool {
	if id == "" {
		return false
	}
	for _, pk := range a.AdminPubkeys {
		if strings.TrimSpace(pk) == id {
			return true
		}
	}
	return false
}

// IsAdminUserID reports whether id is one of the configured admin account IDs.
// AdminUserIDs grants admin authorization only (the Users API and page,
// account deletion, audit logs). Unlike AdminPubkeys it never makes the
// signer send or accept admin DMs, and it is not a sign-in method.
func (a *AuthConfig) IsAdminUserID(id string) bool {
	if id == "" {
		return false
	}
	for _, uid := range a.AdminUserIDs {
		if strings.TrimSpace(uid) == id {
			return true
		}
	}
	return false
}

// AuthConfig holds authentication configuration
type AuthConfig struct {
	// AdminPubkeys may command the signer by direct message. Every replica runs each
	// command, and a start repeats those of the last hour: set it with one replica only.
	AdminPubkeys             []string `yaml:"admin_pubkeys"`
	AdminUserIDs             []string `yaml:"admin_user_ids"`             // account IDs; authorization only, see IsAdminUserID
	RequireApproval          bool     `yaml:"require_approval"`           // Require manual approval for unknown clients (default: false, opt-in for security)
	AuthorizationTimeout     int      `yaml:"authorization_timeout"`      // Timeout in seconds for authorization requests (default: 60)
	NotifyAdmins             bool     `yaml:"notify_admins"`              // Send DM to admins for pending requests (default: true)
	JWTSecret                string   `yaml:"jwt_secret"`                 // Secret for JWT signing (required for user auth)
	JWTExpiry                int      `yaml:"jwt_expiry"`                 // JWT expiry in hours (default: 24) - max session length
	SessionInactivityMinutes int      `yaml:"session_inactivity_minutes"` // Session expires after inactivity (default: 1440 = 24h)
	RememberDeviceDays       int      `yaml:"remember_device_days"`       // "Remember this device" session length (default: 30)
	MFAIssuer                string   `yaml:"mfa_issuer"`                 // Issuer name for TOTP (default: Cloistr)
	MaxFailedLogins          int      `yaml:"max_failed_logins"`          // Max failed logins before lockout (default: 5)
	LockoutMinutes           int      `yaml:"lockout_minutes"`            // Lockout duration in minutes (default: 15)
	// Attempt limits shared by sign-in, self-delete and key export, counted
	// per account (requested username) and per client IP (needs
	// RECOVERY_TRUSTED_PROXY_HEADER, as for recovery). 0 disables a layer.
	AttemptsPerAccount   int `yaml:"attempts_per_account"`   // AUTH_ATTEMPTS_PER_ACCOUNT (default 10)
	AttemptsPerIP        int `yaml:"attempts_per_ip"`        // AUTH_ATTEMPTS_PER_IP (default 30)
	AttemptWindowMinutes int `yaml:"attempt_window_minutes"` // AUTH_ATTEMPT_WINDOW_MINUTES (default 15)
	// Cross-subdomain SSO (unified-auth-design §5)
	CookieDomain   string   `yaml:"cookie_domain"`   // Parent-domain for auth cookie, e.g. ".cloistr.xyz". Empty = host-only (dev/localhost).
	AllowedOrigins []string `yaml:"allowed_origins"` // Extra CORS origins beyond *.cloistr.xyz and localhost (escape hatch).
	// CORSDenySuffixes are domains whose origins get no credentialed CORS,
	// checked first (CORS_DENY_SUFFIXES, comma list; production sets
	// staging.cloistr.xyz). Matched on a label boundary. Empty by default.
	CORSDenySuffixes []string `yaml:"cors_deny_suffixes"`
}

// WebAuthnConfig holds WebAuthn/passkey configuration
type WebAuthnConfig struct {
	// RPID is the Relying Party ID — must be the registrable domain, not a subdomain.
	// Credentials registered under this ID are usable from any origin whose eTLD+1
	// matches this value (e.g. "cloistr.xyz" covers every *.cloistr.xyz origin).
	RPID string `yaml:"rpid"`

	// RPOrigins is the allowlist of origins that may exercise these credentials.
	// Each entry must be an exact origin (scheme + host + optional port).
	RPOrigins []string `yaml:"rp_origins"`

	// RPDisplayName is the human-readable name shown to the user during
	// registration in the browser authenticator dialog.
	RPDisplayName string `yaml:"rp_display_name"`
}

// VaultConfig holds HashiCorp Vault configuration
type VaultConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Address    string `yaml:"address"`     // Vault address (e.g., http://vault:8200)
	Token      string `yaml:"token"`       // Vault token
	MountPath  string `yaml:"mount_path"`  // KV secrets mount path (default: secret)
	SkipVerify bool   `yaml:"skip_verify"` // Skip TLS certificate verification
}

// AuditConfig holds audit logging configuration
type AuditConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Backend   string `yaml:"backend"`    // "memory", "file", "json"
	FilePath  string `yaml:"file_path"`  // Path for file/json backend
	MaxEvents int    `yaml:"max_events"` // Max events to retain (memory backend)
}

// ServiceConfig holds service metadata for NIP-89 and NIP-05
type ServiceConfig struct {
	Name         string `yaml:"name"`          // Service name
	Description  string `yaml:"description"`   // Service description
	Website      string `yaml:"website"`       // Public URL
	NIP05Domain  string `yaml:"nip05_domain"`  // Domain for NIP-05 (e.g., coldforge.xyz)
	PublishNIP89 bool   `yaml:"publish_nip89"` // Publish NIP-89 announcements
}

// Load loads configuration from environment variables and optional YAML file
func Load() (*Config, error) {
	cfg := &Config{
		Server: ServerConfig{
			Address: ":7777",
		},
		Relays: []string{
			"wss://relay.coldforge.xyz",
		},
		Storage: StorageConfig{
			Type: "memory",
		},
		Auth: AuthConfig{
			AdminPubkeys:             []string{},
			RequireApproval:          false, // Default to auto-approve for simpler UX
			AuthorizationTimeout:     60,
			NotifyAdmins:             true,
			JWTSecret:                "",
			JWTExpiry:                24,
			SessionInactivityMinutes: 1440, // 24 hours - session expires if inactive
			RememberDeviceDays:       30,   // 30 days for "remember this device"
			MFAIssuer:                "Cloistr",
			MaxFailedLogins:          5,
			LockoutMinutes:           15,
			AttemptsPerAccount:       10,
			AttemptsPerIP:            30,
			AttemptWindowMinutes:     15,
		},
		StaySignedIn: StaySignedInConfig{
			Sealer:   "none", // today's behaviour unless the operator opts in
			Keyfile:  "data/session-seal.key",
			VaultKey: "cloistr-signer-session-seal",
			Split:    true,
			IdleDays: 90,
		},
		// RPID and RPOrigins deliberately have no default: they are
		// environment-specific, and a production default let any new
		// environment silently register passkeys against production.
		// Validate() refuses to start without them.
		WebAuthn: WebAuthnConfig{
			RPDisplayName: "Cloistr",
		},
		Vault: VaultConfig{
			Enabled:   false,
			MountPath: "secret",
		},
		Audit: AuditConfig{
			Enabled:   true,
			Backend:   "memory",
			MaxEvents: 10000,
		},
		Service: ServiceConfig{
			Name:         "Cloistr Signer",
			Description:  "NIP-46 Remote Signing Service",
			PublishNIP89: false,
		},
		Proxy: ProxyConfig{
			Mode:    "internal",
			Timeout: 30,
		},
		Discovery: DiscoveryConfig{
			URL:             "",   // Disabled by default
			Timeout:         5,    // 5 seconds
			MaxRelays:       3,    // Max 3 relays from discovery
			IncludeInBunker: true, // Include in bunker URI by default
		},
		Lightning: LightningConfig{
			Domain: "signer.cloistr.xyz",
		},
		Recovery: RecoveryConfig{
			PoWDifficulty:      0,
			PerUsernameLimit:   5,
			PerUsernameWindow:  15 * time.Minute,
			GlobalLimit:        300,
			GlobalWindow:       1 * time.Minute,
			PerIPLimit:         20,
			PerIPWindow:        15 * time.Minute,
			TrustedProxyHeader: "",
			IPSecretRotation:   1 * time.Hour,
		},
	}

	// Try to load from YAML file
	configPath := getEnv("CONFIG_PATH", "config.yaml")
	if data, err := os.ReadFile(configPath); err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("failed to parse config file: %w", err)
		}
	}

	// Environment variables override YAML
	if addr := os.Getenv("SERVER_ADDRESS"); addr != "" {
		cfg.Server.Address = addr
	}
	cfg.Server.MetricsAddress = os.Getenv("METRICS_ADDRESS")

	if relays := os.Getenv("RELAYS"); relays != "" {
		cfg.Relays = strings.Split(relays, ",")
	}

	// Parse relay public mappings: internal=public,internal2=public2
	if mappings := os.Getenv("RELAY_PUBLIC_MAPPINGS"); mappings != "" {
		cfg.RelayPublicMappings = make(map[string]string)
		for _, mapping := range strings.Split(mappings, ",") {
			parts := strings.SplitN(mapping, "=", 2)
			if len(parts) == 2 {
				internal := strings.TrimSpace(parts[0])
				public := strings.TrimSpace(parts[1])
				cfg.RelayPublicMappings[internal] = public
			}
		}
	}

	if authKey := os.Getenv("RELAY_AUTH_KEY"); authKey != "" {
		cfg.RelayAuthKey = authKey
	}

	if powStr := os.Getenv("MIN_POW_DIFFICULTY"); powStr != "" {
		pow, err := strconv.Atoi(powStr)
		if err != nil {
			return nil, fmt.Errorf("invalid MIN_POW_DIFFICULTY: %w", err)
		}
		cfg.MinPowDifficulty = pow
	}

	if torURL := os.Getenv("TOR_SOCKS5_URL"); torURL != "" {
		cfg.Tor.SOCKS5URL = torURL
	}

	// Dragonfly/Redis for cross-replica request-claim coordination. Same
	// CACHE_URL convention as cloistr-relay/discovery/blossom. Empty = disabled
	// (each replica processes independently — safe with a single replica).
	if cacheURL := os.Getenv("CACHE_URL"); cacheURL != "" {
		cfg.CacheURL = cacheURL
	}
	cfg.ForwardSecret = os.Getenv("SIGNER_FORWARD_SECRET")
	cfg.AppSecrets = os.Getenv("SIGNER_APP_SECRETS")
	cfg.AppSecretsFile = os.Getenv("SIGNER_APP_SECRETS_FILE")
	cfg.AppPort = getEnv("SIGNER_APP_PORT", "7779")
	if v := os.Getenv("DISTRIBUTED_FROST_ENABLED"); v != "" {
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid DISTRIBUTED_FROST_ENABLED: %w", err)
		}
		cfg.DistributedFrost = enabled
	}
	cfg.ForwardPort = getEnv("SIGNER_FORWARD_PORT", "7778")
	cfg.CallerLog = os.Getenv("SIGNER_CALLER_LOG") == "true"
	cfg.OpenFrostMigrateB = os.Getenv("SIGNER_OPEN_FROST_MIGRATE_B") == "true"
	cfg.ShutdownDrainSeconds = getEnvInt("SHUTDOWN_DRAIN_SECONDS", 10)
	cfg.ReadyDeadlineSeconds = getEnvInt("SIGNER_READY_DEADLINE_SECONDS", 180)
	cfg.VaultRefreshConcurrency = getEnvInt("SIGNER_VAULT_REFRESH_CONCURRENCY", 8)
	cfg.PodIP = os.Getenv("POD_IP")
	if ttlStr := os.Getenv("REQUEST_CLAIM_TTL_SECONDS"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid REQUEST_CLAIM_TTL_SECONDS: %w", err)
		}
		cfg.RequestClaimTTLSeconds = ttl
	}

	if storageType := os.Getenv("STORAGE_TYPE"); storageType != "" {
		cfg.Storage.Type = storageType
	}

	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		cfg.Storage.DSN = dsn
		// Auto-select postgres if DATABASE_URL is set and STORAGE_TYPE wasn't explicit
		if os.Getenv("STORAGE_TYPE") == "" {
			cfg.Storage.Type = "postgres"
		}
	}

	if vaultURL := os.Getenv("VAULT_URL"); vaultURL != "" {
		cfg.Storage.VaultURL = vaultURL
	}

	if encryptionKey := os.Getenv("ENCRYPTION_KEY"); encryptionKey != "" {
		cfg.Storage.EncryptionKey = encryptionKey
	}

	if adminPubkeys := os.Getenv("ADMIN_PUBKEYS"); adminPubkeys != "" {
		cfg.Auth.AdminPubkeys = strings.Split(adminPubkeys, ",")
	}

	if adminUserIDs := os.Getenv("ADMIN_USER_IDS"); adminUserIDs != "" {
		cfg.Auth.AdminUserIDs = nil
		for _, id := range strings.Split(adminUserIDs, ",") {
			if id = strings.TrimSpace(id); id != "" {
				cfg.Auth.AdminUserIDs = append(cfg.Auth.AdminUserIDs, id)
			}
		}
	}

	if requireApproval := os.Getenv("REQUIRE_APPROVAL"); requireApproval != "" {
		cfg.Auth.RequireApproval = requireApproval == "true" || requireApproval == "1"
	}

	if timeout := os.Getenv("AUTHORIZATION_TIMEOUT"); timeout != "" {
		cfg.Auth.AuthorizationTimeout = getEnvInt("AUTHORIZATION_TIMEOUT", 60)
	}

	if notifyAdmins := os.Getenv("NOTIFY_ADMINS"); notifyAdmins != "" {
		cfg.Auth.NotifyAdmins = notifyAdmins == "true" || notifyAdmins == "1"
	}

	if jwtSecret := os.Getenv("JWT_SECRET"); jwtSecret != "" {
		cfg.Auth.JWTSecret = jwtSecret
	}

	if jwtExpiry := os.Getenv("JWT_EXPIRY"); jwtExpiry != "" {
		cfg.Auth.JWTExpiry = getEnvInt("JWT_EXPIRY", 24)
	}

	if mfaIssuer := os.Getenv("MFA_ISSUER"); mfaIssuer != "" {
		cfg.Auth.MFAIssuer = mfaIssuer
	}

	if maxFailed := os.Getenv("MAX_FAILED_LOGINS"); maxFailed != "" {
		cfg.Auth.MaxFailedLogins = getEnvInt("MAX_FAILED_LOGINS", 5)
	}

	if lockout := os.Getenv("LOCKOUT_MINUTES"); lockout != "" {
		cfg.Auth.LockoutMinutes = getEnvInt("LOCKOUT_MINUTES", 15)
	}
	cfg.Auth.AttemptsPerAccount = getEnvInt("AUTH_ATTEMPTS_PER_ACCOUNT", cfg.Auth.AttemptsPerAccount)
	cfg.Auth.AttemptsPerIP = getEnvInt("AUTH_ATTEMPTS_PER_IP", cfg.Auth.AttemptsPerIP)
	cfg.Auth.AttemptWindowMinutes = getEnvInt("AUTH_ATTEMPT_WINDOW_MINUTES", cfg.Auth.AttemptWindowMinutes)

	if sessionInactivity := os.Getenv("SESSION_INACTIVITY_MINUTES"); sessionInactivity != "" {
		cfg.Auth.SessionInactivityMinutes = getEnvInt("SESSION_INACTIVITY_MINUTES", 1440)
	}

	if rememberDays := os.Getenv("REMEMBER_DEVICE_DAYS"); rememberDays != "" {
		cfg.Auth.RememberDeviceDays = getEnvInt("REMEMBER_DEVICE_DAYS", 30)
	}

	// Cross-subdomain SSO cookie and CORS configuration
	if cookieDomain := os.Getenv("COOKIE_DOMAIN"); cookieDomain != "" {
		cfg.Auth.CookieDomain = cookieDomain
	}
	if allowedOrigins := os.Getenv("ALLOWED_ORIGINS"); allowedOrigins != "" {
		cfg.Auth.AllowedOrigins = strings.Split(allowedOrigins, ",")
	}
	if deny := os.Getenv("CORS_DENY_SUFFIXES"); deny != "" {
		cfg.Auth.CORSDenySuffixes = nil
		for _, d := range strings.Split(deny, ",") {
			if d = strings.ToLower(strings.Trim(strings.TrimSpace(d), ".")); d != "" {
				cfg.Auth.CORSDenySuffixes = append(cfg.Auth.CORSDenySuffixes, d)
			}
		}
	}

	// WebAuthn configuration (RPID and origins are required; see Validate)
	if rpid := os.Getenv("WEBAUTHN_RPID"); rpid != "" {
		cfg.WebAuthn.RPID = rpid
	}
	if origins := os.Getenv("WEBAUTHN_ORIGINS"); origins != "" {
		cfg.WebAuthn.RPOrigins = strings.Split(origins, ",")
	}
	if displayName := os.Getenv("WEBAUTHN_DISPLAY_NAME"); displayName != "" {
		cfg.WebAuthn.RPDisplayName = displayName
	}

	// Vault configuration
	if vaultEnabled := os.Getenv("VAULT_ENABLED"); vaultEnabled == "true" || vaultEnabled == "1" {
		cfg.Vault.Enabled = true
	}
	if vaultAddr := os.Getenv("VAULT_ADDR"); vaultAddr != "" {
		cfg.Vault.Address = vaultAddr
	}
	if vaultToken := os.Getenv("VAULT_TOKEN"); vaultToken != "" {
		cfg.Vault.Token = vaultToken
	}
	if vaultMount := os.Getenv("VAULT_MOUNT_PATH"); vaultMount != "" {
		cfg.Vault.MountPath = vaultMount
	}
	if vaultSkipVerify := os.Getenv("VAULT_SKIP_VERIFY"); vaultSkipVerify == "true" || vaultSkipVerify == "1" {
		cfg.Vault.SkipVerify = true
	}

	// Audit configuration
	if auditEnabled := os.Getenv("AUDIT_ENABLED"); auditEnabled != "" {
		cfg.Audit.Enabled = auditEnabled == "true" || auditEnabled == "1"
	}
	if auditBackend := os.Getenv("AUDIT_BACKEND"); auditBackend != "" {
		cfg.Audit.Backend = auditBackend
	}
	if auditPath := os.Getenv("AUDIT_FILE_PATH"); auditPath != "" {
		cfg.Audit.FilePath = auditPath
	}

	// Service configuration
	if serviceName := os.Getenv("SERVICE_NAME"); serviceName != "" {
		cfg.Service.Name = serviceName
	}
	if serviceDesc := os.Getenv("SERVICE_DESCRIPTION"); serviceDesc != "" {
		cfg.Service.Description = serviceDesc
	}
	if serviceURL := os.Getenv("SERVICE_URL"); serviceURL != "" {
		cfg.Service.Website = serviceURL
	}
	if nip05Domain := os.Getenv("NIP05_DOMAIN"); nip05Domain != "" {
		cfg.Service.NIP05Domain = nip05Domain
	}
	if publishNIP89 := os.Getenv("PUBLISH_NIP89"); publishNIP89 == "true" || publishNIP89 == "1" {
		cfg.Service.PublishNIP89 = true
	}

	// Proxy configuration
	if proxyMode := os.Getenv("PROXY_MODE"); proxyMode != "" {
		cfg.Proxy.Mode = proxyMode
	}
	if proxyTimeout := os.Getenv("PROXY_TIMEOUT"); proxyTimeout != "" {
		cfg.Proxy.Timeout = getEnvInt("PROXY_TIMEOUT", 30)
	}

	// Discovery configuration (optional - disabled if URL is empty)
	if discoveryURL := os.Getenv("DISCOVERY_URL"); discoveryURL != "" {
		cfg.Discovery.URL = discoveryURL
	}
	if discoveryTimeout := os.Getenv("DISCOVERY_TIMEOUT"); discoveryTimeout != "" {
		cfg.Discovery.Timeout = getEnvInt("DISCOVERY_TIMEOUT", 5)
	}
	if discoveryMaxRelays := os.Getenv("DISCOVERY_MAX_RELAYS"); discoveryMaxRelays != "" {
		cfg.Discovery.MaxRelays = getEnvInt("DISCOVERY_MAX_RELAYS", 3)
	}
	if discoveryInclude := os.Getenv("DISCOVERY_INCLUDE_IN_BUNKER"); discoveryInclude != "" {
		cfg.Discovery.IncludeInBunker = discoveryInclude == "true" || discoveryInclude == "1"
	}

	// Lightning / LNURL-auth configuration
	if domain := os.Getenv("LNURL_AUTH_DOMAIN"); domain != "" {
		cfg.Lightning.Domain = domain
	}
	if v := os.Getenv("LIGHTNING_CONFIRM_FIRST_LOGIN"); v != "" {
		cfg.Lightning.ConfirmFirstLogin = v == "true" || v == "1"
	}

	// Recovery rate-limiting configuration
	if v := os.Getenv("RECOVERY_POW_DIFFICULTY"); v != "" {
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_POW_DIFFICULTY: %w", err)
		}
		cfg.Recovery.PoWDifficulty = i
	}
	if v := os.Getenv("RECOVERY_PER_USERNAME_LIMIT"); v != "" {
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_PER_USERNAME_LIMIT: %w", err)
		}
		cfg.Recovery.PerUsernameLimit = i
	}
	if v := os.Getenv("RECOVERY_PER_USERNAME_WINDOW"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_PER_USERNAME_WINDOW: %w", err)
		}
		cfg.Recovery.PerUsernameWindow = d
	}
	if v := os.Getenv("RECOVERY_GLOBAL_LIMIT"); v != "" {
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_GLOBAL_LIMIT: %w", err)
		}
		cfg.Recovery.GlobalLimit = i
	}
	if v := os.Getenv("RECOVERY_GLOBAL_WINDOW"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_GLOBAL_WINDOW: %w", err)
		}
		cfg.Recovery.GlobalWindow = d
	}
	if v := os.Getenv("RECOVERY_PER_IP_LIMIT"); v != "" {
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_PER_IP_LIMIT: %w", err)
		}
		cfg.Recovery.PerIPLimit = i
	}
	if v := os.Getenv("RECOVERY_PER_IP_WINDOW"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_PER_IP_WINDOW: %w", err)
		}
		cfg.Recovery.PerIPWindow = d
	}
	if v := os.Getenv("RECOVERY_TRUSTED_PROXY_HEADER"); v != "" {
		cfg.Recovery.TrustedProxyHeader = v
	}
	if v := os.Getenv("RECOVERY_IP_SECRET_ROTATION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RECOVERY_IP_SECRET_ROTATION: %w", err)
		}
		cfg.Recovery.IPSecretRotation = d
	}

	ss := &cfg.StaySignedIn
	ss.Sealer = getEnv("SESSION_SEALER", ss.Sealer)
	ss.Keyfile = getEnv("SESSION_SEAL_KEYFILE", ss.Keyfile)
	ss.VaultKey = getEnv("SESSION_SEAL_VAULT_KEY", ss.VaultKey)
	ss.MaxDays = getEnvInt("SESSION_SEAL_MAX_DAYS", ss.MaxDays)
	ss.IdleDays = getEnvInt("SESSION_IDLE_DAYS", ss.IdleDays)
	if v := os.Getenv("SESSION_SEAL_SPLIT"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid SESSION_SEAL_SPLIT: %w", err)
		}
		ss.Split = b
	}
	switch ss.Sealer {
	case "vault", "keyfile", "none":
	default:
		return nil, fmt.Errorf("invalid SESSION_SEALER %q: want vault, keyfile or none", ss.Sealer)
	}
	if ss.IdleDays < 1 {
		return nil, fmt.Errorf("invalid SESSION_IDLE_DAYS %d: must be at least 1", ss.IdleDays)
	}
	if ss.MaxDays < 0 {
		return nil, fmt.Errorf("invalid SESSION_SEAL_MAX_DAYS %d: must be 0 or more", ss.MaxDays)
	}

	return cfg, nil
}

// Validate checks settings the signer server cannot run without. It is
// separate from Load so tools that share the config but not these features
// (cmd/migrate) are not forced to set them.
func (c *Config) Validate() error {
	var missing []string
	if c.WebAuthn.RPID == "" {
		missing = append(missing, "WEBAUTHN_RPID (yaml webauthn.rpid)")
	}
	if len(c.WebAuthn.RPOrigins) == 0 {
		missing = append(missing, "WEBAUTHN_ORIGINS (yaml webauthn.rp_origins)")
	}
	if len(missing) > 0 {
		return fmt.Errorf("required configuration unset, refusing to start: %s", strings.Join(missing, ", "))
	}
	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if i, err := strconv.Atoi(value); err == nil {
			return i
		}
	}
	return defaultValue
}

// MapRelayToPublic converts an internal relay URL to its public URL.
// Returns the original URL if no mapping exists.
func (c *Config) MapRelayToPublic(internalURL string) string {
	if c.RelayPublicMappings == nil {
		return internalURL
	}
	if public, ok := c.RelayPublicMappings[internalURL]; ok {
		return public
	}
	return internalURL
}

// MapRelaysToPublic converts a slice of internal relay URLs to public URLs.
func (c *Config) MapRelaysToPublic(internalURLs []string) []string {
	if c.RelayPublicMappings == nil || len(c.RelayPublicMappings) == 0 {
		return internalURLs
	}
	result := make([]string, len(internalURLs))
	for i, url := range internalURLs {
		result[i] = c.MapRelayToPublic(url)
	}
	return result
}

// SealKeyfileBesideDB reports whether keyfile mode keeps its key file in the
// SQLite database's directory (or below it). A snapshot of that volume then holds
// both the seals and the key that opens them.
func (c *Config) SealKeyfileBesideDB() bool {
	if c.StaySignedIn.Sealer != "keyfile" || c.Storage.Type != "sqlite" || c.Storage.DSN == "" || c.StaySignedIn.Keyfile == "" {
		return false
	}
	dbDir, err1 := filepath.Abs(filepath.Dir(strings.TrimPrefix(c.Storage.DSN, "file:")))
	keyDir, err2 := filepath.Abs(filepath.Dir(c.StaySignedIn.Keyfile))
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(dbDir, keyDir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
