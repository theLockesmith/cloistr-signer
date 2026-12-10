package web

import (
	"context"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/authguard"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/ratelimit"
	"html/template"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/discovery"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/logintime"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/seal"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// EventPreview contains parsed event data for display in approval UI
type EventPreview struct {
	Kind        int      `json:"kind"`
	KindName    string   `json:"kind_name"`
	Content     string   `json:"content"`
	ContentFull string   `json:"content_full"`
	Tags        []string `json:"tags"`     // Human-readable tag summary
	Mentions    []string `json:"mentions"` // npubs mentioned
	CreatedAt   string   `json:"created_at"`
	HasContent  bool     `json:"has_content"`
}

// kindName returns a human-readable name for a Nostr event kind
func kindName(kind int) string {
	names := map[int]string{
		0:     "Metadata",
		1:     "Short Text Note",
		2:     "Recommend Relay",
		3:     "Follows",
		4:     "Encrypted DM",
		5:     "Event Deletion",
		6:     "Repost",
		7:     "Reaction",
		8:     "Badge Award",
		9:     "Group Chat Message",
		10:    "Group Chat Threaded Reply",
		11:    "Group Thread",
		12:    "Group Thread Reply",
		13:    "Seal",
		14:    "Direct Message",
		16:    "Generic Repost",
		17:    "Reaction to Website",
		40:    "Channel Creation",
		41:    "Channel Metadata",
		42:    "Channel Message",
		43:    "Channel Hide Message",
		44:    "Channel Mute User",
		1021:  "Bid",
		1022:  "Bid Confirmation",
		1040:  "OpenTimestamps",
		1059:  "Gift Wrap",
		1063:  "File Metadata",
		1311:  "Live Chat Message",
		1617:  "Patches",
		1621:  "Issues",
		1622:  "Replies",
		1971:  "Problem Tracker",
		1984:  "Reporting",
		1985:  "Label",
		4550:  "Community Post Approval",
		5000:  "Job Request",
		6000:  "Job Result",
		7000:  "Job Feedback",
		9041:  "Zap Goal",
		9734:  "Zap Request",
		9735:  "Zap",
		10000: "Mute List",
		10001: "Pin List",
		10002: "Relay List",
		10003: "Bookmark List",
		10004: "Communities List",
		10005: "Public Chats List",
		10006: "Blocked Relays List",
		10007: "Search Relays List",
		10009: "User Groups",
		10015: "Interests List",
		10030: "Emoji List",
		10096: "File Storage Servers",
		13194: "Wallet Info",
		21000: "Lightning Pub RPC",
		22242: "Client Authentication",
		23194: "Wallet Request",
		23195: "Wallet Response",
		24133: "NIP-46 Request",
		27235: "HTTP Auth",
		30000: "Follow Sets",
		30001: "Generic Lists",
		30002: "Relay Sets",
		30003: "Bookmark Sets",
		30004: "Curation Sets",
		30008: "Profile Badges",
		30009: "Badge Definition",
		30015: "Interest Sets",
		30017: "Create/Update Stall",
		30018: "Create/Update Product",
		30019: "Marketplace UI/UX",
		30020: "Product Sold as Auction",
		30023: "Long-form Content",
		30024: "Draft Long-form Content",
		30030: "Emoji Sets",
		30063: "Release Artifact Sets",
		30078: "App-specific Data",
		30311: "Live Event",
		30315: "User Statuses",
		30402: "Classified Listing",
		30403: "Draft Classified Listing",
		31922: "Date-Based Calendar Event",
		31923: "Time-Based Calendar Event",
		31924: "Calendar",
		31925: "Calendar Event RSVP",
		31989: "Handler Recommendation",
		31990: "Handler Information",
		34235: "Video Event",
		34236: "Short-form Portrait Video",
		34237: "Video View",
		34550: "Community Definition",
	}

	if name, ok := names[kind]; ok {
		return name
	}
	if kind >= 5000 && kind < 6000 {
		return "Job Request"
	}
	if kind >= 6000 && kind < 7000 {
		return "Job Result"
	}
	if kind >= 7000 && kind < 8000 {
		return "Job Feedback"
	}
	return fmt.Sprintf("Kind %d", kind)
}

// parseEventPreview parses a Nostr event JSON string into an EventPreview
func parseEventPreview(eventJSON string) *EventPreview {
	var event nostr.Event
	if err := json.Unmarshal([]byte(eventJSON), &event); err != nil {
		return nil
	}

	preview := &EventPreview{
		Kind:       event.Kind,
		KindName:   kindName(event.Kind),
		HasContent: len(event.Content) > 0,
	}

	// Truncate content for preview
	if len(event.Content) > 200 {
		preview.Content = event.Content[:200] + "..."
	} else {
		preview.Content = event.Content
	}
	preview.ContentFull = event.Content

	// Format created_at if present
	if event.CreatedAt > 0 {
		preview.CreatedAt = time.Unix(int64(event.CreatedAt), 0).Format("2006-01-02 15:04:05")
	}

	// Parse tags for context
	for _, tag := range event.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "p":
			// Mention
			if len(tag[1]) == 64 {
				npub, _ := nip19.EncodePublicKey(tag[1])
				if npub != "" {
					preview.Mentions = append(preview.Mentions, npub[:16]+"...")
				}
			}
		case "e":
			preview.Tags = append(preview.Tags, "replies to event")
		case "t":
			preview.Tags = append(preview.Tags, "#"+tag[1])
		case "a":
			preview.Tags = append(preview.Tags, "references article")
		}
	}

	return preview
}

//go:embed templates/*.html static/*
var content embed.FS

// StatusProvider provides signer status
type StatusProvider interface {
	GetStatus() map[string]interface{}
}

// RequestHandler handles pending request approvals
type RequestHandler interface {
	ApproveRequest(requestID string, pendingReq *storage.PendingRequest)
	DenyRequest(requestID string, pendingReq *storage.PendingRequest)
}

// Handler serves web UI pages
type Handler struct {
	config        *config.Config
	storage       storage.Storage
	authConfig    *auth.Config
	pageTemplates map[string]*template.Template
	status        StatusProvider
	reqHandler    RequestHandler
	discovery     DiscoveryClient
	limiter       ratelimit.Limiter   // shared auth attempt limits (nil = none; lockout still applies)
	ipHasher      *ratelimit.IPHasher // per-IP attempt limit (nil = off)
}

// SetAuthLimits gives the legacy web sign-in the same attempt limits as the
// API sign-in; pass the API handler's limiter and IP hasher.
func (h *Handler) SetAuthLimits(l ratelimit.Limiter, ih *ratelimit.IPHasher) {
	h.limiter, h.ipHasher = l, ih
}

func (h *Handler) authGuard() *authguard.Guard {
	return &authguard.Guard{Store: h.storage, Auth: h.authConfig, Cfg: h.config, Limiter: h.limiter, IPHasher: h.ipHasher}
}

// DiscoveryClient provides relay metadata lookup
type DiscoveryClient interface {
	GetRelayMetadata(ctx context.Context, relayURL string) *discovery.RelayMetadata
	GetNIP46Score(ctx context.Context, relayURL string) *discovery.NIP46Score
	Enabled() bool
}

// New creates a new web handler
func New(cfg *config.Config, store storage.Storage, status StatusProvider, reqHandler RequestHandler, disc DiscoveryClient) (*Handler, error) {
	// Create base template with functions
	funcs := template.FuncMap{
		"formatTime": func(t interface{}) string {
			switch v := t.(type) {
			case time.Time:
				return v.Format("2006-01-02 15:04:05")
			case *time.Time:
				if v == nil {
					return "Never"
				}
				return v.Format("2006-01-02 15:04:05")
			default:
				return ""
			}
		},
		"relativeTime": func(t interface{}) string {
			var tm time.Time
			switch v := t.(type) {
			case time.Time:
				tm = v
			case *time.Time:
				if v == nil {
					return "Never"
				}
				tm = *v
			default:
				return ""
			}

			now := time.Now()
			diff := now.Sub(tm)

			if diff < time.Minute {
				return "just now"
			} else if diff < time.Hour {
				mins := int(diff.Minutes())
				if mins == 1 {
					return "1 minute ago"
				}
				return fmt.Sprintf("%d minutes ago", mins)
			} else if diff < 24*time.Hour {
				hours := int(diff.Hours())
				if hours == 1 {
					return "1 hour ago"
				}
				return fmt.Sprintf("%d hours ago", hours)
			} else if diff < 7*24*time.Hour {
				days := int(diff.Hours() / 24)
				if days == 1 {
					return "yesterday"
				}
				return fmt.Sprintf("%d days ago", days)
			} else {
				return tm.Format("Jan 2, 2006")
			}
		},
		"truncate": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n] + "..."
		},
		"add": func(a, b int) int {
			return a + b
		},
		"json": func(v interface{}) template.JS {
			b, _ := json.Marshal(v)
			return template.JS(b)
		},
		"kindName": kindName,
		"npubShort": func(pubkey string) string {
			if len(pubkey) != 64 {
				return pubkey
			}
			npub, err := nip19.EncodePublicKey(pubkey)
			if err != nil {
				return pubkey[:12] + "..."
			}
			return npub[:12] + "..." + npub[len(npub)-4:]
		},
	}

	// Parse base template
	baseTmpl, err := template.New("base.html").Funcs(funcs).ParseFS(content, "templates/base.html")
	if err != nil {
		return nil, fmt.Errorf("failed to parse base template: %w", err)
	}

	// Create a map of page templates, each inheriting from base
	templates := make(map[string]*template.Template)
	pageFiles := []string{"home.html", "login.html", "register.html", "approval.html", "dashboard.html", "keys.html", "frost.html", "apps.html", "requests.html", "users.html", "settings.html"}

	for _, page := range pageFiles {
		// Clone base template
		tmpl, err := baseTmpl.Clone()
		if err != nil {
			return nil, fmt.Errorf("failed to clone base template: %w", err)
		}
		// Parse the page template
		tmpl, err = tmpl.ParseFS(content, "templates/"+page)
		if err != nil {
			return nil, fmt.Errorf("failed to parse template %s: %w", page, err)
		}
		templates[page] = tmpl
	}

	return &Handler{
		config:  cfg,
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
		pageTemplates: templates,
		status:        status,
		reqHandler:    reqHandler,
		discovery:     disc,
	}, nil
}

// RegisterRoutes registers web UI routes
// If the React SPA build exists, it will be served for UI routes
// Otherwise, falls back to Go templates
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	// Check if SPA is available
	if IsSPAEnabled() {
		h.registerSPARoutes(mux)
		return
	}

	// Fall back to Go templates
	h.registerTemplateRoutes(mux)
}

// registerSPARoutes registers routes when serving the React SPA
func (h *Handler) registerSPARoutes(mux *http.ServeMux) {
	slog.Info("serving React SPA for web UI")

	// Create SPA handler
	spa := NewSPAHandler(DevSPAPath())

	// Runtime config for the UI. An exact route, so it never falls through to
	// the SPA's index.html.
	mux.HandleFunc("/config.js", runtimeConfigHandler())

	// Legacy web API endpoints (for backward compatibility with existing clients)
	mux.HandleFunc("/web/api/login", h.handleAPILogin)
	mux.HandleFunc("/web/api/login/nip07", h.handleAPINIP07Login)
	mux.HandleFunc("/web/api/register", h.handleAPIRegister)
	mux.HandleFunc("/web/api/approve", h.requireAuth(h.handleAPIApprove))
	mux.HandleFunc("/web/api/deny", h.requireAuth(h.handleAPIDeny))
	mux.HandleFunc("/web/api/settings/pubkey", h.requireAuth(h.handleAPISettingsPubkey))
	mux.HandleFunc("/web/api/relay/check", h.requireAuth(h.handleAPIRelayCheck))

	// Logout endpoint (clears cookie)
	mux.HandleFunc("/logout", h.handleLogout)

	// Keep legacy /static/ route for any hardcoded references
	mux.HandleFunc("/static/", h.handleStatic)

	// Serve SPA for all other routes (assets, pages, etc.)
	// The SPA handles client-side routing for /login, /dashboard, /keys, etc.
	mux.Handle("/", spa)
}

// registerTemplateRoutes registers routes for Go template-based UI (legacy)
func (h *Handler) registerTemplateRoutes(mux *http.ServeMux) {
	slog.Info("serving Go templates for web UI")

	// Runtime config, served in template mode too so the route is the same
	// whichever UI is built in.
	mux.HandleFunc("/config.js", runtimeConfigHandler())

	// Static files
	mux.HandleFunc("/static/", h.handleStatic)

	// Public pages
	mux.HandleFunc("/", h.handleHome)
	mux.HandleFunc("/login", h.handleLogin)
	mux.HandleFunc("/register", h.handleRegister)

	// Authorization pages (can be accessed via link)
	mux.HandleFunc("/approve/", h.handleApproval)

	// Protected pages (require auth)
	mux.HandleFunc("/dashboard", h.requireAuth(h.handleDashboard))
	mux.HandleFunc("/keys", h.requireAuth(h.handleKeys))
	mux.HandleFunc("/frost", h.requireAuth(h.handleFrost))
	mux.HandleFunc("/apps", h.requireAuth(h.handleApps))
	mux.HandleFunc("/requests", h.requireAuth(h.handleRequests))
	mux.HandleFunc("/users", h.requireAuth(h.handleUsers))
	mux.HandleFunc("/settings", h.requireAuth(h.handleSettings))

	// Logout (GET - simple redirect)
	mux.HandleFunc("/logout", h.handleLogout)

	// API endpoints for web UI
	mux.HandleFunc("/web/api/login", h.handleAPILogin)
	mux.HandleFunc("/web/api/login/nip07", h.handleAPINIP07Login)
	mux.HandleFunc("/web/api/register", h.handleAPIRegister)
	mux.HandleFunc("/web/api/approve", h.requireAuth(h.handleAPIApprove))
	mux.HandleFunc("/web/api/deny", h.requireAuth(h.handleAPIDeny))
	mux.HandleFunc("/web/api/settings/pubkey", h.requireAuth(h.handleAPISettingsPubkey))
	mux.HandleFunc("/web/api/relay/check", h.requireAuth(h.handleAPIRelayCheck))
}

// handleStatic serves static files
func (h *Handler) handleStatic(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	data, err := content.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Set content type based on extension
	if strings.HasSuffix(path, ".css") {
		w.Header().Set("Content-Type", "text/css")
	} else if strings.HasSuffix(path, ".js") {
		w.Header().Set("Content-Type", "application/javascript")
	} else if strings.HasSuffix(path, ".svg") {
		w.Header().Set("Content-Type", "image/svg+xml")
	}

	w.Write(data)
}

// handleHome serves the home/landing page
func (h *Handler) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	// Check if user is logged in
	user := h.getCurrentUser(r)
	if user != nil {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	h.render(w, "home.html", map[string]interface{}{
		"Title": "Cloistr Signer",
	})
}

// handleLogin serves the login page
func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	// Check if already logged in
	user := h.getCurrentUser(r)
	if user != nil {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	h.render(w, "login.html", map[string]interface{}{
		"Title": "Login - Cloistr Signer",
	})
}

// handleRegister serves the registration page
func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	h.render(w, "register.html", map[string]interface{}{
		"Title": "Register - Cloistr Signer",
	})
}

// handleApproval serves the authorization approval page
func (h *Handler) handleApproval(w http.ResponseWriter, r *http.Request) {
	// Extract request ID from path: /approve/{id}
	requestID := strings.TrimPrefix(r.URL.Path, "/approve/")
	if requestID == "" {
		http.Error(w, "Missing request ID", http.StatusBadRequest)
		return
	}

	// Get the pending request
	req, err := h.storage.GetPendingRequest(r.Context(), requestID)
	if err != nil {
		if err == storage.ErrRequestNotFound || err == storage.ErrRequestExpired {
			h.render(w, "approval.html", map[string]interface{}{
				"Title":   "Request Not Found",
				"Error":   "This authorization request was not found or has expired.",
				"Expired": true,
			})
			return
		}
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	// Check if request is expired
	if time.Now().After(req.ExpiresAt) {
		h.render(w, "approval.html", map[string]interface{}{
			"Title":   "Request Expired",
			"Error":   "This authorization request has expired.",
			"Expired": true,
		})
		return
	}

	// Parse event preview if this is a sign_event request
	var eventPreview *EventPreview
	if req.Method == "sign_event" {
		if eventJSON, ok := req.Params["0"].(string); ok {
			eventPreview = parseEventPreview(eventJSON)
		}
	}

	// Get key name for display (approval requires admin view of all keys)
	var keyName string
	keys, _ := h.storage.ListAllKeys(r.Context())
	for _, key := range keys {
		if key.Pubkey == req.KeyPubkey {
			keyName = key.Name
			break
		}
	}

	h.render(w, "approval.html", map[string]interface{}{
		"Title":        "Authorize Request - Cloistr Signer",
		"Request":      req,
		"RequestID":    requestID,
		"ExpiresIn":    time.Until(req.ExpiresAt).Round(time.Second).String(),
		"EventPreview": eventPreview,
		"KeyName":      keyName,
	})
}

// handleDashboard serves the admin dashboard
func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	status := h.status.GetStatus()

	// Get counts - filter keys by current user
	var keys []*storage.Key
	if user != nil {
		keys, _ = h.storage.ListKeys(r.Context(), user.ID)
	}
	users, _ := h.storage.ListUsers(r.Context())
	policies, _ := h.storage.ListPolicies(r.Context())

	// Count pending requests
	pendingCount := 0
	for _, key := range keys {
		pending, _ := h.storage.ListPendingRequests(r.Context(), key.Pubkey)
		pendingCount += len(pending)
	}

	h.render(w, "dashboard.html", map[string]interface{}{
		"Title":           "Dashboard - Cloistr Signer",
		"User":            user,
		"Status":          status,
		"KeyCount":        len(keys),
		"UserCount":       len(users),
		"PolicyCount":     len(policies),
		"PendingCount":    pendingCount,
		"ConnectedRelays": status["connected_relays"],
	})
}

// handleKeys serves the keys management page
func (h *Handler) handleKeys(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	var keys []*storage.Key
	if user != nil {
		keys, _ = h.storage.ListKeys(r.Context(), user.ID)
	}

	h.render(w, "keys.html", map[string]interface{}{
		"Title": "Keys - Cloistr Signer",
		"User":  user,
		"Keys":  keys,
	})
}

// FrostKeyView represents a FROST key for the web UI
type FrostKeyView struct {
	ID          string
	Name        string
	Pubkey      string
	Threshold   int
	TotalShares int
	LocalShares int
	CanSign     bool
	CreatedAt   string
}

// FrostShareView represents a FROST share for the web UI
type FrostShareView struct {
	ID           string
	ShareIndex   int
	IsLocal      bool
	HolderPubkey string
}

func (h *Handler) handleFrost(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)

	// List FROST keys from storage
	frostKeys, err := h.storage.ListFrostKeys(r.Context())
	if err != nil {
		slog.Error("failed to list FROST keys", "error", err)
		frostKeys = []*storage.FrostKey{}
	}

	// Build view models with share info
	keyViews := make([]FrostKeyView, 0, len(frostKeys))
	for _, key := range frostKeys {
		// Count local shares
		shares, _ := h.storage.ListFrostShares(r.Context(), key.ID)
		localCount := 0
		for _, s := range shares {
			if s.IsLocal {
				localCount++
			}
		}

		keyViews = append(keyViews, FrostKeyView{
			ID:          key.ID,
			Name:        key.Name,
			Pubkey:      key.Pubkey,
			Threshold:   key.Threshold,
			TotalShares: key.TotalShares,
			LocalShares: localCount,
			CanSign:     localCount >= key.Threshold,
			CreatedAt:   key.CreatedAt.Format("2006-01-02 15:04"),
		})
	}

	h.render(w, "frost.html", map[string]interface{}{
		"Title":     "FROST Keys - Cloistr Signer",
		"User":      user,
		"FrostKeys": keyViews,
	})
}

// AppPermissions groups permissions by key for display
type AppPermissions struct {
	KeyID       string
	KeyName     string
	KeyPubkey   string
	Permissions []*storage.Permission
}

// AppGroup represents an app with all its sessions (permissions) for a key
type AppGroup struct {
	AppName      string                // Display name (or npub if empty)
	AppURL       string                // App URL if available
	AppImage     string                // App icon URL if available
	Sessions     []*storage.Permission // All sessions/permissions for this app
	SessionCount int                   // Number of sessions
	LastUsedAt   *time.Time            // Most recent activity across all sessions
}

// KeyApps represents all apps connected to a key, grouped by app name
type KeyApps struct {
	KeyID         string
	KeyName       string
	KeyPubkey     string
	Apps          []AppGroup
	TotalSessions int
}

// handleApps serves the connected apps management page
func (h *Handler) handleApps(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	var keys []*storage.Key
	if user != nil {
		keys, _ = h.storage.ListKeys(r.Context(), user.ID)
	}

	var keyApps []KeyApps
	totalUnknown := 0
	for _, key := range keys {
		perms, _ := h.storage.ListPermissions(r.Context(), key.Pubkey)
		if len(perms) == 0 {
			continue
		}

		// Group permissions by app name
		appGroups := groupPermissionsByApp(perms)

		// Count unknown apps
		for _, g := range appGroups {
			if g.AppName == "" {
				totalUnknown += g.SessionCount
			}
		}

		keyApps = append(keyApps, KeyApps{
			KeyID:         key.ID,
			KeyName:       key.Name,
			KeyPubkey:     key.Pubkey,
			Apps:          appGroups,
			TotalSessions: len(perms),
		})
	}

	h.render(w, "apps.html", map[string]interface{}{
		"Title":        "Connected Apps - Cloistr Signer",
		"User":         user,
		"KeyApps":      keyApps,
		"Keys":         keys,
		"TotalUnknown": totalUnknown,
	})
}

// groupPermissionsByApp groups permissions by app name, with unknown apps grouped together
func groupPermissionsByApp(perms []*storage.Permission) []AppGroup {
	// Group by app name (empty string = all unknown apps grouped together)
	groups := make(map[string]*AppGroup)

	for _, perm := range perms {
		appKey := perm.AppName
		if appKey == "" {
			// Group all unknown apps together for bulk revocation
			appKey = ""
		}

		group, exists := groups[appKey]
		if !exists {
			group = &AppGroup{
				AppName:  perm.AppName,
				AppURL:   perm.AppURL,
				AppImage: perm.AppImage,
			}
			groups[appKey] = group
		}

		group.Sessions = append(group.Sessions, perm)
		group.SessionCount++

		// Track most recent activity
		if perm.LastUsedAt != nil {
			if group.LastUsedAt == nil || perm.LastUsedAt.After(*group.LastUsedAt) {
				group.LastUsedAt = perm.LastUsedAt
			}
		}
	}

	// Convert to slice and sort by last used (most recent first)
	result := make([]AppGroup, 0, len(groups))
	for _, group := range groups {
		result = append(result, *group)
	}

	// Sort: known apps first (by name), then unknown apps
	sort.Slice(result, func(i, j int) bool {
		// Known apps before unknown
		if (result[i].AppName != "") != (result[j].AppName != "") {
			return result[i].AppName != ""
		}
		// Within same category, sort by last used (most recent first)
		if result[i].LastUsedAt != nil && result[j].LastUsedAt != nil {
			return result[i].LastUsedAt.After(*result[j].LastUsedAt)
		}
		if result[i].LastUsedAt != nil {
			return true
		}
		if result[j].LastUsedAt != nil {
			return false
		}
		// Fall back to app name or pubkey
		return result[i].AppName < result[j].AppName
	})

	return result
}

// handleRequests serves the pending requests page
func (h *Handler) handleRequests(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	var keys []*storage.Key
	if user != nil {
		keys, _ = h.storage.ListKeys(r.Context(), user.ID)
	}

	var allPending []*storage.PendingRequest
	for _, key := range keys {
		pending, _ := h.storage.ListPendingRequests(r.Context(), key.Pubkey)
		allPending = append(allPending, pending...)
	}

	h.render(w, "requests.html", map[string]interface{}{
		"Title":    "Pending Requests - Cloistr Signer",
		"User":     user,
		"Requests": allPending,
	})
}

// handleUsers serves the users management page (admin only)
func (h *Handler) handleUsers(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	if user == nil || !(user.IsAdmin() || h.config.Auth.IsAdminUserID(user.ID)) {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	users, _ := h.storage.ListUsers(r.Context())

	// Get platform users and services for admin tab
	platformUsers, _, _ := h.storage.ListPlatformUsers(r.Context(), 100, 0)
	services, _ := h.storage.ListServices(r.Context())

	h.render(w, "users.html", map[string]interface{}{
		"Title":         "Users - Cloistr Signer",
		"User":          user,
		"Users":         users,
		"PlatformUsers": platformUsers,
		"Services":      services,
	})
}

func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	// Get full user account info
	account, err := h.storage.GetUser(r.Context(), user.ID)
	if err != nil {
		http.Error(w, "Failed to load account", http.StatusInternalServerError)
		return
	}

	h.render(w, "settings.html", map[string]interface{}{
		"Title":   "Settings - Cloistr Signer",
		"User":    user,
		"Account": account,
	})
}

// newAuthCookie builds a Secure HttpOnly Lax session cookie (auth_token unless
// CLOISTR_AUTH_COOKIE_NAME is set).
// When cfg.Auth.CookieDomain is non-empty (e.g. ".cloistr.xyz" in prod), the
// Domain attribute is set so the cookie is shared across all *.cloistr.xyz
// subdomains (cross-subdomain SSO). When empty (dev/localhost), Domain is
// omitted and the browser scopes the cookie to the issuing host only.
func (h *Handler) newAuthCookie(token string, expiresAt time.Time) *http.Cookie {
	c := &http.Cookie{
		Name:     h.config.Auth.SessionCookieName(),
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

// clearAuthCookie returns a cookie that immediately expires the session cookie.
// The Domain attribute must match the one used when the cookie was set.
func (h *Handler) clearAuthCookie() *http.Cookie {
	c := &http.Cookie{
		Name:     h.config.Auth.SessionCookieName(),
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

// API handlers

// handleAPILogin handles login form submission
func (h *Handler) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Times each step and writes the sign-in's log line on the way out.
	lt := logintime.Start()
	defer lt.Finish()

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		MFACode  string `json:"mfa_code"`
		Remember bool   `json:"remember"` // "Remember this device" checkbox
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		lt.Fail("bad_request")
		h.jsonError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Same protections as /api/v1/users/login (shared in authguard): attempt
	// limits, lockout on wrong passwords and wrong MFA codes, and single-use
	// backup codes. This endpoint once had none of them.
	guard := h.authGuard()
	lt.Step("decode")
	attempt, ok := guard.Begin(r, req.Username)
	lt.Step("guard")
	if !ok {
		lt.Fail("rate_limited")
		h.jsonError(w, http.StatusTooManyRequests, "Too many attempts; try again later")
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
		lt.Fail("unknown_user")
		attempt.Fail(r.Context(), nil, "unknown user")
		h.jsonError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Check lockout
	if user.LockedUntil != nil && time.Now().Before(*user.LockedUntil) {
		lt.Fail("locked")
		h.jsonError(w, http.StatusForbidden, "Account locked")
		return
	}

	// Verify password
	passwordOK := auth.VerifyPassword(req.Password, user.PasswordHash)
	lt.Step("bcrypt")
	if !passwordOK {
		lt.Fail("password")
		attempt.Fail(r.Context(), user, "password")
		h.jsonError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Check MFA
	if user.MFAEnabled {
		if req.MFACode == "" {
			lt.Fail("mfa_required")
			h.jsonResponse(w, http.StatusOK, map[string]interface{}{
				"mfa_required": true,
			})
			return
		}
		mfaOK := guard.CheckMFA(r.Context(), user, req.MFACode)
		lt.Step("mfa")
		if !mfaOK {
			lt.Fail("mfa")
			attempt.Fail(r.Context(), user, "mfa")
			h.jsonError(w, http.StatusUnauthorized, "Invalid MFA code")
			return
		}
	}

	// Reset failed logins
	h.storage.ResetFailedLogins(r.Context(), user.ID)
	lt.Step("reset_failed_logins")

	// Create database session for activity tracking
	sessionID, err := auth.GenerateSessionID()
	if err != nil {
		lt.Fail("session_error")
		h.jsonError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}

	now := time.Now()
	var expiresAt time.Time
	if req.Remember {
		// "Remember this device" - use extended expiry
		expiresAt = now.Add(time.Duration(h.config.Auth.RememberDeviceDays) * 24 * time.Hour)
	} else {
		// Standard session - use JWT expiry as max lifetime
		expiresAt = now.Add(time.Duration(h.config.Auth.JWTExpiry) * time.Hour)
	}

	// Privacy-architecture §3.6: per-session IPs not retained.
	session := &storage.UserSession{
		ID:             sessionID,
		UserID:         user.ID,
		UserAgent:      r.UserAgent(),
		RememberDevice: req.Remember,
		LastActivity:   &now,
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
	}
	if err := h.storage.CreateUserSession(r.Context(), session); err != nil {
		slog.Warn("failed to create user session", "error", err)
		// Continue anyway - session tracking is not critical
	}
	lt.Step("session_create")

	// Generate token with session ID
	token, _, err := auth.GenerateJWTWithSession(h.authConfig, user.ID, user.Username, sessionID)
	if err != nil {
		lt.Fail("token_error")
		h.jsonError(w, http.StatusInternalServerError, "Failed to generate token")
		return
	}

	// Set parent-domain session cookie for cross-subdomain SSO.
	http.SetCookie(w, h.newAuthCookie(token, expiresAt))

	// Logged by lt.Finish once the response is written, with duration_ms.
	lt.Succeed("username", user.Username, "remember", req.Remember)

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success":  true,
		"redirect": "/dashboard",
	})
}

// handleAPINIP07Login handles NIP-07 login
func (h *Handler) handleAPINIP07Login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Pubkey    string `json:"pubkey"`
		Signature string `json:"signature"`
		Challenge string `json:"challenge"`
		Remember  bool   `json:"remember"` // "Remember this device" checkbox
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Verify the NIP-07 Schnorr signature before trusting the pubkey claim.
	// The client sends a signed kind-27235 nostr event in the Signature field.
	// We verify: (1) event.PubKey == req.Pubkey, (2) the "challenge" tag matches
	// req.Challenge, (3) the BIP-340 Schnorr signature is valid.
	var authEvent nostr.Event
	if err := json.Unmarshal([]byte(req.Signature), &authEvent); err != nil {
		h.jsonError(w, http.StatusBadRequest, "Invalid signature: expected signed event JSON")
		return
	}
	if authEvent.PubKey != req.Pubkey {
		h.jsonError(w, http.StatusUnauthorized, "Pubkey mismatch")
		return
	}
	challengeOK := false
	for _, tag := range authEvent.Tags {
		if len(tag) >= 2 && tag[0] == "challenge" && tag[1] == req.Challenge {
			challengeOK = true
			break
		}
	}
	if !challengeOK {
		h.jsonError(w, http.StatusUnauthorized, "Challenge mismatch")
		return
	}
	if ok, err := authEvent.CheckSignature(); err != nil || !ok {
		h.jsonError(w, http.StatusUnauthorized, "Invalid signature")
		return
	}

	// Check if pubkey belongs to a registered user
	user, err := h.storage.GetUserByPubkey(r.Context(), req.Pubkey)
	if err != nil {
		// Fall back to admin pubkeys config for backwards compatibility
		isAdmin := false
		for _, admin := range h.config.Auth.AdminPubkeys {
			if admin == req.Pubkey {
				isAdmin = true
				break
			}
		}
		if !isAdmin {
			h.jsonError(w, http.StatusForbidden, "No account linked to this pubkey")
			return
		}
		// Ensure platform user exists for cross-service authorization
		if err := h.storage.EnsurePlatformUser(r.Context(), req.Pubkey); err != nil {
			slog.Warn("failed to ensure platform user for admin", "error", err, "pubkey", req.Pubkey[:16]+"...")
		}
		// Config-based admin login (no session tracking for these legacy logins)
		token, expiresAt, err := auth.GenerateJWT(h.authConfig, req.Pubkey, "admin:"+req.Pubkey[:8])
		if err != nil {
			h.jsonError(w, http.StatusInternalServerError, "Failed to generate token")
			return
		}
		http.SetCookie(w, h.newAuthCookie(token, expiresAt))
		slog.Info("admin logged in via NIP-07 (config)", "pubkey", req.Pubkey[:16]+"...")
		h.jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success":  true,
			"redirect": "/dashboard",
		})
		return
	}

	// Ensure platform user exists for cross-service authorization
	if err := h.storage.EnsurePlatformUser(r.Context(), req.Pubkey); err != nil {
		slog.Warn("failed to ensure platform user", "error", err, "pubkey", req.Pubkey[:16]+"...")
	}

	// Create database session for activity tracking
	sessionID, err := auth.GenerateSessionID()
	if err != nil {
		h.jsonError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}

	now := time.Now()
	var expiresAt time.Time
	if req.Remember {
		// "Remember this device" - use extended expiry
		expiresAt = now.Add(time.Duration(h.config.Auth.RememberDeviceDays) * 24 * time.Hour)
	} else {
		// Standard session - use JWT expiry as max lifetime
		expiresAt = now.Add(time.Duration(h.config.Auth.JWTExpiry) * time.Hour)
	}

	// Privacy-architecture §3.6: per-session IPs not retained.
	session := &storage.UserSession{
		ID:             sessionID,
		UserID:         user.ID,
		UserAgent:      r.UserAgent(),
		RememberDevice: req.Remember,
		LastActivity:   &now,
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
	}
	if err := h.storage.CreateUserSession(r.Context(), session); err != nil {
		slog.Warn("failed to create user session", "error", err)
		// Continue anyway - session tracking is not critical
	}

	// Generate token with session ID
	token, _, err := auth.GenerateJWTWithSession(h.authConfig, user.ID, user.Username, sessionID)
	if err != nil {
		h.jsonError(w, http.StatusInternalServerError, "Failed to generate token")
		return
	}

	http.SetCookie(w, h.newAuthCookie(token, expiresAt))

	slog.Info("user logged in via NIP-07", "username", user.Username, "pubkey", req.Pubkey[:16]+"...", "remember", req.Remember)

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success":  true,
		"redirect": "/dashboard",
	})
}

// handleAPIRegister handles registration form submission
func (h *Handler) handleAPIRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
		Pubkey   string `json:"pubkey"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Validate
	if len(req.Username) < 3 {
		h.jsonError(w, http.StatusBadRequest, "Username must be at least 3 characters")
		return
	}
	if strings.Contains(req.Username, ":") {
		h.jsonError(w, http.StatusBadRequest, "Username may not contain ':'")
		return
	}
	if len(req.Password) < 8 {
		h.jsonError(w, http.StatusBadRequest, "Password must be at least 8 characters")
		return
	}

	// Parse pubkey (npub bech32 or hex)
	pubkeyHex := ""
	if req.Pubkey != "" {
		if strings.HasPrefix(req.Pubkey, "npub1") {
			_, val, err := nip19.Decode(req.Pubkey)
			if err != nil {
				h.jsonError(w, http.StatusBadRequest, "Invalid npub format")
				return
			}
			pubkeyHex = val.(string)
		} else {
			// Validate hex format
			if len(req.Pubkey) != 64 {
				h.jsonError(w, http.StatusBadRequest, "Public key must be 64 hex characters or npub format")
				return
			}
			if _, err := hex.DecodeString(req.Pubkey); err != nil {
				h.jsonError(w, http.StatusBadRequest, "Invalid hex public key")
				return
			}
			pubkeyHex = req.Pubkey
		}
	}

	// Check if exists
	if _, err := h.storage.GetUserByUsername(r.Context(), req.Username); err == nil {
		h.jsonError(w, http.StatusConflict, "Username already exists")
		return
	}

	// Hash password
	hash, err := auth.HashPassword(req.Password, h.authConfig.BcryptCost)
	if err != nil {
		h.jsonError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	// Determine role: first user gets admin
	role := "user"
	existingUsers, _ := h.storage.ListUsers(r.Context())
	if len(existingUsers) == 0 {
		role = "admin"
	}

	// Create user
	userID, _ := auth.GenerateUserID()
	now := time.Now()
	user := &storage.User{
		ID:           userID,
		Username:     req.Username,
		Email:        req.Email,
		Pubkey:       pubkeyHex,
		Role:         role,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := h.storage.CreateUser(r.Context(), user); err != nil {
		h.jsonError(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	slog.Info("user registered via web", "username", req.Username, "role", role)

	h.jsonResponse(w, http.StatusCreated, map[string]interface{}{
		"success":  true,
		"redirect": "/login",
	})
}

// endSession deletes a sign-in session and its stay-signed-in seals. Replicas
// holding a key restored from those seals lock it on their next reconcile pass.
func (h *Handler) endSession(ctx context.Context, sessionID string) {
	if _, err := h.storage.DeleteSessionSealsBySession(ctx, sessionID); err != nil {
		slog.Warn("end session: delete seals", "session_id", sessionID, "error", err)
	}
	h.storage.DeleteUserSession(ctx, sessionID)
}

// handleLogout clears the auth cookie and redirects to login
func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Delete the session from the database if it exists
	if cookie, err := r.Cookie(h.config.Auth.SessionCookieName()); err == nil {
		if claims, err := auth.ValidateJWT(h.authConfig, cookie.Value); err == nil && claims.SessionID != "" {
			h.endSession(r.Context(), claims.SessionID)
		}
	}

	// Clear the auth cookie by setting it to expire in the past
	// Clear the parent-domain cookie. Domain must match the issuing Set-Cookie.
	http.SetCookie(w, h.clearAuthCookie())
	http.SetCookie(w, seal.ClearSplitHalfCookie())
	http.Redirect(w, r, "/login", http.StatusFound)
}

// handleAPIApprove handles request approval
func (h *Handler) handleAPIApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		RequestID    string `json:"request_id"`
		Remember     bool   `json:"remember"`
		AllowedKinds []int  `json:"allowed_kinds,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	// Get pending request
	pendingReq, err := h.storage.GetPendingRequest(r.Context(), req.RequestID)
	if err != nil {
		h.jsonError(w, http.StatusNotFound, "Request not found or expired")
		return
	}

	// If remember, create a persistent permission
	if req.Remember {
		perm := &storage.Permission{
			KeyID:        pendingReq.KeyPubkey,
			UserPubkey:   pendingReq.ClientPubkey,
			Methods:      []string{pendingReq.Method, "connect"},
			AllowedKinds: req.AllowedKinds,
		}
		h.storage.SetPermission(r.Context(), perm)

		if len(req.AllowedKinds) > 0 {
			slog.Info("request approved via web with kind restriction",
				"id", req.RequestID,
				"method", pendingReq.Method,
				"allowed_kinds", req.AllowedKinds)
		} else {
			slog.Info("request approved via web with full access",
				"id", req.RequestID,
				"method", pendingReq.Method)
		}
	} else {
		slog.Info("request approved via web (one-time)", "id", req.RequestID, "method", pendingReq.Method)
	}

	// Delete and notify signer
	h.storage.DeletePendingRequest(r.Context(), req.RequestID)
	h.reqHandler.ApproveRequest(req.RequestID, pendingReq)

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Request approved",
	})
}

// handleAPIDeny handles request denial
func (h *Handler) handleAPIDeny(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		RequestID string `json:"request_id"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, http.StatusBadRequest, "Invalid request")
		return
	}

	pendingReq, err := h.storage.GetPendingRequest(r.Context(), req.RequestID)
	if err != nil {
		h.jsonError(w, http.StatusNotFound, "Request not found or expired")
		return
	}

	h.storage.DeletePendingRequest(r.Context(), req.RequestID)
	h.reqHandler.DenyRequest(req.RequestID, pendingReq)

	slog.Info("request denied via web", "id", req.RequestID, "method", pendingReq.Method)

	h.jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"message": "Request denied",
	})
}

// handleAPISettingsPubkey handles linking/unlinking pubkey for extension login
func (h *Handler) handleAPISettingsPubkey(w http.ResponseWriter, r *http.Request) {
	user := h.getCurrentUser(r)
	if user == nil {
		h.jsonError(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	// Get full user account
	account, err := h.storage.GetUser(r.Context(), user.ID)
	if err != nil {
		h.jsonError(w, http.StatusInternalServerError, "Failed to load account")
		return
	}

	switch r.Method {
	case http.MethodPost:
		// Link pubkey
		var req struct {
			Pubkey string `json:"pubkey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			h.jsonError(w, http.StatusBadRequest, "Invalid request")
			return
		}

		pubkey := req.Pubkey
		if pubkey == "" {
			h.jsonError(w, http.StatusBadRequest, "Pubkey is required")
			return
		}

		// Parse pubkey (npub bech32 or hex)
		if strings.HasPrefix(pubkey, "npub") {
			_, val, err := nip19.Decode(pubkey)
			if err != nil {
				h.jsonError(w, http.StatusBadRequest, "Invalid npub format")
				return
			}
			pubkey = val.(string)
		}

		// Validate hex format
		if len(pubkey) != 64 {
			h.jsonError(w, http.StatusBadRequest, "Invalid pubkey length")
			return
		}

		// Check if pubkey is already linked to another account
		existingUser, _ := h.storage.GetUserByPubkey(r.Context(), pubkey)
		if existingUser != nil && existingUser.ID != account.ID {
			h.jsonError(w, http.StatusConflict, "This pubkey is already linked to another account")
			return
		}

		// Update user
		account.Pubkey = pubkey
		if err := h.storage.UpdateUser(r.Context(), account); err != nil {
			h.jsonError(w, http.StatusInternalServerError, "Failed to update account")
			return
		}

		slog.Info("pubkey linked to account", "user", account.Username, "pubkey", pubkey[:16]+"...")
		h.jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Pubkey linked successfully",
		})

	case http.MethodDelete:
		// Unlink pubkey
		account.Pubkey = ""
		if err := h.storage.UpdateUser(r.Context(), account); err != nil {
			h.jsonError(w, http.StatusInternalServerError, "Failed to update account")
			return
		}

		slog.Info("pubkey unlinked from account", "user", account.Username)
		h.jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Pubkey unlinked",
		})

	default:
		h.jsonError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// Helper methods

func (h *Handler) render(w http.ResponseWriter, name string, data map[string]interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl, ok := h.pageTemplates[name]
	if !ok {
		slog.Error("template not found", "template", name)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		slog.Error("template error", "template", name, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
	}
}

func (h *Handler) jsonResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func (h *Handler) jsonError(w http.ResponseWriter, status int, message string) {
	h.jsonResponse(w, status, map[string]string{"error": message})
}

func (h *Handler) getCurrentUser(r *http.Request) *storage.User {
	cookie, err := r.Cookie(h.config.Auth.SessionCookieName())
	if err != nil {
		return nil
	}

	claims, err := auth.ValidateJWT(h.authConfig, cookie.Value)
	if err != nil {
		return nil
	}

	// Check if this is a config-based admin login (NIP-07 via AdminPubkeys).
	// The pubkey decides, never the "admin:" username prefix.
	if h.config.Auth.IsAdminPubkey(claims.UserID) {
		return &storage.User{
			ID:       claims.UserID,
			Username: claims.Username,
			Role:     "admin",
		}
	}

	// If we have a session ID, verify the session is still valid
	if claims.SessionID != "" {
		session, err := h.storage.GetUserSession(r.Context(), claims.SessionID)
		if err != nil {
			// Session not found or expired
			return nil
		}

		// Check inactivity timeout for non-remembered sessions
		if !session.RememberDevice && session.LastActivity != nil {
			inactivityTimeout := time.Duration(h.config.Auth.SessionInactivityMinutes) * time.Minute
			if time.Since(*session.LastActivity) > inactivityTimeout {
				// Session inactive too long - delete it
				h.endSession(r.Context(), claims.SessionID)
				return nil
			}
		}

		// Update last activity (fire and forget - don't block on this)
		go h.storage.UpdateUserSessionActivity(r.Context(), claims.SessionID)
	}

	user, err := h.storage.GetUser(r.Context(), claims.UserID)
	if err != nil {
		return nil
	}

	return user
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := h.getCurrentUser(r)
		if user == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

// RelayCheckResponse contains the result of checking a relay
type RelayCheckResponse struct {
	URL            string `json:"url"`
	Valid          bool   `json:"valid"`
	Warning        bool   `json:"warning"`
	WarningMessage string `json:"warning_message,omitempty"`
	Name           string `json:"name,omitempty"`
	Description    string `json:"description,omitempty"`
}

// NIP11Info represents the NIP-11 relay information document
type NIP11Info struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Pubkey      string `json:"pubkey,omitempty"`
	Contact     string `json:"contact,omitempty"`
}

// handleAPIRelayCheck checks a relay URL and returns warning info
func (h *Handler) handleAPIRelayCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	relayURL := strings.TrimSpace(req.URL)
	if relayURL == "" {
		json.NewEncoder(w).Encode(RelayCheckResponse{Valid: false})
		return
	}

	// Validate URL format
	if !strings.HasPrefix(relayURL, "wss://") && !strings.HasPrefix(relayURL, "ws://") {
		json.NewEncoder(w).Encode(RelayCheckResponse{
			URL:   relayURL,
			Valid: false,
		})
		return
	}

	resp := RelayCheckResponse{
		URL:   relayURL,
		Valid: true,
	}

	// Try discovery service first for relay NIP-46 suitability scoring
	if h.discovery != nil && h.discovery.Enabled() {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		if score := h.discovery.GetNIP46Score(ctx, relayURL); score != nil {
			// Set warning based on recommendation
			switch score.Recommendation {
			case "recommended":
				// No warning needed
			case "acceptable":
				// No warning, but could note it's not ideal
			case "warning":
				resp.Warning = true
				if len(score.Reasons) > 0 {
					resp.WarningMessage = score.Reasons[0]
				} else {
					resp.WarningMessage = "This relay may have NIP-46 compatibility issues"
				}
			case "avoid":
				resp.Warning = true
				if len(score.Reasons) > 0 {
					resp.WarningMessage = score.Reasons[0]
				} else {
					resp.WarningMessage = "This relay does not support NIP-46 remote signing"
				}
			case "unknown":
				// Relay not in discovery - fall through to NIP-11 check
				goto fallbackNIP11
			}

			// Also get relay name from metadata if available
			if meta := h.discovery.GetRelayMetadata(ctx, relayURL); meta != nil {
				resp.Name = meta.Name
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
			return
		}
	}

fallbackNIP11:

	// Fall back to NIP-11 fetch if discovery unavailable or relay not indexed
	nip11 := h.fetchNIP11(relayURL)
	if nip11 != nil {
		resp.Name = nip11.Name
		resp.Description = nip11.Description
	}

	// External relay without discovery data - show generic warning
	resp.Warning = true
	resp.WarningMessage = "This relay is not in our directory. NIP-46 compatibility unknown."

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// fetchNIP11 fetches the NIP-11 relay information document
func (h *Handler) fetchNIP11(relayURL string) *NIP11Info {
	// Convert wss:// to https:// for NIP-11 fetch
	httpURL := strings.Replace(relayURL, "wss://", "https://", 1)
	httpURL = strings.Replace(httpURL, "ws://", "http://", 1)

	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", httpURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/nostr+json")

	resp, err := client.Do(req)
	if err != nil {
		slog.Debug("NIP-11 fetch failed", "url", relayURL, "error", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var info NIP11Info
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil
	}

	return &info
}
