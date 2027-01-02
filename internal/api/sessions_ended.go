package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// Other Cloistr apps keep sign-ins of their own, made from a signature: they know a
// person's public key and nothing of our sessions. They ask here whether those
// sign-ins are to end. Inside the cluster only, each app with a secret of its own, on a
// port that serves nothing else: what the replicas say to each other is not for apps.

const sessionsEndedPath = "/internal/v1/sessions-ended"

// minAppSecret is the shortest secret an app may have.
const minAppSecret = 32

// appSecret is the hash of a secret and the app it belongs to.
type appSecret struct {
	app  string
	hash [32]byte
}

// SetAppSecrets sets who may ask, from "app:secret,app:secret". An app may stand there
// twice, with the secret it has and the one it gets next, so that it can change over
// without a gap. On an error the list before stays. No error shows a secret.
func (h *Handler) SetAppSecrets(list string) error {
	var apps []appSecret
	for _, entry := range strings.Split(list, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		app, secret, ok := strings.Cut(entry, ":")
		if !ok || app == "" || len(secret) < minAppSecret {
			return fmt.Errorf("SIGNER_APP_SECRETS: entry %d is not app:secret with at least %d characters", len(apps)+1, minAppSecret)
		}
		// One app per line and no comma would be one app with a secret nobody can send.
		if strings.ContainsFunc(entry, unicode.IsSpace) {
			return fmt.Errorf("SIGNER_APP_SECRETS: entry %d has white space in it; a comma goes between two apps", len(apps)+1)
		}
		hash := sha256.Sum256([]byte(secret))
		had := 0
		for _, other := range apps {
			if other.hash == hash {
				return fmt.Errorf("SIGNER_APP_SECRETS: %s and %s have the same secret: every app needs its own", other.app, app)
			}
			if other.app == app {
				had++
			}
		}
		if had == 2 {
			return fmt.Errorf("SIGNER_APP_SECRETS: %s has more than two secrets", app)
		}
		apps = append(apps, appSecret{app, hash})
	}
	if len(apps) == 0 {
		return errors.New("SIGNER_APP_SECRETS: no app in it")
	}
	h.appSecrets.Store(&apps)
	return nil
}

// appSecretsEvery is how often the file of the secrets is read. By time and not by a
// file event: Kubernetes swaps a link, and the file itself never changes.
const appSecretsEvery = 15 * time.Second

// WatchAppSecrets takes the secrets from a file, and again when its content changes,
// until ctx ends. A file that cannot be read, is empty or wrong leaves the list before
// in force: a refused app could not tell whether sign-ins have ended.
func (h *Handler) WatchAppSecrets(ctx context.Context, file string) {
	t := time.NewTicker(appSecretsEvery)
	defer t.Stop()
	var last, lastErr string
	for {
		last, lastErr = h.readAppSecrets(file, last, lastErr)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// readAppSecrets reads the file once. last is the content in force and lastErr what was
// logged last, so that one failure is one line.
func (h *Handler) readAppSecrets(file, last, lastErr string) (string, string) {
	data, err := os.ReadFile(file)
	list := strings.TrimSpace(string(data))
	if err == nil && list == last && last != "" {
		return last, ""
	}
	if err == nil && list == "" {
		err = errors.New("the file is empty")
	}
	if err == nil {
		err = h.SetAppSecrets(list)
	}
	if err != nil {
		if err.Error() != lastErr {
			slog.Error("app secrets not taken from the file; the list before stays", "file", file, "apps", len(h.knownApps()), "error", err)
		}
		return last, err.Error()
	}
	slog.Info("app secrets taken from the file", "file", file, "secrets", len(h.knownApps()))
	return list, ""
}

func (h *Handler) knownApps() []appSecret {
	if apps := h.appSecrets.Load(); apps != nil {
		return *apps
	}
	return nil
}

// AppHandler serves the port for the other apps: this one question and nothing else.
func (h *Handler) AppHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(sessionsEndedPath, h.handleSessionsEnded)
	return mux
}

// callingApp returns the app whose secret the request carries.
func (h *Handler) callingApp(r *http.Request) (app string, ok bool) {
	secret, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found {
		return "", false
	}
	got := sha256.Sum256([]byte(secret))
	for _, s := range h.knownApps() {
		if subtle.ConstantTimeCompare(got[:], s.hash[:]) == 1 {
			app, ok = s.app, true
		}
	}
	return app, ok
}

// endAppSessions lets the other apps end this person's sign-ins when they next ask.
// Only for what is meant to end all of them, never because a session was not found.
func (h *Handler) endAppSessions(ctx context.Context, userID string) error {
	err := h.storage.RecordSessionsEnded(ctx, userID)
	if errors.Is(err, storage.ErrUserNotFound) {
		return nil // the deletion leaves a record of its own
	}
	if err != nil {
		slog.Error("other apps are not told that the sign-ins have ended", "user_id", userID, "error", err)
	}
	return err
}

type sessionsEndedResponse struct {
	Pubkey string `json:"pubkey"`
	// EndedBefore: sign-ins made before this second have ended (Unix time); null if
	// none has. It is the second after the event, so that one made in the same second
	// just before it ends too.
	EndedBefore    *int64 `json:"ended_before"`
	AccountDeleted bool   `json:"account_deleted"`
	// DeletedAt is the second of the deletion, null unless AccountDeleted. The record
	// goes after storage.EndedAccountKept: clear up when you hear it.
	DeletedAt *int64 `json:"deleted_at"`
}

// GET /internal/v1/sessions-ended?pubkey=<hex>. Anything but a 200 means "cannot tell",
// never "ended": an outage here signs nobody out.
func (h *Handler) handleSessionsEnded(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		h.errorResponse(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(h.knownApps()) == 0 {
		h.errorResponse(w, http.StatusServiceUnavailable, "cannot tell right now") // no list yet
		return
	}
	app, ok := h.callingApp(r)
	if !ok {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pubkey := r.URL.Query().Get("pubkey")
	if !isPubkey(pubkey) {
		h.errorResponse(w, http.StatusBadRequest, "pubkey must be 64 lowercase hex characters")
		return
	}
	at, deletedAt, err := h.storage.SessionsEnded(r.Context(), pubkey)
	if err != nil {
		slog.Error("sessions-ended: cannot tell", "app", app, "error", err)
		h.errorResponse(w, http.StatusServiceUnavailable, "cannot tell right now")
		return
	}
	resp := sessionsEndedResponse{Pubkey: pubkey, AccountDeleted: !deletedAt.IsZero()}
	if !at.IsZero() {
		second := at.Unix() + 1
		resp.EndedBefore = &second
	}
	if resp.AccountDeleted {
		second := deletedAt.Unix()
		resp.DeletedAt = &second
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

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
