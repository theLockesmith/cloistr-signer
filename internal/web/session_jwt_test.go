package web

import (
	"context"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// sessionJWT signs a user in the way every sign-in does: a session row, and a
// token that names it.
func sessionJWT(h *Handler, userID, username string) (string, time.Time, error) {
	sid, err := auth.GenerateSessionID()
	if err != nil {
		return "", time.Time{}, err
	}
	tok, exp, err := auth.GenerateJWTWithSession(h.authConfig, userID, username, sid)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	return tok, exp, h.storage.CreateUserSession(context.Background(), &storage.UserSession{ID: sid, UserID: userID, RememberDevice: true, LastActivity: &now, ExpiresAt: exp, CreatedAt: now})
}
