package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

// Account deletion: one shared path for self-service (DELETE /api/v1/users/me)
// and admin (DELETE /api/v1/admin/users/{id}) deletion. Leaving with
// everything is the product's founding promise, so deletion removes the
// account, its keys and grants, and the user's Vault objects.
//
// Order is chosen so a failure part-way never leaves a usable credential:
//  1. revoke sessions and grants, evict keys from this replica's memory;
//  2. delete the Vault login (userpass) and ACL policy;
//  3. delete the account row (keys, consents etc. cascade);
//  4. delete the Vault login, policy and transit key (the key that decrypts
//     the user's key ciphertext); login and policy again, see step 2.
//
// Steps 1 and 3 abort on failure and return an error; every step is
// idempotent, so the caller simply retries. Vault failures do not fail the
// deletion: step 2 failing only logs (a slow Vault must not leave an account
// half-deleted and still able to sign in), and whatever step 4 cannot delete
// is recorded as retained by user ID for the sweep to finish later. Each Vault
// call is bounded by accountDeleteVaultCallTimeout.
//
// Another replica may hold the user's key in memory: the delete path asks it
// to drop the key (sealed pod-to-pod request, best effort), and a replica that
// misses that evicts the key on its next use (Signer.evictIfKeyDeleted).

// accountVault is the subset of the Vault client account deletion needs.
type accountVault interface {
	DeleteUserpassAccount(ctx context.Context, username string) error
	DeletePolicy(ctx context.Context, name string) error
	DeleteTransitKey(ctx context.Context, name string) error
}

// Account deletion makes a run of Vault and database calls. Under a slow Vault
// one took 29 s in production (2026-12-07), past the server's 15 s
// WriteTimeout: the deletion completed, but net/http then dropped the
// connection unanswered and the proxy answered the caller with a 502. So the
// deletion handlers set their own write deadline, and bound the work inside it
// so a reply (done, or "try again") is always written.
var (
	accountDeleteTimeout     = 90 * time.Second // the deletion's whole budget
	accountDeleteWriteMargin = 10 * time.Second // time left after it to write the reply

	// Each Vault call of a deletion gets at most this long. A deletion makes
	// up to five (login and policy, then login, policy and transit key again
	// after the row), so a Vault that never answers still leaves time inside
	// accountDeleteTimeout for the database steps and the reply. The Vault
	// client's own limit, one retry included, is about 24 s.
	accountDeleteVaultCallTimeout = 15 * time.Second

	// recordRetainedTimeout bounds recording a retained deletion. It runs on a
	// context detached from the deletion's, which may be what expired.
	recordRetainedTimeout = 5 * time.Second
)

// extendWriteDeadline gives a slow request its own write deadline, past the
// server's WriteTimeout. If the deadline cannot be set (a ResponseWriter
// wrapper without Unwrap), it logs and carries on: the request then falls back
// to the server's WriteTimeout, as before.
func extendWriteDeadline(w http.ResponseWriter, d time.Duration, what string) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d)); err != nil {
		slog.Warn(what+": cannot extend the write deadline", "error", err)
	}
}

// boundAccountDelete gives a deletion request its write deadline and returns
// the context the deletion runs under.
func boundAccountDelete(w http.ResponseWriter, r *http.Request) (context.Context, context.CancelFunc) {
	extendWriteDeadline(w, accountDeleteTimeout+accountDeleteWriteMargin, "account deletion")
	return context.WithTimeout(r.Context(), accountDeleteTimeout)
}

// vaultCall runs one Vault deletion within accountDeleteVaultCallTimeout.
func vaultCall(ctx context.Context, del func(context.Context) error) error {
	cctx, cancel := context.WithTimeout(ctx, accountDeleteVaultCallTimeout)
	defer cancel()
	return del(cctx)
}

// retainedSweepEvery is how often the server retries retained deletions.
const retainedSweepEvery = time.Hour

type accountDeleteResult struct {
	Retained []string `json:"retained,omitempty"`
}

func transitObject(userID string) string {
	return "transit/keys/" + vault.UserTransitKeyName(userID)
}

func (h *Handler) deleteAccount(ctx context.Context, userID string) (accountDeleteResult, error) {
	var res accountDeleteResult

	// 1. Sessions, grants, in-memory keys.
	if err := h.storage.DeleteUserSessions(ctx, userID); err != nil {
		return res, fmt.Errorf("revoke sessions: %w", err)
	}
	// Seals go now, not with the account row: MemoryStorage has no cascade, and
	// this also locks any key a seal restored on another replica.
	h.revokeUserSeals(ctx, userID, "account deleted")
	keys, err := h.storage.ListKeys(ctx, userID)
	if err != nil {
		return res, fmt.Errorf("list keys: %w", err)
	}
	for _, k := range keys {
		perms, err := h.storage.ListPermissions(ctx, k.Pubkey)
		if err != nil {
			return res, fmt.Errorf("list grants: %w", err)
		}
		for _, p := range perms {
			if err := h.storage.DeletePermission(ctx, k.Pubkey, p.UserPubkey); err != nil {
				return res, fmt.Errorf("revoke grant: %w", err)
			}
		}
		h.signer.UnregisterKey(k.Pubkey)
		h.forgetKeyLocation(ctx, k.Pubkey)
	}
	if h.forward != nil && len(keys) > 0 {
		// Best effort: the replica holding a key in memory drops it now;
		// if this misses, it evicts on next use or restart.
		pks := make([]string, 0, len(keys))
		for _, k := range keys {
			pks = append(pks, k.Pubkey)
		}
		h.forward.evictRemote(ctx, pks)
	}
	consents, err := h.storage.ListAppConsents(ctx, userID)
	if err != nil {
		return res, fmt.Errorf("list app consents: %w", err)
	}
	for _, c := range consents {
		if err := h.storage.RevokeAppConsent(ctx, userID, c.AppID); err != nil && !errors.Is(err, storage.ErrConsentNotFound) {
			return res, fmt.Errorf("revoke app consent: %w", err)
		}
	}

	// 2. Vault login and policy, before the row, so no new Vault login can be
	// made for the account from here on. A failure does not stop the deletion
	// (production 2026-12-11: a slow Vault left an account half-deleted, still
	// able to sign in, until the caller retried): step 4 tries again after the
	// row is gone and retains whatever still fails for the sweep. A sign-in
	// that provisions a login meanwhile is undone the same way: before the row
	// goes by step 4, after it by the sign-in's own re-check
	// (populateVaultTokenAsync).
	if h.accountVault != nil {
		for _, o := range h.userVaultObjects(userID) {
			if o.path == transitObject(userID) {
				continue // the transit key goes in step 4, after the row
			}
			if err := vaultCall(ctx, o.del); err != nil {
				slog.Warn("account deletion: vault object not deleted yet; retried after the account row", "user_id", userID, "object", o.path, "error", err)
			}
		}
	}

	// 3. Keys, then the account row. Keys are deleted explicitly rather than
	// relying on the Postgres cascade, so every backend behaves the same.
	for _, k := range keys {
		if err := h.storage.DeleteKey(ctx, k.ID); err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
			return res, fmt.Errorf("delete key: %w", err)
		}
	}
	if err := h.storage.DeleteUser(ctx, userID); err != nil && !errors.Is(err, storage.ErrUserNotFound) {
		return res, fmt.Errorf("delete account: %w", err)
	}

	// 4. The transit key, plus the login and policy again: a sign-in's
	// background Vault login that saw step 2's missing login may have
	// re-provisioned them before step 3 (it re-checks the row only after
	// provisioning). Best effort, retained for the sweep on failure.
	if h.accountVault != nil {
		res.Retained = h.deleteUserVaultObjects(ctx, userID)
	}

	slog.Info("account deleted", "user_id", userID, "keys", len(keys), "retained", len(res.Retained))
	return res, nil
}

// userVaultObject is one Vault object that belongs to an account.
type userVaultObject struct {
	path string // as recorded in retained deletions
	del  func(context.Context) error
}

// userVaultObjects lists an account's Vault objects in deletion order.
func (h *Handler) userVaultObjects(userID string) []userVaultObject {
	v := h.accountVault
	return []userVaultObject{
		{"auth/userpass/users/" + userID, func(ctx context.Context) error { return v.DeleteUserpassAccount(ctx, userID) }},
		{"sys/policies/acl/" + vault.UserPolicyName(userID), func(ctx context.Context) error { return v.DeletePolicy(ctx, vault.UserPolicyName(userID)) }},
		{transitObject(userID), func(ctx context.Context) error { return v.DeleteTransitKey(ctx, vault.UserTransitKeyName(userID)) }},
	}
}

// deleteUserVaultObjects deletes every Vault object of an account that no
// longer exists, best effort: a failure is recorded as a retained deletion for
// the sweep and returned. Every delete is idempotent (a missing object is not
// an error).
func (h *Handler) deleteUserVaultObjects(ctx context.Context, userID string) (retained []string) {
	if h.accountVault == nil {
		return nil
	}
	for _, o := range h.userVaultObjects(userID) {
		if err := vaultCall(ctx, o.del); err != nil {
			slog.Warn("account deleted; vault object retained for retry", "user_id", userID, "object", o.path, "error", err)
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordRetainedTimeout)
			if rerr := h.storage.RecordRetainedDeletion(rctx, userID, o.path, err.Error()); rerr != nil {
				slog.Error("failed to record retained deletion", "user_id", userID, "object", o.path, "error", rerr)
			}
			cancel()
			retained = append(retained, o.path)
			continue
		}
		_ = h.storage.ClearRetainedDeletion(ctx, userID, o.path)
	}
	return retained
}

// accountGone reports whether the account is certainly deleted. A storage
// error is not "gone": the caller then proceeds as before.
func (h *Handler) accountGone(ctx context.Context, userID string) bool {
	return h.accountState(ctx, userID) == accountDeleted
}

type accountExistence int

const (
	accountExists accountExistence = iota
	accountDeleted
	accountUnknown // the lookup failed: it may exist or not
)

// accountState says whether the account exists, is certainly gone, or could
// not be looked up.
func (h *Handler) accountState(ctx context.Context, userID string) accountExistence {
	_, err := h.storage.GetUser(ctx, userID)
	switch {
	case err == nil:
		return accountExists
	case errors.Is(err, storage.ErrUserNotFound):
		return accountDeleted
	default:
		return accountUnknown
	}
}

// retainUserVaultObjects records all of an account's Vault objects for the
// sweep, which deletes them only once the account is certainly gone and drops
// the records while it exists. Used where objects may exist, or may yet be
// written, for an account that may be gone: so it is safe for a live account.
func (h *Handler) retainUserVaultObjects(ctx context.Context, userID, reason string) {
	if h.accountVault == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordRetainedTimeout)
	defer cancel()
	for _, o := range h.userVaultObjects(userID) {
		if err := h.storage.RecordRetainedDeletion(rctx, userID, o.path, reason); err != nil {
			slog.Error("failed to record retained deletion", "user_id", userID, "object", o.path, "error", err)
		}
	}
}

// sweepRetainedDeletions retries every retained deletion of an account that is
// certainly gone and returns how many it cleared. Records of an account that
// exists are dropped without deleting anything; records whose account cannot
// be looked up are kept for the next sweep.
func (h *Handler) sweepRetainedDeletions(ctx context.Context) int {
	if h.accountVault == nil {
		return 0
	}
	pending, err := h.storage.ListRetainedDeletions(ctx)
	if err != nil {
		slog.Warn("retained-deletion sweep: list failed", "error", err)
		return 0
	}
	cleared := 0
	state := map[string]accountExistence{}
	for _, r := range pending {
		st, seen := state[r.UserID]
		if !seen {
			st = h.accountState(ctx, r.UserID)
			state[r.UserID] = st
		}
		switch st {
		case accountUnknown:
			continue // keep the record; try again next sweep
		case accountExists:
			// Recorded by a sign-in's failed or uncertain provisioning for an
			// account that turned out to live on. Its objects are its own (the
			// transit key decrypts its stored keys): never delete them. An
			// account deleted later is handled by its own deletion.
			if err := h.storage.ClearRetainedDeletion(ctx, r.UserID, r.Object); err == nil {
				slog.Info("retained deletion dropped: the account exists", "user_id", r.UserID, "object", r.Object)
			}
			continue
		}
		for _, o := range h.userVaultObjects(r.UserID) {
			if o.path != r.Object {
				continue
			}
			if err := o.del(ctx); err != nil {
				_ = h.storage.RecordRetainedDeletion(ctx, r.UserID, r.Object, err.Error())
				break
			}
			if err := h.storage.ClearRetainedDeletion(ctx, r.UserID, r.Object); err == nil {
				cleared++
				slog.Info("retained deletion completed", "user_id", r.UserID, "object", r.Object)
			}
		}
	}
	return cleared
}

// RunRetainedDeletionSweep retries retained deletions every retainedSweepEvery
// until ctx is done.
func (h *Handler) RunRetainedDeletionSweep(ctx context.Context) {
	t := time.NewTicker(retainedSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.sweepRetainedDeletions(ctx)
		}
	}
}

// selfDeleteRequest is the body of DELETE /api/v1/users/me.
type selfDeleteRequest struct {
	Password string `json:"password"`
	MFACode  string `json:"mfa_code,omitempty"`
	Confirm  string `json:"confirm"` // must equal the username exactly
}

// handleSelfDelete deletes the caller's own account after re-verifying the
// password (counted toward lockout), the MFA code when MFA is enabled, and a
// typed confirmation equal to the username.
func (h *Handler) handleSelfDelete(w http.ResponseWriter, r *http.Request, claims *auth.JWTClaims) {
	ctx, cancel := boundAccountDelete(w, r)
	defer cancel()
	var req selfDeleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.errorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	user, ok := h.reauthenticate(w, r, claims.UserID, req.Password, req.MFACode, req.Confirm, "type your username exactly to confirm deletion")
	if !ok {
		return
	}

	res, err := h.deleteAccount(ctx, user.ID)
	if err != nil {
		slog.Error("self-service account deletion incomplete", "user_id", user.ID, "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "account deletion did not complete; please try again")
		return
	}
	h.jsonResponse(w, http.StatusOK, map[string]interface{}{"deleted": true, "retained": res.Retained})
}

// handleAdminDeleteUser deletes another user's account (admin only).
func (h *Handler) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, userID string) {
	ctx, cancel := boundAccountDelete(w, r)
	defer cancel()
	claims, err := h.validateAuthHeader(r)
	if err != nil {
		h.errorResponse(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !h.isAdminClaims(r.Context(), claims) {
		h.errorResponse(w, http.StatusForbidden, "admin access required")
		return
	}
	if _, err := h.storage.GetUser(r.Context(), userID); err != nil {
		h.errorResponse(w, http.StatusNotFound, "user not found")
		return
	}
	res, err := h.deleteAccount(ctx, userID)
	if err != nil {
		slog.Error("admin account deletion incomplete", "user_id", userID, "admin", claims.UserID, "error", err)
		h.errorResponse(w, http.StatusInternalServerError, "account deletion did not complete; please try again")
		return
	}
	slog.Info("admin deleted account", "user_id", userID, "admin", claims.UserID)
	h.jsonResponse(w, http.StatusOK, map[string]interface{}{"deleted": true, "retained": res.Retained})
}

// isAdminClaims reports whether the caller is an admin: a configured admin
// pubkey or account ID, or the stored admin role. Never the username (see
// IsAdminPubkey).
func (h *Handler) isAdminClaims(ctx context.Context, claims *auth.JWTClaims) bool {
	if h.config.Auth.IsAdminPubkey(claims.UserID) || h.config.Auth.IsAdminUserID(claims.UserID) {
		return true
	}
	user, err := h.storage.GetUser(ctx, claims.UserID)
	return err == nil && h.isAdminUser(user)
}

// isAdminUser: the stored admin role, or a configured admin account ID.
func (h *Handler) isAdminUser(user *storage.User) bool {
	return user.IsAdmin() || h.config.Auth.IsAdminUserID(user.ID)
}
