package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

// fakeAccountVault records the order of Vault deletions and can fail any step.
type fakeAccountVault struct {
	calls []string
	fail  map[string]error
	slow  map[string]time.Duration // step -> how long Vault takes to answer
}

// wait simulates a slow Vault: it answers after slow[step], or gives up when
// the caller's context ends, as the real client does.
func (f *fakeAccountVault) wait(ctx context.Context, step string) error {
	d := f.slow[step]
	if d == 0 {
		return nil
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *fakeAccountVault) DeleteUserpassAccount(ctx context.Context, username string) error {
	f.calls = append(f.calls, "userpass:"+username)
	if err := f.wait(ctx, "userpass"); err != nil {
		return err
	}
	return f.fail["userpass"]
}

func (f *fakeAccountVault) DeletePolicy(_ context.Context, name string) error {
	f.calls = append(f.calls, "policy:"+name)
	return f.fail["policy"]
}

func (f *fakeAccountVault) DeleteTransitKey(ctx context.Context, name string) error {
	f.calls = append(f.calls, "transit:"+name)
	if err := f.wait(ctx, "transit"); err != nil {
		return err
	}
	return f.fail["transit"]
}

// failingStore injects failures into the storage steps of the deletion path.
type failingStore struct {
	storage.Storage
	fail map[string]error
}

func (s *failingStore) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := s.fail["sessions"]; err != nil {
		return err
	}
	return s.Storage.DeleteUserSessions(ctx, userID)
}

func (s *failingStore) DeletePermission(ctx context.Context, keyID, userPubkey string) error {
	if err := s.fail["permission"]; err != nil {
		return err
	}
	return s.Storage.DeletePermission(ctx, keyID, userPubkey)
}

func (s *failingStore) DeleteUser(ctx context.Context, id string) error {
	if err := s.fail["user"]; err != nil {
		return err
	}
	return s.Storage.DeleteUser(ctx, id)
}

const delPassword = "correct horse battery staple"

// deletionFixture: a user with one unlocked key, one grant, one app consent
// and one session, a fake Vault, and a store that can fail on demand.
func deletionFixture(t *testing.T) (*Handler, *failingStore, *fakeAccountVault, *storage.Key) {
	t.Helper()
	h, mem := testHandler(t)
	key := seedUserAndKey(t, mem)
	ctx := context.Background()

	user, _ := mem.GetUser(ctx, testUserIDSess)
	hash, err := auth.HashPassword(delPassword, 4)
	if err != nil {
		t.Fatal(err)
	}
	user.PasswordHash = hash
	if err := mem.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	unlockKey(h, key)
	if err := mem.SetPermission(ctx, &storage.Permission{KeyID: key.Pubkey, UserPubkey: testClientPubkey, Methods: []string{"sign_event"}}); err != nil {
		t.Fatal(err)
	}
	if err := mem.RecordAppConsent(ctx, testUserIDSess, testClientPubkey, "TestApp"); err != nil {
		t.Fatal(err)
	}
	if err := mem.CreateUserSession(ctx, &storage.UserSession{ID: "sess-1", UserID: testUserIDSess, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	fs := &failingStore{Storage: mem, fail: map[string]error{}}
	h.storage = fs
	fv := &fakeAccountVault{fail: map[string]error{}, slow: map[string]time.Duration{}}
	h.accountVault = fv
	return h, fs, fv, key
}

func assertAccountGone(t *testing.T, h *Handler, key *storage.Key) {
	t.Helper()
	ctx := context.Background()
	if _, err := h.storage.GetUser(ctx, testUserIDSess); !errors.Is(err, storage.ErrUserNotFound) {
		t.Errorf("user still present (err=%v)", err)
	}
	if keys, _ := h.storage.ListKeys(ctx, testUserIDSess); len(keys) != 0 {
		t.Errorf("keys still present: %d", len(keys))
	}
	if h.signer.IsKeyLoaded(key.Pubkey) {
		t.Error("key still unlocked in signer memory")
	}
	if sessions, _ := h.storage.ListUserSessions(ctx, testUserIDSess); len(sessions) != 0 {
		t.Errorf("sessions still present: %d", len(sessions))
	}
	if perms, _ := h.storage.ListPermissions(ctx, key.Pubkey); len(perms) != 0 {
		t.Errorf("grants still present: %d", len(perms))
	}
}

func TestDeleteAccount_RemovesEverythingInOrder(t *testing.T) {
	h, _, fv, key := deletionFixture(t)

	res, err := h.deleteAccount(context.Background(), testUserIDSess)
	if err != nil {
		t.Fatalf("deleteAccount: %v", err)
	}
	if len(res.Retained) != 0 {
		t.Errorf("retained = %v, want none", res.Retained)
	}
	assertAccountGone(t, h, key)
	// Login and policy go before the row (step 2) and again after it (step
	// 4), in case a sign-in re-provisioned them in between.
	want := []string{
		"userpass:" + testUserIDSess,
		"policy:cloistr-user-" + testUserIDSess,
		"userpass:" + testUserIDSess,
		"policy:cloistr-user-" + testUserIDSess,
		"transit:cloistr-user-" + testUserIDSess,
	}
	if len(fv.calls) != len(want) {
		t.Fatalf("vault calls = %v, want %v", fv.calls, want)
	}
	for i := range want {
		if fv.calls[i] != want[i] {
			t.Errorf("vault call %d = %q, want %q", i, fv.calls[i], want[i])
		}
	}
}

// Step 1 failing: nothing irreversible has happened; the DB row and the
// Vault credential are untouched, and a retry completes.
func TestDeleteAccount_SessionRevokeFailureAbortsBeforeVaultAndDB(t *testing.T) {
	h, fs, fv, key := deletionFixture(t)
	fs.fail["sessions"] = errors.New("store down")

	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err == nil {
		t.Fatal("expected an error when sessions cannot be revoked")
	}
	if _, err := h.storage.GetUser(context.Background(), testUserIDSess); err != nil {
		t.Errorf("user deleted despite step-1 failure: %v", err)
	}
	if len(fv.calls) != 0 {
		t.Errorf("vault touched despite step-1 failure: %v", fv.calls)
	}

	delete(fs.fail, "sessions")
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatalf("retry: %v", err)
	}
	assertAccountGone(t, h, key)
}

func TestDeleteAccount_GrantRevokeFailureAbortsBeforeVaultAndDB(t *testing.T) {
	h, fs, fv, key := deletionFixture(t)
	fs.fail["permission"] = errors.New("store down")

	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err == nil {
		t.Fatal("expected an error when grants cannot be revoked")
	}
	if _, err := h.storage.GetUser(context.Background(), testUserIDSess); err != nil {
		t.Errorf("user deleted despite grant failure: %v", err)
	}
	if len(fv.calls) != 0 {
		t.Errorf("vault touched despite grant failure: %v", fv.calls)
	}

	delete(fs.fail, "permission")
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatalf("retry: %v", err)
	}
	assertAccountGone(t, h, key)
}

// Step 2 failing: the Vault credential may still exist, so the DB row must
// survive too (it is how a retry finds the account again).
// Production 2026-12-11: under a slow Vault the login deletion timed out, the
// deletion aborted after step 1, and the account stayed half-deleted (grants,
// consents and sessions gone, still able to sign in) until the caller retried.
// A login or policy that cannot be deleted now no longer stops the deletion:
// the account row and key go, the object is retained, and the sweep finishes it.
func TestDeleteAccount_VaultUserpassFailureStillDeletesAccount(t *testing.T) {
	assertVaultStepFailureStillDeletes(t, "userpass", "auth/userpass/users/"+testUserIDSess)
}

func TestDeleteAccount_VaultPolicyFailureStillDeletesAccount(t *testing.T) {
	assertVaultStepFailureStillDeletes(t, "policy", "sys/policies/acl/cloistr-user-"+testUserIDSess)
}

func assertVaultStepFailureStillDeletes(t *testing.T, step, wantObj string) {
	t.Helper()
	h, _, fv, key := deletionFixture(t)
	fv.fail[step] = errors.New("vault 503")
	ctx := context.Background()

	res, err := h.deleteAccount(ctx, testUserIDSess)
	if err != nil {
		t.Fatalf("deleteAccount: %v (a Vault %s failure must not stop the deletion)", err, step)
	}
	assertAccountGone(t, h, key)
	assertCannotSignIn(t, h)
	if len(res.Retained) != 1 || res.Retained[0] != wantObj {
		t.Fatalf("retained = %v, want [%s]", res.Retained, wantObj)
	}
	if pending, _ := h.storage.ListRetainedDeletions(ctx); len(pending) != 1 || pending[0].Object != wantObj {
		t.Fatalf("retained record = %+v, want %s", pending, wantObj)
	}

	delete(fv.fail, step)
	if n := h.sweepRetainedDeletions(ctx); n != 1 {
		t.Errorf("sweep cleared %d, want 1", n)
	}
	if pending, _ := h.storage.ListRetainedDeletions(ctx); len(pending) != 0 {
		t.Errorf("record not cleared after a successful sweep: %+v", pending)
	}
}

// assertCannotSignIn: the deleted account's username and password are refused.
func assertCannotSignIn(t *testing.T, h *Handler) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"username": "ssotest", "password": delPassword})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/login", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.handleUserLogin(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("sign-in after deletion: status %d, want 401; body %s", rr.Code, rr.Body.String())
	}
}

// Step 3 failing: credentials are already gone; the error is reported and a
// retry finishes the job.
func TestDeleteAccount_DBDeleteFailureReportedAndRetryable(t *testing.T) {
	h, fs, fv, key := deletionFixture(t)
	fs.fail["user"] = errors.New("db down")

	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err == nil {
		t.Fatal("expected an error when the account row cannot be deleted")
	}
	for _, c := range fv.calls {
		if c == "transit:cloistr-user-"+testUserIDSess {
			t.Error("transit key deleted before the account row")
		}
	}

	delete(fs.fail, "user")
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatalf("retry: %v", err)
	}
	assertAccountGone(t, h, key)
}

// Step 4 failing (today's case: the signer policy lacks transit delete):
// the account is deleted, the transit key is recorded as retained, and the
// sweep finishes it once deletion succeeds.
func TestDeleteAccount_TransitFailureRecordedAsRetainedThenSwept(t *testing.T) {
	h, _, fv, key := deletionFixture(t)
	fv.fail["transit"] = errors.New("vault 403 permission denied")
	ctx := context.Background()

	res, err := h.deleteAccount(ctx, testUserIDSess)
	if err != nil {
		t.Fatalf("deleteAccount: %v (a retained transit key is not a failure)", err)
	}
	wantObj := "transit/keys/cloistr-user-" + testUserIDSess
	if len(res.Retained) != 1 || res.Retained[0] != wantObj {
		t.Fatalf("retained = %v, want [%s]", res.Retained, wantObj)
	}
	assertAccountGone(t, h, key)
	pending, err := h.storage.ListRetainedDeletions(ctx)
	if err != nil || len(pending) != 1 || pending[0].UserID != testUserIDSess || pending[0].Object != wantObj {
		t.Fatalf("retained record = %+v (err %v)", pending, err)
	}

	// Still failing: the record stays.
	if n := h.sweepRetainedDeletions(ctx); n != 0 {
		t.Errorf("sweep cleared %d while still failing", n)
	}
	if pending, _ := h.storage.ListRetainedDeletions(ctx); len(pending) != 1 {
		t.Fatalf("record lost after a failed sweep: %+v", pending)
	}

	delete(fv.fail, "transit")
	if n := h.sweepRetainedDeletions(ctx); n != 1 {
		t.Errorf("sweep cleared %d, want 1", n)
	}
	if pending, _ := h.storage.ListRetainedDeletions(ctx); len(pending) != 0 {
		t.Errorf("record not cleared after a successful sweep: %+v", pending)
	}
}

func TestDeleteAccount_AlreadyDeletedIsNotAnError(t *testing.T) {
	h, _, _, _ := deletionFixture(t)
	ctx := context.Background()
	if _, err := h.deleteAccount(ctx, testUserIDSess); err != nil {
		t.Fatal(err)
	}
	if _, err := h.deleteAccount(ctx, testUserIDSess); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

// --- self-service endpoint ---

func selfDelete(t *testing.T, h *Handler, body map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/users/me", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, testUserIDSess))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.handleUserMe(rr, req)
	return rr
}

func TestSelfDelete_WrongPasswordRefused(t *testing.T) {
	h, _, fv, _ := deletionFixture(t)
	rr := selfDelete(t, h, map[string]string{"password": "wrong", "confirm": "ssotest"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	if len(fv.calls) != 0 {
		t.Error("deletion ran despite a wrong password")
	}
	user, _ := h.storage.GetUser(context.Background(), testUserIDSess)
	if user == nil || user.FailedLoginAttempts != 1 {
		t.Errorf("a wrong password must count toward lockout; user=%+v", user)
	}
}

func TestSelfDelete_ConfirmationMustMatchUsername(t *testing.T) {
	h, _, fv, _ := deletionFixture(t)
	for _, c := range []string{"", "SSOTEST", "ssotest "} {
		rr := selfDelete(t, h, map[string]string{"password": delPassword, "confirm": c})
		if rr.Code != http.StatusBadRequest {
			t.Errorf("confirm %q: status = %d, want 400", c, rr.Code)
		}
	}
	if len(fv.calls) != 0 {
		t.Error("deletion ran without the typed confirmation")
	}
}

func TestSelfDelete_RequiresMFAWhenEnabled(t *testing.T) {
	h, _, fv, _ := deletionFixture(t)
	ctx := context.Background()
	secret, _, err := auth.GenerateMFASecret("Test", "ssotest")
	if err != nil {
		t.Fatal(err)
	}
	user, _ := h.storage.GetUser(ctx, testUserIDSess)
	user.MFAEnabled = true
	user.MFASecret = secret
	_ = h.storage.UpdateUser(ctx, user)

	if rr := selfDelete(t, h, map[string]string{"password": delPassword, "confirm": "ssotest"}); rr.Code != http.StatusUnauthorized {
		t.Errorf("missing MFA code: status = %d, want 401", rr.Code)
	}
	if rr := selfDelete(t, h, map[string]string{"password": delPassword, "confirm": "ssotest", "mfa_code": "000000"}); rr.Code != http.StatusUnauthorized {
		t.Errorf("wrong MFA code: status = %d, want 401", rr.Code)
	}
	if len(fv.calls) != 0 {
		t.Fatal("deletion ran without a valid MFA code")
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if rr := selfDelete(t, h, map[string]string{"password": delPassword, "confirm": "ssotest", "mfa_code": code}); rr.Code != http.StatusOK {
		t.Fatalf("valid MFA code: status = %d, body %s", rr.Code, rr.Body.String())
	}
}

func TestSelfDelete_Success(t *testing.T) {
	h, _, _, key := deletionFixture(t)
	rr := selfDelete(t, h, map[string]string{"password": delPassword, "confirm": "ssotest"})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rr.Code, rr.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if resp["deleted"] != true {
		t.Errorf("response = %v, want deleted=true", resp)
	}
	assertAccountGone(t, h, key)
}

// selfDeleteOverHTTP sends the self-delete through a real HTTP server wrapped
// in the metrics middleware, as in production, whose WriteTimeout is
// writeTimeout. httptest.ResponseRecorder cannot show this failure: it is the
// server dropping the connection once WriteTimeout has passed.
func selfDeleteOverHTTP(t *testing.T, h *Handler, writeTimeout time.Duration) (*http.Response, []byte, error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(metrics.Middleware(http.HandlerFunc(h.handleUserMe)))
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	b, _ := json.Marshal(map[string]string{"password": delPassword, "confirm": "ssotest"})
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/users/me", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, testUserIDSess))
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp, body, err
}

// Production 2026-12-07: a self-delete took 29 s under a slow Vault, past the
// server's 15 s WriteTimeout. The account was deleted, but net/http dropped the
// connection unanswered and the caller got a 502 from the proxy.
func TestSelfDelete_SlowerThanServerWriteTimeoutStillAnswers(t *testing.T) {
	h, _, fv, key := deletionFixture(t)
	fv.slow["transit"] = 400 * time.Millisecond

	resp, body, err := selfDeleteOverHTTP(t, h, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("no reply to a successful deletion (the proxy turns this into a 502): %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", resp.StatusCode, body)
	}
	var got map[string]interface{}
	_ = json.Unmarshal(body, &got)
	if got["deleted"] != true {
		t.Errorf("response = %s, want deleted=true", body)
	}
	assertAccountGone(t, h, key)
}

// A Vault that never answers (production 2026-12-11: the login DELETE timed
// out twice) must neither hold the request open until the server drops it nor
// leave the account half-deleted: each Vault call gives up on its own, the
// account is deleted, and the login is retained for the sweep.
func TestSelfDelete_HungVaultLoginStillDeletesAccount(t *testing.T) {
	h, _, fv, key := deletionFixture(t)
	fv.slow["userpass"] = time.Minute
	old := accountDeleteVaultCallTimeout
	accountDeleteVaultCallTimeout = 50 * time.Millisecond
	t.Cleanup(func() { accountDeleteVaultCallTimeout = old })

	start := time.Now()
	resp, body, err := selfDeleteOverHTTP(t, h, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("no reply when Vault hangs: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", resp.StatusCode, body)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("reply took %v; the per-call Vault limit was not applied", took)
	}
	var got struct {
		Deleted  bool     `json:"deleted"`
		Retained []string `json:"retained"`
	}
	_ = json.Unmarshal(body, &got)
	if !got.Deleted || len(got.Retained) != 1 || got.Retained[0] != "auth/userpass/users/"+testUserIDSess {
		t.Errorf("response = %s, want deleted with the login retained", body)
	}
	assertAccountGone(t, h, key)
	assertCannotSignIn(t, h)
}

// --- admin endpoint ---

func adminDelete(t *testing.T, h *Handler, asUserID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/users/"+testUserIDSess, nil)
	req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, asUserID))
	rr := httptest.NewRecorder()
	h.handleAdminUserByPubkey(rr, req)
	return rr
}

func TestAdminDelete_NonAdminRefused(t *testing.T) {
	h, _, fv, _ := deletionFixture(t)
	if rr := adminDelete(t, h, testUserIDSess); rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}
	if len(fv.calls) != 0 {
		t.Error("deletion ran for a non-admin caller")
	}
}

func TestAdminDelete_DeletesUser(t *testing.T) {
	h, _, _, key := deletionFixture(t)
	ctx := context.Background()
	admin := &storage.User{ID: "admin-1", Username: "boss", PasswordHash: "x", Role: "admin", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := h.storage.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if rr := adminDelete(t, h, "admin-1"); rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rr.Code, rr.Body.String())
	}
	assertAccountGone(t, h, key)
}

// The admin deletion runs the same slow path and needs the same deadline.
func TestAdminDelete_SlowerThanServerWriteTimeoutStillAnswers(t *testing.T) {
	h, _, fv, key := deletionFixture(t)
	fv.slow["transit"] = 400 * time.Millisecond
	admin := &storage.User{ID: "admin-1", Username: "boss", PasswordHash: "x", Role: "admin", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := h.storage.CreateUser(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(metrics.Middleware(http.HandlerFunc(h.handleAdminUserByPubkey)))
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/admin/users/"+testUserIDSess, nil)
	req.Header.Set("Authorization", "Bearer "+makeSessionToken(t, h, "admin-1"))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("no reply to a successful admin deletion: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	assertAccountGone(t, h, key)
}
