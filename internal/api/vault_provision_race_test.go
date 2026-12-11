package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/vault"
)

// Production 2026-12-07: a sign-in's background Vault login (populateVaultTokenAsync)
// got "invalid username or password" because the account was being deleted,
// took that for an unprovisioned user, and re-provisioned the transit key,
// policy and userpass login 10 s after "account deleted". The deleted account
// was left with live Vault objects. These tests race the two both ways.

// statefulVault is a fake Vault that tracks which per-user objects exist.
type statefulVault struct {
	mu      sync.Mutex
	objs    map[string]bool // "userpass/<id>", "policy/<name>", "transit/<name>"
	creates int             // object creations, all kinds
	// failUserpassCreate makes creating a userpass login fail (500), the last
	// step of ProvisionUser, after the transit key and policy are written.
	failUserpassCreate bool
	// beforeTransitCreate, if set, runs (unlocked) before a transit key is
	// created: the first write ProvisionUser makes.
	beforeTransitCreate func()
	// lostUserpassDeletes: that many userpass DELETEs remove the login but
	// answer 500, as when the reply is lost to a timeout (production
	// 2026-12-11: the DELETE landed, the signer saw only the timeout).
	lostUserpassDeletes int
}

func (v *statefulVault) set(obj string, on bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if on {
		v.creates++
		v.objs[obj] = true
	} else {
		delete(v.objs, obj)
	}
}

func (v *statefulVault) takeLostDelete() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.lostUserpassDeletes > 0 {
		v.lostUserpassDeletes--
		return true
	}
	return false
}

func (v *statefulVault) has(obj string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.objs[obj]
}

func (v *statefulVault) left() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for o := range v.objs {
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

func (v *statefulVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case p == "sys/health":
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"initialized": true, "sealed": false})
	case strings.HasPrefix(p, "auth/userpass/login/"):
		if !v.has("userpass/" + strings.TrimPrefix(p, "auth/userpass/login/")) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"errors": []string{"invalid username or password"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"auth": map[string]interface{}{"client_token": "user-token", "lease_duration": 3600, "renewable": true}})
	case strings.HasPrefix(p, "auth/userpass/users/") && r.Method != http.MethodDelete && v.failUserpassCreate:
		w.WriteHeader(http.StatusInternalServerError)
	case strings.HasPrefix(p, "auth/userpass/users/"):
		v.set("userpass/"+strings.TrimPrefix(p, "auth/userpass/users/"), r.Method != http.MethodDelete)
		if r.Method == http.MethodDelete && v.takeLostDelete() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "sys/policies/acl/"):
		v.set("policy/"+strings.TrimPrefix(p, "sys/policies/acl/"), r.Method != http.MethodDelete)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "transit/keys/") && strings.HasSuffix(p, "/config"):
		if !v.has("transit/" + strings.TrimSuffix(strings.TrimPrefix(p, "transit/keys/"), "/config")) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, "transit/keys/"):
		name := strings.TrimPrefix(p, "transit/keys/")
		if r.Method == http.MethodDelete {
			v.set("transit/"+name, false)
		} else {
			if v.beforeTransitCreate != nil {
				v.beforeTransitCreate()
			}
			v.set("transit/"+name, true)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// hookStore pauses the deletion just before the account row goes.
type hookStore struct {
	storage.Storage
	beforeDeleteUser func()
}

func (s *hookStore) DeleteUser(ctx context.Context, id string) error {
	if s.beforeDeleteUser != nil {
		s.beforeDeleteUser()
	}
	return s.Storage.DeleteUser(ctx, id)
}

const raceSession = "sess-race"

// provisionRaceFixture: a user with a key and a session, whose Vault objects
// exist, behind a stateful fake Vault.
func provisionRaceFixture(t *testing.T) (*Handler, *hookStore, *statefulVault) {
	t.Helper()
	h, mem := testHandler(t)
	seedUserAndKey(t, mem)
	if err := mem.CreateUserSession(context.Background(), &storage.UserSession{ID: raceSession, UserID: testUserIDSess, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	fv := &statefulVault{objs: map[string]bool{
		"userpass/" + testUserIDSess:                          true,
		"policy/" + vault.UserPolicyName(testUserIDSess):      true,
		"transit/" + vault.UserTransitKeyName(testUserIDSess): true,
	}}
	srv := httptest.NewServer(fv)
	t.Cleanup(srv.Close)
	vc, err := vault.NewClient(&vault.Config{Address: srv.URL, Token: "service-token"})
	if err != nil {
		t.Fatal(err)
	}
	hs := &hookStore{Storage: mem}
	h.storage = hs
	h.vaultClient = vc
	h.accountVault = vc
	return h, hs, fv
}

// A: provisioning starts, the whole deletion runs, then provisioning finishes.
// This is the production ordering.
func TestVaultProvision_AccountDeletedMidProvisionLeavesNoVaultObjects(t *testing.T) {
	h, _, fv := provisionRaceFixture(t)
	// The sign-in's first Vault login fails because the deletion already
	// removed the userpass login; model that by removing it now.
	fv.set("userpass/"+testUserIDSess, false)

	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fv.beforeTransitCreate = func() { once.Do(func() { close(started); <-release }) }

	done := make(chan struct{})
	go func() {
		h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("background sign-in never began provisioning")
	}
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatalf("deleteAccount: %v", err)
	}
	close(release)
	<-done

	if left := fv.left(); len(left) != 0 {
		t.Fatalf("Vault objects left for a deleted account: %v", left)
	}
}

// A provision that fails partway, after the account was deleted, must still
// remove what it did write (here the transit key and policy).
func TestVaultProvision_PartialProvisionAfterDeletionLeavesNoVaultObjects(t *testing.T) {
	h, _, fv := provisionRaceFixture(t)
	fv.set("userpass/"+testUserIDSess, false)
	fv.failUserpassCreate = true

	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fv.beforeTransitCreate = func() { once.Do(func() { close(started); <-release }) }

	done := make(chan struct{})
	go func() {
		h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("background sign-in never began provisioning")
	}
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatalf("deleteAccount: %v", err)
	}
	close(release)
	<-done

	if left := fv.left(); len(left) != 0 {
		t.Fatalf("Vault objects left by a failed provision for a deleted account: %v", left)
	}
}

// B: the deletion removes the Vault login, then a sign-in provisions in full
// while the account row still exists, then the deletion finishes.
func TestVaultProvision_ProvisionBetweenVaultAndRowDeletionLeavesNoVaultObjects(t *testing.T) {
	h, hs, fv := provisionRaceFixture(t)

	reached, release := make(chan struct{}), make(chan struct{})
	hs.beforeDeleteUser = func() { close(reached); <-release }
	delErr := make(chan error, 1)
	go func() {
		_, err := h.deleteAccount(context.Background(), testUserIDSess)
		delErr <- err
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("deletion never reached the account row")
	}
	h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
	if !fv.has("userpass/" + testUserIDSess) {
		t.Fatal("test setup: the sign-in did not re-provision while the row still existed")
	}
	close(release)
	if err := <-delErr; err != nil {
		t.Fatalf("deleteAccount: %v", err)
	}

	if left := fv.left(); len(left) != 0 {
		t.Fatalf("Vault objects left for a deleted account: %v", left)
	}
}

// A sign-in that starts after the account is gone must not provision at all.
func TestVaultProvision_AccountAlreadyGoneIsNotProvisioned(t *testing.T) {
	h, _, fv := provisionRaceFixture(t)
	if _, err := h.deleteAccount(context.Background(), testUserIDSess); err != nil {
		t.Fatal(err)
	}
	fv.mu.Lock()
	fv.creates = 0
	fv.mu.Unlock()
	h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
	if left := fv.left(); len(left) != 0 {
		t.Fatalf("Vault objects provisioned for a deleted account: %v", left)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.creates != 0 {
		t.Errorf("%d Vault objects created (then removed) for an account already gone; want none created", fv.creates)
	}
}

// A login or policy deletion that failed is retried by the sweep, as the
// transit key always was.
func TestRetainedSweep_RetriesLoginAndPolicy(t *testing.T) {
	h, _, fv := provisionRaceFixture(t)
	ctx := context.Background()
	for _, obj := range []string{"auth/userpass/users/" + testUserIDSess, "sys/policies/acl/" + vault.UserPolicyName(testUserIDSess)} {
		if err := h.storage.RecordRetainedDeletion(ctx, testUserIDSess, obj, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.sweepRetainedDeletions(ctx); n != 2 {
		t.Errorf("sweep cleared %d, want 2", n)
	}
	if fv.has("userpass/"+testUserIDSess) || fv.has("policy/"+vault.UserPolicyName(testUserIDSess)) {
		t.Errorf("sweep left login or policy: %v", fv.left())
	}
	if pending, _ := h.storage.ListRetainedDeletions(ctx); len(pending) != 0 {
		t.Errorf("retained deletions still pending: %v", pending)
	}
}

// Production 2026-12-11: the deletion's login DELETE landed in Vault but the
// signer saw a failure; a sign-in then found no login and re-provisioned it
// while the account row still existed. The deletion now carries on past that
// failure, and whatever the sign-in provisioned is gone once it finishes.
func TestVaultProvision_LostLoginDeleteThenSignInMidDeleteLeavesNothing(t *testing.T) {
	h, hs, fv := provisionRaceFixture(t)
	fv.lostUserpassDeletes = 2 // step 2's DELETE and the client's retry, if any

	reached, release := make(chan struct{}), make(chan struct{})
	hs.beforeDeleteUser = func() { close(reached); <-release }
	delErr := make(chan error, 1)
	go func() {
		_, err := h.deleteAccount(context.Background(), testUserIDSess)
		delErr <- err
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("deletion stopped at the failed login delete instead of reaching the account row")
	}
	fv.mu.Lock()
	fv.lostUserpassDeletes = 0
	fv.mu.Unlock()
	h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
	if !fv.has("userpass/" + testUserIDSess) {
		t.Fatal("test setup: the sign-in did not re-provision while the row still existed")
	}
	close(release)
	if err := <-delErr; err != nil {
		t.Fatalf("deleteAccount: %v", err)
	}
	if left := fv.left(); len(left) != 0 {
		t.Fatalf("Vault objects left for a deleted account: %v", left)
	}
	if pending, _ := h.storage.ListRetainedDeletions(context.Background()); len(pending) != 0 {
		t.Errorf("retained deletions pending after a clean finish: %+v", pending)
	}

	// A sign-in after the row is gone provisions nothing.
	fv.mu.Lock()
	fv.creates = 0
	fv.mu.Unlock()
	h.populateVaultTokenAsync(raceSession, testUserIDSess, "ssotest", "pw-12345678")
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.creates != 0 || len(fv.objs) != 0 {
		t.Errorf("sign-in after deletion created %d Vault objects: %v", fv.creates, fv.objs)
	}
}
