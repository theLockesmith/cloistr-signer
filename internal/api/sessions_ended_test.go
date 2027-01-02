package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-signer/internal/storage"
)

const (
	mailSecret  = "mail-secret-mail-secret-mail-secret"
	tasksSecret = "tasks-secret-tasks-secret-tasks-sec"
)

func askEnded(h *Handler, method, secret, query string) (int, string) {
	r := httptest.NewRequest(method, "/internal/v1/sessions-ended"+query, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	rr := httptest.NewRecorder()
	h.AppHandler().ServeHTTP(rr, r)
	return rr.Code, strings.TrimSpace(rr.Body.String())
}

// The answers Mail, Tasks and Vault were written against, over a real sign-out and a
// real deletion, asked at the other replica.
func TestSessionsEnded_Contract(t *testing.T) {
	f := newStayFixture(t)
	b := f.replica(t, f.keyfileSealer(t)) // never handled anything of this person
	if err := b.SetAppSecrets("mail:" + mailSecret + ", tasks:" + tasksSecret); err != nil {
		t.Fatal(err)
	}
	q := "?pubkey=" + f.key.Pubkey
	nothing := `{"pubkey":"` + f.key.Pubkey + `","ended_before":null,"account_deleted":false,"deleted_at":null}`
	for _, secret := range []string{mailSecret, tasksSecret} {
		if code, body := askEnded(b, http.MethodGet, secret, q); code != http.StatusOK || body != nothing {
			t.Fatalf("before: %d %s", code, body)
		}
	}
	ended := func(when string, deleted bool) {
		t.Helper()
		code, body := askEnded(b, http.MethodGet, mailSecret, q)
		var got struct {
			Pubkey         string `json:"pubkey"`
			EndedBefore    *int64 `json:"ended_before"`
			AccountDeleted bool   `json:"account_deleted"`
			DeletedAt      *int64 `json:"deleted_at"`
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK || got.Pubkey != f.key.Pubkey || got.EndedBefore == nil || got.AccountDeleted != deleted || (got.DeletedAt != nil) != deleted || deleted && *got.DeletedAt != *got.EndedBefore-1 {
			t.Fatalf("%s: %d %s", when, code, body)
		}
		if made := time.Now().Add(-time.Second).Unix(); made >= *got.EndedBefore {
			t.Errorf("%s: a sign-in of a second ago (%d) has not ended: %d", when, made, *got.EndedBefore)
		}
		if later := time.Now().Add(2 * time.Second).Unix(); later < *got.EndedBefore {
			t.Errorf("%s: a sign-in in two seconds (%d) would have ended: %d", when, later, *got.EndedBefore)
		}
	}
	// An ordinary "Log Out", also of the last sign-in, ends nothing elsewhere.
	resp, _ := f.loginWith(t, f.h, "", false)
	if err := f.h.EndSession(t.Context(), exportUserID, claimsOf(t, f.h, resp.Token).SessionID); err != nil {
		t.Fatal(err)
	}
	if code, body := askEnded(b, http.MethodGet, mailSecret, q); code != http.StatusOK || body != nothing {
		t.Fatalf("after an ordinary sign-out: %d %s", code, body)
	}
	if _, err := f.h.signOutEverywhere(t.Context(), exportUserID, "test"); err != nil {
		t.Fatal(err)
	}
	ended("signed out everywhere", false)
	if err := f.store.DeleteUser(t.Context(), exportUserID); err != nil {
		t.Fatal(err)
	}
	ended("account deleted", true)
}

type cannotTell struct{ storage.Storage }

func (cannotTell) SessionsEnded(context.Context, string) (at, deletedAt time.Time, err error) {
	return at, deletedAt, errors.New("database away")
}

func TestSessionsEnded_WhoMayAskAndWhat(t *testing.T) {
	f := newStayFixture(t)
	q := "?pubkey=" + f.key.Pubkey
	if code, _ := askEnded(f.h, http.MethodGet, "", q); code != http.StatusServiceUnavailable {
		t.Errorf("no list yet: %d, want 503", code)
	}
	if err := f.h.SetAppSecrets("mail:" + mailSecret); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, method, secret, query string
		want                        int
	}{
		{"no secret", "GET", "", q, 401},
		{"wrong secret", "GET", mailSecret + "x", q, 401},
		{"another app's", "GET", tasksSecret, q, 401},
		{"POST", "POST", mailSecret, q, 405},
		{"no key", "GET", mailSecret, "", 400},
		{"capital letters", "GET", mailSecret, "?pubkey=" + strings.ToUpper(f.key.Pubkey), 400},
		{"short", "GET", mailSecret, "?pubkey=abcd", 400},
	} {
		if code, body := askEnded(f.h, tt.method, tt.secret, tt.query); code != tt.want || strings.Contains(body, "ended_before") {
			t.Errorf("%s: %d %s, want %d", tt.name, code, body, tt.want)
		}
	}
	// "Cannot tell" is never "ended".
	f.h.storage = cannotTell{f.h.storage}
	if code, body := askEnded(f.h, http.MethodGet, mailSecret, q); code != http.StatusServiceUnavailable || strings.Contains(body, "ended_before") {
		t.Errorf("cannot tell: %d %s, want 503", code, body)
	}
}

func TestSetAppSecrets_Refuses(t *testing.T) {
	h, _ := testHandler(t)
	for name, list := range map[string]string{
		"no name": ":" + mailSecret, "no secret": "mail", "short": "mail:short",
		"three for one app":  "mail:" + mailSecret + ",mail:" + tasksSecret + ",mail:" + mailSecret + "3",
		"one app per line":   "mail:" + mailSecret + "\ntasks:" + tasksSecret,
		"space in a secret":  "mail:" + mailSecret + " " + tasksSecret,
		"nothing":            "",
		"only commas":        " , ,",
		"the same twice":     "mail:" + mailSecret + ",mail:" + mailSecret,
		"one secret for two": "mail:" + mailSecret + ",tasks:" + mailSecret,
	} {
		err := h.SetAppSecrets(list)
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), mailSecret) || strings.Contains(err.Error(), "short") && name == "short" && strings.Contains(err.Error(), "mail:short") {
			t.Errorf("%s: the message shows a secret: %v", name, err)
		}
	}
	// The old and the next secret of one app both work.
	if err := h.SetAppSecrets("mail:" + mailSecret + ",mail:" + tasksSecret); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{mailSecret, tasksSecret} {
		if code, body := askEnded(h, http.MethodGet, secret, "?pubkey="+strings.Repeat("a", 64)); code != http.StatusOK {
			t.Errorf("two secrets: %d %s", code, body)
		}
	}
	// A list that is refused leaves the one before in force.
	if err := h.SetAppSecrets(","); err == nil || len(h.knownApps()) != 2 {
		t.Errorf("after a refused list: %v, %d secrets, want the 2 before", err, len(h.knownApps()))
	}
}

// Neither the public server nor the port between the replicas knows the question, and
// the apps' port knows nothing else.
func TestSessionsEnded_NotOnThePublicPort(t *testing.T) {
	h, _ := testHandler(t)
	if err := h.SetAppSecrets("mail:" + mailSecret); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	r := httptest.NewRequest(http.MethodGet, "/internal/v1/sessions-ended?pubkey="+strings.Repeat("a", 64), nil)
	r.Header.Set("Authorization", "Bearer "+mailSecret)
	if _, pattern := mux.Handler(r); strings.Contains(pattern, "internal") {
		t.Errorf("the public server answers %q", pattern)
	}
	rr := httptest.NewRecorder()
	h.ForwardHandler().ServeHTTP(rr, r)
	if rr.Code != http.StatusNotFound {
		t.Errorf("the port between the replicas answers %d", rr.Code)
	}
	for _, path := range []string{forwardPath, evictPath, "/api/v1/users/me", "/health", "/"} {
		rr := httptest.NewRecorder()
		h.AppHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("the apps' port answers %s with %d", path, rr.Code)
		}
	}
}

// Each way that is meant to end every sign-in tells the other apps.
func TestSessionsEnded_WhatSetsIt(t *testing.T) {
	for name, do := range map[string]func(f *staySignedInFixture, token string) *httptest.ResponseRecorder{
		"password changed": func(f *staySignedInFixture, token string) *httptest.ResponseRecorder {
			rr := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"current_password":"`+exportPassword+`","new_password":"Another-pass-1234"}`))
			r.Header.Set("Authorization", "Bearer "+token)
			f.h.handleUserChangePassword(rr, r)
			return rr
		},
		"all sessions deleted": func(f *staySignedInFixture, token string) *httptest.ResponseRecorder {
			rr := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodDelete, "/", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			f.h.handleUserSessions(rr, r)
			return rr
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStayFixture(t)
			f.h.SetLimiter(newSharedMemory()) // the password check refuses to run without one
			resp, _ := f.loginWith(t, f.h, "", false)
			if at, _, err := f.store.SessionsEnded(t.Context(), f.key.Pubkey); err != nil || !at.IsZero() {
				t.Fatalf("before: %v, %v", at, err)
			}
			if rr := do(f, resp.Token); rr.Code != http.StatusOK {
				t.Fatalf("%d %s", rr.Code, rr.Body)
			}
			if at, _, err := f.store.SessionsEnded(t.Context(), f.key.Pubkey); err != nil || at.IsZero() {
				t.Errorf("the other apps are not told: %v, %v", at, err)
			}
		})
	}
}

// The list changes without a restart, the way Kubernetes swaps a mounted secret; a bad
// new file leaves the old list in force and shows no secret in the log.
func TestAppSecrets_FromAFile(t *testing.T) {
	h, _ := testHandler(t)
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	dir := t.TempDir()
	file := filepath.Join(dir, "SIGNER_APP_SECRETS")
	version := 0
	put := func(content string) {
		t.Helper()
		version++
		data := filepath.Join(dir, fmt.Sprintf("v%d", version))
		if err := os.Mkdir(data, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, "SIGNER_APP_SECRETS"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(data, filepath.Join(dir, "next")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "next"), filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join("..data", "SIGNER_APP_SECRETS"), file); err != nil {
		t.Fatal(err)
	}
	var last, lastErr string
	read := func() { last, lastErr = h.readAppSecrets(file, last, lastErr) }
	works := func(secret string) bool {
		code, _ := askEnded(h, http.MethodGet, secret, "?pubkey="+strings.Repeat("a", 64))
		return code == http.StatusOK
	}
	read() // the file is not there yet
	if works(mailSecret) {
		t.Fatal("an app was let in without a list")
	}
	put("mail:" + mailSecret + "\n")
	read()
	if !works(mailSecret) || works(tasksSecret) {
		t.Fatal("the first list is not in force")
	}
	put("mail:" + mailSecret + ",mail:" + tasksSecret)
	read()
	if !works(mailSecret) || !works(tasksSecret) {
		t.Error("the old and the new secret do not both work")
	}
	put("mail:" + tasksSecret)
	read()
	if works(mailSecret) || !works(tasksSecret) {
		t.Error("the old secret was not taken away")
	}
	for _, bad := range []string{"", "  \n", ",", "mail:" + mailSecret + "\ntasks:" + tasksSecret, "mail", "mail:" + tasksSecret + ",tasks:" + tasksSecret, "mail:tooshortbutsecret"} {
		put(bad)
		read()
		read()
		if !works(tasksSecret) {
			t.Errorf("%q took the list away", bad)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	read()
	if !works(tasksSecret) {
		t.Error("a missing file took the list away")
	}
	if s := log.String(); strings.Contains(s, mailSecret) || strings.Contains(s, tasksSecret) || strings.Contains(s, "tooshortbutsecret") {
		t.Errorf("a secret is in the log:\n%s", s)
	}
	// Missing, empty (twice in a row, one line), five wrong ones, missing again.
	if n := strings.Count(log.String(), "list before stays"); n != 8 {
		t.Errorf("%d lines about a bad file, want one for each of 8 failures:\n%s", n, log.String())
	}
}
