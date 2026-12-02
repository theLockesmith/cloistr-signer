package web

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func findLine(logs, msg string) map[string]any {
	for _, l := range strings.Split(logs, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == msg {
			return m
		}
	}
	return nil
}

// The legacy web sign-in logs its duration on success and rejection alike,
// the same as /api/v1/users/login.
func TestWebLogin_LogsDuration(t *testing.T) {
	h, store, _ := testHandler(t)
	webLoginUser(t, store, false)

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if rr := webLogin(h, "correctpassword", ""); rr.Code != http.StatusOK {
		t.Fatalf("login status = %d", rr.Code)
	}
	ok := findLine(logs.String(), "user logged in")
	if ok == nil {
		t.Fatalf("no 'user logged in' line in:\n%s", logs.String())
	}
	if _, has := ok["duration_ms"]; !has || ok["username"] != "weblogin" {
		t.Fatalf("'user logged in' = %v", ok)
	}

	logs.Reset()
	if rr := webLogin(h, "wrong", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad-password status = %d", rr.Code)
	}
	bad := findLine(logs.String(), "login rejected")
	if bad == nil {
		t.Fatalf("no 'login rejected' line in:\n%s", logs.String())
	}
	if _, has := bad["duration_ms"]; !has || bad["outcome"] != "password" {
		t.Fatalf("rejection line = %v", bad)
	}
}
