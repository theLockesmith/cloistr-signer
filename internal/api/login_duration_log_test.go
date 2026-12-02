package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// lockedBuffer is a log sink safe to read while the sign-in's background key
// loading is still writing to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

// logLine finds the first JSON log line with the given msg.
func logLine(t *testing.T, logs string, msg string) map[string]any {
	t.Helper()
	for _, l := range strings.Split(logs, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == msg {
			return m
		}
	}
	return nil
}

// Every sign-in, accepted or rejected, logs how long it took, so a slow one
// is visible in the logs without having been timed from outside.
func TestLogin_LogsDuration(t *testing.T) {
	f := newExportFixture(t, nil)
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if rr := f.login(t, exportUsername, exportPassword, "", "198.51.100.7"); rr.Code != http.StatusOK {
		t.Fatalf("login status = %d", rr.Code)
	}
	ok := logLine(t, logs.String(), "user logged in")
	if ok == nil {
		t.Fatalf("no 'user logged in' line in:\n%s", logs.String())
	}
	if _, has := ok["duration_ms"]; !has {
		t.Fatalf("'user logged in' has no duration_ms: %v", ok)
	}
	if ok["username"] != exportUsername || ok["user_id"] != exportUserID {
		t.Fatalf("'user logged in' lost its fields: %v", ok)
	}

	logs.Reset()
	if rr := f.login(t, exportUsername, "wrong password", "", "198.51.100.7"); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad-password status = %d", rr.Code)
	}
	bad := logLine(t, logs.String(), "login rejected")
	if bad == nil {
		t.Fatalf("no 'login rejected' line in:\n%s", logs.String())
	}
	if _, has := bad["duration_ms"]; !has || bad["outcome"] != "password" {
		t.Fatalf("rejection line = %v", bad)
	}
	if strings.Contains(logs.String(), "wrong password") {
		t.Fatal("the typed password reached the log")
	}
}
