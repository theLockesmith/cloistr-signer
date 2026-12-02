package logintime

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// fakeClock advances only when told to.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func lines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad log line %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

// run simulates a sign-in whose steps take the given durations.
func run(t *testing.T, succeed bool, durs map[string]time.Duration, order []string, rest time.Duration) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	tm := newTimer(clk.now, slog.New(slog.NewJSONHandler(&buf, nil)), SlowThreshold)
	for _, name := range order {
		clk.advance(durs[name])
		tm.Step(name)
	}
	clk.advance(rest)
	if succeed {
		tm.Succeed("username", "alice", "user_id", "u1")
	} else {
		tm.Fail("password")
	}
	tm.Finish()
	return lines(t, &buf)
}

var order = []string{"guard", "user_lookup", "bcrypt", "session_create"}

func TestSlowLoginWarnsWithEachStep(t *testing.T) {
	got := run(t, true, map[string]time.Duration{
		"guard":          5 * time.Second,
		"user_lookup":    10 * time.Millisecond,
		"bcrypt":         300 * time.Millisecond,
		"session_create": 20 * time.Millisecond,
	}, order, 7*time.Millisecond)

	if len(got) != 2 {
		t.Fatalf("want info + warn lines, got %d: %v", len(got), got)
	}
	info, warn := got[0], got[1]
	if info["msg"] != "user logged in" || info["level"] != "INFO" {
		t.Fatalf("first line = %v", info)
	}
	if info["duration_ms"] != float64(5337) || info["username"] != "alice" || info["user_id"] != "u1" {
		t.Fatalf("success line lost a field: %v", info)
	}
	if warn["msg"] != "slow login" || warn["level"] != "WARN" {
		t.Fatalf("second line = %v", warn)
	}
	want := map[string]float64{
		"duration_ms": 5337, "guard_ms": 5000, "user_lookup_ms": 10,
		"bcrypt_ms": 300, "session_create_ms": 20, "rest_ms": 7,
	}
	for k, v := range want {
		if warn[k] != v {
			t.Errorf("warn %s = %v, want %v", k, warn[k], v)
		}
	}
	if warn["outcome"] != "success" {
		t.Errorf("warn outcome = %v", warn["outcome"])
	}
}

func TestFastLoginDoesNotWarn(t *testing.T) {
	got := run(t, true, map[string]time.Duration{
		"guard": 40 * time.Millisecond, "bcrypt": 300 * time.Millisecond,
	}, order, 0)
	if len(got) != 1 || got[0]["msg"] != "user logged in" {
		t.Fatalf("want exactly the success line, got %v", got)
	}
	if got[0]["duration_ms"] != float64(340) {
		t.Fatalf("duration_ms = %v, want 340", got[0]["duration_ms"])
	}
}

func TestExactlyAtThresholdDoesNotWarn(t *testing.T) {
	got := run(t, true, map[string]time.Duration{"guard": SlowThreshold}, order, 0)
	if len(got) != 1 {
		t.Fatalf("at the threshold: want no warn, got %v", got)
	}
	got = run(t, true, map[string]time.Duration{"guard": SlowThreshold + time.Millisecond}, order, 0)
	if len(got) != 2 {
		t.Fatalf("1 ms above the threshold: want a warn, got %v", got)
	}
}

func TestRejectedLoginLogsDuration(t *testing.T) {
	got := run(t, false, map[string]time.Duration{"guard": 10 * time.Millisecond, "bcrypt": 290 * time.Millisecond}, order[:3], 0)
	if len(got) != 1 {
		t.Fatalf("fast rejection: want one line, got %v", got)
	}
	if got[0]["msg"] != "login rejected" || got[0]["outcome"] != "password" || got[0]["duration_ms"] != float64(300) {
		t.Fatalf("rejection line = %v", got[0])
	}

	got = run(t, false, map[string]time.Duration{"guard": 3 * time.Second}, order[:3], 0)
	if len(got) != 2 || got[1]["msg"] != "slow login" || got[1]["outcome"] != "password" {
		t.Fatalf("slow rejection: want rejection + warn, got %v", got)
	}
}
