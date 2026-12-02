// Package logintime times a sign-in request step by step and writes one log
// line when it ends, so a slow sign-in says where its time went.
//
// Added after a single 5.4 s first sign-in on staging (2026-12-02) that could
// not be explained afterwards: the signer only logged that a sign-in finished,
// not how long it took or which step was slow, and six fresh-pod retries did
// not reproduce it. With this, the next one names its own cause.
//
// It only observes. Nothing here changes what the handler does or returns.
package logintime

import (
	"log/slog"
	"time"
)

// SlowThreshold is the total duration above which a sign-in also gets a WARN
// line naming each step's time. A healthy sign-in takes well under half a
// second (bcrypt dominates); 2 s is past anything normal and well short of
// the edge's timeout.
const SlowThreshold = 2 * time.Second

type step struct {
	name string
	d    time.Duration
}

// Timer records the steps of one sign-in. Not safe for concurrent use: one
// handler invocation owns it.
type Timer struct {
	now       func() time.Time
	logger    *slog.Logger
	threshold time.Duration

	start time.Time
	last  time.Time
	steps []step

	success bool
	outcome string
	attrs   []any
}

// Start begins timing a sign-in now, logging to slog.Default().
func Start() *Timer {
	return newTimer(time.Now, slog.Default(), SlowThreshold)
}

func newTimer(now func() time.Time, logger *slog.Logger, threshold time.Duration) *Timer {
	t := now()
	return &Timer{now: now, logger: logger, threshold: threshold, start: t, last: t, outcome: "incomplete"}
}

// Step records the time since the previous Step (or Start) under name.
func (t *Timer) Step(name string) {
	n := t.now()
	t.steps = append(t.steps, step{name: name, d: n.Sub(t.last)})
	t.last = n
}

// Fail marks the sign-in as rejected for reason (a short code such as
// "password" or "unknown_user"; never anything the client typed).
func (t *Timer) Fail(reason string) {
	t.success = false
	t.outcome = reason
}

// Succeed marks the sign-in as successful; attrs go on the "user logged in"
// line exactly as the handler logged them before.
func (t *Timer) Succeed(attrs ...any) {
	t.success = true
	t.outcome = "success"
	t.attrs = attrs
}

// Finish writes the sign-in's line: "user logged in" with duration_ms on
// success, "login rejected" with the outcome and duration_ms otherwise. Above
// the threshold it adds one WARN naming each step's time; time after the last
// Step is reported as "rest".
func (t *Timer) Finish() {
	end := t.now()
	total := end.Sub(t.start)
	ms := total.Milliseconds()

	if t.success {
		t.logger.Info("user logged in", append(append([]any{}, t.attrs...), "duration_ms", ms)...)
	} else {
		t.logger.Info("login rejected", "outcome", t.outcome, "duration_ms", ms)
	}

	if total <= t.threshold {
		return
	}
	attrs := []any{"outcome", t.outcome, "duration_ms", ms, "threshold_ms", t.threshold.Milliseconds()}
	for _, s := range t.steps {
		attrs = append(attrs, s.name+"_ms", s.d.Milliseconds())
	}
	attrs = append(attrs, "rest_ms", end.Sub(t.last).Milliseconds())
	t.logger.Warn("slow login", attrs...)
}
