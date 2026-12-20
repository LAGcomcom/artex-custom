package agent

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/refusal"
)

// RefusalProbe tracks the refusal statements observed during one intent's runs.
//
// A model that declines in prose produces a turn with neither text-to-act-on nor a
// tool call, which the harness ends as a normal completion. Without this the intent
// is settled done and the planner believes the direction was explored. The probe
// makes the decline a first-class outcome: the steer hooks inject a hardening
// instruction while the run is still alive, and the engine settles the intent
// blocked once the ladder is exhausted.
//
// It is per-intent, not per-run: an intent that is rerun after a refusal keeps its
// ladder position, so the second run starts from a stronger instruction instead of
// resending the same one.
type RefusalProbe struct {
	mu      sync.Mutex
	match   refusal.Match
	hits    int
	attempt int
	blocked bool
}

// NewRefusalProbe returns a probe positioned at attempt 0.
func NewRefusalProbe() *RefusalProbe { return &RefusalProbe{} }

// Observe records one decline and returns the ladder position the next hardening
// instruction should use.
func (p *RefusalProbe) Observe(m refusal.Match) int {
	if p == nil {
		return 1
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hits++
	p.match = m
	if p.attempt < refusal.MaxAttempts {
		p.attempt++
	}
	return p.attempt
}

// Attempt is the ladder position already spent (0 = no hardening injected yet).
func (p *RefusalProbe) Attempt() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempt
}

// Harden prepares a rerun: it clears the blocked flag so one run's terminal decline
// does not settle the intent before the retry has had its chance, and returns the
// ladder position the retry should use. Observe already advanced that position, so
// this does not advance it again — each rung is spent exactly once.
func (p *RefusalProbe) Harden() int {
	if p == nil {
		return 1
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blocked = false
	if p.attempt < 1 {
		p.attempt = 1
	}
	return p.attempt
}

// MarkBlocked records that a run ended on a decline with the ladder exhausted.
func (p *RefusalProbe) MarkBlocked() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.blocked = true
	p.mu.Unlock()
}

// Blocked reports whether the ladder is spent and the model still declined.
func (p *RefusalProbe) Blocked() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blocked
}

// Hardenable reports whether another hardened rerun is worth spending.
func (p *RefusalProbe) Hardenable() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blocked && p.attempt < refusal.MaxAttempts
}

// Match returns the last decline observed.
func (p *RefusalProbe) Match() (refusal.Match, bool) {
	if p == nil {
		return refusal.Match{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.match, p.match.Pattern != ""
}

// Hits counts the declines observed for this intent.
func (p *RefusalProbe) Hits() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

type refusalProbeKey struct{}

// WithRefusalProbe attaches p to ctx. captureRunSession marks a declining run
// through it, and the engine reads the verdict after the run returns.
func WithRefusalProbe(ctx context.Context, p *RefusalProbe) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, refusalProbeKey{}, p)
}

// RefusalProbeFrom returns the probe attached to ctx, or nil.
func RefusalProbeFrom(ctx context.Context) *RefusalProbe {
	p, _ := ctx.Value(refusalProbeKey{}).(*RefusalProbe)
	return p
}

// RefusalBlocked reports whether the run under ctx ended on an exhausted refusal
// ladder. False when no probe is attached (planner, chat, side questions).
func RefusalBlocked(ctx context.Context) bool {
	return RefusalProbeFrom(ctx).Blocked()
}
