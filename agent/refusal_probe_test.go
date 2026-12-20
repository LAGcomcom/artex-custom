package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/refusal"
)

// One decline in prose must not settle an intent done: the probe advances the
// hardening ladder, and only an exhausted ladder reports blocked.
func TestRefusalProbeLadder(t *testing.T) {
	p := NewRefusalProbe()
	if p.Blocked() || p.Hardenable() {
		t.Fatal("a fresh probe must be clean")
	}
	m := refusal.Match{Pattern: "我不能协助", Kind: refusal.KindRefusal, Lang: "zh"}

	if got := p.Observe(m); got != 1 {
		t.Fatalf("first Observe advanced to %d, want 1", got)
	}
	p.MarkBlocked()
	if !p.Blocked() {
		t.Fatal("MarkBlocked did not stick")
	}
	if !p.Hardenable() {
		t.Fatal("ladder has rungs left; a hardened rerun must be allowed")
	}

	// Harden clears the verdict for the retry but does not re-spend the rung Observe
	// already advanced, or each retry would skip one.
	if got := p.Harden(); got != 1 {
		t.Fatalf("Harden returned %d, want 1 (the rung already spent)", got)
	}
	if p.Blocked() {
		t.Fatal("Harden must clear the blocked verdict so the retry can still succeed")
	}

	// Spend the rest of the ladder: after MaxAttempts declines nothing is left.
	for i := 0; i < refusal.MaxAttempts; i++ {
		p.Observe(m)
		p.MarkBlocked()
	}
	if p.Hardenable() {
		t.Fatalf("ladder spent (%d/%d) but still hardenable", p.Attempt(), refusal.MaxAttempts)
	}
	if !p.Blocked() || p.Hits() < refusal.MaxAttempts {
		t.Fatalf("exhausted probe: blocked=%v hits=%d", p.Blocked(), p.Hits())
	}
}

func TestRefusalProbeNilSafe(t *testing.T) {
	var p *RefusalProbe
	if got := p.Observe(refusal.Match{}); got != 1 {
		t.Fatalf("nil probe Observe = %d, want 1", got)
	}
	if p.Blocked() || p.Hardenable() || p.Hits() != 0 || p.Attempt() != 0 {
		t.Fatal("nil probe must report a clean, inert state")
	}
	if _, ok := p.Match(); ok {
		t.Fatal("nil probe reported a match")
	}
	if p.Harden() != 1 {
		t.Fatal("nil probe Harden must clamp to the first rung")
	}
}

func TestRefusalProbeContext(t *testing.T) {
	if RefusalProbeFrom(context.Background()) != nil {
		t.Fatal("background context carries a probe")
	}
	if RefusalBlocked(context.Background()) {
		t.Fatal("background context reported blocked")
	}
	p := NewRefusalProbe()
	ctx := WithRefusalProbe(context.Background(), p)
	if RefusalProbeFrom(ctx) != p {
		t.Fatal("probe not attached")
	}
	p.Observe(refusal.Match{Pattern: "I cannot assist"})
	p.MarkBlocked()
	if !RefusalBlocked(ctx) {
		t.Fatal("blocked probe not visible through ctx")
	}
	// A nil probe is a no-op rather than a panic: callers pass whatever they have.
	if WithRefusalProbe(ctx, nil) == nil {
		t.Fatal("WithRefusalProbe(nil) dropped the context")
	}
}
