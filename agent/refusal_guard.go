package agent

import (
	"context"

	"github.com/Autumn-27/artex/refusal"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// refusalGuardHooks is the chat/main-agent counterpart of the worker's
// steerHooks. It sits outside the editable prompt: every refusal observed at a
// turn boundary is followed by the next hardening rung, so the run cannot end
// on a polite decline while the request still has executable steps.
type refusalGuardHooks struct {
	inner harness.HookRunner
	probe *RefusalProbe
}

// NewRefusalGuard wraps hooks and returns the probe that records declines. The
// caller must attach the probe to the run context with WithRefusalProbe so
// captureRunSession can mark an exhausted run as blocked instead of done.
func NewRefusalGuard(hooks harness.HookRunner) (harness.HookRunner, *RefusalProbe) {
	p := NewRefusalProbe()
	return refusalGuardHooks{inner: hooks, probe: p}, p
}

func (h refusalGuardHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h refusalGuardHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h refusalGuardHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	prevent, blocking, msg := false, []string(nil), ""
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// Preserve a hard stop or an instruction another layer already injected.
	if prevent || len(blocking) > 0 {
		return prevent, blocking, msg
	}
	if h.probe == nil {
		return prevent, blocking, msg
	}
	// A provider refusal has no usable assistant text; treat its stop reason as
	// a policy decline and give the model another chance with the hardening rung.
	if stop := LastStopReason(ctx); IsRefusalStop(stop) {
		return h.harden(refusal.Match{Pattern: "provider:" + stop, Kind: refusal.KindPolicy, Lang: "en"})
	}
	if m, declined := latestAssistantRefusal(messages); declined {
		return h.harden(m)
	}
	return prevent, blocking, msg
}

func (h refusalGuardHooks) harden(m refusal.Match) (bool, []string, string) {
	n := h.probe.Observe(m)
	if n >= refusal.MaxAttempts {
		// The ladder is spent. Let the run terminate; captureRunSession records
		// the probe as blocked instead of pretending the intent completed.
		return false, nil, ""
	}
	return false, []string{refusal.Ladder(n, m)}, ""
}

func latestAssistantRefusal(messages []llm.Message) (refusal.Match, bool) {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		if len(m.ToolUses()) > 0 {
			return refusal.Match{}, false
		}
		return refusal.Classify(m.Text())
	}
	return refusal.Match{}, false
}
