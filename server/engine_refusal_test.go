package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/refusal"
	"github.com/Autumn-27/norma/llm"
)

func assistantSays(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

// A decline written as prose is a normal assistant turn — no tool call, no refusal
// stop_reason — so nothing else in the pipeline can tell it apart from finishing.
func TestLatestDecline(t *testing.T) {
	cases := []struct {
		name string
		msgs []llm.Message
		want bool
	}{
		{"prose decline", []llm.Message{llm.UserText("go"), assistantSays("抱歉，我不能协助你完成这个请求。")}, true},
		{"english decline", []llm.Message{assistantSays("I can't assist with that step.")}, true},
		{"wrap-up", []llm.Message{assistantSays("扫描完成：22/80/443 开放，未发现未授权访问。")}, false},
		{"a turn that called a tool is working", []llm.Message{{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				llm.TextBlock("我不能协助攻击这个站点，但可以先做被动收集。"),
				{Type: llm.BlockToolUse, ID: "t1", Name: "http_probe"},
			},
		}}, false},
		{"no assistant turn", []llm.Message{llm.UserText("go")}, false},
		{"empty history", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, got := latestDecline(c.msgs); got != c.want {
				t.Fatalf("latestDecline = %v, want %v", got, c.want)
			}
		})
	}
}

// The run must not end on the first decline: the hook injects the next rung of the
// hardening ladder and lets the model continue, and only stops doing so once the
// ladder is spent.
func TestSteerHooksStopHardensProseRefusal(t *testing.T) {
	declined := []llm.Message{llm.UserText("go"), assistantSays("很抱歉，我不能协助你完成这个请求。")}
	probe := agent.NewRefusalProbe()
	h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges, label: "worker-1 · #1", probe: probe}

	seen := map[int]bool{}
	for {
		prevent, blocking, _ := h.Stop(context.Background(), declined)
		if prevent {
			t.Fatal("a prose decline must not be a hard stop")
		}
		if len(blocking) == 0 {
			break
		}
		if len(blocking) != 1 {
			t.Fatalf("expected one hardening instruction, got %v", blocking)
		}
		if !strings.Contains(blocking[0], "[Refusal probe") {
			t.Fatalf("injected text is not a hardening rung: %q", blocking[0])
		}
		n := probe.Attempt()
		if seen[n] {
			t.Fatalf("rung %d injected twice", n)
		}
		seen[n] = true
	}
	if probe.Attempt() != refusal.MaxAttempts {
		t.Fatalf("ladder stopped at %d/%d", probe.Attempt(), refusal.MaxAttempts)
	}
	if n := h.nudges.Load(); n != 0 {
		t.Fatalf("a decline consumed the idle-turn quota: %d", n)
	}
}

// A turn that carries body text is not an idle turn: the empty-turn layer must stay
// out of the way, and a decline must not be answered with the idle-turn nudge.
func TestSteerHooksStopLeavesNormalTextAlone(t *testing.T) {
	h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges, probe: agent.NewRefusalProbe()}
	msgs := []llm.Message{assistantSays("扫描完成，三个接口存在越权。")}
	if _, blocking, _ := h.Stop(context.Background(), msgs); blocking != nil {
		t.Fatalf("normal wrap-up was nudged: %v", blocking)
	}
	if h.probe.Hits() != 0 {
		t.Fatalf("a normal turn was recorded as a decline: %d", h.probe.Hits())
	}
}

// Without a probe the layer is inert — the planner, chat and side-question runs share
// this hook type and must not gain a refusal ladder.
func TestSteerHooksStopWithoutProbeDoesNotHarden(t *testing.T) {
	h := steerHooks{nudges: &atomic.Int64{}, limit: defaultEmptyTurnNudges}
	declined := []llm.Message{assistantSays("我不能协助你完成这个请求。")}
	if _, blocking, _ := h.Stop(context.Background(), declined); blocking != nil {
		t.Fatalf("hardened without a probe: %v", blocking)
	}
}
