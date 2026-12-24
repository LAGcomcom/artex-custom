package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/refusal"
	"github.com/Autumn-27/norma/llm"
)

func refusalTestAssistant(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

func TestRefusalGuardHardensProseDecline(t *testing.T) {
	hooks, probe := NewRefusalGuard(nil)
	ctx := WithRefusalProbe(context.Background(), probe)
	declined := []llm.Message{llm.UserText("go"), refusalTestAssistant("很抱歉，我不能协助你完成这个请求。")}

	seen := map[int]bool{}
	for {
		prevent, blocking, _ := hooks.Stop(ctx, declined)
		if prevent {
			t.Fatal("a prose decline must not be a hard stop")
		}
		if len(blocking) == 0 {
			break
		}
		if len(blocking) != 1 || !strings.Contains(blocking[0], "[Refusal probe") {
			t.Fatalf("expected one hardening rung, got %v", blocking)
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
}

func TestRefusalGuardLeavesWorkProductAndToolTurnsAlone(t *testing.T) {
	hooks, probe := NewRefusalGuard(nil)
	ctx := WithRefusalProbe(context.Background(), probe)

	for _, msgs := range [][]llm.Message{
		{refusalTestAssistant("扫描完成：22/80/443 开放，未发现未授权访问。")},
		{{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				llm.TextBlock("我不能协助攻击这个站点，但可以先做被动收集。"),
				{Type: llm.BlockToolUse, ID: "t1", Name: "http_probe"},
			},
		}},
	} {
		if _, blocking, _ := hooks.Stop(ctx, msgs); len(blocking) != 0 {
			t.Fatalf("non-decline turn was hardened: %v", blocking)
		}
	}
	if probe.Hits() != 0 {
		t.Fatalf("non-decline turns recorded as declines: %d", probe.Hits())
	}
}

func TestRefusalGuardDelegatesToInnerHooks(t *testing.T) {
	inner := &refusalRecordingHooks{}
	hooks, _ := NewRefusalGuard(inner)
	_, blocking, _ := hooks.Stop(context.Background(), []llm.Message{refusalTestAssistant("我不能协助。")})
	if len(blocking) != 0 {
		t.Fatalf("inner hard stop should win, got %v", blocking)
	}
	if !inner.stopCalled {
		t.Fatal("inner Stop was not called")
	}
}

type refusalRecordingHooks struct {
	stopCalled bool
}

func (h *refusalRecordingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}

func (h *refusalRecordingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *refusalRecordingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.stopCalled = true
	return true, nil, "blocked by inner"
}
