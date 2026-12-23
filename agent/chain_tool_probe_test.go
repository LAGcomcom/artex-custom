package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/arsenal"
)

func TestRunToolProbeCallsRegisteredTool(t *testing.T) {
	token := makeTestJWT(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "user-1"}, "secret")
	p := arsenal.Probe{
		Protocol: "tool",
		Tool:     "jwt_forge",
		ToolInput: map[string]any{
			"token":  token,
			"attack": "none",
		},
	}
	out, err := NewToolSet(nil, "").runToolProbe(context.Background(), p, "https://target.test", nil, 0)
	if err != nil {
		t.Fatalf("runToolProbe: %v", err)
	}
	if !strings.Contains(out.Body, "token") {
		t.Fatalf("body = %s", out.Body)
	}
}

func TestRunToolProbeRejectsRecursiveTool(t *testing.T) {
	p := arsenal.Probe{Protocol: "tool", Tool: "chain_run"}
	if _, err := NewToolSet(nil, "").runToolProbe(context.Background(), p, "https://target.test", nil, 0); err == nil {
		t.Fatal("recursive tool was accepted")
	}
}

func TestRunToolProbeRejectsPlannerTool(t *testing.T) {
	p := arsenal.Probe{Protocol: "tool", Tool: "prove_goal"}
	_, err := NewToolSet(nil, "").runToolProbe(context.Background(), p, "https://target.test", nil, 0)
	if err == nil || !strings.Contains(err.Error(), "not a registered ARTEX tool") {
		t.Fatalf("planner tool was not rejected as non-worker: %v", err)
	}
}

func TestExpandToolInputKeepsShape(t *testing.T) {
	in := map[string]any{"token": "{{TOKEN}}", "nested": []any{"{{CLAIM}}", 3}}
	out := expandToolInput(in, "https://target.test", map[string]string{"TOKEN": "abc", "CLAIM": "admin"})
	m := out.(map[string]any)
	if m["token"] != "abc" {
		t.Fatalf("token = %v", m["token"])
	}
	if m["nested"].([]any)[0] != "admin" {
		t.Fatalf("nested = %#v", m["nested"])
	}
}
