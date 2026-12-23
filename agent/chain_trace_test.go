package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/arsenal"
)

func TestChainTraceRoundTrip(t *testing.T) {
	base := t.TempDir()
	ts := NewToolSet(nil, "")
	ts.SetTaskID(42)
	ts.SetWorkBase(base)
	plan := arsenal.Chain{
		ID: "test-chain",
		Steps: []arsenal.Step{
			{Do: "read actuator", Request: "GET /actuator", Expect: "200", Probe: &arsenal.Probe{Protocol: "http", Path: "/actuator"}},
			{Do: "run helper", Request: "echo ok", Expect: "ok", Probe: &arsenal.Probe{Protocol: "command", Command: "echo", Args: []string{"ok"}}},
		},
	}
	ran := []map[string]any{
		{"step": 1, "protocol": "http", "status": 200, "ok": true, "duration_ms": int64(12), "preview": "actuator"},
		{"step": 2, "protocol": "command", "ok": true, "duration_ms": int64(3), "preview": "ok"},
	}
	meta := ts.recordChainTrace(plan, "http://target.test", 1, "completed", "", ran, map[string]string{"target": "http://target.test"})
	if meta == nil || meta["id"] == nil {
		t.Fatalf("trace metadata = %#v", meta)
	}
	path := filepath.Join(base, filepath.FromSlash(meta["path"].(string)))
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("trace file: %v", err)
	}

	out := callWebTool(t, ts.chainReplay(), map[string]any{"trace_id": meta["id"]})
	if out["ok"] != true || out["status"] != "succeeded" {
		t.Fatalf("replay = %#v", out)
	}
	if int(out["steps"].(float64)) != 2 {
		t.Fatalf("replayed steps = %#v", out["steps"])
	}
}

func TestChainTraceReplayFailureAndTraversal(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	ts.SetWorkBase(t.TempDir())
	plan := arsenal.Chain{ID: "failed-chain", Steps: []arsenal.Step{{
		Do: "fail", Probe: &arsenal.Probe{Protocol: "http", Path: "/"},
	}}}
	meta := ts.recordChainTrace(plan, "http://target.test", 1, "failed", "expectation", []map[string]any{{
		"step": 1, "protocol": "http", "status": 500, "ok": false, "error": "expected 200", "preview": "boom",
	}}, nil)
	if meta == nil {
		t.Fatal("missing trace metadata")
	}
	out := callWebTool(t, ts.chainReplay(), map[string]any{"trace_id": meta["id"]})
	if out["ok"] != false || out["status"] != "failed" {
		t.Fatalf("failed replay = %#v", out)
	}
	if _, err := ts.resolveChainTracePath("../outside"); err == nil {
		t.Fatal("path traversal was accepted")
	}
}

func TestChainReplayRegisteredAndReadOnly(t *testing.T) {
	ts := NewToolSet(nil, "")
	names := map[string]bool{}
	for _, tool := range ts.WorkerTools() {
		names[tool.Name()] = true
	}
	if !names["chain_replay"] {
		t.Fatal("WorkerTools missing chain_replay")
	}
	if classifyPollCall("chain_replay", `{"trace_id":"x"}`).reset != true {
		t.Fatal("chain_replay should reset the poll streak")
	}
}
