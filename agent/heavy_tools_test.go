package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

type heavyRunner struct {
	req sandbox.ExecRequest
}

func (r *heavyRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.req = req
	return sandbox.ExecResponse{ExitCode: 0, Stdout: "target is vulnerable to command injection"}, nil
}

func TestRunHeavyUsesSandboxAndBuildsEnvelope(t *testing.T) {
	runner := &heavyRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	defer SetSandboxExecutor(nil)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "t1", TaskDir: t.TempDir()})

	res, err := NewToolSet(nil, "").runHeavy(ctx, "commix_scan", []string{"python3", "/opt/commix/commix.py"}, 1000, func(stdout string) toolEnvelope {
		return toolEnvelope{OK: true, Summary: "done", Raw: stdout}
	})
	if err != nil {
		t.Fatalf("runHeavy: %v", err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "done") {
		t.Fatalf("result = %s", res.Flatten())
	}
	joined := strings.Join(runner.req.Argv, " ")
	if !strings.Contains(joined, "/opt/commix/commix.py") {
		t.Fatalf("argv = %v", runner.req.Argv)
	}
}

func TestHeavyToolRegistered(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range NewToolSet(nil, "").WorkerTools() {
		names[tool.Name()] = true
	}
	for _, want := range []string{"commix_scan", "ssti_scan", "java_payload", "php_payload"} {
		if !names[want] {
			t.Fatalf("WorkerTools missing %s", want)
		}
	}
	seeded := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		seeded[seed.Key] = true
	}
	if !seeded["commix_scan"] {
		t.Fatal("BuiltinToolSeeds missing commix_scan")
	}
}

func TestHeavyJSONShape(t *testing.T) {
	b, _ := json.Marshal(toolEnvelope{OK: true, Summary: "x", Data: map[string]any{"payload": "abc"}})
	if !strings.Contains(string(b), "payload") {
		t.Fatalf("envelope = %s", b)
	}
}
