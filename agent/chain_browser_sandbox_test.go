package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/sandbox"
)

type browserProbeRunner struct {
	req sandbox.ExecRequest
}

func (r *browserProbeRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.req = req
	return sandbox.ExecResponse{ExitCode: 0, Stdout: `{"values":{"title":"sandbox-title"}}`, DurationMS: 9}, nil
}

func TestBrowserProbeUsesSandboxInSteadyState(t *testing.T) {
	runner := &browserProbeRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	defer SetSandboxExecutor(nil)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "t1", TaskDir: t.TempDir()})

	res, err := runBrowserProbe(ctx, arsenal.Probe{Protocol: "browser", Script: "return document.title"}, "", nil, 2*time.Second)
	if err != nil {
		t.Fatalf("runBrowserProbe: %v", err)
	}
	if !strings.Contains(res.Body, "sandbox-title") {
		t.Fatalf("body = %q", res.Body)
	}
	joined := strings.Join(runner.req.Argv, " ")
	if !strings.Contains(joined, "playwright-cli") || !strings.Contains(joined, "run-code") {
		t.Fatalf("argv = %v", runner.req.Argv)
	}
	if runner.req.Workdir != "/workspace" {
		t.Fatalf("workdir = %q", runner.req.Workdir)
	}
}
