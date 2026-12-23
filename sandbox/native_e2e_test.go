//go:build windows || linux

package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNativeRuntimeE2E exercises the real host tools through the native backend,
// the way the operator runs them on this machine.
func TestNativeRuntimeE2E(t *testing.T) {
	cfg := NativeConfig{
		WorkspaceRoot:   filepath.Join(t.TempDir(), "tasks"),
		AllowUnisolated: true,
		HomeMode:        "host",
		ProxyMode:       "off",
		ToolDir:         filepath.Join(t.TempDir(), "tools"),
		TaskDiskLimitMB: 256,
	}
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	ctx := context.Background()

	run := func(name string, argv ...string) ExecResponse {
		t.Helper()
		res, err := b.Exec(ctx, "e2e", ExecRequest{Argv: argv, TimeoutMS: 60000})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%s: exit=%d out=%q err=%q", name, res.ExitCode, strings.TrimSpace(res.Stdout), strings.TrimSpace(res.Stderr))
		return res
	}

	// 1. Real host tools resolve the same configuration as on the host.
	if res := run("python", "python", "--version"); res.ExitCode != 0 || !strings.Contains(res.Stdout, "Python 3") {
		t.Errorf("python --version: %+v", res)
	}
	if res := run("pip", "python", "-m", "pip", "--version"); res.ExitCode != 0 || !strings.Contains(res.Stdout, "pip") {
		t.Errorf("pip --version: %+v", res)
	}
	if res := run("git", "git", "config", "--global", "--list"); res.ExitCode != 0 {
		t.Errorf("git config: %+v", res)
	}
	if res := run("go", "go", "env", "GOMODCACHE"); res.ExitCode != 0 || !strings.Contains(res.Stdout, "pkg") {
		t.Errorf("go env: %+v", res)
	}
	if res := run("node", "node", "-e", "console.log(process.version)"); res.ExitCode != 0 || !strings.Contains(res.Stdout, "v") {
		t.Errorf("node: %+v", res)
	}
	if res := run("where", "where.exe", "python"); res.ExitCode != 0 || !strings.Contains(strings.ToLower(res.Stdout), "python") {
		t.Errorf("where python: %+v", res)
	}

	// 2. Standard input reaches the child.
	res, err := b.Exec(ctx, "e2e", ExecRequest{
		Argv:  []string{"python", "-c", "import sys; print(sys.stdin.read().strip())"},
		Stdin: "hello-stdin", TimeoutMS: 30000,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello-stdin") {
		t.Errorf("stdin: %+v err=%v", res, err)
	}

	// 3. A real HTTP request through the host's curl to a fixture served here.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"flag":"native-e2e"}`)
	}))
	defer srv.Close()
	if res := run("http", "curl", "-s", "-m", "10", srv.URL+"/api/user?id=3"); res.ExitCode != 0 || !strings.Contains(res.Stdout, "flag") {
		t.Errorf("http fixture: %+v", res)
	}

	// 4. Big output spills to a file and stays complete.
	big, err := b.Exec(ctx, "e2e", ExecRequest{
		Argv: []string{"python", "-c", "print('A'*3000000)"}, TimeoutMS: 60000,
	})
	if err != nil || !big.Truncated || big.StdoutFile == "" {
		t.Errorf("big output: truncated=%v file=%q err=%v", big.Truncated, big.StdoutFile, err)
	} else {
		data, readErr := os.ReadFile(filepath.Join(cfg.WorkspaceRoot, "e2e", filepath.FromSlash(big.StdoutFile)))
		if readErr != nil || len(data) < 3000000 {
			t.Errorf("spill file: len=%d err=%v", len(data), readErr)
		}
	}

	// 5. Timeout reaps the process tree.
	start := time.Now()
	to, err := b.Exec(ctx, "e2e", ExecRequest{Argv: []string{"python", "-c", "import time; time.sleep(60)"}, TimeoutMS: 1000})
	if err != nil || !to.TimedOut {
		t.Errorf("timeout: %+v err=%v", to, err)
	}
	if time.Since(start) > 15*time.Second {
		t.Errorf("timeout took too long: %v", time.Since(start))
	}
}
