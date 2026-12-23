//go:build linux || windows

package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativePtyCapability(t *testing.T) {
	b := newNativeTestBackend(t)
	caps, err := b.ProbeCapabilities(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if caps.PtySupported != nativePTYSupported() {
		t.Fatalf("pty_supported = %v, want %v", caps.PtySupported, nativePTYSupported())
	}
}

func TestNativePtyUnsupportedPlatform(t *testing.T) {
	if nativePTYSupported() {
		t.Skip("platform supports PTY; covered by TestNativePtyEchoAndStdin")
	}
	b := newNativeTestBackend(t)
	_, err := b.Exec(context.Background(), "pty-unsupported", ExecRequest{
		Argv: []string{"cmd.exe", "/c", "echo hello"},
		Pty:  true,
	})
	if err == nil || !strings.Contains(err.Error(), "pty not supported on this platform") {
		t.Fatalf("PTY on an unsupported platform: err=%v", err)
	}
}

func TestNativePtyEchoAndStdin(t *testing.T) {
	if !nativePTYSupported() {
		t.Skip("pty not supported on this platform: Windows has no ConPTY implementation in this build")
	}
	b := newNativeTestBackend(t)
	before := nativePtyOpenFDs(t)

	res, err := b.Exec(context.Background(), "pty-echo", ExecRequest{
		Argv:      []string{"/bin/sh", "-c", "echo hello; echo oops >&2"},
		Pty:       true,
		TimeoutMS: 10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "hello") {
		t.Fatalf("stdout = %q, want it to contain hello", res.Stdout)
	}
	// A terminal merges stderr into the master stream; the PTY branch reports
	// everything as stdout and leaves stderr empty.
	if !strings.Contains(res.Stdout, "oops") || res.Stderr != "" {
		t.Fatalf("merged stderr missing: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}

	interactive, err := b.Exec(context.Background(), "pty-stdin", ExecRequest{
		Argv:            []string{"/bin/sh", "-c", "IFS= read -r line; echo got:$line"},
		Pty:             true,
		Stdin:           "abc\n",
		StdinCloseAfter: true,
		TimeoutMS:       10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if interactive.ExitCode != 0 || !strings.Contains(interactive.Stdout, "got:abc") {
		t.Fatalf("stdin PTY exec: exit=%d stdout=%q stderr=%q", interactive.ExitCode, interactive.Stdout, interactive.Stderr)
	}

	b.mu.Lock()
	active := b.active
	b.mu.Unlock()
	if active != 0 {
		t.Fatalf("native backend still holds %d exec slots after PTY completions", active)
	}
	after := nativePtyOpenFDs(t)
	if after > before+2 {
		t.Fatalf("PTY file descriptors leaked: %d open fds before, %d after", before, after)
	}
}

func TestNativePtyTimeoutReclaims(t *testing.T) {
	if !nativePTYSupported() {
		t.Skip("pty not supported on this platform: Windows has no ConPTY implementation in this build")
	}
	b := newNativeTestBackend(t)
	before := nativePtyOpenFDs(t)
	started := time.Now()
	res, err := b.Exec(context.Background(), "pty-timeout", ExecRequest{
		Argv:      []string{"/bin/sh", "-c", "sleep 60"},
		Pty:       true,
		TimeoutMS: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("timeout result = %+v, want timed_out exit 124", res)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("PTY timeout cleanup took %s", elapsed)
	}
	if after := nativePtyOpenFDs(t); after > before+2 {
		t.Fatalf("PTY timeout leaked file descriptors: %d before, %d after", before, after)
	}
}

func TestNativePtyKillReclaims(t *testing.T) {
	if !nativePTYSupported() {
		t.Skip("pty not supported on this platform: Windows has no ConPTY implementation in this build")
	}
	b := newNativeTestBackend(t)
	before := nativePtyOpenFDs(t)
	results, _ := startNativeTestExec(t, b, "pty-kill", ExecRequest{
		Argv:      []string{"/bin/sh", "-c", "sleep 60"},
		Pty:       true,
		TimeoutMS: 60000,
	})
	processes := waitNativeTestProcesses(t, b, "pty-kill", 1)
	if err := b.Kill(context.Background(), "pty-kill"); err != nil {
		t.Fatal(err)
	}
	got := waitNativeTestExec(t, results)
	if got.err != nil || got.response.ExitCode != 137 || got.response.TimedOut {
		t.Fatalf("killed PTY exec: %+v, %v", got.response, got.err)
	}
	checkNativeTestProcessesGone(t, processes)
	if after := nativePtyOpenFDs(t); after > before+2 {
		t.Fatalf("PTY kill leaked file descriptors: %d before, %d after", before, after)
	}
}

func nativePtyOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}
