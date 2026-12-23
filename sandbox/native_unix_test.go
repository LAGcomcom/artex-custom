//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNativeLinuxProcessGroup(t *testing.T) {
	const subreaperEnv = "GO_WANT_NATIVE_LINUX_SUBREAPER"
	if os.Getenv(subreaperEnv) != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(executable, "-test.run=^TestNativeLinuxProcessGroup$", "-test.timeout=30s")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{subreaperEnv + "=1"}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("subreaper test: %v\n%s", err, output)
		}
		return
	}
	// Adopt the orphan after its shell dies so this test can reap it even
	// where PID 1 (for example in a CI container) does not reap children.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	b := newNativeTestBackend(t)
	const taskID = "linux-group"
	marker := filepath.Join(b.cfg.WorkspaceRoot, taskID, "child.pid")
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	var response ExecResponse
	var execErr error
	go func() {
		defer close(finished)
		response, execErr = b.Exec(ctx, taskID, ExecRequest{
			Argv:      []string{"/bin/sh", "-c", `sleep 60 & child=$!; printf '%s\n' "$child" > child.pid; wait "$child"`},
			TimeoutMS: 20000,
		})
	}()
	pid := 0
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(6 * time.Second):
			t.Error("native Exec did not return after cancellation")
		}
		// Cleanup still owns the adopted child if the assertion below
		// failed before reaping it. Never signal an unverified PID.
		if pid == 0 {
			data, _ := os.ReadFile(marker)
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if pid > 1 {
			if got, err := unix.Wait4(pid, nil, unix.WNOHANG, nil); got == 0 && err == nil {
				if err := unix.Kill(pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
					t.Error(err)
				}
				_, _ = unix.Wait4(pid, nil, 0, nil)
			}
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for pid <= 1 && time.Now().Before(deadline) {
		data, err := os.ReadFile(marker)
		if err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if pid <= 1 {
			select {
			case <-finished:
				t.Fatalf("native Exec exited before starting its child: %+v, %v", response, execErr)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if pid <= 1 {
		t.Fatal("native command did not report a child PID")
	}
	if err := b.Kill(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("native Exec stayed active after Kill")
	}
	if execErr != nil || response.ExitCode != 137 || response.TimedOut {
		t.Fatalf("killed Exec: %+v, %v", response, execErr)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var status unix.WaitStatus
		got, err := unix.Wait4(pid, &status, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got == pid {
			if !status.Signaled() || status.Signal() != unix.SIGKILL {
				t.Fatalf("process group child was not killed: status %#x", status)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("process group child survived Kill")
}

func TestNativeLinuxRootRequiresCredentials(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root runner")
	}
	_, err := NewNativeBackend(NativeConfig{WorkspaceRoot: t.TempDir(), AllowUnisolated: true})
	if err == nil || !strings.Contains(err.Error(), "ARTEX_NATIVE_UID") {
		t.Fatalf("expected a root credential error, got %v", err)
	}
}

func TestNativeLinuxRecoveryChecksIdentity(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exec sleep 60")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		t.Skipf("pidfd unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	identity, err := processIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverNativeProcess(pid, identity+"-stale"); recovered || err != nil {
		t.Fatalf("recover with stale identity: recovered=%t, err=%v", recovered, err)
	}
	if nativeTestProcessExited(t, fd, 20*time.Millisecond) {
		t.Fatal("stale identity changed the process")
	}
	if recovered, err := recoverNativeProcess(pid, identity); !recovered {
		t.Fatalf("recover with current identity: %v", err)
	}
	if !nativeTestProcessExited(t, fd, 5*time.Second) {
		t.Fatal("process did not exit after recovery")
	}
}

func nativeTestProcessExited(t *testing.T, fd int, timeout time.Duration) bool {
	t.Helper()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	deadline := time.Now().Add(timeout)
	for remaining := time.Until(deadline); remaining > 0; remaining = time.Until(deadline) {
		n, err := unix.Poll(poll, int(remaining.Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n > 0 && poll[0].Revents&unix.POLLIN == 0 {
			t.Fatalf("poll process exit: events=%#x, err=%v", poll[0].Revents, err)
		}
		return n > 0
	}
	return false
}
