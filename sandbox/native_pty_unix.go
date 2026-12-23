//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

// nativePTYCols and nativePTYRows are the fixed initial window size. The
// exec API has no size field yet, so every PTY starts at the same geometry.
const (
	nativePTYCols = 120
	nativePTYRows = 40
)

// nativePTYSupported reports that Linux can attach a real pseudo-terminal.
func nativePTYSupported() bool { return true }

// startNativePTY starts cmd on a new pseudo-terminal and returns the master
// side. pty.StartWithSize calls cmd.Start itself: the child becomes a session
// leader with the tty as its controlling terminal, which also makes it the
// leader of its own process group (so kill(-pid) still reaches its descendants).
func startNativePTY(cmd *exec.Cmd, cfg NativeConfig) (*nativeProcess, string, io.ReadWriteCloser, error) {
	attrs := &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if cfg.credentialsSet() {
		attrs.Credential = &syscall.Credential{
			Uid:         uint32(cfg.RunAsUID),
			Gid:         uint32(cfg.RunAsGID),
			NoSetGroups: os.Geteuid() != 0,
		}
	}
	cmd.SysProcAttr = attrs
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: nativePTYCols, Rows: nativePTYRows})
	if err != nil {
		return nil, "", nil, err
	}
	pid := cmd.Process.Pid
	identity, pgid, err := nativeProcessInfo(pid)
	if err != nil {
		// The process is started: return its handle so startExec's error path
		// can stop and reap it through the normal reaper.
		_ = master.Close()
		_ = signalNativeProcess(cmd.Process)
		return &nativeProcess{process: cmd.Process}, "", nil, fmt.Errorf("identify new native process: %w", err)
	}
	if pgid != pid {
		_ = master.Close()
		_ = signalNativeProcess(cmd.Process)
		return &nativeProcess{process: cmd.Process}, "", nil, errors.New("native process did not remain in its own process group")
	}
	return &nativeProcess{process: cmd.Process}, identity, master, nil
}
