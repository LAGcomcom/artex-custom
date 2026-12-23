//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
)

// errPTYUnsupported is the explicit answer for Pty=true on this platform.
var errPTYUnsupported = errors.New("pty not supported on this platform")

// nativePTYSupported reports false: this build has no ConPTY wiring for
// os/exec, so Exec cannot attach a real pseudo-terminal. The capability probe
// exposes this as pty_supported=false.
func nativePTYSupported() bool { return false }

// startNativePTY refuses a PTY request instead of silently pretending the
// pipe-backed exec is a terminal. Callers that need a shell can retry without
// Pty, or use the pty_supported capability before asking.
func startNativePTY(cmd *exec.Cmd, cfg NativeConfig) (*nativeProcess, string, io.ReadWriteCloser, error) {
	return nil, "", nil, fmt.Errorf("%w: %w", ErrBadRequest, errPTYUnsupported)
}
