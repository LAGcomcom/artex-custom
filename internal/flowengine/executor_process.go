package flowengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const outputLimit = 1 << 20

type ProcessExecutor struct {
	Registry *Registry
}

func NewProcessExecutor(registry *Registry) *ProcessExecutor {
	return &ProcessExecutor{Registry: registry}
}

func (e *ProcessExecutor) Execute(ctx context.Context, step Step, _ map[string]string) (Result, error) {
	if e.Registry == nil {
		return failResult(Result{ExitCode: -1}, errors.New("program registry is nil"))
	}
	spec, err := e.Registry.LookupProgram(step.Program)
	if err != nil {
		return failResult(Result{ExitCode: -1}, err)
	}
	cmd := exec.CommandContext(ctx, spec.Path, step.Args...)
	if len(spec.Env) != 0 {
		cmd.Env = make([]string, 0, len(spec.Env))
		for _, name := range spec.Env {
			if value, exists := os.LookupEnv(name); exists {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
		}
	}
	return runCommand(ctx, cmd, spec.AllowedExitCodes)
}

type limitedBuffer struct {
	data      bytes.Buffer
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	accepted := min(len(p), outputLimit-b.data.Len())
	b.data.Write(p[:accepted])
	b.truncated = b.truncated || accepted < len(p)
	return len(p), nil
}

type processTree struct {
	kill  func() error
	close func()
}

func runCommand(ctx context.Context, cmd *exec.Cmd, allowedExitCodes []int) (Result, error) {
	result := Result{ExitCode: -1}
	if err := ctx.Err(); err != nil {
		return failResult(result, commandContextError(cmd, err))
	}
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(cmd.Path)) {
		case ".cmd", ".bat":
			return failResult(result, fmt.Errorf("cannot run Windows batch file %q without a shell", cmd.Path))
		}
	}
	// Own the pipes so cancellation can unblock reads even after the parent exits.
	stdoutRead, stdoutWrite, err := os.Pipe()
	if err != nil {
		return failResult(result, fmt.Errorf("open stdout pipe: %w", err))
	}
	defer stdoutRead.Close()
	defer stdoutWrite.Close()
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		return failResult(result, fmt.Errorf("open stderr pipe: %w", err))
	}
	defer stderrRead.Close()
	defer stderrWrite.Close()
	cmd.Stdout, cmd.Stderr = stdoutWrite, stderrWrite
	cmd.Cancel = nil
	tree, err := startProcess(cmd)
	if err != nil {
		if ctx.Err() != nil {
			return failResult(result, commandContextError(cmd, ctx.Err()))
		}
		return failResult(result, fmt.Errorf("start %q: %w", cmd.Path, err))
	}
	defer tree.close()
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	var stdout, stderr limitedBuffer
	drain := make(chan error, 2)
	go copyOutput(&stdout, stdoutRead, drain)
	go copyOutput(&stderr, stderrRead, drain)
	done := make(chan struct{})
	var killErr error
	stop := context.AfterFunc(ctx, func() {
		killErr = tree.kill()
		if killErr != nil {
			_ = cmd.Process.Kill()
		}
		_ = stdoutRead.Close()
		_ = stderrRead.Close()
		close(done)
	})
	waitErr := cmd.Wait()
	readErr := errors.Join(<-drain, <-drain)
	if !stop() {
		<-done
	}
	result.ExitCode = cmd.ProcessState.ExitCode()
	result.Stdout, result.Stderr = stdout.data.String(), stderr.data.String()
	result.Truncated = stdout.truncated || stderr.truncated
	if result.Truncated {
		result.Err = "stdout or stderr exceeded the 1 MiB limit and was truncated"
	}
	if err := ctx.Err(); err != nil {
		if killErr != nil {
			killErr = fmt.Errorf("terminate process tree: %w", killErr)
		}
		return failResult(result, errors.Join(commandContextError(cmd, err), killErr))
	}
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) {
		return failResult(result, fmt.Errorf("wait for %q: %w", cmd.Path, waitErr))
	}
	if readErr != nil {
		return failResult(result, fmt.Errorf("read output from %q: %w", cmd.Path, readErr))
	}
	if !slices.Contains(allowedExitCodes, result.ExitCode) {
		return failResult(result, fmt.Errorf("%q exited with disallowed exit code %d", cmd.Path, result.ExitCode))
	}
	result.OK = true
	return result, nil
}

func copyOutput(buffer *limitedBuffer, file *os.File, done chan<- error) {
	_, err := io.Copy(buffer, file)
	done <- err
}

func commandContextError(cmd *exec.Cmd, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("command %q timed out: %w", cmd.Path, err)
	}
	return fmt.Errorf("command %q cancelled: %w", cmd.Path, err)
}
