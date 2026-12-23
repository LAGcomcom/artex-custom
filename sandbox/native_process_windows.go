//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	winjob "github.com/kolesnikovae/go-winjob"
	"golang.org/x/sys/windows"
)

const nativeJobExitCode = 137

type nativeProcess struct {
	mu         sync.Mutex
	job        *winjob.JobObject
	terminated bool
}

func nativeJobLimits(cfg NativeConfig) []winjob.Limit {
	limits := []winjob.Limit{winjob.LimitKillOnJobClose}
	if cfg.JobMemoryMB > 0 {
		limits = append(limits, winjob.WithProcessMemoryLimit(uintptr(cfg.JobMemoryMB)<<20))
	}
	if cfg.JobTotalMemoryMB > 0 {
		limits = append(limits, winjob.WithJobMemoryLimit(uintptr(cfg.JobTotalMemoryMB)<<20))
	}
	if cfg.JobProcs > 0 {
		limits = append(limits, winjob.WithActiveProcessLimit(uint32(cfg.JobProcs)))
	}
	if cfg.JobCPUSec > 0 {
		limits = append(limits, winjob.WithJobTimeLimit(time.Duration(cfg.JobCPUSec)*time.Second))
	}
	if cfg.JobProcessCPUSec > 0 {
		limits = append(limits, winjob.WithProcessTimeLimit(time.Duration(cfg.JobProcessCPUSec)*time.Second))
	}
	if cfg.JobCPURate > 0 {
		limits = append(limits, winjob.WithCPUHardCapLimit(uint32(cfg.JobCPURate)))
	}
	for _, name := range cfg.JobUILimits {
		switch name {
		case "clipboard":
			limits = append(limits, winjob.WithReadClipboardLimit(), winjob.WithWriteClipboardLimit())
		case "desktop":
			limits = append(limits, winjob.WithDesktopLimit())
		case "globalatoms":
			limits = append(limits, winjob.WithGlobalAtomsLimit())
		case "handles":
			limits = append(limits, winjob.WithHandlesLimit())
		case "systemparameters":
			limits = append(limits, winjob.WithSystemParametersLimit())
		case "display":
			limits = append(limits, winjob.WithDisplaySettingsLimit())
		case "exitwindows":
			limits = append(limits, winjob.WithExitWindowsLimit())
		}
	}
	return limits
}

func startNativeCommand(cmd *exec.Cmd, cfg NativeConfig) (*nativeProcess, string, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	job, err := winjob.Start(cmd, nativeJobLimits(cfg)...)
	if err != nil {
		if cmd.Process != nil {
			// Start closes the job on failure. If assignment failed, the
			// caller must terminate and reap the still-suspended process.
			return nil, "", fmt.Errorf("assign or resume native process: %w", err)
		}
		return nil, "", err
	}
	p := &nativeProcess{job: job}
	var identity string
	var identityErr error
	err = cmd.Process.WithHandle(func(handle uintptr) {
		identity, identityErr = nativeIdentityFromHandle(cmd.Process.Pid, windows.Handle(handle))
	})
	if err := errors.Join(err, identityErr); err != nil {
		return p, "", fmt.Errorf("identify new native process: %w", err)
	}
	return p, identity, nil
}

func abortNativeStart(cmd *exec.Cmd) error {
	err := cmd.Process.Kill()
	if err == nil || errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	var exited bool
	var probeErr error
	handleErr := cmd.Process.WithHandle(func(handle uintptr) {
		exited, probeErr = nativeProcessExited(windows.Handle(handle))
	})
	if exited {
		return nil
	}
	return errors.Join(err, handleErr, probeErr)
}

func (p *nativeProcess) kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.terminateJob()
}

// terminateJob must hold p.mu.
func (p *nativeProcess) terminateJob() error {
	if p.job == nil || p.terminated {
		return nil
	}
	if err := p.job.TerminateWithExitCode(nativeJobExitCode); err != nil {
		return fmt.Errorf("terminate native job: %w", err)
	}
	p.terminated = true
	return nil
}

func (p *nativeProcess) wait(cmd *exec.Cmd) (waitErr, cleanupErr error) {
	// Observe completion before cmd.Wait drains its pipes. Descendants can
	// retain those pipes after the leader exits.
	var leaderErr error
	handleErr := cmd.Process.WithHandle(func(handle uintptr) {
		leaderErr = waitNativeExit(windows.Handle(handle), windows.INFINITE)
	})
	cleanupErr = errors.Join(handleErr, leaderErr)
	p.mu.Lock()
	if p.job != nil {
		cleanupErr = errors.Join(cleanupErr, p.terminateJob(), p.job.Close())
		p.job = nil
	}
	p.mu.Unlock()
	return cmd.Wait(), cleanupErr
}

func nativeExitCode(state *os.ProcessState) int {
	return state.ExitCode()
}

func nativeIdentityFromHandle(pid int, process windows.Handle) (string, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &creation, &exit, &kernel, &user); err != nil {
		return "", fmt.Errorf("read process creation time: %w", err)
	}
	ticks := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	return fmt.Sprintf("%d:%d", pid, ticks), nil
}

func openNativeProcess(pid int, access uint32) (windows.Handle, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return 0, os.ErrNotExist
	}
	process, err := windows.OpenProcess(access, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return 0, os.ErrNotExist
	}
	return process, err
}

func processIdentity(pid int) (string, error) {
	process, err := openNativeProcess(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(process)
	return nativeIdentityFromHandle(pid, process)
}

func recoverNativeProcess(pid int, identity string) (bool, error) {
	// Compare and terminate through one handle, so a PID recycled between
	// these operations can never redirect termination onto another process.
	process, err := openNativeProcess(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(process)
	actual, err := nativeIdentityFromHandle(pid, process)
	if err != nil || actual != identity {
		return false, err
	}
	exited, err := nativeProcessExited(process)
	if err != nil || exited {
		return false, err
	}
	if err := windows.TerminateProcess(process, nativeJobExitCode); err != nil {
		exited, probeErr := nativeProcessExited(process)
		if exited {
			return false, nil
		}
		return false, errors.Join(err, probeErr)
	}
	if err := waitNativeExit(process, 5000); err != nil {
		return false, err
	}
	return true, nil
}

func nativeProcessExited(process windows.Handle) (bool, error) {
	status, err := windows.WaitForSingleObject(process, 0)
	if err != nil {
		return false, err
	}
	switch status {
	case windows.WAIT_OBJECT_0:
		return true, nil
	case uint32(windows.WAIT_TIMEOUT):
		return false, nil
	default:
		return false, fmt.Errorf("check Windows process exit: wait status %d", status)
	}
}

func waitNativeExit(process windows.Handle, milliseconds uint32) error {
	status, err := windows.WaitForSingleObject(process, milliseconds)
	if err != nil {
		return err
	}
	if status != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("wait for Windows process exit: wait status %d", status)
	}
	return nil
}

func nativeBaseEnv(taskDir, workdir string, cfg NativeConfig) map[string]string {
	home, temp := filepath.Join(taskDir, "home"), filepath.Join(taskDir, "tmp")
	env := map[string]string{
		"TEMP":         temp,
		"TMP":          temp,
		"USERPROFILE":  home,
		"HOME":         home,
		"LOCALAPPDATA": filepath.Join(home, "AppData", "Local"),
		"APPDATA":      filepath.Join(home, "AppData", "Roaming"),
		"WORKDIR":      workdir,
		"OS":           "Windows_NT",
	}
	hostHome := os.Getenv("USERPROFILE")
	if hostHome == "" {
		hostHome = os.Getenv("HOME")
	}
	switch cfg.HomeMode {
	case "host":
		if hostHome != "" {
			env["USERPROFILE"] = hostHome
			env["HOME"] = hostHome
		}
		for _, key := range []string{"APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH"} {
			if value := os.Getenv(key); value != "" {
				env[key] = value
			}
		}
	case "hybrid":
		if hostHome != "" {
			env["ARTEX_HOST_HOME"] = hostHome
		}
	}
	for _, key := range []string{
		"SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "PATH",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
	} {
		if value, ok := os.LookupEnv(key); ok {
			env[key] = value
		}
	}
	for _, key := range []string{
		"GIT_CONFIG_GLOBAL", "PIP_CONFIG_FILE", "PIP_CACHE_DIR", "PYTHONUSERBASE",
		"NPM_CONFIG_USERCONFIG", "NODE_PATH", "GOPATH", "GOMODCACHE", "GOCACHE",
		"JAVA_HOME", "M2_HOME",
	} {
		if value := os.Getenv(key); value != "" {
			env[key] = value
		}
	}
	if strings.EqualFold(os.Getenv("ARTEX_NATIVE_TEMP_MODE"), "host") {
		hostTemp := filepath.Join(os.TempDir(), "artex-"+filepath.Base(taskDir))
		if mkErr := os.MkdirAll(hostTemp, 0o700); mkErr == nil {
			env["TEMP"], env["TMP"] = hostTemp, hostTemp
		}
	}
	return env
}

func validateNativePlatformConfig(cfg NativeConfig) error {
	if cfg.credentialsSet() {
		return errors.New("ARTEX_NATIVE_UID and ARTEX_NATIVE_GID are only supported on Unix")
	}
	return nil
}

func setNativeDirOwner(_ *os.File, _ NativeConfig) error { return nil }

func validateNativeStateDir(_ os.FileInfo) error { return nil }
