//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

type nativeProcess struct {
	process *os.Process
	mu      sync.Mutex
	exited  bool // Once set, the leader PID may be reaped and reused.
}

func validateNativePlatformConfig(cfg NativeConfig) error {
	if !cfg.credentialsSet() {
		if os.Geteuid() == 0 {
			return errors.New("native backend run by root requires explicit ARTEX_NATIVE_UID and ARTEX_NATIVE_GID")
		}
		return nil
	}
	// Linux reserves the all-ones uid_t/gid_t value.
	if uint64(cfg.RunAsUID) >= uint64(^uint32(0)) || uint64(cfg.RunAsGID) >= uint64(^uint32(0)) {
		return errors.New("native backend UID and GID must fit Linux uid_t and gid_t")
	}
	if os.Geteuid() != 0 && (cfg.RunAsUID != os.Geteuid() || cfg.RunAsGID != os.Getegid()) {
		return errors.New("changing native backend UID or GID requires running the runner as root")
	}
	return nil
}

func setNativeDirOwner(file *os.File, cfg NativeConfig) error {
	if os.Geteuid() == 0 && cfg.credentialsSet() {
		return file.Chown(cfg.RunAsUID, cfg.RunAsGID)
	}
	return nil
}

func validateNativeStateDir(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return errors.New("native state directory must be owned by the runner and inaccessible to group and other users")
	}
	return nil
}

func nativeBaseEnv(taskDir, workdir string, cfg NativeConfig) map[string]string {
	home := filepath.Join(taskDir, "home")
	env := map[string]string{
		"PATH":   nativeUnixPATH,
		"HOME":   home,
		"TMPDIR": filepath.Join(taskDir, "tmp"),
		"LANG":   "C.UTF-8",
		"LC_ALL": "C.UTF-8",
		"TZ":     "UTC",
		"TERM":   "dumb",
		"PWD":    workdir,
	}
	hostHome := os.Getenv("HOME")
	if hostHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			hostHome = h
		}
	}
	switch cfg.HomeMode {
	case "host":
		if hostHome != "" {
			env["HOME"] = hostHome
		}
	case "hybrid":
		if hostHome != "" {
			env["ARTEX_HOST_HOME"] = hostHome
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
			env["TMPDIR"] = hostTemp
		}
	}
	return env
}

func startNativeCommand(cmd *exec.Cmd, cfg NativeConfig) (*nativeProcess, string, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cfg.credentialsSet() {
		cmd.SysProcAttr.Credential = &syscall.Credential{
			Uid:         uint32(cfg.RunAsUID),
			Gid:         uint32(cfg.RunAsGID),
			NoSetGroups: os.Geteuid() != 0,
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, "", err
	}
	pid := cmd.Process.Pid
	identity, pgid, err := nativeProcessInfo(pid)
	if err != nil {
		return nil, "", fmt.Errorf("identify new native process: %w", err)
	}
	if pgid != pid {
		return nil, "", errors.New("native process did not remain in its own process group")
	}
	return &nativeProcess{process: cmd.Process}, identity, nil
}

// abortNativeStart runs before Cmd.Wait, while the leader PID is still reserved.
func abortNativeStart(cmd *exec.Cmd) error {
	return signalNativeProcess(cmd.Process)
}

func (p *nativeProcess) kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exited {
		return nil
	}
	return signalNativeProcess(p.process)
}

func signalNativeProcess(process *os.Process) error {
	groupErr := signalNativeGroup(process.Pid)
	// The leader may have moved to a different process group.
	leaderErr := process.Kill()
	if errors.Is(leaderErr, os.ErrProcessDone) {
		leaderErr = nil
	}
	return errors.Join(groupErr, leaderErr)
}

func signalNativeGroup(pgid int) error {
	if pgid <= 1 || pgid == unix.Getpgrp() {
		return errors.New("refusing to signal an invalid native process group")
	}
	err := unix.Kill(-pgid, unix.SIGKILL)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

func waitNativeLeader(pid, options int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT|options, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func (p *nativeProcess) wait(cmd *exec.Cmd) (waitErr, cleanupErr error) {
	// Observe exit without reaping. The PID still names this process group
	// while we stop descendants that outlived the command.
	observeErr := waitNativeLeader(p.process.Pid, 0)
	p.mu.Lock()
	switch {
	case observeErr == nil:
		cleanupErr = signalNativeGroup(p.process.Pid)
	case errors.Is(observeErr, unix.ECHILD):
		cleanupErr = fmt.Errorf("observe native process exit: %w", observeErr)
	default:
		cleanupErr = errors.Join(fmt.Errorf("observe native process exit: %w", observeErr), signalNativeProcess(p.process))
	}
	p.exited = true
	p.mu.Unlock()
	return cmd.Wait(), cleanupErr
}

func nativeExitCode(state *os.ProcessState) int {
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}

func processIdentity(pid int) (string, error) {
	identity, _, err := nativeProcessInfo(pid)
	return identity, err
}

func nativeProcessInfo(pid int) (identity string, pgid int, err error) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", 0, err
	}
	// The comm field may contain spaces, newlines, or closing parentheses.
	end := strings.LastIndexByte(string(raw), ')')
	if end < 0 {
		return "", 0, errors.New("malformed native process stat")
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 20 {
		return "", 0, errors.New("native process stat is missing start time")
	}
	pgid, err = strconv.Atoi(fields[2])
	if err != nil {
		return "", 0, errors.New("invalid native process group in stat")
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", 0, errors.New("invalid native process start time in stat")
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", 0, err
	}
	boot := strings.TrimSpace(string(bootID))
	if boot == "" {
		return "", 0, errors.New("empty Linux boot ID")
	}
	return boot + ":" + strconv.FormatUint(startTime, 10), pgid, nil
}

func recoverNativeProcess(pid int, identity string) (bool, error) {
	if pid <= 1 || pid == os.Getpid() || pid == unix.Getpgrp() {
		return false, nil
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open pidfd for native recovery: %w", err)
	}
	defer unix.Close(fd)

	current, pgid, err := nativeProcessInfo(pid)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current != identity {
		return false, nil
	}
	if pgid != pid {
		return false, errors.New("native recovery process no longer leads its original group")
	}
	err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, unix.PIDFD_SIGNAL_PROCESS_GROUP)
	if errors.Is(err, unix.EINVAL) {
		// Older kernels can target the leader by pidfd but not the group.
		err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		if err == nil {
			return true, errors.New("native recovery killed the leader only: pidfd group signaling unavailable")
		}
	}
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	return err == nil, err
}
