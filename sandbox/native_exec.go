//go:build linux || windows

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Exec runs a command without a shell in the task's workspace.
func (b *NativeBackend) Exec(ctx context.Context, rawID string, req ExecRequest) (ExecResponse, error) {
	id, err := nativeTaskID(rawID)
	if err != nil {
		return ExecResponse{}, err
	}
	// Validate the raw path before the shared validator can clean away '..'.
	rel, err := nativeWorkdir(req.Workdir)
	if err != nil {
		return ExecResponse{}, err
	}
	policyRequested := len(req.ScopeDomains) != 0 || len(req.ScopeCIDRs) != 0 ||
		len(req.DenyRules) != 0 || req.Capture != nil || len(req.droppedScope) != 0
	if b.cfg.StrictNetwork && policyRequested {
		log.Printf("[native] strict network: policy fields are advisory in native mode")
	}
	if err := ValidateExecRequest(&req); err != nil {
		return ExecResponse{}, err
	}
	task, proc, err := b.startExec(ctx, id, rel, req, policyRequested)
	if err != nil {
		if proc != nil && (proc.cmd == nil || proc.cmd.Process == nil) {
			if code := nativeStartExitCode(err); code != 0 {
				return ExecResponse{ExitCode: code, Stderr: err.Error(), DurationMS: time.Since(proc.started).Milliseconds()}, nil
			}
		}
		return ExecResponse{}, err
	}
	return b.awaitExec(ctx, task, proc, time.Duration(req.TimeoutMS)*time.Millisecond)
}

func (b *NativeBackend) startExec(ctx context.Context, id, rel string, req ExecRequest, policyRequested bool) (*nativeTask, *nativeProc, error) {
	b.admissions.RLock()
	defer b.admissions.RUnlock()
	task := b.lockTask(id)
	defer b.unlockTask(task)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	release, err := b.reserveExec(task)
	if err != nil {
		return nil, nil, err
	}
	reaping := false
	defer func() {
		if !reaping {
			release()
		}
	}()
	workdir, err := b.prepareWorkdir(task.id, rel)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: prepare native workdir: %v", ErrBadRequest, err)
	}
	env, err := b.buildEnv(task.id, workdir, req.Env)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	b.mu.Lock()
	task.tracked = true
	b.mu.Unlock()
	if policyRequested && !task.warnedNetwork {
		log.Printf("[native] task %s: scope/deny rules are advisory; direct sockets can bypass the proxy", task.id)
		task.warnedNetwork = true
	}
	if req.Capture != nil && !task.warnedCapture {
		log.Printf("[native] task %s: traffic capture is not supported; no CA is installed and no traffic is recorded", task.id)
		task.warnedCapture = true
	}

	argv0 := b.cfg.PathMap.mapPath(req.Argv[0])
	args := make([]string, len(req.Argv)-1)
	for i, arg := range req.Argv[1:] {
		args[i] = b.cfg.PathMap.mapPath(arg)
	}
	proc := &nativeProc{releaseSlot: release, exited: make(chan struct{}), done: make(chan struct{}), started: time.Now()}
	outputLimit := int64(nativeExecOutputFileLimitMB()) << 20
	proc.stdout.allLimit = outputLimit
	proc.stderr.allLimit = outputLimit
	target, err := nativeExecutable(argv0, b.cfg)
	if err != nil {
		return task, proc, err
	}
	if b.cfg.isolationAvailable() && !filepath.IsAbs(target) {
		target = filepath.Join(workdir, target)
	}
	path, argv, err := wrapNativeArgv(b.cfg, filepath.Join(b.cfg.WorkspaceRoot, task.id), target, args)
	if err != nil {
		return task, proc, err
	}
	if !b.cfg.isolationAvailable() {
		argv[0] = argv0
	}

	// The command's own context is cancelled by task cleanup after registration.
	// Using the caller's context here could run Cancel before the process has a job or group.
	cmdCtx, cancel := context.WithCancel(context.Background())
	proc.cancel = cancel
	cmd := exec.CommandContext(cmdCtx, path, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Dir, cmd.Env = workdir, env
	if !req.Pty {
		cmd.Stdout, cmd.Stderr = &proc.stdout, &proc.stderr
		if req.Stdin != "" {
			cmd.Stdin = strings.NewReader(req.Stdin)
		} else if req.StdinCloseAfter {
			cmd.Stdin = strings.NewReader("")
		}
	}
	cmd.WaitDelay = time.Second
	var process *nativeProcess
	abort := sync.OnceValue(func() error { return abortNativeStart(cmd) })
	cmd.Cancel = func() error {
		if process == nil {
			return abort()
		}
		return process.kill()
	}
	proc.cmd = cmd
	var identity string
	var ptyMaster io.ReadWriteCloser
	if req.Pty {
		// The platform PTY starter owns cmd.Start: the child gets the tty as
		// its controlling terminal and the returned master is read into stdout.
		process, identity, ptyMaster, err = startNativePTY(cmd, b.cfg)
	} else {
		process, identity, err = startNativeCommand(cmd, b.cfg)
	}
	if cmd.Process == nil {
		if ptyMaster != nil {
			_ = ptyMaster.Close()
		}
		cancel()
		return task, proc, err
	}
	if ptyMaster != nil {
		proc.attachPTY(ptyMaster)
		proc.startPTYStdin(req.Stdin, req.StdinCloseAfter)
	}
	reaping = true
	if err == nil {
		proc.record = nativeProcessRecord{PID: cmd.Process.Pid, Identity: identity, Argv0: req.Argv[0]}
		task.mu.Lock()
		task.procs[proc] = struct{}{}
		err = b.saveTaskState(task)
		task.mu.Unlock()
		if err != nil {
			err = fmt.Errorf("persist native process state: %w", err)
		}
	}
	if err != nil {
		// Signal before starting Wait, while an unregistered group leader's
		// PID is still reserved. Cmd.Cancel may repeat the call via watchCtx.
		stopErr := proc.stop()
		go b.reapExec(task, proc, process)
		cleanup, cancel := context.WithTimeout(context.Background(), nativeCleanupTimeout)
		defer cancel()
		return task, proc, errors.Join(err, stopErr, proc.waitForCleanup(cleanup))
	}
	proc.quota = b.startQuotaWatch(task.id, b.cfg.TaskDiskLimitMB)
	go b.reapExec(task, proc, process)
	return task, proc, nil
}

// nativePTYDrainTime bounds how long a finished command's PTY is drained before
// the master is closed. A descendant that escaped the process group while
// holding the terminal must not stall cleanup.
const nativePTYDrainTime = time.Second

// attachPTY stores the master side of a pseudo-terminal and starts the pump
// that copies its output into the stdout buffer. A terminal merges stderr into
// the same stream, so stderr stays empty for PTY execs.
func (proc *nativeProc) attachPTY(master io.ReadWriteCloser) {
	proc.pty = master
	proc.ptyDone = make(chan struct{})
	go func() {
		defer close(proc.ptyDone)
		_, _ = io.Copy(&proc.stdout, master)
		proc.closePTY()
	}()
}

// closePTY releases the master exactly once. Closing it is also how a PTY exec
// sends SIGHUP to a command that ignores its process-group signal.
func (proc *nativeProc) closePTY() {
	if proc.pty == nil {
		return
	}
	proc.ptyOnce.Do(func() { _ = proc.pty.Close() })
}

// waitPTY lets the pump drain output after the command exits, then makes sure
// the master is closed and the pump has stopped. It must run before output() is
// snapshotted.
func (proc *nativeProc) waitPTY() {
	if proc.pty == nil {
		return
	}
	select {
	case <-proc.ptyDone:
	case <-time.After(nativePTYDrainTime):
		proc.closePTY()
		<-proc.ptyDone
	}
}

// startPTYStdin writes the request stdin to the terminal master. A terminal has
// no half-close, so StdinCloseAfter sends the cooked-mode EOF character (Ctrl-D)
// after the data; a program in raw mode sees it as input.
func (proc *nativeProc) startPTYStdin(stdin string, closeAfter bool) {
	if stdin == "" && !closeAfter {
		return
	}
	go func() {
		if stdin != "" {
			if _, err := io.WriteString(proc.pty, stdin); err != nil {
				return
			}
		}
		if closeAfter {
			_, _ = io.WriteString(proc.pty, "\x04")
		}
	}()
}

func (b *NativeBackend) reapExec(task *nativeTask, proc *nativeProc, process *nativeProcess) {
	var waitErr, cleanupErr error
	if process != nil {
		waitErr, cleanupErr = process.wait(proc.cmd)
	} else {
		waitErr = proc.cmd.Wait()
	}
	proc.waitPTY()
	proc.response = proc.output()
	b.attachExecOutput(task.id, proc, &proc.response)
	// A burst of writes can finish between two watcher ticks: check once more
	// after exit so a task that ended over budget is reported as such.
	if used, limit, exceeded := proc.quota.checkNow(filepath.Join(b.cfg.WorkspaceRoot, task.id)); exceeded {
		msg := fmt.Sprintf("disk quota exceeded: %dMB / %dMB", used>>20, limit>>20)
		if proc.response.Stderr != "" && !strings.HasSuffix(proc.response.Stderr, "\n") {
			proc.response.Stderr += "\n"
		}
		proc.response.Stderr += msg + "\n"
		if proc.response.ExitCode == 0 {
			proc.response.ExitCode = 1
		}
	}
	if state := proc.cmd.ProcessState; state != nil {
		proc.response.ExitCode = nativeExitCode(state)
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) || errors.Is(waitErr, context.Canceled) {
			waitErr = nil // The process state already records the actual exit status.
		}
	}
	close(proc.exited)
	proc.cancel()
	proc.waitErr = waitErr
	if proc.record.PID > 0 {
		task.mu.Lock()
		delete(task.procs, proc)
		if err := b.saveTaskState(task); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("update native process state: %w", err))
		}
		task.mu.Unlock()
	}
	proc.cleanupErr = cleanupErr
	proc.releaseSlot()
	close(proc.done)
	proc.quota.close()
}

func (b *NativeBackend) awaitExec(ctx context.Context, task *nativeTask, proc *nativeProc, timeout time.Duration) (ExecResponse, error) {
	timer := time.NewTimer(time.Until(proc.started.Add(timeout)))
	defer timer.Stop()
	select {
	case <-proc.exited:
		return proc.result(ctx.Err())
	case <-ctx.Done():
	case <-timer.C:
	}

	task.lifecycle.Lock()
	// A simultaneous completion takes precedence over a server-side timeout.
	select {
	case <-proc.exited:
		task.lifecycle.Unlock()
		return proc.result(ctx.Err())
	default:
	}
	var cleanupErr error
	if ctx.Err() != nil {
		// Cancellation abandons the whole task, as the Docker backend's
		// interrupted exec stream does: the caller no longer waits for it.
		_, cleanupErr = stopNativeTask(task)
	} else {
		// A timeout stops only this command's process tree. Docker enforces
		// timeout_ms per exec, so a slow command must not kill its siblings.
		cleanup, cancel := context.WithTimeout(context.Background(), nativeCleanupTimeout)
		cleanupErr = errors.Join(proc.stop(), proc.waitForCleanup(cleanup))
		cancel()
	}
	task.lifecycle.Unlock()
	if err := ctx.Err(); err != nil {
		return ExecResponse{}, errors.Join(err, cleanupErr)
	}
	res := proc.output()
	b.attachExecOutput(task.id, proc, &res)
	res.ExitCode = 124
	res.TimedOut = true
	return res, cleanupErr
}

func (proc *nativeProc) result(ctxErr error) (ExecResponse, error) {
	<-proc.done
	if ctxErr != nil {
		return ExecResponse{}, errors.Join(ctxErr, proc.cleanupErr)
	}
	return proc.response, errors.Join(proc.waitErr, proc.cleanupErr)
}

func nativeStartExitCode(err error) int {
	// Limit command exit codes to executable lookup and launch errors. A job
	// configuration or another infrastructure error should reach the caller.
	var lookup *exec.Error
	var path *os.PathError
	if !errors.As(err, &lookup) && !errors.As(err, &path) {
		return 0
	}
	switch {
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return 127
	case errors.Is(err, os.ErrPermission), errors.Is(err, exec.ErrDot):
		return 126
	default:
		return 0
	}
}

const nativeUnixPATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

func nativeExecutable(name string, cfg NativeConfig) (string, error) {
	// A bare name must resolve against the PATH the child will actually get:
	// the tool dir first, then the host PATH. exec.CommandContext would
	// otherwise resolve against the runner's PATH before cmd.Env applies.
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(name, "\\/") {
			return name, nil
		}
		// Bare names need the PATHEXT spellings in every directory: a tool dir
		// entry is normally written as "sqlmap" even when the file is sqlmap.exe.
		names := []string{name}
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".cmd") && !strings.HasSuffix(lower, ".bat") {
			names = append(names, name+".exe", name+".cmd", name+".bat")
		}
		// Windows installs Python as python.exe/py.exe and pip as pip.exe; the
		// commands our skills and prompts use are python3/pip3. Resolve the
		// aliases at the backend so both the probe and the command agree.
		for _, alias := range nativeWindowsAliases(name) {
			names = append(names, alias, alias+".exe", alias+".cmd", alias+".bat")
		}
		var candidates []string
		if cfg.ToolDir != "" {
			for _, base := range names {
				candidates = append(candidates, filepath.Join(cfg.ToolDir, base), filepath.Join(cfg.ToolDir, "bin", base))
			}
		}
		candidates = append(candidates, names...)
		for _, cand := range candidates {
			if strings.ContainsAny(cand, "\\/") {
				if info, err := os.Stat(cand); err == nil && !info.IsDir() {
					return cand, nil
				}
			}
		}
		// System32\bash.exe is the WSL launcher, not a shell that can run a
		// Windows task. Prefer an installed Git Bash or the configured path.
		if strings.EqualFold(name, "bash") {
			if p := nativeWindowsBashPath(cfg); p != "" {
				return p, nil
			}
		}
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			for _, base := range names {
				p := filepath.Join(dir, base)
				if strings.EqualFold(base, "bash.exe") && nativeWindowsWSLStub(p) {
					continue
				}
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					return p, nil
				}
			}
		}
		if strings.EqualFold(name, "bash") {
			return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
		}
		return name, nil
	}
	if strings.ContainsRune(name, '/') {
		return name, nil
	}
	// The tool dir comes before the fixed system PATH for bare Linux commands.
	for _, dir := range []string{filepath.Join(cfg.ToolDir, "bin"), cfg.ToolDir, nativeUnixPATH} {
		for _, d := range filepath.SplitList(dir) {
			candidate := filepath.Join(d, name)
			info, statErr := os.Stat(candidate)
			if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				continue
			}
			return candidate, nil
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func nativeWindowsAliases(name string) []string {
	switch strings.ToLower(name) {
	case "python3":
		return []string{"python"}
	case "pip3":
		return []string{"pip"}
	default:
		return nil
	}
}

// nativeWindowsBashPath finds a real Windows bash (Git Bash) instead of the
// System32 WSL launcher. ARTEX_NATIVE_BASH_PATH wins; then the tool dir; then
// the Git installation derived from git.exe or the standard install roots.
func nativeWindowsBashPath(cfg NativeConfig) string {
	if strings.TrimSpace(cfg.BashPath) != "" {
		return cfg.BashPath
	}
	var candidates []string
	if cfg.ToolDir != "" {
		for _, rel := range []string{"bash.exe", "bash.cmd", filepath.Join("bin", "bash.exe"), filepath.Join("bin", "bash.cmd")} {
			candidates = append(candidates, filepath.Join(cfg.ToolDir, rel))
		}
	}
	if git, err := exec.LookPath("git"); err == nil {
		gitDir := filepath.Dir(git)
		for _, root := range []string{filepath.Dir(gitDir), gitDir} {
			candidates = append(candidates,
				filepath.Join(root, "bin", "bash.exe"),
				filepath.Join(root, "usr", "bin", "bash.exe"))
		}
	}
	for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
		if strings.TrimSpace(base) == "" {
			continue
		}
		candidates = append(candidates,
			filepath.Join(base, "Git", "bin", "bash.exe"),
			filepath.Join(base, "Git", "usr", "bin", "bash.exe"),
			filepath.Join(base, "Programs", "Git", "bin", "bash.exe"),
			filepath.Join(base, "Programs", "Git", "usr", "bin", "bash.exe"))
	}
	for _, cand := range candidates {
		if nativeWindowsWSLStub(cand) {
			continue
		}
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func nativeWindowsWSLStub(path string) bool {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(path), filepath.Clean(filepath.Join(root, "System32", "bash.exe")))
}

func nativeWorkdir(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" || raw == "/workspace" {
		return ".", nil
	}
	bad := fmt.Errorf("%w: workdir must be a local path within /workspace", ErrBadRequest)
	rel, ok := strings.CutPrefix(raw, "/workspace/")
	if !ok || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\:\x00") {
		return "", bad
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || (runtime.GOOS == "windows" && part != "." && strings.TrimRight(part, " .") != part) {
			return "", bad
		}
	}
	local := filepath.Clean(filepath.FromSlash(rel))
	if !filepath.IsLocal(local) {
		return "", bad
	}
	return local, nil
}

func (b *NativeBackend) prepareWorkdir(id, rel string) (string, error) {
	workspace, err := openNativeRoot(b.cfg.WorkspaceRoot)
	if err != nil {
		return "", err
	}
	defer workspace.Close()
	if nativeContainsPath(filepath.Join(workspace.Name(), id), b.cfg.StateRoot) {
		return "", errors.New("task directory would contain the native state root")
	}
	if err := makeNativeDir(workspace, id, b.cfg); err != nil {
		return "", err
	}
	task, err := b.openTaskDir(workspace, id)
	if err != nil {
		return "", err
	}
	defer task.Close()
	for _, name := range []string{"home", "tmp"} {
		if err := makeNativeDir(task, name, b.cfg); err != nil {
			return "", err
		}
	}
	// Track new components individually so they can be given to the task UID.
	var path string
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		path = filepath.Join(path, component)
		if path != "." {
			if err := makeNativeDir(task, path, b.cfg); err != nil {
				return "", err
			}
		}
	}
	dir, err := task.OpenRoot(rel)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	resolved, err := filepath.EvalSymlinks(filepath.Join(task.Name(), rel))
	if err != nil {
		return "", err
	}
	if !nativeContainsPath(task.Name(), resolved) {
		return "", errors.New("resolved workdir is outside its task directory")
	}
	opened, err := dir.Stat(".")
	if err != nil {
		return "", err
	}
	current, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !os.SameFile(opened, current) {
		return "", errors.New("workdir changed during validation")
	}
	return resolved, nil
}

func makeNativeDir(root *os.Root, name string, cfg NativeConfig) error {
	err := root.Mkdir(name, 0700)
	created := err == nil
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	if created {
		file, err := dir.Open(".")
		if err != nil {
			return err
		}
		if err := errors.Join(setNativeDirOwner(file, cfg), file.Close()); err != nil {
			return err
		}
	}
	if runtime.GOOS == "windows" && cfg.ACL == "on" {
		path := filepath.Join(root.Name(), name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if !nativeContainsPath(root.Name(), resolved) ||
			(nativeSamePath(root.Name(), cfg.WorkspaceRoot) && !nativeSamePath(path, resolved)) {
			return errors.New("native directory resolved outside its expected location")
		}
		opened, err := dir.Stat(".")
		if err != nil {
			return err
		}
		current, err := os.Stat(resolved)
		if err != nil {
			return err
		}
		if !os.SameFile(opened, current) {
			return errors.New("native directory changed before applying its ACL")
		}
		return protectNativeDir(resolved)
	}
	return nil
}

// nativeExternalNoProxy is the default NO_PROXY for proxy mode "external":
// public destinations go through the proxy, private ranges stay direct.
const nativeExternalNoProxy = "127.0.0.1,localhost,::1,10.*,172.16-31.*,192.168.*,*.local,*.lan,*.internal"

func (b *NativeBackend) buildEnv(taskID, workdir string, extra map[string]string) ([]string, error) {
	rest := make(map[string]string, len(extra))
	extraPath, hasExtraPath := "", false
	for key, value := range extra {
		if toUpperFast(key) == "PATH" {
			if len(value) > MaxEnvValueBytes || strings.IndexByte(value, 0) >= 0 {
				return nil, fmt.Errorf("%w: forbidden native env variable %q", ErrBadRequest, key)
			}
			extraPath, hasExtraPath = b.cfg.PathMap.mapPath(value), true
			continue
		}
		rest[key] = value
	}
	if err := ValidateEnv(rest); err != nil {
		return nil, err
	}
	env := nativeBaseEnv(filepath.Join(b.cfg.WorkspaceRoot, taskID), workdir, b.cfg)
	// Never inherit proxy settings from the runner environment.
	for _, key := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy",
	} {
		delete(env, key)
	}
	proxyMode := b.cfg.ProxyMode
	if proxyMode == "" {
		proxyMode = "external"
	}
	if b.cfg.ProxyURL != "" && proxyMode != "off" {
		env["HTTP_PROXY"] = b.cfg.ProxyURL
		env["HTTPS_PROXY"] = b.cfg.ProxyURL
		env["ALL_PROXY"] = b.cfg.ProxyURL
		env["http_proxy"] = b.cfg.ProxyURL
		env["https_proxy"] = b.cfg.ProxyURL
		env["all_proxy"] = b.cfg.ProxyURL
		if proxyMode == "external" {
			noProxy := nativeExternalNoProxy
			if override := os.Getenv("ARTEX_NATIVE_NO_PROXY"); override != "" {
				noProxy = override
			}
			env["NO_PROXY"] = noProxy
			env["no_proxy"] = noProxy
		}
	}
	// PATH: extra PATH first, then the tool directories, then the base PATH.
	pathParts := make([]string, 0, 4)
	if hasExtraPath && extraPath != "" {
		pathParts = append(pathParts, extraPath)
	}
	if b.cfg.ToolDir != "" {
		pathParts = append(pathParts, b.cfg.ToolDir, filepath.Join(b.cfg.ToolDir, "bin"))
	}
	if base := env["PATH"]; base != "" {
		pathParts = append(pathParts, base)
	}
	env["PATH"] = strings.Join(pathParts, string(os.PathListSeparator))
	for key, value := range rest {
		upper := toUpperFast(key)
		switch upper {
		case "PWD", "WORKDIR", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT":
			return nil, fmt.Errorf("%w: forbidden native env variable %q", ErrBadRequest, key)
		}
		if runtime.GOOS == "windows" {
			key = upper
			if _, ok := env[key]; ok {
				return nil, fmt.Errorf("%w: duplicate native env variable %q", ErrBadRequest, key)
			}
		}
		env[key] = b.cfg.PathMap.mapPath(value)
	}
	entries := make([]string, 0, len(env))
	size := 0
	for key, value := range env {
		size += len(key) + 1 + len(value) + 1 // key=value plus NUL
		if size > MaxEnvValueBytes {
			return nil, fmt.Errorf("%w: native environment exceeds %d bytes", ErrBadRequest, MaxEnvValueBytes)
		}
		entries = append(entries, key+"="+value)
	}
	sort.Strings(entries)
	return entries, nil
}

// nativeExecOutputFileLimitMB returns the per-stream cap for spilled output
// files. ARTEX_NATIVE_EXEC_OUTPUT_FILE_MAX_MB overrides the 64 MiB default.
func nativeExecOutputFileLimitMB() int {
	const defaultMB = 64
	raw := strings.TrimSpace(os.Getenv("ARTEX_NATIVE_EXEC_OUTPUT_FILE_MAX_MB"))
	if raw == "" {
		return defaultMB
	}
	mb, err := strconv.Atoi(raw)
	if err != nil || mb <= 0 {
		return defaultMB
	}
	return mb
}

// writeExecOutput stores a complete stream under <taskDir>/.artex/exec and
// returns its task-relative path. Data beyond limitMB is cut off.
func writeExecOutput(taskDir, execID, stream string, data []byte, limitMB int) (string, error) {
	if limitMB <= 0 {
		limitMB = 64
	}
	if stream != "out" && stream != "err" {
		return "", fmt.Errorf("invalid exec output stream %q", stream)
	}
	if execID == "" || strings.ContainsAny(execID, "/\\:\x00") || strings.Contains(execID, "..") {
		return "", fmt.Errorf("invalid exec output id %q", execID)
	}
	limit := int64(limitMB) << 20
	if int64(len(data)) > limit {
		data = data[:limit]
	}
	rel := filepath.ToSlash(filepath.Join(".artex", "exec", execID+"."+stream))
	dir := filepath.Join(taskDir, ".artex", "exec")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, execID+"."+stream), data, 0600); err != nil {
		return "", err
	}
	return rel, nil
}

// attachExecOutput writes the full stdout/stderr to files when a stream was
// truncated for the inline response.
func (b *NativeBackend) attachExecOutput(taskID string, proc *nativeProc, res *ExecResponse) {
	if !res.Truncated {
		return
	}
	pid := proc.record.PID
	if pid == 0 && proc.cmd != nil && proc.cmd.Process != nil {
		pid = proc.cmd.Process.Pid
	}
	execID := fmt.Sprintf("%d-%d", pid, proc.started.UnixNano())
	limitMB := nativeExecOutputFileLimitMB()
	taskDir := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	if data, ok := proc.stdout.fullSnapshot(); ok {
		if rel, err := writeExecOutput(taskDir, execID, "out", data, limitMB); err != nil {
			log.Printf("[native] task %s: write stdout file: %v", taskID, err)
		} else {
			res.StdoutFile = rel
		}
	}
	if data, ok := proc.stderr.fullSnapshot(); ok {
		if rel, err := writeExecOutput(taskDir, execID, "err", data, limitMB); err != nil {
			log.Printf("[native] task %s: write stderr file: %v", taskID, err)
		} else {
			res.StderrFile = rel
		}
	}
}

type nativeCappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
	// full keeps the complete stream up to allLimit for the spilled file.
	full bytes.Buffer
	// allLimit is the per-stream spill cap in bytes; 0 disables spill capture.
	allLimit int64
}

func (b *nativeCappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	keep := min(len(p), MaxOutputBytes-b.buf.Len())
	_, _ = b.buf.Write(p[:keep])
	b.truncated = b.truncated || keep < len(p)
	if b.allLimit > 0 && int64(b.full.Len()) < b.allLimit {
		room := b.allLimit - int64(b.full.Len())
		n := int64(len(p))
		if n > room {
			n = room
		}
		_, _ = b.full.Write(p[:n])
	}
	return len(p), nil
}

func (b *nativeCappedBuffer) snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}

func (b *nativeCappedBuffer) fullSnapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.allLimit <= 0 {
		return nil, false
	}
	return append([]byte(nil), b.full.Bytes()...), true
}

func (proc *nativeProc) output() ExecResponse {
	stdout, stdoutTruncated := proc.stdout.snapshot()
	stderr, stderrTruncated := proc.stderr.snapshot()
	return ExecResponse{
		Stdout: stdout, Stderr: stderr, Truncated: stdoutTruncated || stderrTruncated,
		DurationMS: time.Since(proc.started).Milliseconds(),
	}
}
