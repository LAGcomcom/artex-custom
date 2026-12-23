//go:build linux || windows

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const nativeCleanupTimeout = 5 * time.Second

// NativeBackend implements Backend with host processes and task directories.
type NativeBackend struct {
	cfg        NativeConfig
	admissions sync.RWMutex // Recover runs exclusively with task lifecycle operations.
	mu         sync.Mutex   // Protects tasks, active, and each task's tracked and active fields.
	tasks      map[string]*nativeTask
	active     int
	probe      nativeProbeCache

	restoreDenyWrite func() error
}

type nativeTask struct {
	id            string
	tracked       bool
	active        int
	lifecycle     sync.Mutex // Serializes start, stop, and removal without blocking the waiters.
	mu            sync.Mutex // Protects procs and their on-disk snapshot.
	procs         map[*nativeProc]struct{}
	warnedNetwork bool // Warning flags are protected by lifecycle.
	warnedCapture bool
}

type nativeProc struct {
	record      nativeProcessRecord
	cmd         *exec.Cmd
	cancel      context.CancelFunc
	releaseSlot func()
	started     time.Time
	exited      chan struct{}
	done        chan struct{}
	stdout      nativeCappedBuffer
	stderr      nativeCappedBuffer
	// pty is the master side of a pseudo-terminal when ExecRequest.Pty is set.
	// It is read into stdout by a pump goroutine and written for stdin.
	pty        io.ReadWriteCloser
	ptyDone    chan struct{}
	ptyOnce    sync.Once
	response   ExecResponse // Published with close(done).
	waitErr    error
	cleanupErr error
	quota      *nativeQuota
}

var _ Backend = (*NativeBackend)(nil)

// NewNativeBackend validates the process-only opt-in and prepares the runner roots.
func NewNativeBackend(cfg NativeConfig) (*NativeBackend, error) {
	cfg, err := normalizeNativeConfig(cfg)
	if err != nil {
		return nil, err
	}
	if err := validateNativePlatformConfig(cfg); err != nil {
		return nil, err
	}
	if err := configureNativeIsolation(&cfg); err != nil {
		return nil, err
	}
	if !cfg.isolationAvailable() && !cfg.AllowUnisolated {
		return nil, errors.New("native backend has no enforced filesystem isolation; set ARTEX_NATIVE_ALLOW_UNISOLATED=1 to accept process-level execution")
	}
	if cfg.WorkspaceRoot, err = createNativeRoot(cfg.WorkspaceRoot); err != nil {
		return nil, fmt.Errorf("prepare native workspace root: %w", err)
	}
	if cfg.ACL == "on" {
		if err := protectNativeDir(cfg.WorkspaceRoot); err != nil {
			return nil, err
		}
	}
	if cfg.StateRoot, err = createNativeRoot(cfg.StateRoot); err != nil {
		return nil, fmt.Errorf("prepare native state root: %w", err)
	}
	if nativeSamePath(cfg.WorkspaceRoot, cfg.StateRoot) {
		return nil, errors.New("native workspace root and state root resolve to the same directory")
	}
	if cfg.ACL == "on" {
		if err := protectNativeDir(cfg.StateRoot); err != nil {
			return nil, err
		}
	}
	b := &NativeBackend{cfg: cfg, tasks: make(map[string]*nativeTask)}
	if err := b.Ping(context.Background()); err != nil {
		return nil, err
	}
	if restore, err := protectDenyWrite(cfg); err != nil {
		return nil, err
	} else if restore != nil {
		b.restoreDenyWrite = restore
	}
	logNativePlatform(cfg)
	return b, nil
}

// Close releases backend-held resources. It restores any protected-path ACLs
// the backend changed at construction, so callers should Close before exit.
func (b *NativeBackend) Close() error {
	if b == nil || b.restoreDenyWrite == nil {
		return nil
	}
	return b.restoreDenyWrite()
}

func createNativeRoot(path string) (string, error) {
	if err := os.MkdirAll(path, 0700); err != nil {
		return "", fmt.Errorf("create directory: %w", err)
	}
	dir, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve directory: %w", err)
	}
	if nativeSamePath(dir, filepath.Dir(dir)) {
		return "", errors.New("a filesystem root cannot be used")
	}
	return dir, nil
}

func openNativeRoot(path string) (*os.Root, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if !nativeSamePath(resolved, path) {
		return nil, errors.New("native root now resolves to a different directory")
	}
	return os.OpenRoot(path)
}

// Ping checks that the workspace and state directories can be created and written.
func (b *NativeBackend) Ping(ctx context.Context) error {
	for _, item := range []struct {
		kind string
		path string
	}{
		{kind: "workspace", path: b.cfg.WorkspaceRoot},
		{kind: "state", path: b.cfg.StateRoot},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		root, err := openNativeRoot(item.path)
		if errors.Is(err, os.ErrNotExist) {
			resolved, createErr := createNativeRoot(item.path)
			if createErr != nil {
				return fmt.Errorf("create native %s root: %w", item.kind, createErr)
			}
			if !nativeSamePath(item.path, resolved) {
				return fmt.Errorf("native %s root resolves to a different directory", item.kind)
			}
			if b.cfg.ACL == "on" {
				if err := protectNativeDir(resolved); err != nil {
					return err
				}
			}
			root, err = openNativeRoot(item.path)
		}
		if err != nil {
			return fmt.Errorf("open native %s root: %w", item.kind, err)
		}
		if item.kind == "state" {
			info, statErr := root.Stat(".")
			if statErr == nil {
				statErr = validateNativeStateDir(info)
			}
			if statErr != nil {
				return fmt.Errorf("check native state root: %w", errors.Join(statErr, root.Close()))
			}
		}
		file, name, err := nativeTempFile(root)
		if err == nil {
			err = errors.Join(file.Close(), root.Remove(name))
		}
		if err := errors.Join(err, root.Close()); err != nil {
			return fmt.Errorf("check native %s root: %w", item.kind, err)
		}
	}
	return nil
}

// WorkerCount reports task records, including idle tasks with a workspace.
func (b *NativeBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	count := 0
	for _, task := range b.tasks {
		if task.tracked {
			count++
		}
	}
	return count
}

// TaskIDs returns a sorted snapshot of the task records.
func (b *NativeBackend) TaskIDs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.tasks))
	for _, task := range b.tasks {
		if task.tracked {
			ids = append(ids, task.id)
		}
	}
	sort.Strings(ids)
	return ids
}

func nativeTaskID(raw string) (string, error) {
	if err := ValidateTaskID(raw); err != nil {
		return "", err
	}
	id := strings.TrimSpace(raw)
	if !filepath.IsLocal(id) || (runtime.GOOS == "windows" && strings.HasSuffix(id, ".")) {
		return "", fmt.Errorf("%w: invalid native task directory name %q", ErrBadRequest, id)
	}
	return id, nil
}

func nativeTaskKey(id string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(id)
	}
	return id
}

func (b *NativeBackend) lockTask(id string) *nativeTask {
	key := nativeTaskKey(id)
	for {
		b.mu.Lock()
		task := b.tasks[key]
		if task == nil {
			task = &nativeTask{id: id, procs: make(map[*nativeProc]struct{})}
			b.tasks[key] = task
		}
		b.mu.Unlock()

		task.lifecycle.Lock()
		b.mu.Lock()
		current := b.tasks[key] == task
		b.mu.Unlock()
		if current {
			return task
		}
		task.lifecycle.Unlock()
	}
}

func (b *NativeBackend) unlockTask(task *nativeTask) {
	b.mu.Lock()
	if !task.tracked {
		delete(b.tasks, nativeTaskKey(task.id))
	}
	b.mu.Unlock()
	task.lifecycle.Unlock()
}

// reserveExec holds a slot through process startup. The start path or the
// reaper releases it, depending on whether a child was created.
func (b *NativeBackend) reserveExec(task *nativeTask) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit := b.cfg.MaxExecs; limit > 0 && b.active >= limit {
		return nil, fmt.Errorf("%w: native backend is running %d commands (limit %d)", ErrBadRequest, b.active, limit)
	}
	if limit := b.cfg.MaxExecsPerTask; limit > 0 && task.active >= limit {
		return nil, fmt.Errorf("%w: native backend is running %d commands (limit %d)", ErrBadRequest, task.active, limit)
	}
	b.active++
	task.active++
	return sync.OnceFunc(func() {
		b.mu.Lock()
		b.active--
		task.active--
		b.mu.Unlock()
	}), nil
}

// Kill stops all active commands for a task and leaves its workspace in place.
func (b *NativeBackend) Kill(_ context.Context, rawID string) error {
	id, err := nativeTaskID(rawID)
	if err != nil {
		return err
	}
	b.admissions.RLock()
	defer b.admissions.RUnlock()
	task := b.lockTask(id)
	defer b.unlockTask(task)
	stopped, err := stopNativeTask(task)
	if !stopped {
		return fmt.Errorf("%w: task %s has no active processes", ErrNotFound, id)
	}
	return err
}

// Delete stops a task and removes its workspace, including a workspace left after a restart.
func (b *NativeBackend) Delete(_ context.Context, rawID string) error {
	id, err := nativeTaskID(rawID)
	if err != nil {
		return err
	}
	b.admissions.RLock()
	defer b.admissions.RUnlock()
	task := b.lockTask(id)
	defer b.unlockTask(task)
	if _, err := stopNativeTask(task); err != nil {
		return err
	}
	if err := b.removeTaskDir(task.id); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	} else if errors.Is(err, os.ErrNotExist) && !task.tracked {
		return fmt.Errorf("%w: task %s", ErrNotFound, id)
	}
	b.mu.Lock()
	task.tracked = false
	b.mu.Unlock()
	return nil
}

func (b *NativeBackend) removeTaskDir(id string) error {
	workspace, err := openNativeRoot(b.cfg.WorkspaceRoot)
	if err != nil {
		return err
	}
	defer workspace.Close()
	taskDir, err := b.openTaskDir(workspace, id)
	if err != nil {
		return err
	}
	if err := taskDir.Close(); err != nil {
		return err
	}
	return workspace.RemoveAll(id)
}

// openTaskDir requires a real immediate child of the workspace and protects the state root.
func (b *NativeBackend) openTaskDir(workspace *os.Root, id string) (*os.Root, error) {
	path := filepath.Join(workspace.Name(), id)
	if nativeSamePath(workspace.Name(), path) || !nativeContainsPath(workspace.Name(), path) || nativeContainsPath(path, b.cfg.StateRoot) {
		return nil, fmt.Errorf("%w: invalid native task directory", ErrBadRequest)
	}
	info, err := workspace.Lstat(id)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: native task directory must be a real directory", ErrBadRequest)
	}
	root, err := workspace.OpenRoot(id)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !nativeSamePath(root.Name(), path) {
		root.Close()
		return nil, fmt.Errorf("%w: native task directory changed while opening it", ErrBadRequest)
	}
	return root, nil
}

// stopNativeTask holds off admissions through task.lifecycle. Waiters use task.mu
// and can finish updating process state while the caller waits for them.
func stopNativeTask(task *nativeTask) (bool, error) {
	task.mu.Lock()
	procs := make([]*nativeProc, 0, len(task.procs))
	for proc := range task.procs {
		procs = append(procs, proc)
	}
	task.mu.Unlock()
	var errs []error
	for _, proc := range procs {
		if err := proc.stop(); err != nil {
			errs = append(errs, fmt.Errorf("stop native process %d: %w", proc.record.PID, err))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), nativeCleanupTimeout)
	defer cancel()
	for _, proc := range procs {
		if err := proc.waitForCleanup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("clean up native process %d: %w", proc.record.PID, err))
		}
	}
	return len(procs) > 0, errors.Join(errs...)
}

func (proc *nativeProc) stop() error {
	// Signal synchronously to report errors. Cancel the command context as
	// well so os/exec starts its WaitDelay even if termination is delayed.
	err := proc.cmd.Cancel()
	proc.cancel()
	// A PTY master is a kernel handle as well as the child's terminal: close it
	// on every stop path so Kill/Delete cannot leave it behind even when the
	// process ignores its group signal. The reaper still drains what was already
	// copied into the buffers.
	proc.closePTY()
	return err
}

func (proc *nativeProc) waitForCleanup(ctx context.Context) error {
	select {
	case <-proc.done:
		return proc.cleanupErr
	default:
	}
	select {
	case <-proc.done:
		return proc.cleanupErr
	case <-ctx.Done():
		return ctx.Err()
	}
}
