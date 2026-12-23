//go:build linux || windows

package sandbox

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

type nativeProcessRecord struct {
	PID      int    `json:"pid"`
	Identity string `json:"identity"`
	Argv0    string `json:"argv0"`
}

type nativeTaskState struct {
	TaskID    string                `json:"task_id"`
	UpdatedAt time.Time             `json:"updated_at"`
	Processes []nativeProcessRecord `json:"processes"`
}

func nativeTempFile(root *os.Root) (*os.File, string, error) {
	name := ".native-" + rand.Text() + ".tmp"
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	return file, name, err
}

func (b *NativeBackend) openStateRoot() (*os.Root, error) {
	root, err := openNativeRoot(b.cfg.StateRoot)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err == nil {
		err = validateNativeStateDir(info)
	}
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

// saveTaskState writes the current process snapshot while the caller holds task.mu.
func (b *NativeBackend) saveTaskState(task *nativeTask) error {
	root, err := b.openStateRoot()
	if err != nil {
		return fmt.Errorf("open native state root: %w", err)
	}
	defer root.Close()
	name := task.id + ".json"
	if len(task.procs) == 0 {
		err := root.Remove(name)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove native task state: %w", err)
		}
		return flushNativeStateDir(root)
	}

	state := nativeTaskState{
		TaskID:    task.id,
		UpdatedAt: time.Now().UTC(),
		Processes: make([]nativeProcessRecord, 0, len(task.procs)),
	}
	for proc := range task.procs {
		state.Processes = append(state.Processes, proc.record)
	}
	slices.SortFunc(state.Processes, func(a, b nativeProcessRecord) int {
		if order := cmp.Compare(a.PID, b.PID); order != 0 {
			return order
		}
		return strings.Compare(a.Identity, b.Identity)
	})

	file, temporary, err := nativeTempFile(root)
	if err != nil {
		return fmt.Errorf("create native task state: %w", err)
	}
	defer root.Remove(temporary)
	if err := json.NewEncoder(file).Encode(state); err != nil {
		return fmt.Errorf("encode native task state: %w", errors.Join(err, file.Close()))
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return fmt.Errorf("flush native task state: %w", err)
	}
	if err := root.Rename(temporary, name); err != nil {
		return fmt.Errorf("replace native task state: %w", err)
	}
	return flushNativeStateDir(root)
}

func flushNativeStateDir(root *os.Root) error {
	if err := syncNativeDir(root); err != nil {
		return fmt.Errorf("flush native state directory: %w", err)
	}
	return nil
}

func readNativeTaskState(root *os.Root, name, id string) (nativeTaskState, error) {
	var state nativeTaskState
	info, err := root.Lstat(name)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() {
		return state, errors.New("state entry is not a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return state, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return state, err
	}
	if !os.SameFile(info, opened) {
		return state, errors.New("state entry changed while opening it")
	}
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&state); err != nil {
		return state, err
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return state, errors.New("unexpected data after native task state")
	}
	if state.TaskID != id || state.Processes == nil {
		return state, errors.New("state task_id must match its filename and processes must be an array")
	}
	for _, record := range state.Processes {
		if record.PID <= 0 || record.Identity == "" {
			return state, errors.New("state process is missing a PID or identity")
		}
	}
	return state, nil
}

// Recover cleans up identifiable processes left by an earlier runner.
func (b *NativeBackend) Recover(ctx context.Context) (int, error) {
	b.admissions.Lock()
	defer b.admissions.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	root, err := b.openStateRoot()
	if err != nil {
		return 0, fmt.Errorf("open native state root: %w", err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 0, fmt.Errorf("read native state root: %w", err)
	}

	count := 0
	cutoff := time.Now().Add(-b.cfg.StateMaxAge)
	var stale []nativeTaskState
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		name := entry.Name()
		rawID, ok := strings.CutSuffix(name, ".json")
		if !ok {
			continue
		}
		id, err := nativeTaskID(rawID)
		if err != nil || id != rawID {
			log.Printf("[native] recovery skipped state %q: invalid task filename", name)
			continue
		}
		b.mu.Lock()
		tracked := b.tasks[nativeTaskKey(id)] != nil
		b.mu.Unlock()
		if tracked {
			continue
		}
		state, err := readNativeTaskState(root, name, id)
		if err != nil {
			log.Printf("[native] recovery skipped state %q: %v", name, err)
			continue
		}

		recoveredTask := false
		for _, record := range state.Processes {
			if err := ctx.Err(); err != nil {
				return count, err
			}
			if record.PID <= 1 || record.PID == os.Getpid() {
				continue
			}
			recovered, err := recoverNativeProcess(record.PID, record.Identity)
			if err != nil {
				log.Printf("[native] recovery task %s process %d: %v", id, record.PID, err)
			}
			if recovered && !recoveredTask {
				recoveredTask = true
				count++
			}
		}
		if b.cfg.StateMaxAge > 0 && !state.UpdatedAt.IsZero() && state.UpdatedAt.Before(cutoff) {
			stale = append(stale, state)
		}
	}
	return count, collectNativeState(ctx, root, stale)
}

// collectNativeState runs after recovery while Exec and task lifecycle actions
// are excluded. A PID reused by a different process no longer matches the record.
func collectNativeState(ctx context.Context, root *os.Root, stale []nativeTaskState) error {
	removed := 0
	identityAvailable := sync.OnceValue(func() bool {
		_, err := processIdentity(os.Getpid())
		return err == nil
	})
	for _, state := range stale {
		if ctx.Err() != nil {
			break
		}
		if !nativeStateProcessesGone(ctx, state.Processes, identityAvailable) || ctx.Err() != nil {
			continue
		}
		name := state.TaskID + ".json"
		if err := root.Remove(name); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.Printf("[native] state GC could not remove %q: %v", name, err)
			}
			continue
		}
		removed++
	}
	log.Printf("[native] state GC removed %d stale task file(s)", removed)
	if removed > 0 {
		return errors.Join(ctx.Err(), flushNativeStateDir(root))
	}
	return ctx.Err()
}

func nativeStateProcessesGone(ctx context.Context, processes []nativeProcessRecord, identityAvailable func() bool) bool {
	for _, record := range processes {
		if ctx.Err() != nil {
			return false
		}
		identity, err := processIdentity(record.PID)
		// On Linux, ENOENT can also mean /proc or its boot ID is unavailable.
		if errors.Is(err, os.ErrNotExist) && identityAvailable() {
			continue
		}
		if err != nil || identity == record.Identity {
			return false
		}
	}
	return true
}
