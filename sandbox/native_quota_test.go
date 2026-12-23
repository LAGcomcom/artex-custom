//go:build linux || windows

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeQuotaExceededAndUsed(t *testing.T) {
	root := t.TempDir()
	const taskID = "quota-task"
	const limitMB = 64
	dir := filepath.Join(root, taskID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir task dir: %v", err)
	}

	// A 128 MiB sparse file: Truncate is portable (no Windows API) and the
	// logical file size reported by WalkDir's DirEntry.Info is what counts.
	payload := filepath.Join(dir, "payload.bin")
	f, err := os.Create(payload)
	if err != nil {
		t.Fatalf("create payload: %v", err)
	}
	if err := f.Truncate(128 << 20); err != nil {
		f.Close()
		t.Fatalf("truncate payload: %v", err)
	}
	if _, err := f.WriteAt([]byte("quota"), 0); err != nil {
		f.Close()
		t.Fatalf("write payload header: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close payload: %v", err)
	}

	backend := testQuotaBackend(t, root)
	q := backend.startQuotaWatch(taskID, limitMB)
	if q == nil {
		t.Fatal("startQuotaWatch returned nil for a positive limit")
	}
	defer q.close()

	deadline := time.Now().Add(15 * time.Second)
	for {
		q.mu.Lock()
		used, exceeded, limit := q.used, q.exceeded, q.limitBytes
		q.mu.Unlock()
		if exceeded && used > limit {
			if want := int64(limitMB) << 20; limit != want {
				t.Fatalf("limitBytes = %d, want %d", limit, want)
			}
			if used < 128<<20 {
				t.Fatalf("used = %d, want >= %d", used, 128<<20)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("quota never exceeded: used=%d exceeded=%v limitBytes=%d", used, exceeded, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNativeQuotaDisabledAndNilClose(t *testing.T) {
	backend := testQuotaBackend(t, t.TempDir())
	if q := backend.startQuotaWatch("task", 0); q != nil {
		q.close()
		t.Fatal("startQuotaWatch(limitMB=0) returned non-nil, want nil")
	}
	if q := backend.startQuotaWatch("task", -1); q != nil {
		q.close()
		t.Fatal("startQuotaWatch(limitMB=-1) returned non-nil, want nil")
	}
	var nilQuota *nativeQuota
	nilQuota.close() // must not panic
}

func TestNativeQuotaCloseIdempotent(t *testing.T) {
	root := t.TempDir()
	taskDir := filepath.Join(root, "task")
	if err := os.MkdirAll(taskDir, 0o700); err != nil {
		t.Fatalf("mkdir task dir: %v", err)
	}
	backend := testQuotaBackend(t, root)
	q := backend.startQuotaWatch("task", 64)
	if q == nil {
		t.Fatal("startQuotaWatch returned nil")
	}
	q.close()
	q.close() // a second close must be a no-op
}

// testQuotaBackend builds the minimal backend the watcher touches: cfg for the
// workspace root and a tasks map for Kill's lockTask path. Kill finds no active
// process and returns ErrNotFound, which the watcher ignores.
func testQuotaBackend(t *testing.T, workspaceRoot string) *NativeBackend {
	t.Helper()
	return &NativeBackend{
		cfg:   NativeConfig{WorkspaceRoot: workspaceRoot},
		tasks: make(map[string]*nativeTask),
	}
}
