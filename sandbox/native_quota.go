//go:build linux || windows

package sandbox

// 任务目录磁盘配额监控（native backend）。
//
// 接入点（sandbox/native_exec.go 正由并行的 exec-stream 改动占用，本改动不触碰它，
// 由集成方按下面三处接入）：
//
//  1. sandbox/native.go 的 nativeProc 增加字段：
//       quota *nativeQuota
//  2. startExec 中进程成功启动且状态已持久化之后（`if err != nil { ... }` 分支之后、
//     `go b.reapExec(task, proc, process)` 之前）：
//       proc.quota = b.startQuotaWatch(task.id, b.cfg.TaskDiskLimitMB)
//     必须赶在启动 reapExec goroutine 之前赋值，否则进程瞬间退出时 watcher 会泄露。
//  3. reapExec 中进程回收、状态更新完毕并已 `close(proc.done)` 之后再调用：
//       proc.quota.close()
//     close 对 nil 接收者安全。顺序很重要：超限时 watcher 同步调用 b.Kill，Kill 内的
//     stopNativeTask 会等待 proc.done（最多 nativeCleanupTimeout）；若先等 q.done 再
//     close(proc.done)，被配额终止的 exec 会白白卡到清理超时。close 也不能在持有
//     task.mu 时调用，Kill 需要 task.mu。
//
// 每个 watcher 独立监控同一个任务目录；同一任务并发多条 exec 时每个 exec 各有一个
// watcher，全局 walk 并发由 nativeQuotaWalkSem 限制在 2 以内，超限时多余的 Kill
// 只会在首个 Kill 之后返回 ErrNotFound，被静默忽略。

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	// nativeQuotaInterval is how often the task directory is walked.
	nativeQuotaInterval = 2 * time.Second
	// nativeQuotaWarnRatio is the usage fraction at which one WARN is logged.
	nativeQuotaWarnRatio = 0.9
)

// nativeQuotaWalkSem bounds concurrent task-directory walks across the process.
// Capacity 2 keeps quota scanning from saturating the disk under many tasks.
var nativeQuotaWalkSem = make(chan struct{}, 2)

// nativeQuota tracks the disk usage of one task directory. used and exceeded
// are protected by mu; close may be called more than once and on a nil value.
type nativeQuota struct {
	mu         sync.Mutex
	limitBytes int64
	used       int64
	exceeded   bool
	stop       chan struct{}
	done       chan struct{}
}

// startQuotaWatch starts a goroutine that walks <WorkspaceRoot>/<taskID> every
// 2 seconds. A non-positive limit disables monitoring and returns nil. When
// usage passes 90% of the limit a single WARN is logged; when it passes 100%
// exceeded is set and the task's processes are killed through b.Kill.
func (b *NativeBackend) startQuotaWatch(taskID string, limitMB int) *nativeQuota {
	if limitMB <= 0 {
		return nil
	}
	q := &nativeQuota{
		limitBytes: int64(limitMB) * (1 << 20),
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
	dir := filepath.Join(b.cfg.WorkspaceRoot, taskID)
	go q.watch(dir, func() {
		if err := b.Kill(context.Background(), taskID); err != nil && !errors.Is(err, ErrNotFound) {
			log.Printf("[native] task %s: quota kill failed: %v", taskID, err)
		}
	})
	return q
}

func (q *nativeQuota) watch(dir string, kill func()) {
	defer close(q.done)
	ticker := time.NewTicker(nativeQuotaInterval)
	defer ticker.Stop()
	warned := false
	for {
		// Sample immediately so a task that starts over budget is caught without
		// waiting a full interval; subsequent samples run every 2 seconds.
		q.sample(dir, &warned, kill)
		select {
		case <-q.stop:
			return
		case <-ticker.C:
		}
	}
}

func (q *nativeQuota) sample(dir string, warned *bool, kill func()) {
	select {
	case nativeQuotaWalkSem <- struct{}{}:
	case <-q.stop:
		return
	}
	used, err := nativeTaskDirUsage(dir)
	<-nativeQuotaWalkSem
	if err != nil {
		log.Printf("[native] task dir %s: quota walk failed: %v", dir, err)
		return
	}
	q.mu.Lock()
	q.used = used
	limit := q.limitBytes
	var warn, exceededNow bool
	if !q.exceeded && used > limit {
		q.exceeded = true
		exceededNow = true
	} else if !*warned && float64(used) > nativeQuotaWarnRatio*float64(limit) {
		*warned = true
		warn = true
	}
	q.mu.Unlock()
	if warn {
		log.Printf("[native] WARN task dir %s: disk usage %d bytes exceeds 90%% of limit %d bytes", dir, used, limit)
	}
	if exceededNow {
		log.Printf("[native] task dir %s: disk usage %d bytes exceeds limit %d bytes; killing task", dir, used, limit)
		kill()
	}
}

// checkNow samples the task directory once and reports whether it is over the
// limit, returning the measured usage and the limit in bytes. It is used after
// a command exits, because a burst of writes can finish between two ticks.
func (q *nativeQuota) checkNow(dir string) (used, limit int64, exceeded bool) {
	if q == nil {
		return 0, 0, false
	}
	used, err := nativeTaskDirUsage(dir)
	if err != nil {
		return 0, q.limitBytes, false
	}
	q.mu.Lock()
	q.used = used
	limit = q.limitBytes
	measured := used
	if used > limit {
		q.exceeded = true
		exceeded = true
	}
	q.mu.Unlock()
	_ = measured
	if exceeded {
		// The writer already exited, so the only way to honour the cap is to
		// remove the excess. Largest files go first; directories are left in
		// place so the task can still be inspected.
		if err := trimTaskDir(dir, limit); err == nil {
			used = measured
		}
	}
	return used, limit, exceeded
}

// trimTaskDir deletes largest-first regular files until the directory total is
// at or below limit.
func trimTaskDir(dir string, limit int64) error {
	type fileSize struct {
		path string
		size int64
	}
	var files []fileSize
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		files = append(files, fileSize{path: path, size: info.Size()})
		return nil
	}); err != nil {
		return err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].size > files[j].size })
	total := int64(0)
	for _, f := range files {
		total += f.size
	}
	for _, f := range files {
		if total <= limit {
			break
		}
		if err := os.Remove(f.path); err == nil {
			total -= f.size
		}
	}
	return nil
}

// close stops the watcher and waits until its goroutine has exited. Calling it
// on a nil quota or more than once is safe.
func (q *nativeQuota) close() {
	if q == nil {
		return
	}
	q.mu.Lock()
	select {
	case <-q.stop:
	default:
		close(q.stop)
	}
	q.mu.Unlock()
	<-q.done
}

// nativeTaskDirUsage sums the sizes of every non-directory entry below dir,
// including hidden files and directories (for example .artex). Directories
// themselves add no size; symlinks are measured as entries without following.
func nativeTaskDirUsage(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrNotExist) {
				return nil // Entry vanished while walking; nothing left to count.
			}
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return total, err
	}
	return total, nil
}
