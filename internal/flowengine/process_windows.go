//go:build windows

package flowengine

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	createSuspended     = 0x00000004
	processSetQuota     = 0x0100
	processTerminate    = 0x0001
	threadSuspendResume = 0x0002
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	createJobObject    = kernel32.NewProc("CreateJobObjectW")
	assignProcessToJob = kernel32.NewProc("AssignProcessToJobObject")
	terminateJob       = kernel32.NewProc("TerminateJobObject")
	threadFirst        = kernel32.NewProc("Thread32First")
	threadNext         = kernel32.NewProc("Thread32Next")
	openThread         = kernel32.NewProc("OpenThread")
	resumeThread       = kernel32.NewProc("ResumeThread")
)

type threadEntry struct {
	size          uint32
	usage         uint32
	id            uint32
	ownerPID      uint32
	basePriority  int32
	deltaPriority int32
	flags         uint32
}

func startProcess(cmd *exec.Cmd) (processTree, error) {
	job, _, err := createJobObject.Call(0, 0)
	if job == 0 {
		return processTree{}, fmt.Errorf("create job object: %w", err)
	}
	tree := processTree{
		kill: func() error {
			ok, _, err := terminateJob.Call(job, 1)
			if ok == 0 {
				return err
			}
			return nil
		},
		close: func() { _ = syscall.CloseHandle(syscall.Handle(job)) },
	}
	// A suspended process cannot start children before it is assigned to the job.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended}
	if err := cmd.Start(); err != nil {
		tree.close()
		return processTree{}, err
	}
	if err := attachAndResume(uint32(cmd.Process.Pid), job); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		tree.close()
		return processTree{}, err
	}
	return tree, nil
}

func attachAndResume(pid uint32, job uintptr) error {
	process, err := syscall.OpenProcess(processSetQuota|processTerminate, false, pid)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer syscall.CloseHandle(process)
	ok, _, err := assignProcessToJob.Call(job, uintptr(process))
	if ok == 0 {
		return fmt.Errorf("assign process %d to job: %w", pid, err)
	}
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("list process threads: %w", err)
	}
	defer syscall.CloseHandle(snapshot)
	entry := threadEntry{size: uint32(unsafe.Sizeof(threadEntry{}))}
	ok, _, err = threadFirst.Call(uintptr(snapshot), uintptr(unsafe.Pointer(&entry)))
	for ok != 0 {
		if entry.ownerPID == pid {
			thread, _, err := openThread.Call(threadSuspendResume, 0, uintptr(entry.id))
			if thread == 0 {
				return fmt.Errorf("open process thread: %w", err)
			}
			defer syscall.CloseHandle(syscall.Handle(thread))
			count, _, err := resumeThread.Call(thread)
			if uint32(count) == ^uint32(0) {
				return fmt.Errorf("resume process thread: %w", err)
			}
			return nil
		}
		entry.size = uint32(unsafe.Sizeof(entry))
		ok, _, err = threadNext.Call(uintptr(snapshot), uintptr(unsafe.Pointer(&entry)))
	}
	return fmt.Errorf("find initial thread for process %d: %w", pid, err)
}
