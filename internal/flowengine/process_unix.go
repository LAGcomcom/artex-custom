//go:build unix

package flowengine

import (
	"errors"
	"os/exec"
	"syscall"
)

func startProcess(cmd *exec.Cmd) (processTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return processTree{}, err
	}
	pid := cmd.Process.Pid
	return processTree{
		kill: func() error {
			err := syscall.Kill(-pid, syscall.SIGKILL)
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return err
		},
		close: func() {},
	}, nil
}
