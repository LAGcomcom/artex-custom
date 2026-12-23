package flowengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type BrowserRunner interface {
	Run(ctx context.Context, script string, vars map[string]string) (Result, error)
}

type BrowserExecutor struct {
	Runner BrowserRunner
}

func NewBrowserExecutor(runner BrowserRunner) *BrowserExecutor {
	return &BrowserExecutor{Runner: runner}
}

func (e *BrowserExecutor) Execute(ctx context.Context, step Step, vars map[string]string) (Result, error) {
	if isNil(e.Runner) {
		return failResult(Result{}, errors.New("browser runner is nil"))
	}
	return e.Runner.Run(ctx, step.Script, vars)
}

type CLIBrowserRunner struct {
	Command string
	Args    []string
	WorkDir string
	// Env holds KEY=value entries. A nil slice inherits the environment.
	Env []string
}

func (r CLIBrowserRunner) Run(ctx context.Context, script string, _ map[string]string) (Result, error) {
	command := r.Command
	if command == "" {
		command = "playwright-cli"
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return failResult(Result{ExitCode: -1}, fmt.Errorf("resolve browser CLI %q: %w", command, err))
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return failResult(Result{ExitCode: -1}, fmt.Errorf("resolve browser CLI path: %w", err))
	}
	workDir := r.WorkDir
	if workDir == "" {
		workDir = os.TempDir()
	}
	workDir, err = filepath.Abs(workDir)
	if err != nil {
		return failResult(Result{ExitCode: -1}, fmt.Errorf("resolve work directory: %w", err))
	}
	scriptPath, err := writeTemporaryFile(workDir, "script-*.js", []byte(script))
	if err != nil {
		return failResult(Result{ExitCode: -1}, fmt.Errorf("write browser script: %w", err))
	}
	defer os.Remove(scriptPath)
	artifactDir, err := os.MkdirTemp(workDir, "artifacts-*")
	if err != nil {
		return failResult(Result{ExitCode: -1}, fmt.Errorf("create browser artifact directory: %w", err))
	}
	args := r.Args
	commandDir := workDir
	if len(args) == 0 && r.Command == "" {
		args = []string{"run-code", "--filename={script}"}
		commandDir = artifactDir
	}
	cmd := exec.CommandContext(ctx, path, browserArgs(args, scriptPath, artifactDir)...)
	cmd.Dir = commandDir
	cmd.Env = slices.Clone(r.Env)
	result, runErr := runCommand(ctx, cmd, []int{0})
	listErr := filepath.WalkDir(artifactDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			result.Artifacts = append(result.Artifacts, path)
		}
		return nil
	})
	if len(result.Artifacts) == 0 {
		_ = os.RemoveAll(artifactDir)
	}
	if listErr != nil {
		err := fmt.Errorf("list browser artifacts: %w", listErr)
		result, _ = failResult(result, err)
		runErr = errors.Join(runErr, err)
	}
	// Preserve stdout and expose an optional JSON values object to later steps.
	var output struct {
		Values map[string]string `json:"values"`
	}
	if json.Unmarshal([]byte(result.Stdout), &output) == nil {
		result.Values = output.Values
	}
	return result, runErr
}

func browserArgs(args []string, scriptPath, artifactDir string) []string {
	expanded := make([]string, 0, len(args)+1)
	replace := strings.NewReplacer("{script}", scriptPath, "{artifact_dir}", artifactDir)
	hasPlaceholder := false
	for _, arg := range args {
		if strings.Contains(arg, "{script}") || strings.Contains(arg, "{artifact_dir}") {
			hasPlaceholder = true
		}
		expanded = append(expanded, replace.Replace(arg))
	}
	if !hasPlaceholder {
		expanded = append(expanded, scriptPath)
	}
	return expanded
}
