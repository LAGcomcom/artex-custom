package flowengine

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const helperEnv = "GO_WANT_HELPER_PROCESS"

func helperArgs(args ...string) []string {
	return append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		return
	}
	index := slices.Index(os.Args, "--")
	if index < 0 || len(os.Args) <= index+1 {
		os.Exit(2)
	}
	args := os.Args[index+1:]
	switch args[0] {
	case "output":
		fmt.Fprint(os.Stdout, "standard output")
		fmt.Fprint(os.Stderr, "standard error")
		os.Exit(7)
	case "echo":
		fmt.Fprint(os.Stdout, strings.Join(args[1:], "\n"))
	case "environment":
		fmt.Fprint(os.Stdout, os.Getenv("FLOWENGINE_ALLOWED"), "/", os.Getenv("FLOWENGINE_EXCLUDED"))
	case "large":
		chunk := strings.Repeat("x", outputLimit+1)
		_, _ = io.WriteString(os.Stdout, chunk)
		_, _ = io.WriteString(os.Stderr, chunk)
	case "sleep":
		time.Sleep(30 * time.Second)
	case "tree":
		child := exec.Command(os.Args[0], helperArgs("mark", args[1], args[2])...)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprint(os.Stderr, err)
			os.Exit(2)
		}
		_ = child.Process.Release()
		fmt.Fprintln(os.Stdout, "child started")
	case "mark":
		if err := os.WriteFile(args[1], nil, 0600); err != nil {
			os.Exit(2)
		}
		time.Sleep(2 * time.Second)
		if err := os.WriteFile(args[2], nil, 0600); err != nil {
			os.Exit(2)
		}
	case "script":
		script, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprint(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Fprint(os.Stdout, string(script))
	case "browser":
		script, err := os.ReadFile(args[2])
		if err != nil || string(script) != "test script" {
			fmt.Fprintf(os.Stderr, "script %q: %v", script, err)
			os.Exit(2)
		}
		if err := os.WriteFile(filepath.Join(args[1], "snapshot.txt"), script, 0600); err != nil {
			fmt.Fprint(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Fprint(os.Stdout, `{"values":{"text":"page text"}}`)
	default:
		os.Exit(2)
	}
	os.Exit(0)
}
