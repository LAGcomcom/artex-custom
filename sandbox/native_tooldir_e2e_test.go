package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNativeToolDirE2E checks that a file dropped into ToolDir/bin is directly callable.
func TestNativeToolDirE2E(t *testing.T) {
	toolDir := t.TempDir()
	binDir := filepath.Join(toolDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "hello"
	fileName := name
	if runtime.GOOS == "windows" {
		fileName = "hello.exe"
	}
	src := filepath.Join(t.TempDir(), "main.go")
	body := "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello-from-tool-dir\") }\n"
	if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(binDir, fileName), src)
	build.Env = append(os.Environ(), "GO111MODULE=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build tool fixture: %v\n%s", err, out)
	}

	cfg := NativeConfig{
		WorkspaceRoot:   filepath.Join(t.TempDir(), "tasks"),
		AllowUnisolated: true,
		HomeMode:        "host",
		ProxyMode:       "off",
		ToolDir:         toolDir,
	}
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	res, err := b.Exec(context.Background(), "tools", ExecRequest{Argv: []string{fileName}, TimeoutMS: 60000})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello-from-tool-dir") {
		t.Fatalf("tool dir executable: %+v err=%v", res, err)
	}
	// A bare name must also resolve: the tool dir is on the child's PATH.
	res, err = b.Exec(context.Background(), "tools", ExecRequest{Argv: []string{"hello"}, TimeoutMS: 60000})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello-from-tool-dir") {
		t.Fatalf("bare tool name: %+v err=%v", res, err)
	}
	caps, err := b.ProbeCapabilities(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range caps.Tools {
		if tool.Name == name && tool.Source == "tool-dir" && tool.Available {
			found = true
		}
	}
	if !found {
		t.Fatalf("%s not reported by capability probe: %+v", name, caps.Tools)
	}
}
