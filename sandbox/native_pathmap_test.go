//go:build linux || windows

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNativePathMapValidation(t *testing.T) {
	real := t.TempDir()
	file := filepath.Join(real, "file.txt")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	valid := "/data=" + real
	sep := string(os.PathListSeparator)
	for _, tc := range []struct{ name, raw string }{
		{"missing equals", "/data"},
		{"empty alias", "=" + real},
		{"empty target", "/data="},
		{"empty entry", valid + sep},
		{"relative alias", "data=" + real},
		{"root alias", "/=" + real},
		{"unclean alias", "/data//sub=" + real},
		{"parent alias", "/data/../sub=" + real},
		{"duplicate alias", valid + sep + valid},
		{"relative target", "/data=relative"},
		{"missing target", "/data=" + filepath.Join(real, "missing")},
		{"file target", "/data=" + file},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseNativePathMap(tc.raw); err == nil {
				t.Fatalf("accepted invalid path map %q", tc.raw)
			}
		})
	}
	targetWithEquals := filepath.Join(real, "docs=manuals")
	if err := os.Mkdir(targetWithEquals, 0700); err != nil {
		t.Fatal(err)
	}
	mapping, err := parseNativePathMap("/docs=" + targetWithEquals)
	if err != nil || len(mapping) != 1 || mapping[0].alias != "/docs" || !nativeSamePath(mapping[0].real, targetWithEquals) {
		t.Fatalf("first '=' must separate alias and target: %v, %v", mapping, err)
	}
}

const nativePathMapTestHelperEnv = "GO_WANT_NATIVE_PATH_MAP_HELPER"
const nativePathMapTestValue = "NATIVE_PATH_MAP_VALUE"

type nativePathMapHelperOutput struct {
	Args []string          `json:"args"`
	Env  map[string]string `json:"env"`
}

func TestNativeHelperEcho(t *testing.T) {
	if os.Getenv(nativePathMapTestHelperEnv) != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			output := nativePathMapHelperOutput{
				Args: os.Args[i+1:],
				Env:  map[string]string{nativePathMapTestValue: os.Getenv(nativePathMapTestValue)},
			}
			if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
				t.Fatal(err)
			}
			os.Exit(0)
		}
	}
	t.Fatal("missing -- in path map helper arguments")
}

func TestNativePathMapExec(t *testing.T) {
	base, override := t.TempDir(), t.TempDir()
	t.Setenv("ARTEX_NATIVE_LANDLOCK", "off")
	mapping, err := parseNativePathMap("/app/skills=" + base + string(os.PathListSeparator) + "/app/skills/tools=" + override)
	if err != nil {
		t.Fatal(err)
	}
	cfg := nativeTestConfig(t)
	cfg.PathMap = mapping
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"/app/skills", "/app/skills/readme.md", "/app/skills/tools/list.txt", "/app/skills-extra/text", "literal /app/skills/text"}
	base, override = mapping[1].real, mapping[0].real
	wantArgs := []string{base, filepath.Join(base, "readme.md"), filepath.Join(override, "list.txt"), argv[3], argv[4]}
	if runtime.GOOS == "windows" {
		argv = append(argv, "/app/skills\\notes.txt")
		wantArgs = append(wantArgs, filepath.Join(base, "notes.txt"))
	}
	res := runNativeTestExec(t, b, "mapped", ExecRequest{
		Argv:      append([]string{exe, "-test.run=^TestNativeHelperEcho$", "--"}, argv...),
		Env:       map[string]string{nativePathMapTestHelperEnv: "1", nativePathMapTestValue: "/app/skills/tools/data.txt"},
		TimeoutMS: int(nativeTestWait.Milliseconds()),
	})
	if res.ExitCode != 0 {
		t.Fatalf("helper exit %d: %s", res.ExitCode, res.Stderr)
	}
	var got nativePathMapHelperOutput
	if err := json.Unmarshal([]byte(res.Stdout), &got); err != nil {
		t.Fatalf("invalid helper output %q: %v", res.Stdout, err)
	}
	wantEnv := map[string]string{nativePathMapTestValue: filepath.Join(override, "data.txt")}
	if !reflect.DeepEqual(got.Args, wantArgs) || !reflect.DeepEqual(got.Env, wantEnv) {
		t.Fatalf("helper got %+v, want argv %v, env %v", got, wantArgs, wantEnv)
	}
}

func TestNativeCapabilityProbe(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_LANDLOCK", "off")
	var found string
	if runtime.GOOS == "windows" {
		// Windows tasks inherit the runner PATH, so a PATH fixture controls the probe.
		bin := t.TempDir()
		found = filepath.Join(bin, "curl.exe")
		t.Setenv("PATHEXT", ".EXE")
		t.Setenv("NoDefaultCurrentDirectoryInExePath", "1")
		if err := os.WriteFile(found, []byte("probe looks up this file"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin)
	}

	// Derive the fixture from the shared ProbePaths list so the test does not
	// depend on one revision of that list.
	paths := ProbePaths()
	alias, childAlias := "", ""
	for _, p := range paths {
		if p != "/workspace" && !strings.HasPrefix(p, "/workspace/") {
			alias = p
			break
		}
	}
	if alias != "" {
		for _, p := range paths {
			if strings.HasPrefix(p, alias+"/") {
				childAlias = p
				break
			}
		}
	}
	if alias == "" || childAlias == "" {
		t.Fatalf("ProbePaths() has no mappable directory pair: %v", paths)
	}
	tools := t.TempDir()
	toolsChild := filepath.Join(tools, filepath.FromSlash(strings.TrimPrefix(childAlias, alias+"/")))
	if err := os.MkdirAll(toolsChild, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := nativeTestConfig(t)
	cfg.PathMap = nativePathMap{{alias: alias, real: tools}}
	b, err := NewNativeBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, err := b.ProbeCapabilities(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Known || first.ImageID != "native-host" || first.ProbedAt.IsZero() || first.ProbedAt.Location() != time.UTC {
		t.Fatalf("invalid probe metadata: %+v", first)
	}
	if len(first.ProbedCommands) != len(ProbeCommands()) || len(first.Commands) != len(ProbeCommands()) ||
		len(first.ProbedPaths) != len(ProbePaths()) || len(first.Paths) != len(ProbePaths()) {
		t.Fatalf("incomplete probe: %+v", first)
	}
	if runtime.GOOS == "windows" {
		if !first.Commands["curl"] || !first.ProbedCommands["curl"] || !nativeSamePath(first.Details["cmd:curl"], found) {
			t.Fatalf("curl lookup did not report fixture %q: %+v", found, first)
		}
		if first.Commands["tmux"] || !first.ProbedCommands["tmux"] || first.Details["cmd:tmux"] != "not-found" {
			t.Fatalf("missing tmux was not reported: %+v", first)
		}
	} else {
		// Linux tasks use the fixed task PATH, so the probe must resolve the same way.
		sh, err := nativeExecutable("sh", NativeConfig{})
		if err != nil {
			t.Skipf("no sh in the fixed task PATH %s: %v", nativeUnixPATH, err)
		}
		if !first.Commands["sh"] || !first.ProbedCommands["sh"] || first.Details["cmd:sh"] != sh {
			t.Fatalf("probe did not resolve sh (%s) through the task PATH: %+v", sh, first)
		}
		for name, present := range first.Commands {
			if !present && first.Details["cmd:"+name] != "not-found" {
				t.Fatalf("missing command %q has details %q", name, first.Details["cmd:"+name])
			}
			if present && first.Details["cmd:"+name] == "not-found" {
				t.Fatalf("present command %q reported not-found", name)
			}
		}
	}
	for _, path := range []string{"/workspace", alias, childAlias} {
		if !first.ProbedPaths[path] || !first.Paths[path] {
			t.Fatalf("probe did not find %q: %+v", path, first)
		}
	}

	if err := os.RemoveAll(toolsChild); err != nil {
		t.Fatal(err)
	}
	first.Paths["/workspace"] = false
	first.Details["cmd:curl"] = "caller mutation"
	cached, err := b.ProbeCapabilities(ctx, false)
	if err != nil || !cached.ProbedAt.Equal(first.ProbedAt) || !cached.Paths["/workspace"] || !cached.Paths[childAlias] ||
		cached.Details["cmd:curl"] == "caller mutation" {
		t.Fatalf("cache retained a caller mutation or did not reuse the probe: %+v, %v", cached, err)
	}
	refreshed, err := b.ProbeCapabilities(ctx, true)
	if err != nil || !refreshed.Known || !refreshed.ProbedPaths[childAlias] || refreshed.Paths[childAlias] {
		t.Fatalf("forced probe did not observe the removed directory: %+v, %v", refreshed, err)
	}
	if err := os.MkdirAll(toolsChild, 0700); err != nil {
		t.Fatal(err)
	}
	b.probe.mu.Lock()
	b.probe.expiresAt = time.Now().Add(-time.Second)
	b.probe.mu.Unlock()
	expired, err := b.ProbeCapabilities(ctx, false)
	if err != nil || !expired.Paths[childAlias] {
		t.Fatalf("expired cache did not probe again: %+v, %v", expired, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, refresh := range []bool{false, true} {
		if _, err := b.ProbeCapabilities(canceled, refresh); !errors.Is(err, context.Canceled) {
			t.Errorf("canceled probe with refresh=%t: %v", refresh, err)
		}
	}
}
