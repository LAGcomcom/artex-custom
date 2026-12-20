//go:build windows

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sys/windows"
)

func TestWordlistRunAcceptsWindowsShortRunRoot(t *testing.T) {
	srv := testWordlistTarget(t)
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wl := filepath.Join(runDir, "api.txt")
	var entries []string
	for i := 0; i < 60; i++ {
		entries = append(entries, "path-"+strconv.Itoa(i))
	}
	if err := os.WriteFile(wl, []byte(strings.Join(entries, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetShortPathName(windows.StringToUTF16Ptr(runDir), &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("cannot query short path: %v", err)
	}
	shortRun := windows.UTF16ToString(buf[:n])
	if shortRun == "" || strings.EqualFold(shortRun, runDir) {
		t.Skipf("no distinct short path for %s", runDir)
	}
	buf = make([]uint16, 32768)
	n, err = windows.GetShortPathName(windows.StringToUTF16Ptr(base), &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("cannot query short base: %v", err)
	}
	shortBase := windows.UTF16ToString(buf[:n])
	t.Logf("runDir=%q shortRun=%q base=%q shortBase=%q", runDir, shortRun, base, shortBase)
	ts := NewToolSet(nil, "worker")
	ts.SetWorkBase(shortBase)
	ts.SetTaskID(1)
	ts.SetOwnerNode(2)
	res, err := ts.wordlistRun().Call(t.Context(), json.RawMessage(`{"wordlist":"api.txt","target":"`+srv.URL+`","threads":2,"rate":100}`), &actool.ToolContext{WorkingDir: shortRun})
	if err != nil || res.IsError {
		t.Fatalf("wordlist_run with short run root failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		RunID         string `json:"run_id"`
		ArtifactPath  string `json:"artifact_path"`
		Wordlist      string `json:"wordlist"`
		WordlistSHA   string `json:"wordlist_sha256"`
		Target        string `json:"target"`
		EntriesTested int    `json:"entries_tested"`
		StartedAt     string `json:"started_at"`
		FinishedAt    string `json:"finished_at"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if err := ts.verifyWordlistRun(DiscoveryWordlistRun{
		RunID: out.RunID, ArtifactPath: out.ArtifactPath, Wordlist: out.Wordlist,
		WordlistSHA256: out.WordlistSHA, EntriesTested: out.EntriesTested,
		Target: out.Target, StartedAt: out.StartedAt, FinishedAt: out.FinishedAt,
	}, srv.URL+"/"); err != nil {
		t.Fatalf("short-root wordlist artifact should verify: %v", err)
	}
}
