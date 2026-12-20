package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func newWordlistTestToolSet(t *testing.T) (*ToolSet, string) {
	t.Helper()
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "1", "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetWorkBase(base)
	ts.SetTaskID(1)
	ts.SetOwnerNode(2)
	return ts, runDir
}

func writeTestWordlist(t *testing.T, runDir string, entries int) string {
	t.Helper()
	lines := make([]string, 0, entries)
	for i := 0; i < entries; i++ {
		lines = append(lines, "path-"+string(rune('a'+i%26))+"-"+string(rune('a'+(i/26)%26))+"-"+string(rune('0'+i%10))+"-"+string(rune('0'+(i/260)%10)))
	}
	path := filepath.Join(runDir, "api-test.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runWordlistForVerify(t *testing.T, ts *ToolSet, runDir, target string) DiscoveryWordlistRun {
	t.Helper()
	writeTestWordlist(t, runDir, 60)
	input := `{"wordlist":"api-test.txt","target":"` + target + `","threads":4,"rate":200,"max_entries":60}`
	res, err := ts.wordlistRun().Call(t.Context(), json.RawMessage(input), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || res.IsError {
		t.Fatalf("wordlist_run failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		RunID         string `json:"run_id"`
		ArtifactPath  string `json:"artifact_path"`
		Wordlist      string `json:"wordlist"`
		WordlistSHA   string `json:"wordlist_sha256"`
		EntriesTested int    `json:"entries_tested"`
		Target        string `json:"target"`
		StartedAt     string `json:"started_at"`
		FinishedAt    string `json:"finished_at"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	return DiscoveryWordlistRun{
		RunID: out.RunID, ArtifactPath: out.ArtifactPath, Wordlist: out.Wordlist,
		WordlistSHA256: out.WordlistSHA, EntriesTested: out.EntriesTested, Target: out.Target,
		StartedAt: out.StartedAt, FinishedAt: out.FinishedAt,
	}
}

func TestWordlistRunRejectsTraversalAbsoluteAndEscapingSymlink(t *testing.T) {
	_, runDir := newWordlistTestToolSet(t)
	for _, raw := range []string{"../outside.txt", "/etc/passwd", "sub/../../outside.txt"} {
		if _, err := resolveWordlistPath(runDir, raw); err == nil {
			t.Fatalf("wordlist path %q should be rejected", raw)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(runDir, "escape.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable on this platform: %v", err)
	}
	if _, err := resolveWordlistPath(runDir, "escape.txt"); err == nil {
		t.Fatal("a symlink that escapes the task workspace must be rejected after EvalSymlinks")
	}
}

func TestWordlistVerifyRejectsForgedManifest(t *testing.T) {
	ts, runDir := newWordlistTestToolSet(t)
	srv := testWordlistTarget(t)
	art := runWordlistForVerify(t, ts, runDir, srv.URL)
	manifestPath := filepath.Join(runDir, "wordlist-runs", art.RunID+".json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m wordlistRunManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.EntriesTested = 1
	m.StatusCounts = map[string]int{"404": 1}
	m.ResponseCount = 1
	m.ErrorCount = 0
	forged, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(manifestPath, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ts.verifyWordlistRun(art, srv.URL); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged manifest must fail the HMAC check, got %v", err)
	}
}

func TestWordlistVerifyRejectsRunIDTraversalAndCrossIntent(t *testing.T) {
	ts, runDir := newWordlistTestToolSet(t)
	srv := testWordlistTarget(t)
	art := runWordlistForVerify(t, ts, runDir, srv.URL)
	if err := ts.verifyWordlistRun(DiscoveryWordlistRun{RunID: "../../etc/passwd"}, srv.URL); err == nil {
		t.Fatal("path-traversing run_id must be rejected")
	}
	other := NewToolSet(nil, "worker")
	other.SetWorkBase(ts.workBase)
	other.SetTaskID(ts.taskID)
	other.SetOwnerNode(99)
	if err := other.verifyWordlistRun(art, srv.URL); err == nil {
		t.Fatal("cross-intent manifest must be rejected")
	}
}

func TestWordlistVerifyRejectsAllNetworkErrors(t *testing.T) {
	ts, runDir := newWordlistTestToolSet(t)
	srv := testWordlistTarget(t)
	target := srv.URL
	srv.Close() // every request now fails at the transport layer
	art := runWordlistForVerify(t, ts, runDir, target)
	if err := ts.verifyWordlistRun(art, target); err == nil || !strings.Contains(err.Error(), "no non-error HTTP responses") {
		t.Fatalf("all-error run must not pass coverage verification, got %v", err)
	}
}

func TestWordlistVerifyAcceptsRealRun(t *testing.T) {
	ts, runDir := newWordlistTestToolSet(t)
	srv := testWordlistTarget(t)
	art := runWordlistForVerify(t, ts, runDir, srv.URL)
	if err := ts.verifyWordlistRun(art, srv.URL+"/"); err != nil {
		t.Fatalf("real run should verify: %v", err)
	}
}
